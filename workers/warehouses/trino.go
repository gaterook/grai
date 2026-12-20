package warehouses

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type trino struct {
	URL, Engine, Catalog, Schema string
	Catalogs                     []string
	Auth                         struct{ Mode, User string }
	Advanced                     struct{ MaxScanMB int64 }
	base                         *url.URL
	authorization                string
}

var (
	printable      = regexp.MustCompile("^[ -~]{1,255}$")
	catalogName    = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$")
	catalogPattern = regexp.MustCompile("^[A-Za-z0-9_*?-]{1,128}$")
	trinoID        = regexp.MustCompile("^[A-Za-z0-9_]{1,128}$")
)

func openTrino(c gpp.ConnectionConfig) (backend, error) {
	s := new(trino)
	if decode(c.Config, s) != nil {
		return nil, invalid
	}
	u, e := url.Parse(strings.TrimSpace(s.URL))
	if e != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" || u.Fragment != "" || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return nil, invalid
	}
	u.Path = ""
	u.RawPath = ""
	u.ForceQuery = false
	s.base = u
	s.URL = u.String()
	local := strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()
	switch s.Auth.Mode {
	case "none":
		if !local && c.Env != gpp.EnvDev {
			return nil, worker.PublicError("Authentication is required outside local or development coordinators.")
		}
	case "", "basic", "jwt":
		if !local && u.Scheme != "https" {
			return nil, worker.PublicError("Use HTTPS for authenticated Trino connections.")
		}
	default:
		return nil, invalid
	}
	if s.Auth.User == "" && s.Auth.Mode != "jwt" || s.Auth.User != "" && !printable.MatchString(s.Auth.User) {
		return nil, invalid
	}
	if s.Catalog != "" && !catalogName.MatchString(s.Catalog) || s.Schema != "" && (s.Catalog == "" || !printable.MatchString(s.Schema)) {
		return nil, invalid
	}
	for _, g := range s.Catalogs {
		if !catalogPattern.MatchString(g) {
			return nil, invalid
		}
	}
	if s.Catalog != "" && !matches(s.Catalogs, s.Catalog) {
		return nil, denied
	}
	if s.Engine == "presto" {
		s.Engine = "Presto"
	} else {
		s.Engine = "Trino"
	}
	return s, nil
}
func (s *trino) headers(r *request, write bool) (http.Header, error) {
	h := http.Header{}
	if s.Auth.Mode != "none" && s.authorization == "" {
		field := "/auth/password"
		if s.Auth.Mode == "jwt" {
			field = "/auth/token"
		}
		secret, e := r.secret(field)
		if e != nil {
			return nil, e
		}
		if s.Auth.Mode == "jwt" {
			s.authorization = "Bearer " + secret
		} else {
			value := base64.StdEncoding.EncodeToString([]byte(s.Auth.User + ":" + secret))
			if r.session.Taint != nil && r.session.Taint(value) != nil {
				return nil, failed
			}
			s.authorization = "Basic " + value
		}
	}
	if s.authorization != "" {
		h.Set("Authorization", s.authorization)
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	prefix := "X-" + s.Engine + "-"
	ms := r.limits.StatementTimeoutMs
	if deadline, ok := r.ctx.Deadline(); ok {
		left := time.Until(deadline).Milliseconds() - 500
		if ms <= 0 || left < ms {
			ms = max(1000, left)
		}
	}
	if ms <= 0 {
		ms = 30000
	}
	session := fmt.Sprintf("query_max_run_time=%dms,query_max_execution_time=%dms", ms, ms)
	if s.Advanced.MaxScanMB > 0 && s.Engine == "Trino" {
		session += fmt.Sprintf(",query_max_scan_physical_bytes=%dB", min(s.Advanced.MaxScanMB, 100<<20)<<20)
	}
	role := "read"
	if write {
		role = "change"
	}
	for k, v := range map[string]string{"Source": "gaterook", "User": s.Auth.User, "Catalog": s.Catalog, "Schema": s.Schema, "Session": session, "Client-Tags": "gaterook," + role, "Client-Info": "GateRook"} {
		if v != "" {
			h.Set(prefix+k, v)
		}
	}
	if s.Engine == "Trino" {
		h.Set(prefix+"Client-Capabilities", "PARAMETRIC_DATETIME")
	}
	return h, nil
}
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
func (s *trino) next(endpoint string) bool {
	u, e := url.Parse(endpoint)
	return e == nil && u.User == nil && u.Fragment == "" && u.Scheme == s.base.Scheme && strings.EqualFold(u.Hostname(), s.base.Hostname()) && port(u) == port(s.base) && strings.HasPrefix(u.Path, "/v1/statement/") && path.Clean(u.Path) == u.Path && !strings.ContainsAny(u.Path, "\\%")
}

type trinoResult struct {
	id, cut string
	columns []any
	rows    [][]any
	// facts holds what is read from the last page after the statement ends,
	// copied so that no page is held while the next one is read.
	facts obj
}

// trinoUpdateType is an update type as a coordinator sends it: a few words,
// such as INSERT or CREATE TABLE.
var trinoUpdateType = regexp.MustCompile("^[A-Za-z0-9_ ]{1,64}$")

// trinoFacts copies what is read from a page after the statement ends: its
// update type and count, and the processed rows and bytes of its stats. Each
// is kept only in the form a coordinator sends it, the update type a few words
// and each count an integer, and anything else is dropped. A write echoes its
// update type and count, so a longer value could push the result of a
// committed change over the frame limit, and a large value would also be held
// while the next page is read.
func trinoFacts(page obj) obj {
	out := obj{}
	// A value that is not a string reads as "", which is no update type.
	if v := str(page["updateType"]); trinoUpdateType.MatchString(v) {
		out["updateType"] = v
	}
	count := func(k string, v any) {
		if n, ok := v.(json.Number); ok {
			if _, e := strconv.ParseInt(n.String(), 10, 64); e == nil {
				out[k] = n
			}
		}
	}
	count("updateCount", page["updateCount"])
	stats := object(page["stats"])
	count("processedRows", stats["processedRows"])
	count("processedBytes", stats["processedBytes"])
	return out
}

// rowBudget prices what one statement keeps until it ends, its columns and its
// rows, against one JSON budget. Each page is priced alone when it is read, so
// a statement holds about two budgets at most: what it keeps, and the page it
// is reading.
type rowBudget struct {
	spent jsonbudget.Budget
	kept  int
	full  bool
}

// keep reports whether one more document, the columns or a row, may be kept.
// The first is always kept, so that no statement returns nothing because one
// document is large; when it alone is over the budget, nothing after it is
// kept. An IO plan's one large cell follows small columns, and the byte budget
// cuts a cell long before it could exceed what they leave.
func (k *rowBudget) keep(doc []byte) bool {
	if k.full || k.spent.Spend(doc) != nil {
		if k.kept > 0 {
			return false
		}
		k.full = true
	}
	k.kept++
	return true
}

func (t trinoResult) cell(i, j int) string {
	if i >= len(t.rows) || j >= len(t.rows[i]) {
		return ""
	}
	return str(t.rows[i][j])
}
func (s *trino) statement(r *request, sql string, limit int, write, track bool) (out trinoResult, err error) {
	h, err := s.headers(r, write)
	if err != nil {
		return out, err
	}
	next := ""
	defer func() {
		if next != "" {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
			defer cancel()
			_, _, _ = r.send(ctx, "DELETE", next, "", h)
		}
		if write && err != nil {
			err = worker.PublicError("The change could not be confirmed. Check the table before retrying.")
		}
	}()
	page, _, err := r.send(r.ctx, "POST", s.URL+"/v1/statement", sql, h)
	used := 0
	budget := int(r.limits.MaxResponseBytes*3/4) - 2048
	if r.limits.MaxResponseBytes <= 0 {
		budget = 16 << 20
	}
	if !track {
		budget = 32 << 20
	}
	var kept rowBudget
	for err == nil {
		if page["error"] != nil {
			return out, worker.PublicError("The coordinator rejected the statement. Check syntax and permissions.")
		}
		if id := str(page["id"]); id != "" {
			if !trinoID.MatchString(id) || out.id != "" && id != out.id {
				return out, malformed
			}
			if out.id == "" && track {
				r.submitted(id)
			}
			out.id = id
		}
		if out.id == "" {
			return out, malformed
		}
		out.facts = trinoFacts(page)
		next = ""
		if page["nextUri"] != nil {
			u := str(page["nextUri"])
			if !s.next(u) {
				return out, worker.PublicError("Refusing a continuation outside the coordinator statement endpoint.")
			}
			next = u
		}
		// The columns are kept until the statement ends, so they share the rows'
		// budget. A coordinator repeats them on later pages; only the first
		// are kept.
		if cols := array(page["columns"]); len(cols) > 0 && out.columns == nil {
			if !kept.keep(raw(cols)) {
				out.cut = "response_limit"
				return out, nil
			}
			out.columns = cols
		}
		if page["data"] != nil && array(page["data"]) == nil {
			return out, malformed
		}
		for _, v := range array(page["data"]) {
			row := array(v)
			if row == nil {
				return out, malformed
			}
			if write {
				continue
			}
			if len(out.rows) >= limit {
				out.cut = "row_limit"
				return out, nil
			}
			b := raw(row)
			used += len(b)
			if used > max(4096, budget) || !kept.keep(b) {
				out.cut = "response_limit"
				return out, nil
			}
			out.rows = append(out.rows, row)
		}
		if next == "" {
			return out, nil
		}
		for retry := 0; ; retry++ {
			var status int
			page, status, err = r.send(r.ctx, "GET", next, "", h)
			if status < 502 || status > 504 || retry >= 4 {
				break
			}
			if err = pause(r.ctx, time.Duration(retry+1)*100*time.Millisecond); err != nil {
				break
			}
		}
	}
	if !write && len(out.rows) > 0 && r.ctx.Err() != nil {
		out.cut = "timeout"
		return out, nil
	}
	return out, err
}
func (s *trino) read(r *request, sql string, limit int) (trinoResult, error) {
	return s.statement(r, sql, limit, false, false)
}
func (s *trino) status(r *request, id string) (obj, error) {
	t, e := s.read(r, "SELECT state FROM system.runtime.queries WHERE query_id = "+literal(id)+" AND user = current_user", 2)
	state := "UNKNOWN"
	if len(t.rows) == 1 {
		switch t.cell(0, 0) {
		case "QUEUED", "WAITING_FOR_RESOURCES", "DISPATCHING", "PLANNING", "STARTING":
			state = "QUEUED"
		case "RUNNING", "FINISHING":
			state = "RUNNING"
		case "FINISHED":
			state = "SUCCEEDED"
		case "FAILED":
			state = "FAILED"
		}
	}
	return obj{"state": state}, e
}
func (s *trino) cancel(r *request, id string) error {
	_, e := s.statement(r, "CALL system.runtime.kill_query(query_id => "+literal(id)+", message => 'Cancelled by the submitting GateRook client')", 1, true, false)
	return e
}
func (s *trino) table(name string) ([]string, error) {
	n, e := qualified(name, "trino")
	if e != nil {
		return nil, e
	}
	if len(n) == 1 {
		n = append([]string{s.Schema}, n...)
	}
	if len(n) == 2 {
		n = append([]string{s.Catalog}, n...)
	}
	if n[0] == "" || n[1] == "" || !matches(s.Catalogs, n[0]) {
		return nil, denied
	}
	n[0] = strings.ToLower(n[0])
	return n, nil
}
func (s *trino) location(r *request) (string, string) {
	c, a := get(r.args, "catalog"), get(r.args, "schema")
	if c == "" {
		c = s.Catalog
		if a == "" {
			a = s.Schema
		}
	}
	return c, a
}
func (s *trino) validate(r *request) error {
	switch r.op {
	case "list_catalogs":
		return nil
	case "list_schemas", "list_tables":
		c, a := s.location(r)
		if !validName(c) || !matches(s.Catalogs, c) || r.op == "list_tables" && !validName(a) {
			return denied
		}
	case "describe_table":
		_, e := s.table(get(r.args, "table"))
		return e
	case "query", "execute":
		if e := r.parse("trino"); e != nil {
			return e
		}
		return s.refs(r.sql)
	default:
		return invalid
	}
	return nil
}
func (s *trino) run(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	limit := r.limit(200, 1000)
	c, a := s.location(r)
	switch r.op {
	case "list_catalogs", "list_schemas":
		o := obj{}
		key := "catalogs"
		sql := "SHOW CATALOGS"
		if r.op == "list_schemas" {
			sql = "SHOW SCHEMAS FROM " + quote(c)
			key = "schemas"
			o["catalog"] = c
		} else if s.Catalog != "" {
			o["defaultCatalog"] = s.Catalog
		}
		t, e := s.read(r, sql, 10000)
		if e != nil {
			return empty, e
		}
		names := []string{}
		for i := range t.rows {
			name := t.cell(i, 0)
			if key == "catalogs" && !matches(s.Catalogs, name) {
				continue
			}
			if len(names) == limit {
				t.cut = "row_limit"
				break
			}
			names = append(names, name)
		}
		o[key] = names
		return truncated(result(o, strings.Join(names, ", ")), t.cut), nil
	case "list_tables":
		sql := "SELECT table_name, table_type FROM " + quote(c) + ".information_schema.tables WHERE table_schema = " + literal(a)
		if like := get(r.args, "like"); like != "" {
			sql += " AND table_name LIKE " + literal(like)
		}
		t, e := s.read(r, sql+" ORDER BY table_name LIMIT "+strconv.Itoa(limit+1), limit)
		if e != nil {
			return empty, e
		}
		rows := []obj{}
		for i := range t.rows {
			kind := "table"
			if t.cell(i, 1) == "VIEW" {
				kind = "view"
			}
			rows = append(rows, obj{"table": t.cell(i, 0), "kind": kind})
		}
		return truncated(result(obj{"catalog": c, "schema": a, "tables": rows}, fmt.Sprintf("%d tables.", len(rows))), t.cut), nil
	case "describe_table":
		n, e := s.table(get(r.args, "table"))
		if e != nil {
			return empty, e
		}
		t, e := s.read(r, "DESCRIBE "+quote(n[0])+"."+quote(n[1])+"."+quote(n[2]), 2000)
		if e != nil {
			return empty, e
		}
		cols := []obj{}
		for i := range t.rows {
			col := obj{"name": t.cell(i, 0), "type": t.cell(i, 1)}
			for j, key := range []string{"extra", "comment"} {
				if v := t.cell(i, j+2); v != "" {
					col[key] = clip(v, 2000)
				}
			}
			cols = append(cols, col)
		}
		o := obj{"columns": cols, "table": strings.Join(n, ".")}
		if comment, e := s.read(r, "SELECT comment FROM system.metadata.table_comments WHERE catalog_name = "+literal(n[0])+" AND schema_name = "+literal(n[1])+" AND table_name = "+literal(n[2]), 1); e == nil && comment.cell(0, 0) != "" {
			o["comment"] = clip(comment.cell(0, 0), 2000)
		}
		return truncated(result(o, strings.Join(n, ".")), t.cut), nil
	}
	inputs, e := s.plan(r)
	if e != nil {
		return empty, e
	}
	t, e := s.statement(r, r.sql.text, r.limit(100, 100000), r.sql.write, true)
	if e != nil {
		return empty, e
	}
	o := obj{"queryId": t.id}
	if r.sql.write {
		o["committed"] = true
		o["statement"] = r.sql.kind
		o["target"] = r.sql.target
		if v := t.facts["updateType"]; v != nil {
			o["updateType"] = v
		}
		if v := t.facts["updateCount"]; v != nil {
			o["rowsAffected"] = v
		}
		return result(o, "The change was committed."), nil
	}
	if len(inputs) > 0 {
		o["tablesRead"] = inputs[:min(50, len(inputs))]
	}
	for _, k := range []string{"processedRows", "processedBytes"} {
		if v := t.facts[k]; v != nil {
			o[k] = v
		}
	}
	table := &gpp.Table{Columns: []gpp.Column{}, Rows: []any{}}
	for _, v := range t.columns {
		col := object(v)
		table.Columns = append(table.Columns, gpp.Column{Name: str(col["name"]), Type: str(col["type"])})
	}
	for _, row := range t.rows {
		if len(row) != len(table.Columns) {
			return empty, malformed
		}
		for j, v := range row {
			row[j] = trinoCell(v, object(t.columns[j]), r.limits.MaxCellChars)
		}
		table.Rows = append(table.Rows, row)
	}
	res := gpp.ToolResult{Table: table}
	if t.cut != "" {
		note := "The query cannot be resumed. Narrow the result or use ORDER BY with LIMIT and OFFSET."
		o["more"] = note
		res.Content = []gpp.Content{gpp.TextContent(note)}
	}
	res.StructuredContent = raw(o)
	return truncated(res, t.cut), nil
}
