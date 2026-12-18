package warehouses

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func init() {
	addDriver("snowflake", openSnowflake, "list_databases", "list_schemas", "describe_table", "query", "explain", "execute")
}
func (s *snowflake) allows(names ...string) bool {
	for _, pattern := range s.patterns {
		allowed := true
		for i, v := range names {
			if !matches([]string{pattern[i]}, v) {
				allowed = false
				break
			}
		}
		if allowed {
			return true
		}
	}
	return len(s.patterns) == 0
}
func (s *snowflake) full(n []string) ([]string, error) {
	if len(n) == 1 {
		n = append([]string{s.Schema}, n...)
	}
	if len(n) == 2 {
		n = append([]string{s.Database}, n...)
	}
	if len(n) != 3 || n[0] == "" || n[1] == "" || !s.allows(n...) {
		return nil, denied
	}
	return n, nil
}
func (s *snowflake) listNames(r *request) (string, string, error) {
	db, e := snowName(get(r.args, "database"))
	if e != nil {
		return "", "", invalid
	}
	schema, e := snowName(get(r.args, "schema"))
	if e != nil {
		return "", "", invalid
	}
	if db == "" {
		db = s.Database
	}
	if !s.allows(db) || schema != "" && !s.allows(db, schema) {
		return "", "", denied
	}
	return db, schema, nil
}
func (s *snowflake) validate(r *request) error {
	switch r.op {
	case "list_databases":
		return nil
	case "list_schemas":
		_, _, e := s.listNames(r)
		return e
	case "describe_table":
		n, e := qualified(get(r.args, "table"), "snowflake")
		if e != nil {
			return e
		}
		_, e = s.full(n)
		return e
	case "query", "execute", "explain":
		if e := r.parse("snowflake"); e != nil {
			return e
		}
		if r.sql.kind == "WITH" {
			r.sql.kind = "SELECT"
		}
		if r.sql.kind == "DESC" {
			r.sql.kind = "DESCRIBE"
		}
		if r.op == "explain" && r.sql.kind != "SELECT" || r.sql.kind == "EXPLAIN" || r.sql.kind == "VALUES" {
			return denied
		}
		return s.refs(r.sql)
	}
	return invalid
}
func historyName(name string) bool {
	switch strings.ToUpper(name) {
	case "QUERY_INSIGHTS", "SESSIONS", "QUERY_ACCELERATION_ELIGIBLE", "COMPLETE_TASK_GRAPHS", "RESULT_SCAN", "LAST_QUERY_ID", "TO_QUERY", "GET_QUERY_OPERATOR_STATS", "GET_QUERY_OPERATOR_STATS_V2":
		return true
	}
	return strings.Contains(strings.ToUpper(name), "HISTORY")
}
func (s *snowflake) refs(st statement) error {
	t := st.tokens
	limited := len(s.patterns) > 0
	if limited && st.kind == "SHOW" {
		return denied
	}
	if limited && st.write {
		if strings.HasSuffix(st.kind, " DATABASE") || strings.HasSuffix(st.kind, " SCHEMA") {
			return denied
		}
		n, _ := t.name(st.targetStart)
		if strings.HasSuffix(st.kind, " COLUMN") && len(n) > 1 {
			n = n[:len(n)-1]
		}
		if _, e := s.full(n); e != nil {
			return e
		}
	}
	if limited && st.kind == "DESCRIBE" {
		if t.word(1) != "TABLE" && t.word(1) != "VIEW" {
			return denied
		}
		n, end := t.name(2)
		if _, e := s.full(n); e != nil {
			return e
		}
		// Nothing may follow the name but the kind of description.
		if end != len(t) && !(end+3 == len(t) && t.word(end) == "TYPE" && t.word(end+1) == "=" && (t.word(end+2) == "COLUMNS" || t.word(end+2) == "STAGE")) {
			return denied
		}
	}
	sources := false
	for i, v := range t {
		name := strings.ToUpper(v.name)
		if name == "NEXTVAL" || strings.HasPrefix(name, "SYSTEM$") || name == "IDENTIFIER" {
			return denied
		}
		if historyName(name) && (t.word(i+1) == "(" || t.word(i-1) == "." || t.word(i-1) == "FROM" || t.word(i-1) == "JOIN" || t.word(i-1) == "USING" || t.word(i-1) == "TABLE" || t.word(i-1) == ",") {
			return denied
		}
		if !limited {
			continue
		}
		if name == "INFORMATION_SCHEMA" {
			return denied
		}
		if t.word(i+1) == "(" {
			switch name {
			case "GET_DDL", "GET_OBJECT_REFERENCES", "INFER_SCHEMA", "GET_PRESIGNED_URL", "BUILD_SCOPED_FILE_URL", "BUILD_STAGE_FILE_URL", "GET_STAGE_LOCATION", "GET_RELATIVE_PATH", "GET_ABSOLUTE_PATH":
				return denied
			}
		}
		if !st.write {
			continue
		}
		switch v.word {
		case "SELECT", "CLONE", "LIKE", "RENAME", "SWAP", "JOIN":
			return denied
		case "WHERE", "SET", "ON", "WHEN":
			sources = false
		case "FROM", "USING", ",":
			if v.depth != 0 || v.word == "," && !sources {
				continue
			}
			sources = true
			n, _ := t.name(i + 1)
			if _, e := s.full(n); e != nil {
				return denied
			}
		}
	}
	return nil
}
func (s *snowflake) prepare(r *request, v *gpp.ActionPreview) error {
	for _, f := range []gpp.ActionField{{Label: "Account", Value: s.Account}, {Label: "Role", Value: s.Role}, {Label: "Warehouse", Value: s.Warehouse}, {Label: "Database", Value: s.Database}, {Label: "Schema", Value: s.Schema}} {
		if f.Value != "" {
			v.Fields = append(v.Fields, f)
		}
	}
	if r.sql.write {
		v.Impact = append(v.Impact, gpp.ActionField{Label: "Writes", Value: r.sql.target})
	}
	return nil
}

var snowChanging = regexp.MustCompile("(?i)insert|update|delete|merge|unload|copy|create|drop|alter|truncate|grant|revoke")

func (s *snowflake) plan(r *request) (obj, error) {
	_, rows, e := s.rows(r, snowStatement{text: "EXPLAIN USING JSON " + r.sql.text, limit: 2}, 2)
	if e != nil {
		return nil, e
	}
	var root obj
	if len(rows) != 1 || len(rows[0]) == 0 || decode([]byte(str(rows[0][0])), &root) != nil {
		return nil, malformed
	}
	steps := array(root["Operations"])
	out := obj{"statement": r.sql.kind, "steps": len(steps)}
	for _, k := range []string{"partitionsTotal", "partitionsAssigned", "bytesAssigned"} {
		if v := object(root["GlobalStats"])[k]; v != nil {
			out[k] = integer(fmt.Sprint(v))
		}
	}
	tables := []string{}
	changes := []string{}
	counts := map[string]int{}
	ops := []obj{}
	total := 0
	for i, step := range steps {
		items := array(step)
		if items == nil {
			items = []any{step}
		}
		for _, item := range items {
			op := object(item)
			name := str(op["operation"])
			total++
			if name == "" || total > 100000 || op["objects"] != nil && array(op["objects"]) == nil {
				return nil, malformed
			}
			counts[name]++
			if snowChanging.MatchString(name) && !slices.Contains(changes, name) {
				changes = append(changes, name)
			}
			for _, v := range array(op["objects"]) {
				n, e := qualified(str(v), "snowflake")
				if e != nil || historyName(n[len(n)-1]) {
					return nil, denied
				}
				if len(s.Tables) > 0 {
					if _, e = s.full(n); e != nil {
						return nil, denied
					}
				}
				if len(tables) < 500 && !slices.Contains(tables, str(v)) {
					tables = append(tables, str(v))
				}
			}
			if total <= 200 {
				row := obj{"step": i + 1}
				for _, key := range []string{"id", "operation", "parentOperators", "objects", "alias", "expressions", "partitionsTotal", "partitionsAssigned", "bytesAssigned"} {
					if v := op[key]; v != nil {
						row[key] = v
					}
				}
				ops = append(ops, row)
			}
		}
	}
	if total == 0 {
		return nil, malformed
	}
	if len(changes) > 0 && r.op != "explain" {
		return nil, worker.PublicError("The Snowflake plan changes data.")
	}
	out["operations"] = ops
	out["operationCounts"] = counts
	out["tables"] = tables
	out["changesData"] = changes
	if total > len(ops) {
		out["moreOperations"] = total - len(ops)
	}
	fits := r.limits.MaxResponseBytes <= 0 || int64(len(raw(root))+len(raw(out))) <= r.limits.MaxResponseBytes*3/4
	out["truncated"] = !fits || total > len(ops)
	if fits {
		out["plan"] = root
	} else {
		out["plan"] = nil
	}
	return out, nil
}
func (s *snowflake) run(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	switch r.op {
	case "list_databases":
		return s.databases(r)
	case "list_schemas":
		return s.schemas(r)
	case "describe_table":
		return s.describeTable(r)
	case "execute":
		p, e := s.statement(r, snowStatement{text: r.sql.text, track: true, write: true})
		if e != nil {
			return empty, e
		}
		return snowChange(r.sql, p), nil
	}
	pos, e := r.position()
	if e != nil {
		return empty, e
	}
	var p obj
	if pos.ID != "" {
		if !snowHandle.MatchString(pos.ID) || r.op != "query" || r.scope() == "" {
			return empty, invalidCursor
		}
		var code int
		p, code, e = s.api(r, "/"+pos.ID, nil)
		if e != nil || code != 200 || str(p["statementHandle"]) != pos.ID {
			return empty, invalidCursor
		}
	} else {
		if r.sql.kind == "SELECT" {
			plan, e := s.plan(r)
			if e != nil {
				return empty, e
			}
			if r.op == "explain" {
				return result(plan, "Snowflake query plan."), nil
			}
		}
		retained := r.limit(50, 10000) + 1
		if r.scope() != "" {
			retained = max(retained, min(r.limits.MaxRows*10, 10000))
		}
		p, e = s.statement(r, snowStatement{text: r.sql.text, limit: retained, track: true})
		if e != nil {
			return empty, e
		}
		pos.ID = str(p["statementHandle"])
	}
	return s.page(r, p, pos)
}
func snowChange(st statement, p obj) gpp.ToolResult {
	out := obj{"committed": true, "statement": st.kind, "target": st.target}
	cols := array(object(p["resultSetMetaData"])["rowType"])
	rows := array(p["data"])
	total := 0
	count := false
	if len(rows) > 0 {
		row := array(rows[0])
		for i, v := range cols {
			if i >= len(row) {
				break
			}
			name := strings.ToLower(str(object(v)["name"]))
			if name == "status" {
				out["message"] = clip(str(row[i]), 2000)
				continue
			}
			key := map[string]string{"number of rows inserted": "rowsInserted", "number of rows updated": "rowsUpdated", "number of rows deleted": "rowsDeleted", "number of multi-joined rows updated": "duplicateRowsUpdated"}[name]
			if n := number(row[i], -1); key != "" && n >= 0 {
				out[key] = n
				if key != "duplicateRowsUpdated" {
					total += n
					count = true
				}
			}
		}
	}
	if count {
		out["rowsAffected"] = total
	}
	return result(out, "The Snowflake change was committed.")
}

func snowType(c obj) string {
	k := strings.ToUpper(str(c["type"]))
	switch k {
	case "TEXT":
		if n := number(c["length"], 0); n > 0 {
			return fmt.Sprintf("VARCHAR(%d)", n)
		}
		return "VARCHAR"
	case "FIXED":
		return fmt.Sprintf("NUMBER(%d,%d)", number(c["precision"], 38), number(c["scale"], 0))
	case "REAL":
		return "FLOAT"
	}
	return k
}
func snowTime(s, kind string) string {
	value, zone, _ := strings.Cut(s, " ")
	seconds, fraction, _ := strings.Cut(value, ".")
	n, e := strconv.ParseInt(seconds, 10, 64)
	if e != nil || len(fraction) > 9 {
		return s
	}
	ns, e := strconv.ParseInt(fraction+strings.Repeat("0", 9-len(fraction)), 10, 64)
	if e != nil {
		return s
	}
	if strings.HasPrefix(seconds, "-") {
		ns = -ns
	}
	stamp := time.Unix(n, ns).UTC()
	switch kind {
	case "TIME":
		return stamp.Format("15:04:05.999999999")
	case "TIMESTAMP_NTZ":
		return stamp.Format("2006-01-02T15:04:05.999999999")
	case "TIMESTAMP_TZ":
		off, e := strconv.Atoi(zone)
		if e != nil || off < 360 || off > 2520 {
			return s
		}
		stamp = stamp.In(time.FixedZone("", (off-1440)*60))
	}
	return stamp.Format(time.RFC3339Nano)
}
func snowValue(v any, c obj, limit int) any {
	if v == nil {
		return nil
	}
	s := fmt.Sprint(v)
	kind := strings.ToUpper(str(c["type"]))
	switch kind {
	case "FIXED", "DECFLOAT":
		if number(c["scale"], 0) == 0 {
			return integer(s)
		}
	case "REAL":
		return numeric(s)
	case "BOOLEAN":
		switch strings.ToLower(s) {
		case "true", "1":
			return true
		case "false", "0":
			return false
		}
	case "DATE":
		if n, e := strconv.ParseInt(s, 10, 32); e == nil {
			return time.Unix(n*86400, 0).UTC().Format("2006-01-02")
		}
	case "TIME", "TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP_TZ":
		return snowTime(s, kind)
	case "VARIANT", "OBJECT", "ARRAY", "MAP", "GEOGRAPHY", "GEOMETRY", "VECTOR":
		var b bytes.Buffer
		if json.Compact(&b, []byte(s)) == nil {
			return clip(b.String(), limit)
		}
	case "BINARY":
		return clip("\\x"+strings.ToLower(s), limit)
	}
	return clip(s, limit)
}
func (s *snowflake) page(r *request, p obj, pos position) (gpp.ToolResult, error) {
	types := array(object(p["resultSetMetaData"])["rowType"])
	columns := []gpp.Column{}
	for _, v := range types {
		c := object(v)
		column := gpp.Column{Name: str(c["name"]), Type: snowType(c), SourceTable: str(c["table"])}
		if column.SourceTable != "" {
			column.SourceSchema = str(c["schema"])
		}
		columns = append(columns, column)
	}
	convert := func(row []any) ([]any, error) {
		for i, v := range row {
			row[i] = snowValue(v, object(types[i]), r.limits.MaxCellChars)
		}
		return row, nil
	}
	if r.args["limit"] == nil {
		r.args["limit"] = json.Number("50")
	}
	if r.scope() == "" {
		pos.ID = ""
	}
	out, e := r.page(pos, columns, obj{"statement": r.sql.kind}, 16, s.fetch(r, p), convert)
	if e != nil {
		return out, e
	}
	if out.TruncatedReason == "response_limit" {
		out.TruncatedReason = "size_limit"
	}
	if out.Table.NextCursor != "" {
		if !out.Truncated {
			out = truncated(out, "row_limit")
		}
		out.Content = []gpp.Content{gpp.TextContent("Pass nextCursor with the same SQL to continue this result.")}
	} else if pos.ID == "" && number(object(p["resultSetMetaData"])["numRows"], 0) > len(out.Table.Rows) {
		out = truncated(out, "row_limit")
	}
	return out, nil
}
