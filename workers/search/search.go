// Package search implements standalone search-index workers.
package search

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/gaterook/grai/workers/internal/store"
)

const (
	list         = "search_list_indexes"
	describe     = "search_describe_index"
	query        = "search_query"
	get          = "search_get_documents"
	index        = "search_index_documents"
	remove       = "search_delete_documents"
	create       = "search_create_index"
	drop         = "search_delete_index"
	settings     = "search_update_settings"
	task         = "search_task_status"
	relevance    = "search_get_relevance"
	update       = "search_update_relevance"
	shared       = "search_get_shared_relevance"
	updateShared = "search_change_shared_relevance"
)

// maxListed caps the indexes read from one listing answer. An answer within the
// JSON budget can still hold millions of entries, and each becomes a row.
// Listing loops keep one row more, so that callers can say the list was cut.
const maxListed = 10000

// maxFacets is the most facets a query can ask for.
const maxFacets = 20

type object = map[string]any
type rows = []object
type node = store.Condition
type engine struct {
	name, idField   string
	tools           []string
	configure       func(*call) error
	headers         func(*call, bool) (http.Header, error)
	validName       func(string) bool
	validID         func(any) bool
	field, newField *regexp.Regexp
	validate        func(*call) error
	indexes         func(*call) (rows, error)
	describe        func(*call) (object, error)
	documents       func(*call, []any, []string) (rows, []any, error)
	search          func(*call) (hits, error)
	extra           func(*call) (object, error)
	resolve         func(*call, *gpp.ActionPreview) (bool, error)
	mutation        func(*call) (request, error)
	changed         func(*call, any) (object, error)
	beforeTest      func(*call) *gpp.TestResult
	test            func(*call, *gpp.TestResult)
	local           func(*call) gpp.Suggestions
	details         object
}

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{
		"algolia":         algolia.driver(),
		"azure-ai-search": azure.driver(),
		"meilisearch":     meili.driver(),
		"typesense":       typesense.driver(),
	}
}
func (e engine) driver() worker.Driver {
	tools := append([]string{list, describe, query, get, index, remove, create, drop, settings}, e.tools...)
	return worker.Driver{Tools: tools, Classify: e.classify, Execute: e.execute, Preview: e.preview, Prepare: e.prepare, Describe: e.describeConnection, Test: e.testConnection, Suggest: e.suggest}
}

type call struct {
	engine
	ctx                               context.Context
	session                           worker.Session
	conn                              gpp.ConnectionConfig
	cfg, args, spec, resolved, schema object
	base, writeBase, tool, target, op string
	ids, docs                         []any
	filter                            *node
	limit, offset                     int
	token                             string
	azure                             *azureAccount
	responseStatus                    int
	writeCredential                   string
	// note says that a read stopped before the end of the engine's answer.
	note string
}
type hits struct {
	items    rows
	total    any
	estimate bool
	facets   object
}

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

func validText(s string, n int) bool {
	return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= n && !control.MatchString(s)
}
func isChange(tool string) bool {
	return slices.Contains([]string{index, remove, create, drop, settings, update, updateShared}, tool)
}
func eq(a, b any) bool            { return bytes.Equal(raw(a), raw(b)) }
func has(m object, k string) bool { _, ok := m[k]; return ok }
func only(m object, keys ...string) bool {
	if m == nil {
		return false
	}
	for k := range m {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return true
}
func addUnique(a []string, s string) []string {
	if !slices.Contains(a, s) {
		return append(a, s)
	}
	return a
}
func toInt(v any, def int) int {
	n, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil {
		return def
	}
	return n
}
func (c *call) allowed(name string) bool {
	masks := arr(c.cfg["indexes"])
	for _, p := range masks {
		if glob(str(p), name) {
			return true
		}
	}
	return len(masks) == 0
}
func (c *call) localBase(paths ...string) error {
	u, err := url.Parse(strings.TrimSpace(str(c.cfg["url"])))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("Enter the server URL without credentials, queries or fragments.")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()) {
		return errors.New("Invalid server address.")
	}
	if u.Scheme == "http" && host != "localhost" && !ip.IsLoopback() {
		return errors.New("Use HTTPS outside localhost.")
	}
	for _, path := range paths {
		if strings.Contains(u.Path+"/", path+"/") {
			return fmt.Errorf("Leave %s out of the server URL.", path)
		}
	}
	c.base = strings.TrimRight(u.String(), "/")
	return nil
}
func (e engine) start(ctx context.Context, session worker.Session, conn gpp.ConnectionConfig) (*call, error) {
	cfg, err := decode(conn.Config)
	if err != nil || obj(cfg) == nil {
		return nil, errors.New("Invalid connection settings.")
	}
	c := &call{engine: e, ctx: ctx, session: session, conn: conn, cfg: obj(cfg), spec: object{}, resolved: object{}, ids: []any{}, docs: []any{}}
	if has(c.cfg, "indexes") {
		if arr(c.cfg["indexes"]) == nil {
			return nil, errors.New("Invalid index scope.")
		}
		for _, mask := range arr(c.cfg["indexes"]) {
			if strings.TrimSpace(str(mask)) == "" {
				return nil, errors.New("Invalid index pattern.")
			}
		}
	}
	if err := c.configure(c); err != nil {
		return nil, err
	}
	if c.writeBase == "" {
		c.writeBase = c.base
	}
	return c, nil
}
func obj(v any) object { m, _ := v.(object); return m }
func arr(v any) []any  { a, _ := v.([]any); return a }
func str(v any) string { s, _ := v.(string); return s }
func flag(v any) bool  { b, _ := v.(bool); return b }
func at(v any, i int) any {
	a := arr(v)
	if i >= len(a) {
		return nil
	}
	return a[i]
}
func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns the JSON budget's refusal for a document that would decode
// into too many values.
func decode(data []byte) (any, error) {
	if err := jsonbudget.Check(data); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("Invalid JSON.")
	}
	return v, nil
}
func number(v any) bool { _, ok := v.(json.Number); return ok }
func integer(v any) bool {
	if n, ok := v.(json.Number); ok {
		_, err := n.Int64()
		return err == nil
	}
	return false
}
func text(v any, fallback string) string {
	if s := str(v); strings.TrimSpace(s) != "" {
		return s
	}
	return fallback
}
func stringsOf(v any) []string {
	var out []string
	for _, x := range arr(v) {
		if s := str(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// capped trims a listing to maxListed rows and reports whether it was longer.
func capped(all rows) (rows, bool) {
	if len(all) > maxListed {
		return all[:maxListed], true
	}
	return all, false
}

// listCut says that an index listing was cut at maxListed.
func (c *call) listCut() string {
	return fmt.Sprintf("%s listed more than %s; only the first %d were read.", c.name, count(maxListed, "index"), maxListed)
}

// enough reports whether n results are all that a legitimate answer holds: as
// many as the request asked for. An answer within the JSON budget can still
// hold millions of results, and each would become a row, so a read stops at the
// first result past that and notes that the engine sent more than asked.
func (c *call) enough(n, want int, noun string) bool {
	if n < want {
		return false
	}
	c.cut(fmt.Sprintf("%s sent more than the %s asked for; only the first %d were read.", c.name, count(want, noun), want))
	return true
}

// describeCut says that a description holds only the first maxListed of what
// the engine listed. A legitimate schema holds far fewer, but an answer within
// the JSON budget can list millions, and each would become a row.
func (c *call) describeCut(what string) string {
	return fmt.Sprintf("%s listed more than %d %s; only the first %d were read.", c.name, maxListed, what, maxListed)
}

// cut adds a note that a read stopped before the end of the engine's answer.
func (c *call) cut(note string) {
	c.note = strings.TrimSpace(c.note + " " + note)
}

// facetCounts reads the values of one facet. The engines return ten values for
// each facet unless asked for more, so a facet that lists more than maxListed
// is cut there, with a note.
func (c *call) facetCounts(field string, values []any) object {
	counts := object{}
	read := 0
	for _, v := range values {
		m := obj(v)
		if m == nil {
			continue
		}
		if read == maxListed {
			c.cut(fmt.Sprintf("%s listed more than %d values of facet %s; only the first %d were read.", c.name, maxListed, field, maxListed))
			break
		}
		read++
		counts[fmt.Sprint(m["value"])] = m["count"]
	}
	return counts
}
func put(m object, k string, v any) {
	if v != nil {
		m[k] = v
	}
}
func count(n int, noun string) string {
	if n != 1 {
		switch noun {
		case "match", "index", "class":
			noun += "es"
		default:
			noun += "s"
		}
	}
	return strconv.Itoa(n) + " " + noun
}
func glob(pattern, name string) bool {
	p := strings.NewReplacer("\\*", ".*", "\\?", ".").Replace(regexp.QuoteMeta(pattern))
	ok, _ := regexp.MatchString("(?s)^"+p+"$", name)
	return ok
}
func fit(limits gpp.Limits, out object, key string, items rows) int {
	if items == nil {
		items = rows{}
	}
	out[key] = items
	budget := max(4096, limits.MaxResponseBytes*3/4-2048)
	size := int64(len(raw(out)))
	n := len(items)
	for size > budget && n > 0 {
		n--
		size -= int64(len(raw(items[n])) + 1)
	}
	if n < len(items) {
		out[key] = items[:n]
		out["truncated"] = len(items) - n
		out["truncatedReason"] = "The answer reached the call's size limit: ask for fewer records, or leave the vectors out."
	}
	return n
}

func (c *call) credentials(shown bool, ptr string) (string, error) {
	if shown {
		return "‹secret›", nil
	}
	if c.session.Secret != nil {
		token, err := c.session.Secret(c.ctx, ptr)
		if err == nil && strings.TrimSpace(token) != "" && !control.MatchString(token) {
			return token, nil
		}
	}
	return "", errors.New("The connection requires credentials.")
}
func (c *call) header(shown bool, name, prefix, ptr string) (http.Header, error) {
	token, err := c.credentials(shown, ptr)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(name, prefix+token)
	return h, nil
}

type httpFailure struct{ status int }

func (e httpFailure) Error() string {
	return fmt.Sprintf("The service returned HTTP %d %s.", e.status, http.StatusText(e.status))
}

type request struct {
	method, url string
	body        any
	headers     http.Header
}

func (r request) bytes() []byte {
	if b, ok := r.body.([]byte); ok {
		return b
	}
	if r.body == nil {
		return nil
	}
	return raw(r.body)
}
func (c *call) send(r request, write bool) (any, error) {
	h, err := c.headers(c, false)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.bytes())
	}
	req, err := http.NewRequestWithContext(c.ctx, r.method, r.url, body)
	if err != nil {
		return nil, errors.New("Invalid service URL.")
	}
	maps.Copy(req.Header, h)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	maps.Copy(req.Header, r.headers)
	failure := errors.New("Could not read " + c.name + ".")
	maxBytes := 16 << 20
	if write {
		c.writeCredential = h.Get("X-TYPESENSE-API-KEY")
		if c.writeCredential == "" {
			c.writeCredential = h.Get("api-key")
		}
		if c.writeCredential == "" {
			c.writeCredential = strings.TrimPrefix(h.Get("Authorization"), "Bearer ")
		}
		maxBytes = 1 << 20
		req.GetBody = nil
		if req.Body == nil {
			req.Body = io.NopCloser(strings.NewReader(""))
		}
		failure = errors.New("The outcome is unknown. Check the engine before retrying.")
	}
	response, err := c.session.Do(req)
	if err != nil {
		return nil, failure
	}
	defer response.Body.Close()
	c.responseStatus = response.StatusCode
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, httpFailure{response.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes {
		return nil, failure
	}
	if len(data) == 0 && write {
		return object{}, nil
	}
	if _, ok := r.body.([]byte); ok {
		return data, nil
	}
	v, err := decode(data)
	if err != nil {
		// A read reports the budget's refusal. A write may have been applied, so
		// its outcome stays unknown.
		if jsonbudget.Refused(err) && !write {
			return nil, err
		}
		return nil, failure
	}
	return v, nil
}
func (c *call) fetch(path string) (any, error) {
	return c.send(request{method: "GET", url: c.base + path}, false)
}
func (c *call) post(path string, b object) (any, error) {
	return c.send(request{method: "POST", url: c.base + path, body: b}, false)
}
func (c *call) listed(err error) (rows, error) {
	if !errors.Is(err, httpFailure{403}) {
		return nil, err
	}
	var out rows
	for _, name := range stringsOf(c.cfg["indexes"]) {
		if !strings.Contains(name, "*") && c.validName(name) {
			out = append(out, object{"name": name, "listedBy": "the connection: the key may not list indexes"})
		}
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}
func (e engine) describeConnection(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, _ := decode(p.Connection.Config)
	out := maps.Clone(e.details)
	out["engine"] = e.name
	out["indexes"] = "Every index the credentials see"
	if indexes := stringsOf(obj(cfg)["indexes"]); len(indexes) > 0 {
		out["indexes"] = indexes
	}
	out["filters"] = "MongoDB-style filters ($eq $ne $gt $gte $lt $lte $in $nin $exists $and $or) that GateRook writes in " + e.name + "'s own syntax"
	out["changes"] = "search_index_documents, search_delete_documents (by id), search_create_index, search_delete_index and search_update_settings after approval"
	if p.Object != "" {
		out["index"] = "Call search_describe_index with index " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func (e engine) suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope != gpp.SuggestScopeService {
		cfg, _ := decode(p.Connection.Config)
		if e.local != nil {
			return e.local(&call{engine: e, session: s, ctx: ctx, cfg: obj(cfg), conn: p.Connection})
		}
		return gpp.Suggestions{}
	}
	c, err := e.start(ctx, s, p.Connection)
	var items rows
	if err == nil {
		items, err = c.indexes(c)
	}
	if err != nil {
		return gpp.Suggestions{Notes: []string{err.Error()}}
	}
	items, cut := capped(items)
	field := gpp.SuggestedField{Source: e.name}
	var names []string
	for _, item := range items {
		if item["listedBy"] != nil {
			return gpp.Suggestions{Notes: []string{"The credentials cannot list indexes."}}
		}
		name := str(item["name"])
		if name == "" || slices.Contains(names, name) {
			continue
		}
		detail := ""
		if n := item["documents"]; n != nil {
			detail = count(toInt(n, 0), "document")
		}
		if primary := str(item["replicaOf"]); primary != "" {
			detail += " replica of " + primary
		}
		field.Options = append(field.Options, gpp.SuggestedOption{Value: name, Detail: strings.TrimSpace(detail)})
		names = append(names, name)
	}
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/indexes": field}, Notes: []string{"Signed in to " + c.name + ". " + count(len(names), "index") + "."}}
	for _, name := range stringsOf(c.cfg["indexes"]) {
		// A name past the cut may exist, so a cut list proves nothing missing.
		if !cut && len(out.Notes) <= 3 && !strings.Contains(name, "*") && !slices.Contains(names, name) {
			out.Notes = append(out.Notes, "No index named "+name+".")
		}
	}
	if cut {
		out.Notes = append(out.Notes, c.listCut())
	}
	return out
}
func (e engine) testConnection(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	c, err := e.start(ctx, s, p.Connection)
	if err != nil {
		return gpp.TestResult{Error: &gpp.TestError{Code: p.Connection.Type + ".settings", Message: err.Error()}}
	}
	if e.beforeTest != nil {
		if result := e.beforeTest(c); result != nil {
			return *result
		}
	}
	start := time.Now()
	items, err := c.indexes(c)
	if c.azure == nil && len(items) > 0 && items[0]["listedBy"] != nil {
		c.target = str(items[0]["name"])
		c.limit = 1
		c.args = object{}
		_, err = c.search(c)
	}
	if err != nil {
		return gpp.TestResult{Error: &gpp.TestError{Code: "search.read", Message: err.Error()}}
	}
	items, cut := capped(items)
	visible := 0
	for _, item := range items {
		if c.allowed(str(item["name"])) {
			if visible == 0 {
				c.target = str(item["name"])
			}
			visible++
		}
	}
	latency := time.Since(start).Milliseconds()
	detail := count(visible, "index") + " agents may use"
	if cut {
		detail += ". " + c.listCut()
	}
	result := gpp.TestResult{OK: true, LatencyMs: latency, ServerVersion: e.name, Identity: "API key", Permissions: &gpp.TestPermissions{Level: "UNKNOWN"}, Checks: []gpp.TestCheck{{Name: "indexes", OK: true, Ms: latency, Detail: detail}}}
	if visible == 0 {
		result.Hints = append(result.Hints, gpp.TestHint{Code: p.Connection.Type + ".no-indexes", Field: "/indexes", Severity: "WARNING", Text: "No index agents may use."})
	}
	if e.test != nil {
		e.test(c, &result)
	}
	if len(result.MetadataUpdate) == 0 {
		result.MetadataUpdate = raw(object{"serverVersion": result.ServerVersion})
	}
	return result
}
func (e engine) execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	c, err := e.start(ctx, s, p.Connection)
	var out object
	var summary string
	if err == nil {
		out, summary, err = c.run(p)
	}
	if err != nil {
		return gpp.ToolResult{}, worker.PublicError(err.Error())
	}
	return gpp.ToolResult{StructuredContent: raw(out), Content: []gpp.Content{gpp.TextContent(summary)}}, nil
}
func (c *call) run(p gpp.ExecuteParams) (object, string, error) {
	if isChange(p.Tool) {
		return c.apply(p)
	}
	args := p.Arguments
	if p.Approved && len(p.ApprovedPayload) > 0 {
		payload, _ := decode(p.ApprovedPayload)
		if a := obj(payload)["arguments"]; a != nil {
			args = raw(a)
		}
	}
	if err := c.parse(p.Tool, args, max(1, p.Limits.MaxRows)); err != nil {
		return nil, "", err
	}
	out := object{"index": c.target}
	switch c.tool {
	case list:
		all, err := c.indexes(c)
		if err != nil {
			return nil, "", err
		}
		all, cut := capped(all)
		out = object{}
		var shown rows
		hidden := 0
		for _, item := range all {
			name := str(item["name"])
			if !c.allowed(name) {
				hidden++
				continue
			}
			if like := str(c.args["like"]); like == "" || glob(like, name) {
				shown = append(shown, item)
			}
		}
		if hidden > 0 {
			out["notListed"] = hidden
		}
		if cut {
			out["note"] = c.listCut()
		}
		n := fit(p.Limits, out, "indexes", shown)
		return out, count(n, "index") + " of " + c.conn.Name + ".", nil
	case describe:
		v, err := c.describe(c)
		return v, "Index " + c.target + " of " + c.conn.Name + ".", err
	case get:
		docs, missing, err := c.documents(c, c.ids, stringsOf(c.args["fields"]))
		if err != nil {
			return nil, "", err
		}
		if len(missing) > 0 {
			out["missing"] = missing
		}
		if c.note != "" {
			out["note"] = c.note
		}
		n := fit(p.Limits, out, "documents", docs)
		return out, count(n, "document") + " of " + c.target + ".", nil
	case query:
		page, err := c.search(c)
		if err != nil {
			return nil, "", err
		}
		put(out, "total", page.total)
		total := ""
		if page.total != nil {
			total = " of "
			if page.estimate {
				out["totalIsEstimate"] = true
				total += "about "
			}
			total += fmt.Sprint(page.total)
		}
		if len(page.facets) > 0 {
			out["facets"] = page.facets
		}
		if c.note != "" {
			out["note"] = c.note
		}
		next := c.offset + len(page.items)
		if len(page.items) == c.limit && next <= 10000 && (page.total == nil || next < toInt(page.total, 0)) {
			out["nextOffset"] = next
		}
		n := fit(p.Limits, out, "hits", page.items)
		return out, count(n, "hit") + " in " + c.target + total + ".", nil
	default:
		v, err := c.extra(c)
		return v, c.tool + " on " + c.conn.Name + ".", err
	}
}
