// Package vector implements the REST workers for GRAI vector stores. The
// manifest defines the public tools. Validation and approval are repeated
// here, so executing an approval never consults new mutation arguments.
package vector

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

const (
	list     = "vector_list_collections"
	describe = "vector_describe_collection"
	get      = "vector_get"
	query    = "vector_query"
	upsert   = "vector_upsert"
	remove   = "vector_delete"
	create   = "vector_create_collection"
	drop     = "vector_delete_collection"
	metadata = "vector_update_metadata"
)

// maxListed caps the collections read from one listing answer. An answer within
// the JSON budget can still hold millions of entries, and each becomes a row.
// Listing loops keep one row more, so that callers can say the list was cut.
const maxListed = 10000

type object = map[string]any
type rows = []object

type store struct {
	name, noun, namespace string
	port                  int
	paths                 []string
	metadata              bool
	endpoint              string
	auth                  func(*call, bool) (http.Header, error)
	validName             func(string) bool
	validID               func(any) bool
	validFilter           func(condition) bool
	validate              func(*call) error
	validateRecord        func(object) error
	collections           func(*call) (rows, error)
	describe              func(*call) (object, error)
	read                  func(*call) (rows, string, error)
	resolve               func(*call, bool) (object, error)
	exists                func(*call) (bool, error)
	matching              func(*call) (string, error)
	mutation              func(*call) (request, error)
	changed               func(*call, any) (object, error)
	test                  func(*call) gpp.TestResult
	suggest               func(*call, *gpp.Suggestions) error
	details               func(*call) object
}

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{
		"chroma":   chroma.driver(),
		"qdrant":   qdrant.driver(),
		"pinecone": pinecone.driver(),
		"milvus":   milvus.driver(),
		"weaviate": weaviate.driver(),
	}
}
func (s store) driver() worker.Driver {
	tools := []string{list, describe, get, query, upsert, remove, create, drop}
	if s.metadata {
		tools = append(tools, metadata)
	}
	return worker.Driver{Tools: tools, Classify: s.classify, Preview: s.preview, Prepare: s.prepare, Execute: s.execute, Test: s.testConnection, Suggest: s.suggestions, Describe: s.describeConnection}
}

type call struct {
	store
	ctx                        context.Context
	session                    worker.Session
	conn                       gpp.ConnectionConfig
	cfg, args, resolved        object
	base, tool, target, ns, op string
	limit                      int
	filter                     *condition
	ids, records               []any
	// note says that a read stopped before the end of the store's answer.
	note string
	// Per-call only. A new approval/execution must see current service state.
	schema          object
	writeCredential string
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

// whole reads v as a count: an int the worker set itself, or an integer in a
// store's answer, which decode reads as a json.Number. Anything else, such as
// a fraction, a string or a list, is no count. It is never formatted to find
// out, and a number longer than any int is not parsed, so checking a hostile
// value costs nothing however large it is.
func whole(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case json.Number:
		if len(n) > len("-9223372036854775808") {
			return 0, false
		}
		if i, err := strconv.Atoi(string(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}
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

// listCut says that a listing answer was cut at maxListed.
func (c *call) listCut() string {
	return fmt.Sprintf("%s listed more than %s; only the first %d were read.", c.name, count(maxListed, c.noun), maxListed)
}

// describeCut says that a description holds only the first maxListed of what
// the store listed. A legitimate schema holds far fewer, but an answer within
// the JSON budget can list millions, and each would become a row.
func (c *call) describeCut(what string) string {
	return fmt.Sprintf("%s listed more than %d %s; only the first %d were read.", c.name, maxListed, what, maxListed)
}

// addNote adds a sentence to the note of out.
func addNote(out object, note string) {
	out["note"] = strings.TrimSpace(str(out["note"]) + " " + note)
}

// want is the most records a legitimate answer to a read holds: one for each id
// asked for, or the limit sent with the request.
func (c *call) want() int {
	if len(c.ids) > 0 {
		return len(c.ids)
	}
	return c.limit
}

// full reports whether n records are all that a legitimate answer can hold. An
// answer within the JSON budget can still hold millions of records, and each
// would become a row, so a read stops at the first record past that and notes
// that the store sent more than it was asked for.
func (c *call) full(n int) bool {
	if n < c.want() {
		return false
	}
	noun := "record"
	if c.tool == query {
		noun = "match"
	}
	c.note = fmt.Sprintf("%s sent more than the %s asked for; only the first %d were read.", c.name, count(c.want(), noun), c.want())
	return true
}

// firstKeys returns, in order, the n smallest keys of m whose values are
// objects. It never holds more than n keys, so an answer with millions of
// entries costs no more memory than one with n.
func firstKeys(m object, n int) []string {
	keys := make([]string, 0, n)
	for k, v := range m {
		if obj(v) == nil {
			continue
		}
		i, _ := slices.BinarySearch(keys, k)
		if i == n {
			continue
		}
		if len(keys) == n {
			keys = keys[:n-1]
		}
		keys = slices.Insert(keys, i, k)
	}
	return keys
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
func (c *call) allowed(name string) bool {
	masks := arr(c.cfg["collections"])
	for _, m := range masks {
		if glob(str(m), name) {
			return true
		}
	}
	return len(masks) == 0
}
func (s store) start(ctx context.Context, session worker.Session, conn gpp.ConnectionConfig) (*call, error) {
	cfg, err := decode(conn.Config)
	if err != nil || obj(cfg) == nil {
		return nil, errors.New("Invalid connection settings.")
	}
	c := &call{store: s, ctx: ctx, session: session, conn: conn, cfg: obj(cfg), resolved: object{}, ids: []any{}, records: []any{}}
	if v, configured := c.cfg["collections"]; configured {
		patterns := arr(v)
		if patterns == nil {
			return nil, errors.New("Invalid collection scope.")
		}
		for _, pattern := range patterns {
			if strings.TrimSpace(str(pattern)) == "" || control.MatchString(str(pattern)) {
				return nil, errors.New("Invalid collection pattern.")
			}
		}
	}
	if s.endpoint != "" {
		c.base = s.endpoint
		return c, nil
	}
	u, err := url.Parse(strings.TrimSpace(str(c.cfg["url"])))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("Enter the server URL without credentials, queries or fragments.")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()) {
		return nil, errors.New("Invalid server address.")
	}
	if u.Scheme == "http" && host != "localhost" && !ip.IsLoopback() {
		return nil, errors.New("Use HTTPS outside localhost.")
	}
	for _, path := range s.paths {
		if strings.Contains(u.Path+"/", path+"/") {
			return nil, fmt.Errorf("Leave %s out of the server URL.", path)
		}
	}
	pem := str(obj(c.cfg["advanced"])["caCertificate"])
	if strings.TrimSpace(pem) != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("Invalid CA certificate.")
	}
	c.base = strings.TrimRight(u.String(), "/")
	return c, nil
}

type request struct {
	method, url string
	body        any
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

// errUnknownOutcome reports a change whose answer does not confirm it: the
// store may have applied it, so it must be checked before it is retried.
var errUnknownOutcome = errors.New("The outcome of the change is unknown. Check the store before retrying.")

type httpFailure struct{ status int }

func (e httpFailure) Error() string {
	return fmt.Sprintf("The service returned HTTP %d %s.", e.status, http.StatusText(e.status))
}
func (c *call) send(r request, write bool) (any, error) {
	h, err := c.auth(c, false)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.data())
	}
	req, err := http.NewRequestWithContext(c.ctx, r.method, r.url, body)
	if err != nil {
		return nil, errors.New("Invalid service request.")
	}
	if h != nil {
		req.Header = h
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", r.media())
	}
	failure := errors.New("No valid response from " + c.name + ".")
	maxBytes := 16 << 20
	if write {
		c.writeCredential = strings.TrimPrefix(h.Get("Authorization"), "Bearer ")
		// In particular do not retry PUT/DELETE on a stale pooled connection.
		req.GetBody = nil
		if req.Body == nil {
			req.Body = io.NopCloser(strings.NewReader(""))
		}
		maxBytes = 1 << 20
		failure = errUnknownOutcome
	}
	response, err := c.session.Do(req)
	if err != nil {
		return nil, failure
	}
	defer response.Body.Close()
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
	return c.send(request{http.MethodGet, c.base + path, nil}, false)
}
func (c *call) post(path string, body object) (any, error) {
	return c.send(request{http.MethodPost, c.base + path, body}, false)
}
func (c *call) found(path string) (bool, error) {
	_, err := c.fetch(path)
	if errors.Is(err, httpFailure{404}) {
		return false, nil
	}
	return err == nil, err
}

func (s store) classify(p gpp.ClassifyParams) gpp.Classification {
	deny := func(rule, reason, hint string) gpp.Classification {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: reason, Hint: hint}
	}
	c, err := s.start(context.Background(), worker.Session{}, p.Connection)
	if err != nil {
		return deny("bad-config", err.Error(), "Complete the connection's settings.")
	}
	if err = c.parse(p.Call.Tool, p.Call.Arguments, 100); err != nil {
		if r, ok := err.(refused); ok {
			return deny(r.rule, r.reason, r.hint)
		}
		return deny("bad-argument", err.Error(), "")
	}
	if c.op == "" {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	facts := c.result()
	if c.op == "upsert" || c.op == "delete" {
		facts["records"] = c.size()
	} else {
		facts["op"] = c.op
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: c.summary(), Facts: raw(facts)}
}
func (c *call) result() object {
	m := object{"collection": c.target}
	if c.ns != "" {
		m[c.namespace] = c.ns
	}
	return m
}
func (s store) execute(ctx context.Context, session worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	c, err := s.start(ctx, session, p.Connection)
	if err != nil {
		return gpp.ToolResult{}, worker.PublicError(err.Error())
	}
	out, summary, err := c.run(p)
	if err != nil {
		return gpp.ToolResult{}, worker.PublicError(err.Error())
	}
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(summary)}, StructuredContent: raw(out)}, nil
}
func (c *call) run(p gpp.ExecuteParams) (object, string, error) {
	if isChange(p.Tool) {
		return c.apply(p)
	}
	args := p.Arguments
	if p.Approved && len(p.ApprovedPayload) > 0 {
		payload, _ := decode(p.ApprovedPayload)
		if a, ok := obj(payload)["arguments"]; ok {
			args = raw(a)
		}
	}
	if err := c.parse(p.Tool, args, max(1, p.Limits.MaxRows)); err != nil {
		return nil, "", err
	}
	switch p.Tool {
	case list:
		all, err := c.collections(c)
		if err != nil {
			return nil, "", err
		}
		all, cut := capped(all)
		var hidden int
		shown := rows{}
		for _, row := range all {
			name := str(row["name"])
			if !c.allowed(name) {
				hidden++
				continue
			}
			if like := str(c.args["like"]); like == "" || glob(like, name) {
				shown = append(shown, row)
			}
		}
		out := object{}
		if hidden > 0 {
			out["notListed"] = hidden
		}
		if cut {
			out["note"] = c.listCut()
		}
		n := fit(p.Limits, out, "collections", shown)
		return out, count(n, "collection") + " of " + c.conn.Name + ".", nil
	case describe:
		out, err := c.describe(c)
		return out, "Collection " + c.target + " of " + c.conn.Name + ".", err
	default:
		recs, cursor, err := c.read(c)
		if err != nil {
			return nil, "", err
		}
		out := c.result()
		if c.note != "" {
			out["note"] = c.note
		}
		if p.Tool == query {
			n := fit(p.Limits, out, "matches", recs)
			return out, count(n, "match") + " in " + c.target + ".", nil
		}
		var missing []any
		for _, id := range c.ids {
			if !slices.ContainsFunc(recs, func(row object) bool { return c.sameID(row["id"], id) }) {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			out["missing"] = missing
		}
		if cursor != "" {
			out["nextCursor"] = cursor
		}
		n := fit(p.Limits, out, "records", recs)
		return out, count(n, "record") + " of " + c.target + ".", nil
	}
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

func (c *call) sameID(got, want any) bool {
	if got == want {
		return true
	}
	// Only a string or a number can match an id a call names, and no such id is
	// longer than 512 characters. Normalizing or formatting a longer value would
	// cost its whole length again for every id asked for.
	var s string
	switch v := got.(type) {
	case string:
		s = v
	case json.Number:
		s = string(v)
	default:
		return false
	}
	if len(s) > utf8.UTFMax*512 {
		return false
	}
	if c.name == "Weaviate" {
		return strings.EqualFold(str(got), str(want))
	}
	if c.name == "Milvus" {
		return fmt.Sprint(got) == fmt.Sprint(want)
	}
	if c.name == "Qdrant" && str(got) != "" && str(want) != "" {
		return strings.EqualFold(strings.ReplaceAll(str(got), "-", ""), strings.ReplaceAll(str(want), "-", ""))
	}
	return false
}

type ndjson []byte

func (r request) media() string {
	if _, ok := r.body.(ndjson); ok {
		return "application/x-ndjson"
	}
	return "application/json"
}
func (r request) data() []byte {
	if b, ok := r.body.(ndjson); ok {
		return b
	}
	return raw(r.body)
}
