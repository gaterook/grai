package logs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type rest struct {
	config
	tool, method, path, contentType string
	body                            []byte
}

func (r rest) payload() obj {
	p := obj{"version": 1, "tool": r.tool, "base": r.base, "method": r.method, "path": r.path, "contentType": r.contentType}
	if r.body != nil {
		p["body"] = string(r.body)
	}
	return p
}
func (r rest) preview() gpp.ActionPreview {
	line := r.method + " " + r.base + r.path + "\nAccept: application/json"
	if r.body != nil {
		line += "\nContent-Type: " + r.contentType
	}
	if r.auth != "none" {
		line += "\nAuthorization: <managed by GateRook>"
	}
	if r.body != nil {
		line += "\n\n" + string(r.body)
	}
	access := "Full API; server permissions apply"
	if r.restricted() {
		access = "Configured log indices"
	}
	return gpp.ActionPreview{Kind: "HTTP", Language: "http", Text: line, Target: r.cfg.Name + " · " + r.host, Summary: r.method + " " + r.path, Fields: []gpp.ActionField{{Label: "API access", Value: access}}, Payload: raw(r.payload())}
}

var indexSelector = regexp.MustCompile(`^[a-zA-Z0-9.*_?,:-]+$`)
var queryAPI = regexp.MustCompile(`^/(?:[^_/][^/]*/)?_(?:search|count|msearch|mget|field_caps|analyze|termvectors|mtermvectors|rank_eval|validate/query)$`)
var byID = regexp.MustCompile(`^/[^_/][^/]*/_(?:explain|termvectors)/[^/]+$`)
var metadata = regexp.MustCompile(`^/(?:[^_/][^/]*/)?_(?:settings|mapping|alias|aliases|stats|segments|recovery|shard_stores)$`)
var readPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/([^_/][^/]*)?$`),
	regexp.MustCompile(`^/[^_/][^/]*/_(doc|source|mapping|alias)/[^/]+$`),
	regexp.MustCompile(`^/_cluster/(health|state|stats|settings|pending_tasks)(/[^/]+)?$`),
	regexp.MustCompile(`^/_resolve/index/[^/]+$`),
	regexp.MustCompile(`^/_cat/(indices|aliases|allocation|count|health|nodes|nodeattrs|plugins|recovery|repositories|segments|shards|snapshots|tasks|templates|thread_pool)(/[^/]+)?$`),
	regexp.MustCompile(`^/_tasks(/[^/]+)?$`),
	regexp.MustCompile(`^/_(index_template|component_template|template|data_stream|ingest/pipeline|search/pipeline|scripts)(/[^_/][^/]*)?$`),
}
var nodes = regexp.MustCompile(`^/_nodes(/[^/]+)?(/(stats|info|hot_threads|usage))?(/[^/]+)?$`)
var esFrom = regexp.MustCompile(`^(?i:FROM) +[a-z0-9][a-z0-9_-]{0,254}$`)
var pplFrom = regexp.MustCompile("^(?i:source) *= *(?:[a-z0-9][a-z0-9_-]{0,254}|`[a-z0-9][a-z0-9_-]{0,254}`)$")
var keepFields = regexp.MustCompile(`^[a-zA-Z_@][a-zA-Z0-9_@.]{0,127}(?: *, *[a-zA-Z_@][a-zA-Z0-9_@.]{0,127})*$`)
var pipeLimit = regexp.MustCompile(`^(?:[1-9][0-9]{0,2}|1000)$`)

// Decode the single allowed key as a token stream. A map would silently
// collapse duplicate "query" keys that a backend could interpret differently.
func (r rest) pipeline() bool {
	if r.method != "POST" || r.contentType != "application/json" || length(string(r.body)) > 8192 {
		return false
	}
	first, fields, last, path := esFrom, "KEEP", "LIMIT", "/_query"
	if r.service == "opensearch" {
		first, fields, last, path = pplFrom, "fields", "head", "/_plugins/_ppl"
	}
	if r.path != path {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(r.body))
	open, e := d.Token()
	if e != nil || open != json.Delim('{') {
		return false
	}
	key, e := d.Token()
	if e != nil || key != "query" {
		return false
	}
	var query string
	if d.Decode(&query) != nil || d.More() || len(query) > 4096 || strings.IndexFunc(query, func(c rune) bool { return c < 32 || c > 126 }) >= 0 {
		return false
	}
	parts := strings.Split(query, "|")
	if len(parts) < 2 || len(parts) > 3 || !first.MatchString(strings.TrimSpace(parts[0])) {
		return false
	}
	arg := func(stage, name string, re *regexp.Regexp) bool {
		k, v, ok := strings.Cut(strings.TrimSpace(stage), " ")
		return ok && strings.EqualFold(k, name) && re.MatchString(strings.TrimSpace(v))
	}
	return (len(parts) == 2 || (strings.Count(parts[1], ",") < 16 && arg(parts[1], fields, keepFields))) && arg(parts[len(parts)-1], last, pipeLimit)
}

func (r rest) knownRead() bool {
	if r.method != "GET" && r.method != "HEAD" && r.method != "POST" {
		return false
	}
	if r.pipeline() {
		return true
	}
	path, _, _ := strings.Cut(r.path, "?")
	// Only percent-encoded non-ASCII text may appear in a verified read.
	// Escaped ASCII could change route interpretation between proxy and node.
	for i := 0; i < len(path); i++ {
		if path[i] == '%' {
			if i+2 >= len(path) {
				return false
			}
			n, e := strconv.ParseUint(path[i+1:i+3], 16, 8)
			if e != nil || n < 128 {
				return false
			}
			i += 2
		}
	}
	decoded, e := url.PathUnescape(path)
	if e != nil || !utf8.ValidString(decoded) || strings.IndexFunc(decoded, func(c rune) bool { return unicode.IsControl(c) || unicode.IsSpace(c) }) >= 0 {
		return false
	}
	if queryAPI.MatchString(path) || byID.MatchString(path) || path == "/_cluster/allocation/explain" {
		return true
	}
	if r.method == "POST" {
		return false
	}
	if metadata.MatchString(path) || nodes.MatchString(path) && !strings.Contains(path, "reload") || path == "/_data_stream/_stats" {
		return true
	}
	return slices.ContainsFunc(readPaths, func(re *regexp.Regexp) bool { return re.MatchString(path) })
}

func checkPath(s string) bool {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || len(s) > 32768 || strings.ContainsAny(s, "#\\ \t\r\n<>\"{}|^") || strings.ContainsRune(s, 96) {
		return false
	}
	u, e := url.ParseRequestURI(s)
	if e != nil || u.IsAbs() || u.Host != "" || u.RequestURI() != s || strings.ContainsAny(u.Path, "\\%") || strings.Contains(u.Path, "//") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return false
	}
	if _, e = url.QueryUnescape(u.RawQuery); e != nil {
		return false
	}
	for _, v := range strings.Split(u.Path, "/") {
		if v == "." || v == ".." {
			return false
		}
	}
	return true
}
func ascii(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] < 128 {
			b.WriteByte(s[i])
		} else {
			fmt.Fprintf(&b, "%%%02X", s[i])
		}
	}
	return b.String()
}
func escape(s string) string {
	return strings.NewReplacer("+", "%20", "~", "%7E", "%2A", "*").Replace(url.QueryEscape(s))
}

func queryParams(path string, data []byte) (string, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return "", false
	}
	var b strings.Builder
	b.WriteString(path)
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for d.More() {
		k, e := d.Token()
		if e != nil || strings.TrimSpace(str(k)) == "" {
			return "", false
		}
		var value any
		if d.Decode(&value) != nil {
			return "", false
		}
		list := array(value)
		if list == nil {
			list = []any{value}
		}
		for _, v := range list {
			switch v.(type) {
			case string, bool, json.Number:
			default:
				return "", false
			}
			b.WriteString(sep + escape(str(k)) + "=" + escape(str(v)))
			sep = "&"
			if b.Len() > 32768 {
				return "", false
			}
		}
	}
	return b.String(), true
}
func restPlan(s config, call gpp.ToolCall, limits *gpp.Limits) (rest, error) {
	r := rest{config: s, tool: call.Tool, method: "GET", contentType: "application/json"}
	a := object(decode(call.Arguments))
	var encoded map[string]json.RawMessage
	if a == nil || json.Unmarshal(call.Arguments, &encoded) != nil {
		return r, worker.PublicError("Expected an arguments object.")
	}
	for _, k := range []string{"method", "path", "contentType", "index", "expandWildcards"} {
		if v, ok := a[k]; ok {
			if _, good := v.(string); !good || field(a, k) == "" {
				return r, worker.PublicError(k + " must be a nonempty string.")
			}
		}
	}
	if call.Tool == s.service+"_indices" {
		index, expand := "*", "open"
		if a["index"] != nil {
			index = str(a["index"])
		}
		if s.restricted() {
			if a["index"] == nil {
				index = strings.Join(s.search.indices, ",")
			} else if !slices.Contains(s.search.indices, index) {
				return r, worker.PublicError("Choose a configured log index pattern.")
			}
		}
		if a["expandWildcards"] != nil {
			expand = str(a["expandWildcards"])
		}
		if !indexSelector.MatchString(index) || index[0] == '-' || index == "." || index == ".." || !slices.Contains([]string{"open", "closed", "hidden", "none", "all"}, expand) {
			return r, worker.PublicError("Invalid index selector or wildcard policy.")
		}
		r.path = "/_resolve/index/" + escape(index) + "?expand_wildcards=" + expand
		if !checkPath(r.path) {
			return r, worker.PublicError("Invalid index selector.")
		}
		return r, nil
	}
	if s.restricted() {
		return r, worker.PublicError("Full API access is disabled.")
	}
	if call.Tool != s.service+"_request" && call.Tool != s.service+"_query" {
		return r, worker.PublicError("Unknown search operation.")
	}
	if a["method"] != nil {
		r.method = strings.ToUpper(str(a["method"]))
	}
	if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, r.method) {
		return r, worker.PublicError("Unsupported HTTP method.")
	}
	r.path = ascii(str(a["path"]))
	if v, ok := encoded["query"]; ok {
		var valid bool
		r.path, valid = queryParams(r.path, v)
		if !valid {
			return r, worker.PublicError("Invalid URL parameters.")
		}
	}
	if !checkPath(r.path) {
		return r, worker.PublicError("Use a local API path without traversal, fragments or ambiguous escaping.")
	}
	if a["contentType"] != nil {
		r.contentType = str(a["contentType"])
	}
	if r.contentType != "application/json" && r.contentType != "application/x-ndjson" {
		return r, worker.PublicError("Use application/json or application/x-ndjson.")
	}
	if a["body"] != nil {
		body, asString := a["body"].(string)
		if !asString {
			var b bytes.Buffer
			if json.Compact(&b, encoded["body"]) != nil {
				return r, worker.PublicError("Invalid JSON body.")
			}
			body = b.String()
		}
		if r.contentType == "application/x-ndjson" {
			if !asString {
				return r, worker.PublicError("An NDJSON body must be a string.")
			}
			for line := range strings.SplitSeq(body, "\n") {
				if strings.TrimSpace(line) != "" && !json.Valid([]byte(line)) {
					return r, worker.PublicError("Invalid NDJSON line.")
				}
			}
			if !strings.HasSuffix(body, "\n") {
				body += "\n"
			}
		} else if !json.Valid([]byte(body)) {
			return r, worker.PublicError("The body must contain one JSON value.")
		}
		r.body = []byte(body)
		if limits != nil && int64(len(r.body)) > limits.MaxRequestBytes {
			return r, worker.PublicError("The request exceeds maxRequestBytes.")
		}
	}
	if call.Tool == s.service+"_query" && !r.knownRead() {
		return r, worker.PublicError("Unknown read operation. Use " + s.service + "_request with authorization.")
	}
	return r, nil
}
