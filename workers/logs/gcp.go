package logs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/gcpauth"
)

const (
	loggingRead  = "https://www.googleapis.com/auth/logging.read"
	platformRead = "https://www.googleapis.com/auth/cloud-platform.read-only"
	loggingAPI   = "https://logging.googleapis.com"
	managerAPI   = "https://cloudresourcemanager.googleapis.com"
	gcpQuota     = worker.PublicError("Cloud Logging read quota exhausted. Try again in a minute.")
)

var gcpResource = regexp.MustCompile(`^(projects|folders|organizations|billingAccounts)/[A-Za-z0-9._:-]+(/locations/[a-z0-9-]+/buckets/[A-Za-z0-9_-]+/views/[A-Za-z0-9_-]+)?$`)
var gcpName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var gcpRoots = []string{"logName", "resource", "timestamp", "receiveTimestamp", "severity", "insertId", "httpRequest", "labels", "operation", "trace", "spanId", "traceSampled", "sourceLocation", "split", "textPayload", "jsonPayload", "protoPayload", "errorGroups", "apphub", "apphubDestination"}

type gcpLogs struct {
	credentials gcpauth.Spec
	tokens      map[string]string
	scope       string
	quota       int
}

func googleSettings(cfg gpp.ConnectionConfig) (config, error) {
	s, e := cloudSettings("gcp-logging", cfg)
	if e != nil {
		return s, e
	}
	spec, e := gcpauth.Parse(raw(s.settings["credentials"]), "/credentials")
	if e != nil {
		return s, e
	}
	s.cloud = &gcpLogs{credentials: spec, tokens: map[string]string{}}
	return s, nil
}
func gcpSettings(cfg gpp.ConnectionConfig) (config, error) {
	s, e := googleSettings(cfg)
	if e != nil {
		return s, e
	}
	m := s.settings
	s.sources = texts(m["resourceNames"])
	if len(s.sources) == 0 || len(s.sources) > 100 {
		return s, worker.PublicError("Name 1 to 100 Google projects or log views.")
	}
	for _, v := range s.sources {
		if !validResource(v) {
			return s, worker.PublicError("Invalid Google Cloud Logging resource name.")
		}
	}
	c := s.cloud.(*gcpLogs)
	c.quota = intArg(m["quotaPerMinute"], 30)
	if c.quota < 1 || c.quota > 60 {
		return s, worker.PublicError("Choose 1 to 60 calls per minute.")
	}
	scope, ok := logExpression(field(m, "scopeFilter"))
	if !ok || length(scope) > 19880 {
		return s, worker.PublicError("Invalid Google Cloud Logging scope filter.")
	}
	c.scope = scope
	s.host = strings.Join(s.sources, ", ")
	s.interval = 5 * time.Second
	s.delay = 10 * time.Second
	return s, nil
}
func validResource(name string) bool {
	if !gcpResource.MatchString(name) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
func logExpression(q string) (string, bool) {
	var b strings.Builder
	quoted, escaped := false, false
	depth := 0
	for i := 0; i < len(q); i++ {
		c := q[i]
		if quoted {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '-':
			if i+1 < len(q) && q[i+1] == '-' {
				for i < len(q) && q[i] != '\n' && q[i] != '\r' {
					i++
				}
				if i < len(q) {
					b.WriteByte(q[i])
				}
				continue
			}
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", false
			}
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String()), !quoted && depth == 0
}
func segment(s string) string {
	if gcpName.MatchString(s) {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
func gcpPath(name string) ([]string, string) {
	var parts, filter []string
	for {
		if len(name) == 0 || len(parts) >= 8 {
			return nil, ""
		}
		var key string
		if name[0] == '"' {
			var b strings.Builder
			name = name[1:]
			for len(name) > 0 && name[0] != '"' {
				if name[0] == '\\' {
					name = name[1:]
					if name == "" {
						return nil, ""
					}
				}
				b.WriteByte(name[0])
				name = name[1:]
			}
			if name == "" {
				return nil, ""
			}
			name = name[1:]
			key = b.String()
		} else {
			i := strings.IndexByte(name, '.')
			if i < 0 {
				i = len(name)
			}
			key = name[:i]
			name = name[i:]
			if !gcpName.MatchString(key) {
				return nil, ""
			}
		}
		if key == "" || length(key) > 256 || strings.IndexFunc(key, unicode.IsControl) >= 0 {
			return nil, ""
		}
		parts = append(parts, key)
		filter = append(filter, segment(key))
		if name == "" {
			break
		}
		if name[0] != '.' {
			return nil, ""
		}
		name = name[1:]
	}
	if !slices.Contains(gcpRoots, parts[0]) {
		return nil, ""
	}
	return parts, strings.Join(filter, ".")
}
func (c *gcpLogs) validate(p *plan) (string, string) {
	if p.values() {
		if parts, _ := gcpPath(p.field); len(parts) == 0 {
			return "discovery_name", "Use a Cloud Logging field path such as resource.labels.namespace_name."
		}
	}
	if length(c.scope)+length(p.query)+120 > 20000 {
		return "query_too_long", "The filter, scope and time limits exceed 20000 characters."
	}
	if _, ok := logExpression(p.query); !ok {
		return "gcp_filter", "Close every quoted string and match the parentheses."
	}
	p.cloudAction = "Cloud Logging entries.list"
	if p.discovery() {
		p.cloudAction += " (sample the newest matching entries)"
	}
	if c.scope != "" {
		p.cloudAction += "\nscope filter: " + c.scope
	}
	return "", ""
}
func (c *gcpLogs) filter(query string, w pageWindow) string {
	q, _ := logExpression(query)
	var a []string
	for _, v := range []string{c.scope, q} {
		if v != "" {
			a = append(a, "("+v+")")
		}
	}
	a = append(a, `timestamp>="`+stamp(w.from)+`"`, `timestamp<="`+stamp(w.to)+`"`)
	return strings.Join(a, "\nAND ")
}
func (c *gcpLogs) token(ctx context.Context, s worker.Session, scope string) (string, error) {
	if t := c.tokens[scope]; t != "" {
		return t, nil
	}
	t, e := c.credentials.Token(ctx, s, scope)
	if e == nil {
		c.tokens[scope] = t
	}
	return t, e
}
func (c *gcpLogs) request(ctx context.Context, s worker.Session, path string, body obj, scope string) (obj, error) {
	root := loggingAPI
	if scope == platformRead {
		root = managerAPI
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, e := c.token(ctx, s, scope)
	if e != nil {
		return nil, e
	}
	method := "GET"
	var content io.Reader
	if body != nil {
		method = "POST"
		content = bytes.NewReader(raw(body))
	}
	r, e := http.NewRequestWithContext(ctx, method, root+path, content)
	if e != nil {
		return nil, worker.PublicError("Invalid Google API request.")
	}
	r.Header.Set("Authorization", "Bearer "+t)
	r.Header.Set("Accept", "application/json")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.credentials.QuotaProject != "" {
		r.Header.Set("X-Goog-User-Project", c.credentials.QuotaProject)
	}
	return cloudResponse(s, r)
}
func (c *gcpLogs) list(ctx context.Context, s worker.Session, p plan, w pageWindow, size int, token string) (obj, error) {
	if s.Acquire == nil {
		return nil, gcpQuota
	}
	ok, e := s.Acquire(ctx, "gcp:"+strings.ToLower(p.sources[0]), c.quota)
	if e != nil || !ok {
		return nil, gcpQuota
	}
	order := "timestamp desc"
	if w.forward {
		order = "timestamp asc"
	}
	filter := c.filter(p.query, w)
	if length(filter) > 20000 {
		return nil, worker.PublicError("The generated Cloud Logging filter exceeds 20000 characters.")
	}
	body := obj{"resourceNames": p.selected(), "filter": filter, "orderBy": order, "pageSize": size}
	if token != "" {
		body["pageToken"] = token
	}
	return c.request(ctx, s, "/v2/entries:list", body, loggingRead)
}
func (c *gcpLogs) fetch(ctx context.Context, p plan, s worker.Session, l gpp.Limits, w pageWindow, stats obj) (batch, error) {
	var out batch
	size := min(1000, w.want)
	next := w.continuation
	if saved, ok := strings.CutPrefix(next, "gcp1:"); ok {
		prefix, token, _ := strings.Cut(saved, ":")
		n, e := strconv.Atoi(prefix)
		if e != nil || n < 1 || n > 1000 || token == "" {
			return out, worker.PublicError("Invalid Cloud Logging cursor.")
		}
		next, size = token, n
	}
	for page := 0; page < 3; page++ {
		r, e := c.list(ctx, s, p, w, size, next)
		if e == gcpQuota && page > 0 {
			out.partial = "partial"
			break
		}
		if e != nil {
			return batch{}, e
		}
		stats["requests"] = stats["requests"].(int) + 1
		for _, v := range array(r["entries"]) {
			item, e := googleEntry(object(v), max(256, l.MaxCellChars))
			if e != nil {
				return batch{}, e
			}
			out.entries = append(out.entries, item)
		}
		next = field(r, "nextPageToken")
		if next == "" || len(out.entries) >= w.want {
			break
		}
		if d, ok := ctx.Deadline(); ok && time.Until(d) < time.Second {
			out.partial = "timeout"
			break
		}
	}
	if next != "" {
		out.continuation = fmt.Sprintf("gcp1:%d:%s", size, next)
	}
	out.more = next != "" || len(out.entries) >= w.want
	return out, nil
}
func logID(name string) string {
	_, id, ok := strings.Cut(name, "/logs/")
	if !ok {
		return ""
	}
	if decoded, e := url.QueryUnescape(id); e == nil {
		return decoded
	}
	return id
}
func googleEntry(m obj, maxChars int) (entry, error) {
	t, e := time.Parse(time.RFC3339Nano, getOr(m, "timestamp", str(m["receiveTimestamp"])))
	if e != nil || !time.Unix(0, t.UnixNano()).Equal(t) {
		return entry{}, worker.PublicError("Invalid Cloud Logging timestamp.")
	}
	ns := t.UnixNano()
	labels := obj{}
	resource := object(m["resource"])
	for _, source := range []obj{object(m["labels"]), object(resource["labels"])} {
		for k, x := range source {
			labels[k] = str(x)
		}
	}
	if v := resource["type"]; v != nil {
		labels["resource_type"] = str(v)
	}
	name := str(m["logName"])
	if v := logID(name); v != "" {
		labels["log"] = v
	}
	if trace := m["trace"]; trace != nil {
		labels["trace"] = str(trace)
	}
	msg, ok := m["textPayload"].(string)
	var data obj
	if !ok {
		if x := object(m["jsonPayload"]); x != nil {
			data = x
			msg, ok = x["message"].(string)
			if !ok {
				msg = string(raw(x))
			}
		} else if x := object(m["protoPayload"]); x != nil {
			data = x
			msg = strings.TrimSpace(str(x["methodName"]) + " " + str(x["resourceName"]) + " by " + getOr(object(x["authenticationInfo"]), "principalEmail", "unknown"))
		}
	}
	id := getOr(m, "insertId", hashID(strconv.FormatInt(ns, 10), name, msg))
	item := makeEntry(ns, id, msg, level(field(m, "severity")), labels, data, maxChars)
	if namespace, _, _ := strings.Cut(name, "/logs/"); namespace != "" {
		hash := sha256.Sum256([]byte(hashID(namespace, item.id)))
		item.key = string(hash[:6])
	}
	return item, nil
}
