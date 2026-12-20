// Package logs implements standalone HTTP log and search services.
package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"loki": loki(), "elasticsearch": search("elasticsearch"), "opensearch": search("opensearch"), "cloudwatch": watchDriver(), "gcp-logging": googleDriver(), "azure-monitor": azureDriver(), "logs": legacy()}
}

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns nil for invalid JSON and for a body the JSON budget refuses.
func decode(data []byte) any { v, _ := parse(data); return v }

// parse decodes one JSON document. A body that would decode into too many
// values returns the budget's refusal; invalid JSON returns nil and no error,
// so that callers keep their own message for it.
func parse(data []byte) (any, error) {
	if e := jsonbudget.Check(data); e != nil {
		return nil, e
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF {
		return nil, nil
	}
	return v, nil
}

// same reports whether two JSON documents decode to equal values. A document
// that does not decode, invalid or over the budget, matches nothing.
func same(a, b []byte) bool {
	x, y := decode(a), decode(b)
	return x != nil && y != nil && reflect.DeepEqual(x, y)
}
func object(v any) obj  { m, _ := v.(obj); return m }
func array(v any) []any { a, _ := v.([]any); return a }
func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}
func field(m obj, k string) string { return strings.TrimSpace(str(m[k])) }
func intArg(v any, dflt int) int {
	n, e := strconv.Atoi(str(v))
	if e != nil {
		return dflt
	}
	return n
}
func length(s string) int {
	n := 0
	for _, c := range s {
		n += utf16.RuneLen(c)
	}
	return n
}
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	size, start := 0, -1
	for i, c := range s {
		size += utf16.RuneLen(c)
		if size >= n && start < 0 {
			start = i
		}
		if size > n {
			return s[:start] + "…"
		}
	}
	return s
}
func clean(s string) string {
	var b strings.Builder
	for _, c := range strings.ReplaceAll(s, "\r\n", "\n") {
		switch {
		case c == '\t' || c == '\n':
			b.WriteRune(c)
		case c == '\r':
			b.WriteString(`\r`)
		case c == 27:
			b.WriteString(`\e`)
		case c < 32 || c == 127:
			fmt.Fprintf(&b, `\x%02x`, c)
		case unicode.IsControl(c) || unicode.Is(unicode.Cf, c):
			fmt.Fprintf(&b, `\u%04X`, c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

type config struct {
	cloud                                       dataSource
	sources                                     []string
	delay, interval                             time.Duration
	noSearchCursor                              bool
	search                                      searchSettings
	service, base, host, tenant, auth, username string
	cfg                                         gpp.ConnectionConfig
	settings                                    obj
}

var tenantID = regexp.MustCompile(`^[A-Za-z0-9!._*'()|-]{0,150}$`)
var hostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var numericHost = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*\.?$`)

func settings(service string, cfg gpp.ConnectionConfig) (config, error) {
	m := object(decode(cfg.Config))
	s := config{cfg: cfg, settings: m, service: service}
	if cfg.Type != service || m["backend"] != nil && m["backend"] != service {
		return s, worker.PublicError("The log backend does not match the connector.")
	}
	base := field(m, "url")
	u, e := url.Parse(base)
	invalid := worker.PublicError("Give a valid HTTP or HTTPS server URL without credentials, query or fragment.")
	if e != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || strings.ContainsAny(base, "?#\\ \t\r\n") || strings.ContainsAny(u.Path, "\\?#%") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 || strings.HasSuffix(u.Host, ":") {
		return s, invalid
	}
	u.Host = strings.ToLower(u.Host)
	if u.Port() != "" {
		n, e := strconv.Atoi(u.Port())
		if e != nil || n < 1 || n > 65535 {
			return s, invalid
		}
		if u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 {
			u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
		}
	}
	h := u.Hostname()
	if ip, e := netip.ParseAddr(h); e == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || !ip.IsGlobalUnicast() && !ip.IsLoopback() || ip.String() == "100.100.100.200" || ip.String() == "168.63.129.16" || ip.String() == "fd00:ec2::254" || ip.Is4() && ip.As4()[0] == 0 {
			return s, invalid
		}
	} else {
		if len(h) > 253 || numericHost.MatchString(h) || strings.Contains(u.Host, "[") {
			return s, invalid
		}
		for _, part := range strings.Split(strings.TrimSuffix(h, "."), ".") {
			if !hostname.MatchString(part) {
				return s, invalid
			}
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return s, invalid
		}
	}
	if service != "loki" && u.Path != "" && u.Path != "/" {
		return s, worker.PublicError("Give the server address without a path.")
	}
	s.base = strings.TrimSuffix(u.String(), "/")
	s.host = u.Host
	auth := object(m["auth"])
	s.auth = field(auth, "mode")
	s.username = field(auth, "username")
	modes := []string{"none", "basic", "bearer"}
	if service == "loki" {
		if s.auth == "" {
			s.auth = "bearer"
		}
		s.tenant = field(m, "tenant")
		if !tenantID.MatchString(s.tenant) {
			return s, worker.PublicError("Invalid tenant.")
		}
	} else {
		if s.auth == "" {
			s.auth = "basic"
		}
		modes = append(modes, "apiKey")
	}
	if service == "opensearch" {
		modes = append(modes, "awsSigV4")
		if err := s.openSearch(); err != nil {
			return s, err
		}
	}
	if !slices.Contains(modes, s.auth) || s.auth == "basic" && (s.username == "" || strings.Contains(s.username, ":") || strings.IndexFunc(s.username, unicode.IsControl) >= 0) {
		return s, worker.PublicError("Invalid authentication mode or username.")
	}
	return s, nil
}

type client struct {
	config
	s worker.Session
}
type response struct {
	status  int
	body    []byte
	headers http.Header
	cut     bool
}

func (r response) ok() bool { return r.status >= 200 && r.status < 300 }
func (c client) request(ctx context.Context, method, path, contentType string, body []byte) (response, error) {
	return c.bounded(ctx, method, path, contentType, body, 0)
}
func (c client) bounded(ctx context.Context, method, path, contentType string, body []byte, limit int64) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if e != nil {
		return response{}, worker.PublicError("Invalid request URL.")
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.service == "loki" {
		req.Header.Set("X-Loki-Response-Encoding-Flags", "categorize-labels")
		if c.tenant != "" {
			req.Header.Set("X-Scope-OrgID", c.tenant)
		}
	}
	if c.auth == "awsSigV4" {
		if err := c.search.credentials.Sign(ctx, c.s, req, body, c.search.signingService, c.cfg.Name, searchPolicy(method == "PUT" || method == "PATCH" || method == "DELETE")); err != nil {
			return response{}, err
		}
	} else if c.auth != "none" {
		secret, err := c.s.Secret(ctx, "/auth/secret")
		if err != nil || secret == "" || strings.IndexFunc(secret, unicode.IsControl) >= 0 {
			return response{}, worker.PublicError("Set valid credentials.")
		}
		switch c.auth {
		case "basic":
			req.SetBasicAuth(c.username, secret)
		case "bearer":
			req.Header.Set("Authorization", "Bearer "+secret)
		case "apiKey":
			req.Header.Set("Authorization", "ApiKey "+secret)
		default:
			return response{}, worker.PublicError("Invalid authentication mode.")
		}
	}
	r, e := c.s.Do(req)
	if e != nil {
		return response{}, worker.PublicError("The server did not answer. Check the URL, certificate and network connection.")
	}
	defer r.Body.Close()
	cap := int64(32 << 20)
	if limit > 0 {
		cap = min(cap, limit)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, cap+1))
	if e != nil || limit == 0 && int64(len(b)) > cap {
		return response{}, worker.PublicError("Incomplete response or more than 32 MB. Narrow the query.")
	}
	return response{r.StatusCode, b[:min(int64(len(b)), cap)], r.Header, int64(len(b)) > cap}, nil
}
func (c client) get(ctx context.Context, path string) (obj, error) {
	r, e := c.request(ctx, "GET", path, "", nil)
	if e != nil {
		return nil, e
	}
	if !r.ok() {
		if r.status == 401 || r.status == 403 {
			if strings.Contains(string(r.body), "no org id") {
				return nil, worker.PublicError("Set the Loki tenant (X-Scope-OrgID).")
			}
			return nil, worker.PublicError("Access refused. Check the credentials and permissions.")
		}
		return nil, worker.PublicError(fmt.Sprintf("The server answered HTTP %d. Check the URL and query.", r.status))
	}
	v, e := parse(r.body)
	if e != nil {
		return nil, e
	}
	m := object(v)
	if m == nil {
		return nil, worker.PublicError("Invalid JSON response. Check the server URL.")
	}
	return m, nil
}
func deny(policy gpp.PolicyView, rule, reason string) gpp.Classification {
	return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: policy.Rule(rule), Reason: reason}
}
func finish(m obj, line, reason string) gpp.ToolResult {
	m["truncated"] = reason != ""
	if reason != "" {
		m["truncatedReason"] = reason
	}
	if reason == "limit" {
		reason = "row_limit"
	} else if reason == "size" {
		reason = "size_limit"
	}
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(clean(line))}, StructuredContent: raw(m), Truncated: reason != "", TruncatedReason: reason}
}
func iso(t time.Time) string {
	t = t.UTC()
	format := "2006-01-02T15:04:05"
	switch n := t.Nanosecond(); {
	case n == 0:
	case n%1e6 == 0:
		format += ".000"
	case n%1e3 == 0:
		format += ".000000"
	default:
		format += ".000000000"
	}
	return t.Format(format + "Z")
}
func stamp(ns int64) string   { return iso(time.Unix(0, ns)) }
func budget(l gpp.Limits) int { return max(4096, int(l.MaxResponseBytes*3/4-2048)) }
