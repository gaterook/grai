package httpconn

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	invalid  = worker.PublicError("Invalid HTTP request or configuration.")
	blocked  = worker.PublicError("Request outside the allowed URL or operation scope.")
	get      = "http_get"
	request  = "http_request"
	graph    = "http_graphql"
	mutation = "http_graphql_mutation"
	schema   = "http_graphql_schema"
)

type object = map[string]any
type settings struct {
	BaseURLs, AllowedPaths, MutatingGetPaths, GraphqlPaths []string
	DefaultHeaders                                         map[string]string
	SecretHeaders                                          []struct {
		Name    string
		Methods []string
	}
	Auth struct {
		Type, HeaderName, QueryName, Username, ClientID, Scope, TokenURL, ResourceOrigin, AccessKeyID, Region, Service string
		SessionToken                                                                                                   any
	}
	Advanced struct {
		AllowPlainHTTP  bool
		FollowRedirects string
		Test            struct{ Method, Path string }
	}
}
type plan struct {
	template *templatePlan
	settings
	tool, method, path, operation, name, contentType string
	target, base                                     *url.URL
	headers                                          http.Header
	args                                             object
	body                                             []byte
	change, mandatory, follow                        bool
	check                                            *expect
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func str(v any) string          { s, _ := v.(string); return s }
func fallback(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func within(b, u *url.URL) bool {
	if b == nil || u == nil || b.Scheme != u.Scheme || !strings.EqualFold(b.Host, u.Host) {
		return false
	}
	p := strings.TrimSuffix(b.Path, "/")
	return u.Path == p || strings.HasPrefix(u.Path, p+"/")
}
func parse(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || u.User != nil || u.Opaque != "" || strings.ContainsAny(s, "\\#\r\n\t") || !utf8.ValidString(u.Path) || strings.ContainsAny(u.Path, "%\\?#") || strings.IndexFunc(u.Path, func(r rune) bool { return r < 32 || r == 127 }) >= 0 || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return nil, blocked
	}
	for _, v := range strings.Split(u.Path, "/") {
		x, _, _ := strings.Cut(v, ";")
		if x == ".." || x == "." {
			return nil, blocked
		}
	}
	return u, nil
}
func base(s string) (*url.URL, error) {
	u, e := parse(s)
	if e != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" || u.RawQuery != "" || u.ForceQuery {
		return nil, blocked
	}
	return u, nil
}
func allowed(bases []string, u *url.URL) bool {
	for _, s := range bases {
		if b, e := base(s); e == nil && within(b, u) {
			return true
		}
	}
	return false
}
func match(globs []string, p, r string, broad bool) bool {
	test := func(s string) bool {
		for _, g := range globs {
			if broad {
				g = strings.ToLower(g)
				s = strings.ToLower(s)
			}
			if !strings.HasPrefix(g, "/") || len(g) > 2048 {
				continue
			}
			// A trailing /** includes the parent itself, for both allowed
			// paths and mutating GETs. Discovery suggests this exact form.
			for {
				expr := strings.NewReplacer("\\*\\*", ".*", "\\*", "[^/]*", "\\?", "[^/]").Replace(regexp.QuoteMeta(g))
				if ok, _ := regexp.MatchString("^"+expr+"$", s); ok {
					return true
				}
				if len(g) <= 3 || !strings.HasSuffix(g, "/**") {
					break
				}
				g = strings.TrimSuffix(g, "/**")
			}
		}
		return false
	}
	if broad {
		return test(p) || test(r)
	}
	return test(p) && test(r)
}
func (p *plan) route(c gpp.ConnectionConfig, policy *gpp.PolicyView) error {
	if len(p.BaseURLs) == 0 || len(p.BaseURLs) > 5 {
		return invalid
	}
	path := str(p.args["path"])
	u, e := parse(path)
	if e != nil || path == "" || strings.HasPrefix(path, "//") {
		return blocked
	}
	for i, s := range p.BaseURLs {
		b, e := base(s)
		if e != nil {
			return e
		}
		if p.Auth.Type == "oauthClient" || p.Auth.Type == "sigv4" {
			origin, e := base(p.Auth.ResourceOrigin)
			if e != nil || origin.Scheme != "https" || strings.Trim(origin.Path, "/") != "" || !within(origin, b) {
				return blocked
			}
		}
		if i == 0 && !u.IsAbs() {
			u, e = parse(strings.TrimSuffix(s, "/") + "/" + strings.TrimPrefix(path, "/"))
			if e != nil {
				return blocked
			}
		}
		if within(b, u) && (p.base == nil || len(p.base.Path) < len(b.Path)) {
			p.base = b
		}
	}
	if p.base == nil || u.Scheme == "http" && (!p.Advanced.AllowPlainHTTP || c.Env == gpp.EnvProd) {
		return blocked
	}
	p.target = u
	p.path = fallback(strings.TrimPrefix(u.Path, strings.TrimSuffix(p.base.Path, "/")), "/")
	var segments []string
	for _, v := range strings.Split(p.path, "/") {
		if x, _, _ := strings.Cut(v, ";"); x != "" {
			segments = append(segments, x)
		}
	}
	routed := "/" + strings.Join(segments, "/")
	if !match(p.AllowedPaths, p.path, routed, false) {
		return blocked
	}
	p.follow = (p.tool == get || p.template != nil && p.template.readMethod() && p.template.Nature == "read") && p.Advanced.FollowRedirects == "same-origin"
	if policy != nil {
		var section struct{ AllowedBaseURLs []string }
		if json.Unmarshal(policy.Section, &section) != nil || !allowed(section.AllowedBaseURLs, u) || p.follow && !allowed(section.AllowedBaseURLs, p.base) {
			return blocked
		}
		if p.Auth.Type == "oauthClient" {
			token, e := base(p.Auth.TokenURL)
			if e != nil || token.Scheme != "https" || !allowed(section.AllowedBaseURLs, token) {
				return blocked
			}
		}
	}
	if p.tool != request && p.tool != get {
		if !match(p.GraphqlPaths, p.path, routed, false) || u.RawQuery != "" || u.ForceQuery {
			return blocked
		}
		return p.graphql()
	}
	p.method = strings.ToUpper(str(p.args["method"]))
	if p.tool == get && p.method == "" {
		p.method = "GET"
	}
	p.change = p.method != "GET" && p.method != "HEAD"
	if p.tool == get && p.change || p.change && !slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, p.method) {
		return invalid
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return invalid
	}
	if v, ok := p.args["query"]; ok {
		if e = values(q, v, true); e != nil {
			return e
		}
	}
	n := 0
	mutating := match(p.MutatingGetPaths, p.path, routed, true)
	for k, v := range q {
		n += len(v)
		lower := strings.ToLower(k)
		if k == "" || len(k) > 256 || strings.IndexFunc(k, func(r rune) bool { return r < 32 || r == 127 }) >= 0 || n > 50 || p.Auth.Type == "apiKeyQuery" && strings.EqualFold(k, p.Auth.QueryName) || p.Auth.Type == "sigv4" && strings.HasPrefix(lower, "x-amz-") {
			return blocked
		}
		if p.tool == get && slices.Contains([]string{"query", "operationname", "variables", "extensions"}, lower) && match(p.GraphqlPaths, p.path, routed, true) {
			return blocked
		}
		if lower == "action" && p.Auth.Type == "sigv4" {
			mutating = true
		}
	}
	u.RawQuery = q.Encode()
	if e = p.payload(); e != nil {
		return e
	}
	if p.template != nil {
		p.change = p.template.Nature != "read"
		mutating = mutating && p.template.readMethod()
	}
	if mutating {
		if p.tool == get {
			return blocked
		}
		p.change = true
	}
	return nil
}
func makePlan(c gpp.ConnectionConfig, call gpp.ToolCall, policy *gpp.PolicyView) (*plan, error) {
	p := &plan{tool: call.Tool, headers: http.Header{}}
	p.Auth.Type = "bearer"
	p.Auth.HeaderName = "X-API-Key"
	p.Auth.QueryName = "api_key"
	dec := json.NewDecoder(bytes.NewReader(call.Arguments))
	dec.UseNumber()
	if call.Template == nil && !slices.Contains(names, call.Tool) || json.Unmarshal(c.Config, &p.settings) != nil || !json.Valid(call.Arguments) || dec.Decode(&p.args) != nil || p.args == nil {
		return nil, invalid
	}
	if p.AllowedPaths == nil {
		var cfg object
		json.Unmarshal(c.Config, &cfg)
		if _, present := cfg["allowedPaths"]; present {
			return nil, invalid
		}
		p.AllowedPaths = []string{"/**"}
	}
	if call.Template != nil {
		if e := p.bindTemplate(call.Template, c.Env); e != nil {
			return nil, e
		}
	}
	if e := p.validateHeaders(); e != nil {
		return nil, e
	}
	if e := p.route(c, policy); e != nil {
		return nil, e
	}
	if policy != nil && policy.Limits != nil && policy.Limits.MaxRequestBytes > 0 && int64(len(p.body)) > policy.Limits.MaxRequestBytes {
		return nil, invalid
	}
	if spec, ok := p.args["expect"]; ok {
		var e error
		p.check, e = validateChecks(spec)
		if e != nil || p.tool == schema {
			return nil, invalid
		}
	}
	if p.Auth.Type == "sigv4" && !p.awsAllowed() {
		return nil, blocked
	}
	p.mandatory = p.change && (p.mandatory || p.Auth.Type == "oauthClient" || p.Auth.Type == "sigv4")
	return p, nil
}
func values(q url.Values, v any, arrays bool) error {
	m, ok := v.(object)
	if !ok || len(m) > 100 {
		return invalid
	}
	for k, v := range m {
		items := []any{v}
		if list, ok := v.([]any); ok && arrays {
			items = list
		}
		for _, a := range items {
			switch a.(type) {
			case string, json.Number, bool:
				q.Add(k, fmt.Sprint(a))
			default:
				return invalid
			}
		}
	}
	return nil
}
