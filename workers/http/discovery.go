package httpconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.yaml.in/yaml/v3"
)

const (
	maxDocument    = 4 << 20
	documentSource = "the OpenAPI document"
)

type apiSummary struct {
	location, title, auth, key string
	count                      int
	servers, globs             []string
	expires                    time.Time
}

var apiDocuments = struct {
	sync.Mutex
	cache map[string]*apiSummary
}{cache: map[string]*apiSummary{}}

// Service discovery is anonymous. This must never call plan.send or obtain
// connection credentials. Candidate URLs are fixed and redirects are ignored.
func serviceSuggestions(ctx context.Context, s worker.Session, p gpp.SuggestParams, cfg settings) gpp.Suggestions {
	if len(cfg.BaseURLs) == 0 || len(cfg.BaseURLs) > 5 || s.Do == nil {
		return gpp.Suggestions{}
	}
	root, e := base(cfg.BaseURLs[0])
	if e != nil || root.Scheme == "http" && (!cfg.Advanced.AllowPlainHTTP || p.Connection.Env == gpp.EnvProd) {
		return gpp.Suggestions{}
	}
	var c struct {
		TLS      json.RawMessage
		Advanced struct{ ConnectTimeoutSeconds int }
	}
	if json.Unmarshal(p.Connection.Config, &c) != nil {
		return gpp.Suggestions{}
	}
	key := digest(raw([]any{p.Connection.ID, p.Connection.Env, root.String(), cfg.DefaultHeaders, c, p.Egress}))
	apiDocuments.Lock()
	doc := apiDocuments.cache[key]
	apiDocuments.Unlock()
	if doc != nil && time.Now().Before(doc.expires) {
		return doc.suggest(cfg)
	}
	headers := http.Header{}
	for k, v := range cfg.DefaultHeaders {
		if !headerAllowed(k) || !validValue(v) {
			return gpp.Suggestions{}
		}
		// Default headers are public configuration but poorly configured
		// connections occasionally put a key there. Do not forward auth fields.
		lower := strings.ToLower(k)
		if strings.EqualFold(k, cfg.Auth.HeaderName) || slices.ContainsFunc(cfg.SecretHeaders, func(h struct {
			Name    string
			Methods []string
		}) bool { return strings.EqualFold(k, h.Name) }) || strings.Contains(lower, "token") || strings.Contains(lower, "auth") || strings.Contains(lower, "key") || strings.Contains(lower, "secret") {
			continue
		}
		headers.Set(k, v)
	}
	prefix := strings.TrimSuffix(root.String(), "/")
	candidates := []string{prefix + "/openapi.json", prefix + "/openapi.yaml", prefix + "/v3/api-docs"}
	if len(root.Path) > 1 {
		candidates = append(candidates, root.Scheme+"://"+root.Host+"/openapi.json")
	}
	doc = &apiSummary{}
	for _, target := range candidates {
		if deadline, ok := ctx.Deadline(); ctx.Err() != nil || ok && time.Until(deadline) < time.Second {
			return gpp.Suggestions{}
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if e != nil {
			return gpp.Suggestions{}
		}
		req.Header = headers.Clone()
		res, e := s.Do(req)
		if e != nil {
			var cert *tls.CertificateVerificationError
			if errors.As(e, &cert) {
				return gpp.Suggestions{Notes: []string{"The certificate of " + root.Hostname() + " is not trusted. Check the certificate in Test connection."}}
			}
			return gpp.Suggestions{}
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
		res.Body.Close()
		if e != nil {
			return gpp.Suggestions{}
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 || len(data) == 0 || len(data) > maxDocument {
			continue
		}
		if found := parseSummary(data, req.URL, root); found != nil {
			doc = found
			break
		}
	}
	// Keep only derived public options. Re-evaluate current settings each
	// time rather than caching an authentication suggestion or a document.
	doc.expires = time.Now().Add(2 * time.Minute)
	apiDocuments.Lock()
	if len(apiDocuments.cache) >= 32 {
		for k, v := range apiDocuments.cache {
			if time.Now().After(v.expires) {
				delete(apiDocuments.cache, k)
			}
		}
		if len(apiDocuments.cache) >= 32 {
			for k := range apiDocuments.cache {
				delete(apiDocuments.cache, k)
				break
			}
		}
	}
	apiDocuments.cache[key] = doc
	apiDocuments.Unlock()
	return doc.suggest(cfg)
}

// Decode the YAML node tree without expanding aliases or invoking tag
// decoders. Only local JSON pointers are permitted, never remote references.
func documentValue(n *yaml.Node, depth int) (any, bool) {
	if depth > 200 {
		return nil, false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.ShortTag() == "!!null" {
			return nil, true
		}
		return n.Value, true
	case yaml.MappingNode:
		out := object{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || len(key.Value) > 50000 {
				return nil, false
			}
			if _, duplicate := out[key.Value]; duplicate {
				return nil, false
			}
			child, ok := documentValue(n.Content[i+1], depth+1)
			if !ok || key.Value == "$ref" && !strings.HasPrefix(str(child), "#/") {
				return nil, false
			}
			out[key.Value] = child
		}
		return out, true
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, ok := documentValue(item, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, v)
		}
		return out, true
	}
	return nil, false
}
func mapValue(v any) object  { m, _ := v.(object); return m }
func arrayValue(v any) []any { a, _ := v.([]any); return a }

var variable = regexp.MustCompile("\\{([^{}]{1,128})\\}")

func documentServer(item object, loc *url.URL) *url.URL {
	s := str(item["url"])
	if s == "" || len(s) > 2048 {
		return nil
	}
	vars := mapValue(item["variables"])
	expanded := variable.ReplaceAllStringFunc(s, func(name string) string {
		def := str(mapValue(vars[name[1:len(name)-1]])["default"])
		if def == "" || len(def) > 2048 {
			return name
		}
		return def
	})
	if len(expanded) > 2048 || strings.ContainsAny(expanded, "{}\\") || strings.HasPrefix(expanded, "//") {
		return nil
	}
	u, e := url.Parse(expanded)
	if e != nil || u.User != nil || u.Opaque != "" {
		return nil
	}
	u = loc.ResolveReference(u)
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	if loc.Scheme == "https" && u.Scheme != "https" {
		return nil
	}
	normalized, e := base(strings.TrimSuffix(u.String(), "/"))
	if e != nil {
		return nil
	}
	return normalized
}
func parseSummary(data []byte, loc, root *url.URL) *apiSummary {
	if len(data) > maxDocument {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var n, extra yaml.Node
	if dec.Decode(&n) != nil || len(n.Content) != 1 || dec.Decode(&extra) != io.EOF {
		return nil
	}
	v, ok := documentValue(n.Content[0], 0)
	if !ok {
		return nil
	}
	m := mapValue(v)
	version := str(m["openapi"])
	if _, swagger := m["swagger"]; swagger || !strings.HasPrefix(version, "3.0") && !strings.HasPrefix(version, "3.1") {
		return nil
	}
	paths := mapValue(m["paths"])
	out := &apiSummary{location: loc.String(), title: cleanText(str(mapValue(m["info"])["title"]), 80), count: len(paths)}
	var server *url.URL
	servers := arrayValue(m["servers"])
	for _, s := range servers {
		if len(out.servers) >= 10 {
			break
		}
		url := documentServer(mapValue(s), loc)
		if url == nil || slices.Contains(out.servers, url.String()) {
			continue
		}
		out.servers = append(out.servers, url.String())
		if server == nil && within(root, url) {
			server = url
		}
	}
	if len(servers) == 0 {
		server = root
	}
	if server != nil {
		prefix := strings.TrimSuffix(strings.TrimPrefix(server.Path, strings.TrimSuffix(root.Path, "/")), "/")
		for _, path := range slices.Sorted(maps.Keys(paths)) {
			if len(out.globs) >= 50 {
				break
			}
			if !strings.HasPrefix(path, "/") || len(path) > 2048 {
				continue
			}
			first, _, _ := strings.Cut(path[1:], "/")
			glob := prefix
			if first != "" && !strings.Contains(first, "{") {
				glob += "/" + first
			}
			if glob == "" || strings.ContainsAny(glob, "*?#;%\\") || strings.IndexFunc(glob, unicode.IsControl) >= 0 {
				continue
			}
			if _, e := parse(glob); e != nil {
				continue
			}
			glob += "/**"
			if !slices.Contains(out.globs, glob) {
				out.globs = append(out.globs, glob)
			}
		}
	}
	out.auth, out.key = documentAuth(m)
	return out
}
func documentAuth(doc object) (string, string) {
	schemes := mapValue(mapValue(doc["components"])["securitySchemes"])
	var names []string
	for _, r := range arrayValue(doc["security"]) {
		if m := mapValue(r); len(m) == 1 {
			names = append(names, slices.Collect(maps.Keys(m))...)
		}
	}
	if len(names) == 0 && len(schemes) == 1 {
		names = slices.Collect(maps.Keys(schemes))
	}
	for _, name := range names {
		s := mapValue(schemes[name])
		for i := 0; i < 16 && s["$ref"] != nil; i++ {
			ref, ok := strings.CutPrefix(str(s["$ref"]), "#/components/securitySchemes/")
			if !ok {
				break
			}
			s = mapValue(schemes[strings.NewReplacer("~1", "/", "~0", "~").Replace(ref)])
		}
		switch str(s["type"]) {
		case "http":
			auth := strings.ToLower(str(s["scheme"]))
			if auth == "basic" || auth == "bearer" {
				return auth, ""
			}
		case "apiKey":
			key := str(s["name"])
			if s["in"] == "header" && headerAllowed(key) {
				return "apiKeyHeader", key
			}
			if s["in"] == "query" && headerName.MatchString(key) {
				return "apiKeyQuery", key
			}
		}
	}
	return "", ""
}
func (d *apiSummary) suggest(cfg settings) gpp.Suggestions {
	if d.location == "" {
		return gpp.Suggestions{}
	}
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	options := func(key string, values, existing []string, detail string) {
		f := gpp.SuggestedField{Source: documentSource}
		for _, v := range values {
			if !slices.Contains(existing, v) && !slices.Contains(existing, v+"/") {
				f.Options = append(f.Options, gpp.SuggestedOption{Value: v, Detail: detail})
			}
		}
		if len(f.Options) > 0 {
			out.Fields[key] = f
		}
	}
	// Additional servers are unselected suggestions only. Discovery never
	// contacts them or expands the configured egress allowlist.
	options("/baseUrls", d.servers, cfg.BaseURLs, "a server of the document")
	options("/allowedPaths", d.globs, cfg.AllowedPaths, "")
	if d.auth != "" && d.auth != fallback(cfg.Auth.Type, "bearer") {
		text := map[string]string{"basic": "a username and password", "bearer": "a bearer token", "apiKeyHeader": "an API key in header " + d.key, "apiKeyQuery": "an API key in query parameter " + d.key}[d.auth]
		out.Notes = append(out.Notes, "The OpenAPI document specifies "+text+". Check Authentication.")
	} else if d.auth == "apiKeyHeader" && !strings.EqualFold(d.key, fallback(cfg.Auth.HeaderName, "X-API-Key")) {
		out.Fields["/auth/headerName"] = gpp.SuggestedField{Value: d.key, Source: documentSource, Options: []gpp.SuggestedOption{{Value: d.key}}}
	} else if d.auth == "apiKeyQuery" && d.key != fallback(cfg.Auth.QueryName, "api_key") {
		out.Fields["/auth/queryName"] = gpp.SuggestedField{Value: d.key, Source: documentSource, Options: []gpp.SuggestedOption{{Value: d.key}}}
	}
	title := ""
	if d.title != "" {
		title = " of " + d.title
	}
	out.Notes = append(out.Notes, fmt.Sprintf("Found the OpenAPI document%s at %s with %d paths. Import HTTP API turns its operations into tools.", title, d.location, d.count))
	return out
}
