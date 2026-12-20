package azure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type client struct {
	settings
	policy
	ctx    context.Context
	w      worker.Session
	limits gpp.Limits
	tokens map[azureauth.Audience]string
	setup  bool
}
type response struct {
	status  int
	headers http.Header
	body    []byte
	cut     bool
}

func (r response) ok() bool { return r.status >= 200 && r.status <= 299 }
func (r response) json() (obj, error) {
	if !r.ok() {
		return nil, worker.PublicError(fmt.Sprintf("Azure returned HTTP %d.", r.status))
	}
	v, e := decodeJSON(r.body)
	if jsonbudget.Refused(e) {
		return nil, e
	}
	o := object(v)
	if o == nil || r.cut {
		return nil, errAPI
	}
	return o, nil
}
func (c *client) budget() int { return max(4096, int(c.limits.MaxResponseBytes*3/4)-2048) }
func (c *client) quota(sub, api string, n int) error {
	if c.w.Acquire != nil {
		ok, e := c.w.Acquire(c.ctx, "azure:"+sub+":"+api, n)
		if e != nil || !ok {
			return worker.PublicError("The Azure operation quota was reached. Try again in a minute.")
		}
	}
	return nil
}
func (c *client) token(aud azureauth.Audience) (string, error) {
	if !c.setup && c.tenant == "" {
		return "", errAuth
	}
	if token := c.tokens[aud]; token != "" {
		return token, nil
	}
	token, e := c.account.Token(c.ctx, c.w, aud)
	actual := c.account.TokenTenant()
	if e != nil || token == "" || c.tenant != "" && actual != "" && !strings.EqualFold(c.tenant, actual) {
		return "", errAuth
	}
	if c.tokens == nil {
		c.tokens = map[azureauth.Audience]string{}
	}
	c.tokens[aud] = token
	return token, nil
}

// Endpoints are formed from the cloud table and validated resource names.
// Check the audience again before attaching any bearer token.
func (c *client) accept(aud azureauth.Audience, u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	suffix := func(s string) bool {
		prefix, ok := strings.CutSuffix(host, "."+s)
		return ok && dnsLabel.MatchString(prefix)
	}
	switch aud {
	case azureauth.ARM:
		return "https://"+host == c.account.Base(aud)
	case azureauth.Storage:
		for _, svc := range []string{"table", "queue", "file", "blob"} {
			if suffix(svc + "." + c.storage) {
				return true
			}
		}
	case azureauth.KeyVault:
		return suffix(c.vault)
	case azureauth.ServiceBus:
		return suffix(c.bus)
	case azureauth.AppConfig:
		return suffix(c.config)
	}
	return false
}

func (c *client) http(aud azureauth.Audience, method, dest string, headers map[string]string, body []byte, limit int64) (response, error) {
	var r response
	req, e := http.NewRequestWithContext(c.ctx, method, dest, bytes.NewReader(body))
	if e != nil || !c.accept(aud, req.URL) {
		return r, errTarget
	}
	token, e := c.token(aud)
	if e != nil {
		return r, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if aud == azureauth.Storage {
		req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Host") {
			return r, errTarget
		}
		req.Header.Set(k, v)
	}
	res, e := c.w.Do(req)
	if e != nil {
		return r, errAPI
	}
	defer res.Body.Close()
	r.status, r.headers = res.StatusCode, res.Header
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil {
		return r, errAPI
	}
	if int64(len(data)) > limit {
		r.cut = true
		data = data[:limit]
	}
	r.body = data
	return r, nil
}
func version(api string) url.Values { return url.Values{"api-version": {api}} }
func encode(v string) string        { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }
func encoded(path string) string {
	parts := strings.Split(path, "/")
	for i, v := range parts {
		parts[i] = url.PathEscape(v)
	}
	return strings.Join(parts, "/")
}
func (c *client) arm(method, path string, q url.Values, body any) (response, error) {
	var content []byte
	if body != nil {
		content = raw(body)
	}
	return c.http(azureauth.ARM, method, c.account.Base(azureauth.ARM)+encoded(path)+"?"+q.Encode(), nil, content, 8<<20)
}
func (c *client) readARM(path, api string) (obj, error) {
	r, e := c.arm("GET", path, version(api), nil)
	if e != nil {
		return nil, e
	}
	return r.json()
}
func (c *client) resource(id, api string) (obj, error) {
	r := parseID(id)
	if r.sub == "" {
		return nil, errAccess
	}
	if e := c.quota(r.sub, "Resource Manager", 300); e != nil {
		return nil, e
	}
	o, e := c.readARM(id, api)
	if e != nil {
		return nil, e
	}
	if !strings.EqualFold(field(o, "id"), id) {
		return nil, errTarget
	}
	return o, nil
}
func (c *client) result(out obj, reason string) gpp.ToolResult {
	text := string(raw(out))
	if len(text)*2 > c.budget() {
		text = "Azure returned the result in structuredContent."
	}
	return gpp.ToolResult{StructuredContent: raw(out), Content: []gpp.Content{gpp.TextContent(text)}, Truncated: reason != "" || out["truncated"] == true, TruncatedReason: reason}
}
func (c *client) page(out obj, key string, items []any, next any, reason string) gpp.ToolResult {
	if items == nil {
		items = []any{}
	}
	out["nextCursor"] = next
	for {
		out[key] = items
		if _, ok := out["count"]; ok {
			out["count"] = len(items)
		}
		if _, ok := out["truncated"]; ok {
			out["truncated"] = reason != "" || out["nextCursor"] != nil
			if reason != "" {
				out["truncatedReason"] = reason
			}
		}
		if len(raw(out)) <= c.budget() || len(items) == 0 {
			break
		}
		items = items[:len(items)-1]
		reason = "size_limit"
		out["nextCursor"] = nil
	}
	if _, required := out["count"]; !required && out["nextCursor"] == nil {
		delete(out, "nextCursor")
	}
	return c.result(out, reason)
}
func (a *action) hash() string {
	fields := maps.Clone(a.args)
	for _, k := range []string{"cursor", "note", "connection"} {
		delete(fields, k)
	}
	if a.tool == "azure_monitor" {
		delete(fields, "from")
		delete(fields, "to")
	}
	h := sha256.Sum256(raw([]any{a.tool, fields}))
	return hex.EncodeToString(h[:12])
}
func (a *action) open(purpose string) (string, error) {
	cursor := field(a.args, "cursor")
	if cursor == "" {
		return "", nil
	}
	rest, ok := strings.CutPrefix(cursor, "az1.")
	if !ok || a.w.Open == nil {
		return "", errCursor
	}
	data, e := a.w.Open(a.ctx, purpose, rest)
	o := object(decode(data))
	if e != nil || o["c"] != a.cfg.ID || o["h"] != a.hash() {
		return "", errCursor
	}
	return str(o["t"]), nil
}
func (a *action) seal(purpose, value string) (any, error) {
	if value == "" {
		return nil, nil
	}
	if a.w.Seal == nil {
		return nil, errCursor
	}
	h, err := a.w.Seal(a.ctx, purpose, raw(obj{"c": a.cfg.ID, "h": a.hash(), "t": value}), 43200)
	if err != nil {
		return nil, errCursor
	}
	return "az1." + h, nil
}
