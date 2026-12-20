// Package monitoring implements the Prometheus HTTP API and Alertmanager API.
package monitoring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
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
	return map[string]worker.Driver{"prometheus": prometheus(), "alertmanager": alertmanager()}
}

type obj = map[string]any

func encode(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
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

// decode returns nil for invalid JSON and for a body the JSON budget refuses.
// Answers of reads go through readJSON instead.
func decode(b []byte) obj {
	if jsonbudget.Check(b) != nil {
		return nil
	}
	var v obj
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF {
		return nil
	}
	return v
}

// same reports whether two JSON documents decode to equal values. A document
// that does not decode, invalid or over the budget, matches nothing.
func same(a, b []byte) bool {
	x, y := decode(a), decode(b)
	return x != nil && y != nil && reflect.DeepEqual(x, y)
}
func text(m obj, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
func integer(m obj, k string, dflt, lo, hi int) int {
	n, err := strconv.Atoi(str(m[k]))
	if err != nil {
		return dflt
	}
	return min(hi, max(lo, n))
}
func length(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	size, cut := 0, 0
	for i, r := range s {
		size += utf16.RuneLen(r)
		if size >= n && cut == 0 {
			cut = i
		}
		if size > n {
			return s[:cut] + "…"
		}
	}
	return s
}
func clean(s string) string {
	var out strings.Builder
	for _, c := range strings.ReplaceAll(s, "\r\n", "\n") {
		switch {
		case c == '\r':
			out.WriteString(`\r`)
		case c == 27:
			out.WriteString(`\e`)
		case c == '\t' || c == '\n':
			out.WriteRune(c)
		case c < 32 || c == 127:
			fmt.Fprintf(&out, `\x%02x`, c)
		case unicode.IsControl(c) || unicode.Is(unicode.Cf, c):
			fmt.Fprintf(&out, `\u%04X`, c)
		default:
			out.WriteRune(c)
		}
	}
	return out.String()
}
func cell(v any, n int) string { return shorten(clean(str(v)), max(16, n)) }
func controls(s string, multiline bool) bool {
	return strings.IndexFunc(s, func(c rune) bool { return unicode.IsControl(c) && (!multiline || !strings.ContainsRune("\t\r\n", c)) }) >= 0
}

type settings struct {
	base, target, host, tenant, auth, username string
	local                                      bool
	maxRows, maxPoints, maxBytes               int
}

var tenantID = regexp.MustCompile(`^[A-Za-z0-9!._*'()|-]{1,150}$`)
var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var numericHost = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*\.?$`)

func readSettings(cfg gpp.ConnectionConfig, am bool) (settings, error) {
	var s settings
	c := decode(cfg.Config)
	raw := text(c, "url")
	u, err := url.Parse(raw)
	bad := errors.New("Enter the server's HTTP or HTTPS URL without credentials, query, fragment or dot segments.")
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || strings.ContainsAny(raw, "?#\\ \t\r\n") || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(u.Path, "\\?#%") || controls(u.Path, false) {
		return s, bad
	}
	s.host = strings.ToLower(u.Hostname())
	u.Host = strings.ToLower(u.Host)
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return s, bad
		}
		if u.Scheme == "https" && port == 443 || u.Scheme == "http" && port == 80 {
			u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
		}
	}
	if ip, e := netip.ParseAddr(s.host); e == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ip.String() == "100.100.100.200" || ip.String() == "168.63.129.16" || ip.String() == "fd00:ec2::254" || ip.Is4() && ip.As4()[0] == 0 {
			return s, errors.New("A metadata or reserved address cannot be used.")
		}
		s.local = ip.IsLoopback()
	} else {
		h := strings.TrimSuffix(s.host, ".")
		if len(h) > 253 || numericHost.MatchString(h) || strings.Contains(u.Host, "[") {
			return s, bad
		}
		for _, part := range strings.Split(h, ".") {
			if !hostPattern.MatchString(part) {
				return s, bad
			}
		}
		s.local = h == "localhost"
	}
	tunnel := object(c["sshTunnel"])
	docker := text(object(tunnel["docker"]), "mode")
	if u.Scheme == "http" && !s.local && (text(tunnel, "host") == "" || docker == "" || docker == "off") {
		return s, errors.New("Plain HTTP is for loopback only. Use HTTPS for a remote server.")
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return s, bad
		}
	}
	if strings.Contains(u.Path+"/", "/api/v1/") || am && strings.Contains(u.Path+"/", "/api/v2/") {
		return s, errors.New("Leave the API path out of the server URL.")
	}
	s.base = strings.TrimRight(u.String(), "/")
	s.target = strings.TrimPrefix(s.base, u.Scheme+"://")
	s.tenant = text(c, "tenant")
	if s.tenant != "" && (!tenantID.MatchString(s.tenant) || am && strings.Contains(s.tenant, "|")) {
		return s, errors.New("Invalid tenant. Alertmanager supports only one tenant.")
	}
	a := object(c["auth"])
	s.auth = text(a, "mode")
	switch s.auth {
	case "", "none":
		s.auth = "none"
	case "basic":
		s.username = text(a, "username")
		if s.username == "" || length(s.username) > 200 || controls(s.username, false) || strings.Contains(s.username, ":") {
			return s, errors.New("Basic authentication needs a username without colons or control characters.")
		}
	case "bearer":
	default:
		return s, errors.New("Choose no authentication, basic or bearer.")
	}
	if ca := text(c, "caCertificate"); ca != "" && !strings.Contains(ca, "-----BEGIN CERTIFICATE-----") {
		return s, errors.New("The CA certificate must be PEM.")
	}
	adv := object(c["advanced"])
	key := "maxSeries"
	if am {
		key = "maxAlerts"
	}
	s.maxRows = integer(adv, key, 1000, 1, 10000)
	s.maxPoints = integer(adv, "maxPoints", 11000, 10, 11000)
	s.maxBytes = integer(adv, "maxResponseMb", 16, 1, 64) << 20
	return s, nil
}
func (s settings) identity() string {
	who := map[string]string{"none": "no sign-in", "basic": s.username, "bearer": "bearer token"}[s.auth]
	if s.tenant != "" {
		who += " · tenant " + s.tenant
	}
	return who
}
func (s settings) headers() string {
	h := "\nAccept: application/json"
	if s.tenant != "" {
		h += "\nX-Scope-OrgID: " + s.tenant
	}
	if s.auth != "none" {
		h += "\nAuthorization: ‹masked›"
	}
	return h
}

type reply struct {
	status int
	body   []byte
	cut    bool
	scheme string
}

func (r reply) ok() bool { return r.status >= 200 && r.status < 300 }
func (r reply) failure() error {
	switch r.status {
	case 401:
		if strings.Contains(strings.ToLower(string(r.body)), "no org id") {
			return errors.New("The server needs a tenant. Set Tenant (X-Scope-OrgID) under Advanced settings.")
		}
		return errors.New("The server refused the credentials (401). Check the authentication mode and credentials.")
	case 403:
		return errors.New("The server denied this request (403). Check the permissions.")
	case 404:
		return errors.New("The requested endpoint was not found (404). Check the server URL, path and API version.")
	case 429:
		return errors.New("The server is limiting requests (429). Try again later.")
	case 400, 422, 503:
		e := object(decode(r.body))
		if kind := str(e["errorType"]); kind == "timeout" || kind == "canceled" {
			return errors.New("The server stopped the query at its time limit. Narrow the request.")
		}
		if msg := cell(e["error"], 400); msg != "" {
			return fmt.Errorf("The server refused the request (%d). %s", r.status, msg)
		}
	}
	return fmt.Errorf("The server answered HTTP %d.", r.status)
}

type client struct {
	settings
	session worker.Session
}

func (c client) fetch(ctx context.Context, method, path string, body []byte, evaluates bool) (reply, error) {
	left := time.Minute
	if deadline, ok := ctx.Deadline(); ok {
		left = min(left, time.Until(deadline)-150*time.Millisecond)
	}
	if left <= 0 {
		return reply{}, errors.New("No time left for the request.")
	}
	ctx, cancel := context.WithTimeout(ctx, left)
	defer cancel()
	if evaluates {
		path += fmt.Sprintf("&timeout=%dms", max(100, left.Milliseconds()-250))
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return reply{}, errors.New("Invalid request URL.")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.tenant != "" {
		req.Header.Set("X-Scope-OrgID", c.tenant)
	}
	if c.auth != "none" {
		secret, e := c.session.Secret(ctx, "/auth/secret")
		if e != nil || secret == "" || controls(secret, false) {
			return reply{}, errors.New("Set a valid password or token under Credentials.")
		}
		if c.auth == "basic" {
			req.SetBasicAuth(c.username, secret)
		} else {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
	}
	resp, err := c.session.Do(req)
	unavailable := errors.New("The server did not answer. Check the connection, URL and certificate.")
	if method != "GET" {
		unavailable = errors.New("The change may have reached the server. Check the silences before trying again.")
	}
	if err != nil {
		return reply{}, unavailable
	}
	defer resp.Body.Close()
	r := reply{status: resp.StatusCode, scheme: strings.ToLower(strings.TrimSpace(resp.Header.Get("WWW-Authenticate")))}
	n := c.maxBytes
	if !r.ok() {
		n = min(n, 64<<10)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, int64(n+1)))
	if e != nil {
		return reply{}, unavailable
	}
	r.body = b[:min(n, len(b))]
	r.cut = len(b) > n
	return r, nil
}

func formEncode(s string) string {
	return strings.NewReplacer("~", "%7E", "%2A", "*").Replace(url.QueryEscape(s))
}

type params []string

func (p *params) add(k, v string) { *p = append(*p, formEncode(k)+"="+formEncode(v)) }
func (p params) query() string {
	if len(p) == 0 {
		return ""
	}
	return "?" + strings.Join(p, "&")
}

func argsFor(x gpp.ExecuteParams) json.RawMessage {
	if x.Approved {
		var payload struct{ Arguments json.RawMessage }
		if json.Unmarshal(x.ApprovedPayload, &payload) == nil && len(payload.Arguments) > 0 {
			return payload.Arguments
		}
	}
	return x.Arguments
}

func denied(p gpp.PolicyView, id, reason, hint string) gpp.Classification {
	return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Rule(id), Reason: reason, Hint: hint}
}
func invalidPreview(x gpp.DescribeActionParams) gpp.ActionPreview {
	return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(x.Call.Arguments), Target: x.Connection.Name, Summary: shorten(x.Call.Tool+" on "+x.Connection.Name, 120), AuditFacets: map[string]string{"tool": x.Call.Tool}, Payload: encode(obj{"arguments": x.Call.Arguments})}
}
