package azure

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

const (
	cosmosConfigError = worker.PublicError("Check the Cosmos DB endpoint, authentication and database or container names.")
	cosmosAuthError   = worker.PublicError("Check the Cosmos DB key or the service principal's tenant, client ID and secret.")
	cosmosUnknown     = worker.PublicError("No complete response to the Cosmos DB change. The outcome is unknown. Check the affected items before retrying.")
	cosmosBadResponse = worker.PublicError("Cosmos DB returned an unreadable or oversized response.")
)

var (
	cosmosHost         = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\\.documents\\.azure\\.(com|us|cn)$")
	cosmosNameControls = regexp.MustCompile("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]")
)

type cosmos struct {
	ctx                                                 context.Context
	w                                                   worker.Session
	cfg                                                 gpp.ConnectionConfig
	base, host, login, method, tenant, app, consistency string
	readOnly, cross, emulator                           bool
	dbs, containers                                     []string
	pages, maxItem                                      int
	key                                                 []byte
	token                                               string
}

func cosmosName(s string, item bool) bool {
	if oneOf(s, "", ".", "..") || strings.ContainsAny(s, "/\\") || cosmosNameControls.MatchString(s) {
		return false
	}
	if item {
		return len(s) <= 1023
	}
	return !strings.ContainsAny(s, "?#") && !strings.HasSuffix(s, " ") && len(utf16.Encode([]rune(s))) <= 255
}
func cosmosEndpoint(endpoint string) *cosmos {
	u, e := url.Parse(strings.TrimSpace(endpoint))
	if e != nil || u.Scheme != "https" || u.User != nil || !oneOf(u.EscapedPath(), "", "/") || strings.ContainsAny(endpoint, "?#") || strings.HasSuffix(u.Host, ":") {
		return nil
	}
	c := &cosmos{base: "https://" + strings.ToLower(u.Host), host: strings.ToLower(u.Hostname())}
	if oneOf(c.host, "localhost", "127.0.0.1", "::1") {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return nil
		}
		c.emulator = true
	} else {
		m := cosmosHost.FindStringSubmatch(c.host)
		if m == nil || !oneOf(u.Port(), "", "443") {
			return nil
		}
		c.login = map[string]string{"com": "login.microsoftonline.com", "us": "login.microsoftonline.us", "cn": "login.chinacloudapi.cn"}[m[1]]
	}
	return c
}
func cosmosSettings(cfg gpp.ConnectionConfig) *cosmos {
	m := object(decode(cfg.Config))
	c := cosmosEndpoint(field(m, "endpoint"))
	if c == nil {
		return nil
	}
	c.cfg = cfg
	auth := object(m["auth"])
	c.method = field(auth, "method")
	switch c.method {
	case "key":
		kind := field(auth, "keyKind")
		if !oneOf(kind, "readOnly", "readWrite") {
			return nil
		}
		c.readOnly = kind == "readOnly"
	case "entra":
		c.tenant = strings.ToLower(field(auth, "tenantId"))
		c.app = strings.ToLower(field(auth, "clientId"))
		if c.emulator || !guid.MatchString(c.app) {
			return nil
		}
		if !guid.MatchString(c.tenant) {
			if !strings.Contains(c.tenant, ".") {
				return nil
			}
			for _, label := range strings.Split(c.tenant, ".") {
				if !dnsLabel.MatchString(label) {
					return nil
				}
			}
		}
	default:
		return nil
	}
	for k, dst := range map[string]*[]string{"databases": &c.dbs, "containers": &c.containers} {
		if m[k] != nil && list(m[k]) == nil {
			return nil
		}
		for _, v := range list(m[k]) {
			glob := strings.TrimSpace(str(v))
			d, s, ok := strings.Cut(glob, "/")
			if !cosmosName(d, false) || ok && (k == "databases" || !cosmosName(s, false)) {
				return nil
			}
			*dst = append(*dst, glob)
		}
	}
	c.consistency = field(m, "readConsistency")
	if c.consistency == "account" {
		c.consistency = ""
	}
	if !oneOf(c.consistency, "", "Session", "ConsistentPrefix", "Eventual") {
		return nil
	}
	adv := object(m["advanced"])
	c.cross = adv["crossPartitionQueries"] == nil || boolean(adv["crossPartitionQueries"])
	c.pages = max(1, min(20, number(adv["maxPages"], 5)))
	c.maxItem = max(1, min(2048, number(adv["maxItemKb"], 2048))) * 1024
	return c
}
func cosmosGlob(pattern, s string) bool {
	// IDs are case-sensitive. The only wildcard is '*'.
	return regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), "\\*", ".*") + "$").MatchString(s)
}
func (c *cosmos) allowedDB(db string) bool {
	return len(c.dbs) == 0 || slices.ContainsFunc(c.dbs, func(p string) bool { return cosmosGlob(p, db) })
}
func (c *cosmos) allowed(db, coll string) bool {
	if !c.allowedDB(db) {
		return false
	}
	if len(c.containers) == 0 {
		return true
	}
	for _, g := range c.containers {
		d, v, ok := strings.Cut(g, "/")
		if !ok {
			v = g
		} else if !cosmosGlob(d, db) {
			continue
		}
		if coll == "" || cosmosGlob(v, coll) {
			return true
		}
	}
	return false
}

type cosmosRequest struct {
	verb, path, kind, link string
	headers                map[string]string
	body                   []byte
	write                  bool
}

func cosmosGet(path, kind, link string) cosmosRequest {
	return cosmosRequest{verb: "GET", path: path, kind: kind, link: link, headers: map[string]string{}}
}
func (c *cosmos) taint(v string) bool { return c.w.Taint == nil || c.w.Taint(v) == nil }
func (c *cosmos) signIn() error {
	if c.token != "" || c.key != nil {
		return nil
	}
	if c.w.Secret == nil {
		return cosmosAuthError
	}
	if c.method == "key" {
		s, e := c.w.Secret(c.ctx, "/auth/accountKey")
		if e != nil {
			return cosmosAuthError
		}
		b, e := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if e != nil || len(b) < 16 {
			return cosmosAuthError
		}
		c.key = b
		return nil
	}
	s, e := c.w.Secret(c.ctx, "/auth/clientSecret")
	if e != nil || s == "" {
		return cosmosAuthError
	}
	target := "https://" + c.login + "/" + c.tenant + "/oauth2/v2.0/token"
	for i, scope := range []string{"https://" + c.host + "/.default", "https://cosmos.azure.com/.default"} {
		v := url.Values{"client_secret": {s}, "scope": {scope}, "client_id": {c.app}, "grant_type": {"client_credentials"}}
		r, err := http.NewRequestWithContext(c.ctx, "POST", target, strings.NewReader(v.Encode()))
		if err != nil {
			return cosmosAuthError
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := c.w.Do(r)
		if err != nil {
			return cosmosAuthError
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		if err != nil {
			return cosmosAuthError
		}
		ans := object(decode(body))
		token := field(ans, "access_token")
		if res.StatusCode != 200 {
			if i == 0 && res.StatusCode == 400 && c.login == "login.microsoftonline.com" && strings.Contains(field(ans, "error_description"), "AADSTS500011") {
				continue
			}
			return cosmosAuthError
		}
		if token == "" || strings.ContainsAny(token, " \t\n\r") || !c.taint(token) {
			return cosmosAuthError
		}
		c.token = token
		return nil
	}
	return cosmosAuthError
}
func (c *cosmos) send(q cosmosRequest, allow ...int) (response, error) {
	if e := c.signIn(); e != nil {
		return response{}, e
	}
	date := time.Now().UTC().Format(http.TimeFormat)
	kind, sig := "aad", c.token
	if c.method == "key" {
		// The signature covers the raw, case-sensitive link, excluding the last
		// segment of a feed. The HTTP request path is percent-encoded separately.
		mac := hmac.New(sha256.New, c.key)
		fmt.Fprintf(mac, "%s\n%s\n%s\n%s\n\n", strings.ToLower(q.verb), q.kind, q.link, strings.ToLower(date))
		kind, sig = "master", base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if !c.taint(sig) {
			return response{}, cosmosAuthError
		}
	}
	auth := url.QueryEscape("type=" + kind + "&ver=1.0&sig=" + sig)
	if !c.taint(auth) {
		return response{}, cosmosAuthError
	}
	r, e := http.NewRequestWithContext(c.ctx, q.verb, c.base+q.path, bytes.NewReader(q.body))
	if e != nil {
		return response{}, cosmosConfigError
	}
	r.Header.Set("Authorization", auth)
	r.Header.Set("x-ms-date", date)
	r.Header.Set("x-ms-version", "2020-07-15")
	r.Header.Set("Accept", "application/json")
	if len(q.body) > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range q.headers {
		r.Header.Set(k, v)
	}
	res, e := c.w.Do(r)
	if e != nil {
		if q.write {
			return response{}, cosmosUnknown
		}
		return response{}, worker.PublicError("Could not reach Cosmos DB. Check the endpoint, network and TLS certificate.")
	}
	defer res.Body.Close()
	a := response{status: res.StatusCode, headers: res.Header}
	limit := 16 << 20
	if !a.ok() {
		limit = 64 << 10
	}
	a.body, e = io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if e != nil || len(a.body) > limit || a.ok() && len(a.body) > 0 && !json.Valid(a.body) {
		if q.write {
			return response{}, cosmosUnknown
		}
		return response{}, cosmosBadResponse
	}
	// Every caller decodes the answer, and decode returns nothing for one the
	// JSON budget refuses. Say so here, where a write knows that its outcome
	// is then unknown.
	if a.ok() && len(a.body) > 0 {
		if e = jsonbudget.Check(a.body); e != nil {
			if q.write {
				return response{}, cosmosUnknown
			}
			return response{}, e
		}
	}
	if !a.ok() && !slices.Contains(allow, a.status) {
		return a, cosmosStatus(a.status, q.write)
	}
	return a, nil
}
func cosmosStatus(status int, write bool) error {
	if write && (status >= 500 || status == 408) {
		return cosmosUnknown
	}
	msg := map[int]string{
		400: "Check the query, partition key and request body.",
		401: "Check the account key, tenant and system clock.",
		403: "Check Cosmos DB data-plane roles and network restrictions.",
		404: "Check the database, container, item ID and partition.",
		409: "An item or container already exists, or a unique key conflicts.",
		410: "The partition range has changed. List ranges again.",
		412: "The ETag or patch condition no longer matches.",
		413: "The item or batch exceeds the service limit.",
		429: "Cosmos DB throttled the request. Wait for available request units.",
	}[status]
	return worker.PublicError(fmt.Sprintf("Cosmos DB HTTP %d. %s", status, choose(msg, "The service rejected the request.")))
}
func cosmosRoleDenied(r response) bool {
	n := number(r.headers.Get("x-ms-substatus"), 0)
	return r.status == 403 && (n >= 5300 && n < 5400 || strings.Contains(strings.ToLower(field(object(decode(r.body)), "message")), "rbac"))
}
