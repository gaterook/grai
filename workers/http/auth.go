package httpconn

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var headerName = regexp.MustCompile("^[!#$%&'*+.^_\x60|~0-9A-Za-z-]{1,64}$")

func headerAllowed(name string) bool {
	n := strings.ToLower(name)
	return headerName.MatchString(name) && !slices.Contains(forbiddenHeaders, n) && !strings.HasPrefix(n, "proxy-") && !strings.HasPrefix(n, "x-forwarded-") && !strings.HasPrefix(n, "sec-")
}
func visible(n string) bool {
	return slices.Contains(visibleHeaders, n) || strings.HasPrefix(n, "ratelimit-") || strings.HasPrefix(n, "x-ratelimit-") || strings.HasPrefix(n, "x-rate-limit-")
}
func validValue(v string) bool {
	return len(v) <= 1024 && strings.IndexFunc(v, func(r rune) bool { return r < 32 && r != '\t' || r == 127 }) < 0
}
func (p *plan) validateHeaders() error {
	reserved := map[string]bool{}
	a := p.Auth
	switch a.Type {
	case "none", "bearer":
	case "basic":
		if a.Username == "" || strings.ContainsAny(a.Username, ":\r\n") {
			return invalid
		}
	case "apiKeyHeader":
		if !headerAllowed(a.HeaderName) {
			return invalid
		}
		reserved[strings.ToLower(a.HeaderName)] = true
	case "apiKeyQuery":
		if !headerName.MatchString(a.QueryName) {
			return invalid
		}
	case "oauthClient":
		if a.ClientID == "" || len(a.ClientID) > 256 || len(a.Scope) > 1024 {
			return invalid
		}
	case "sigv4":
		for _, v := range []string{"x-amz-security-token", "x-amz-date", "x-amz-content-sha256", "x-amz-region-set"} {
			reserved[v] = true
		}
	default:
		return invalid
	}
	for _, h := range p.SecretHeaders {
		lower := strings.ToLower(h.Name)
		if !headerAllowed(h.Name) || reserved[lower] || a.Type == "sigv4" && strings.HasPrefix(lower, "x-amz-") {
			return invalid
		}
		reserved[lower] = true
	}
	for k, v := range p.DefaultHeaders {
		if !headerAllowed(k) || reserved[strings.ToLower(k)] || !validValue(v) {
			return invalid
		}
		p.headers.Set(k, v)
	}
	if hs, ok := p.args["headers"]; ok && hs != nil {
		m, ok := hs.(object)
		if !ok || len(m) > 20 || strings.HasPrefix(p.tool, "http_graphql") {
			return invalid
		}
		total := 0
		for k, v := range m {
			lower := strings.ToLower(k)
			val, ok := v.(string)
			if !ok {
				val = string(raw(v))
			}
			total += len(k) + len(val)
			if total > 8192 || !headerAllowed(k) || reserved[lower] || !validValue(val) {
				return blocked
			}
			reserved[lower] = true
			p.headers.Set(k, val)
		}
	}
	return nil
}

var action = regexp.MustCompile("^[a-z][a-z0-9]*$")
var virtualS3 = regexp.MustCompile("^.+\\.s3(?:[.-][a-z0-9-]+)*\\.amazonaws\\.com(?:\\.cn)?$")

func (p *plan) awsAllowed() bool {
	a := p.Auth
	if !regexp.MustCompile("^[A-Za-z0-9]{16,128}$").MatchString(a.AccessKeyID) || !partName.MatchString(a.Region) || !partName.MatchString(a.Service) || strings.ToLower(a.Service) != a.Service {
		return false
	}
	target := strings.ToLower(strings.TrimSpace(p.headers.Get("X-Amz-Target")))
	if a.Service == "dynamodb" && strings.HasSuffix(target, ".deletetable") {
		return false
	}
	if strings.HasPrefix(a.Service, "s3") && p.change {
		path := strings.Trim(p.target.Path, "/")
		return a.Service == "s3" && path != "" && (virtualS3.MatchString(p.target.Hostname()) || strings.Contains(path, "/"))
	}
	control := slices.Contains([]string{"cloudformation", "cloudcontrol", "cloudcontrolapi"}, a.Service)
	if a.Service != "athena" && a.Service != "redshift-data" && !control {
		return true
	}
	if p.target.Path != "/" || p.method != "POST" && p.method != "GET" {
		return false
	}
	actions := []string{}
	collect := func(vals url.Values) {
		for k, v := range vals {
			if strings.EqualFold(k, "action") {
				actions = append(actions, v...)
			}
		}
	}
	collect(p.target.Query())
	var op string
	if target != "" {
		ns, operation, _ := strings.Cut(target, ".")
		op = operation
		typ, _, _ := strings.Cut(p.contentType, ";")
		if p.method != "POST" || len(actions) != 0 || len(p.body) > 0 && !slices.Contains([]string{"application/json", "application/x-amz-json-1.0", "application/x-amz-json-1.1"}, typ) {
			return false
		}
		if a.Service == "athena" && ns != "amazonathena" || a.Service == "redshift-data" && ns != "redshiftdata" || control && ns != "cloudapiservice" {
			return false
		}
	} else {
		if !control {
			return false
		}
		if len(p.body) > 0 {
			if p.contentType != "application/x-www-form-urlencoded" {
				return false
			}
			q, e := url.ParseQuery(string(p.body))
			if e != nil {
				return false
			}
			collect(q)
		}
		if len(actions) != 1 {
			return false
		}
		op = strings.ToLower(actions[0])
	}
	if !action.MatchString(op) {
		return false
	}
	if control {
		return strings.HasPrefix(op, "get") || strings.HasPrefix(op, "list") || strings.HasPrefix(op, "describe") || op == "validatetemplate" || op == "estimatetemplatecost"
	}
	return !slices.Contains(strings.Fields("listqueryexecutions getqueryexecution batchgetqueryexecution stopqueryexecution getqueryresults getqueryresultsstream getqueryruntimestatistics liststatements describestatement cancelstatement getstatementresult getstatementresultv2"), op)
}
func (p *plan) authenticate(ctx context.Context, s worker.Session, c gpp.ConnectionConfig, r *http.Request) error {
	a := p.Auth
	if s.Secret == nil && (a.Type != "none" || len(p.SecretHeaders) != 0) {
		return blocked
	}
	for i, h := range p.SecretHeaders {
		if len(h.Methods) > 0 && !slices.ContainsFunc(h.Methods, func(m string) bool { return strings.EqualFold(p.method, m) }) {
			continue
		}
		v, e := s.Secret(ctx, fmt.Sprintf("/secretHeaders/%d/value", i))
		if e != nil || v == "" {
			return blocked
		}
		r.Header.Set(h.Name, v)
	}
	field := map[string]string{"bearer": "token", "apiKeyHeader": "apiKey", "apiKeyQuery": "apiKey", "oauthClient": "clientSecret", "basic": "password", "sigv4": "secretAccessKey"}[a.Type]
	if field == "" {
		return nil
	}
	value, e := s.Secret(ctx, "/auth/"+field)
	if e != nil || value == "" {
		return blocked
	}
	switch a.Type {
	case "apiKeyQuery":
		q := r.URL.Query()
		q.Set(a.QueryName, value)
		r.URL.RawQuery = q.Encode()
	case "apiKeyHeader":
		r.Header.Set(a.HeaderName, value)
	case "basic":
		r.SetBasicAuth(a.Username, value)
	case "bearer":
		r.Header.Set("Authorization", "Bearer "+value)
	case "oauthClient":
		form := url.Values{"grant_type": {"client_credentials"}}
		if a.Scope != "" {
			form.Set("scope", a.Scope)
		}
		token, e := http.NewRequestWithContext(ctx, "POST", a.TokenURL, strings.NewReader(form.Encode()))
		if e != nil {
			return blocked
		}
		token.SetBasicAuth(url.QueryEscape(a.ClientID), url.QueryEscape(value))
		token.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		token.Header.Set("Accept", "application/json")
		res, e := s.Do(token)
		if e != nil {
			return blocked
		}
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, 32769))
		var obj object
		if e != nil || len(data) > 32768 || res.StatusCode != 200 || json.Unmarshal(data, &obj) != nil || !strings.EqualFold(str(obj["token_type"]), "bearer") {
			return blocked
		}
		bearer := str(obj["access_token"])
		if len(bearer) > 8194 || !regexp.MustCompile("^[a-zA-Z0-9._~+/-]+={0,2}$").MatchString(bearer) || s.Taint == nil || s.Taint(bearer) != nil {
			return blocked
		}
		r.Header.Set("Authorization", "Bearer "+bearer)
	case "sigv4":
		creds := aws.Credentials{AccessKeyID: a.AccessKeyID, SecretAccessKey: value}
		if slices.Contains(c.SecretFields, "/auth/sessionToken") {
			creds.SessionToken, e = s.Secret(ctx, "/auth/sessionToken")
			if e != nil {
				return blocked
			}
		}
		hash := digest(p.body)
		if a.Service == "s3" {
			r.Header.Set("X-Amz-Content-Sha256", hash)
		}
		if v4.NewSigner().SignHTTP(ctx, creds, r, hash, a.Service, a.Region, time.Now(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = a.Service == "s3" }) != nil {
			return blocked
		}
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		if sig == "" || s.Taint == nil || s.Taint(sig) != nil {
			return blocked
		}
	}
	return nil
}
