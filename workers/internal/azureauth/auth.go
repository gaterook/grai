// Package azureauth authenticates standalone workers against Azure's public,
// US Government and China Entra authorities. Clients select a fixed audience.
package azureauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type Audience int

const (
	ARM Audience = iota
	LogAnalytics
	Search
	Storage
	ServiceBus
	KeyVault
	AppConfig
)

type endpoints struct {
	login     string
	resources [7]string
}

var clouds = map[string]endpoints{
	"AzureCloud":        {"login.microsoftonline.com", [7]string{"https://management.azure.com/", "https://api.loganalytics.io", "https://search.azure.com", "https://storage.azure.com", "https://servicebus.azure.net", "https://vault.azure.net", "https://appconfig.azure.com"}},
	"AzureUSGovernment": {"login.microsoftonline.us", [7]string{"https://management.usgovcloudapi.net/", "https://api.loganalytics.us", "https://search.azure.us", "https://storage.azure.com", "https://servicebus.azure.net", "https://vault.usgovcloudapi.net", "https://appconfig.azure.us"}},
	"AzureChinaCloud":   {"login.chinacloudapi.cn", [7]string{"https://management.chinacloudapi.cn/", "https://api.loganalytics.azure.cn", "https://search.azure.cn", "https://storage.azure.com", "https://servicebus.azure.net", "https://vault.azure.cn", "https://appconfig.azure.cn"}},
}
var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$`)
var domain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
var denied = errors.New("Microsoft Entra ID sign-in failed. Check the tenant and credentials.")
var signIn = errors.New("Test the connection to sign in to Azure first.")

type Account struct {
	Cloud, Tenant, Client, Source string
	hosts                         endpoints
	mu                            sync.Mutex
	tenant                        string
	ptr, trust, deviceID          string
}

func raw(v any) []byte  { b, _ := json.Marshal(v); return b }
func text(v any) string { s, _ := v.(string); return strings.TrimSpace(s) }
func New(conn gpp.ConnectionConfig, cloud, ptr string) (*Account, error) {
	if cloud == "" {
		cloud = "AzureCloud"
	}
	invalid := errors.New("Specify a valid Azure cloud, tenant and application ID for the chosen credentials.")
	var cfg map[string]any
	if json.Unmarshal(conn.Config, &cfg) != nil {
		return nil, invalid
	}
	hosts, ok := clouds[cloud]
	if !ok {
		return nil, invalid
	}
	cred := cfg
	for _, p := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		if p != "" {
			cred, _ = cred[p].(map[string]any)
		}
	}
	if cred == nil {
		return nil, invalid
	}
	a := &Account{Cloud: cloud, hosts: hosts, Tenant: strings.ToLower(text(cfg["tenantId"])), Client: strings.ToLower(text(cred["clientId"])), Source: text(cred["source"]), ptr: strings.TrimRight(ptr, "/"), trust: text(cfg["trustedCli"])}
	if a.Source == "" {
		a.Source = "cli"
	}
	if a.Tenant == "" && a.Source != "cli" || a.Tenant != "" && !guid.MatchString(a.Tenant) && !domain.MatchString(a.Tenant) || a.Client != "" && !guid.MatchString(a.Client) {
		return nil, invalid
	}
	switch a.Source {
	case "clientSecret", "clientCertificate":
		if a.Client == "" {
			return nil, invalid
		}
	case "deviceCode":
		if a.Client == "" {
			a.Client = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
		}
		// A connection's form can change its id/version while it is being set up.
		// Bind the in-memory sign-in to the same account parameters as the JVM.
		a.deviceID = cloud + "/" + a.Tenant + "/" + a.Client
	case "cli":
	default:
		return nil, invalid
	}
	return a, nil
}
func (a *Account) endpoint(path string) string {
	return "https://" + a.hosts.login + "/" + a.Tenant + "/oauth2/v2.0/" + path
}
func (a *Account) scope(aud Audience) string {
	return strings.TrimSuffix(a.hosts.resources[aud], "/") + "/.default"
}

type answer struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Device  string `json:"device_code"`
	Code    string `json:"user_code"`
	URI     string `json:"verification_uri"`
	Error   string `json:"error"`
	Expires int    `json:"expires_in"`
}

func (a *Account) post(ctx context.Context, s worker.Session, path string, form url.Values) (answer, error) {
	var out answer
	form.Set("client_id", a.Client)
	req, err := http.NewRequestWithContext(ctx, "POST", a.endpoint(path), strings.NewReader(form.Encode()))
	if err != nil || s.Do == nil {
		return out, denied
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.GetBody = nil
	res, err := s.Do(req)
	if err != nil {
		return out, denied
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &out) != nil {
		return answer{}, denied
	}
	if res.StatusCode != 200 || out.Error != "" {
		return out, denied
	}
	return out, nil
}
func (a *Account) Base(aud Audience) string {
	if aud < ARM || aud > AppConfig {
		return ""
	}
	return strings.TrimSuffix(a.hosts.resources[aud], "/")
}
func (a *Account) TokenTenant() string { a.mu.Lock(); defer a.mu.Unlock(); return a.tenant }
func (a *Account) checkTenant(id string) bool {
	if !guid.MatchString(id) {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if guid.MatchString(a.Tenant) && !strings.EqualFold(id, a.Tenant) || a.tenant != "" && !strings.EqualFold(id, a.tenant) {
		return false
	}
	a.tenant = strings.ToLower(id)
	return true
}
func (a *Account) Token(ctx context.Context, s worker.Session, aud Audience) (string, error) {
	if aud < ARM || aud > AppConfig {
		return "", denied
	}
	var token string
	var err error
	switch a.Source {
	case "cli":
		token, err = a.cli(ctx, s, aud)
	case "deviceCode":
		token, err = a.refresh(ctx, s, aud)
	case "clientSecret", "clientCertificate":
		if s.Secret == nil {
			return "", denied
		}
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {a.scope(aud)}}
		if a.Source == "clientSecret" {
			secret, e := s.Secret(ctx, a.ptr+"/clientSecret")
			if e != nil || secret == "" {
				return "", denied
			}
			form.Set("client_secret", secret)
		} else {
			pem, e := s.Secret(ctx, a.ptr+"/certificate")
			if e != nil {
				return "", denied
			}
			assertion, e := a.assertion(pem)
			if e != nil {
				return "", e
			}
			form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			form.Set("client_assertion", assertion)
		}
		var reply answer
		reply, err = a.post(ctx, s, "token", form)
		token = reply.Access
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, " \r\n\t") || s.Taint != nil && s.Taint(token) != nil {
		return "", denied
	}
	// Claims can reveal a mismatch, but never authorize access on their own.
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims struct{ Tid string }
		if json.Unmarshal(b, &claims) == nil && !a.checkTenant(claims.Tid) {
			return "", denied
		}
	}
	return token, nil
}
func (a *Account) assertion(pem string) (string, error) {
	invalid := errors.New("Expected an RSA certificate and matching private key in PEM format.")
	cert, err := tls.X509KeyPair([]byte(pem), []byte(pem))
	if err != nil {
		return "", invalid
	}
	key, ok := cert.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return "", invalid
	}
	fingerprint := sha256.Sum256(cert.Certificate[0])
	encode := base64.RawURLEncoding.EncodeToString
	header := raw(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": encode(fingerprint[:])})
	now := time.Now().Unix()
	claims := raw(map[string]any{"aud": a.endpoint("token"), "iss": a.Client, "sub": a.Client, "jti": rand.Text(), "nbf": now - 30, "exp": now + 300})
	body := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", invalid
	}
	return body + "." + encode(signature), nil
}

type device struct {
	sync.Mutex
	code, userCode, uri, refresh string
	expires                      time.Time
}

var devices sync.Map

func (a *Account) device() *device {
	v, _ := devices.LoadOrStore(a.deviceID, &device{})
	return v.(*device)
}
func (a *Account) refresh(ctx context.Context, s worker.Session, aud Audience) (string, error) {
	d := a.device()
	d.Lock()
	defer d.Unlock()
	if d.refresh == "" {
		return "", signIn
	}
	reply, err := a.post(ctx, s, "token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {d.refresh}, "scope": {a.scope(aud) + " offline_access"}})
	if err != nil {
		if reply.Error == "invalid_grant" {
			d.refresh = ""
		}
		return "", err
	}
	if reply.Refresh != "" {
		d.refresh = reply.Refresh
	}
	return reply.Access, nil
}

// Confirm initiates interactive actions only from Test connection. Normal calls
// cannot launch a sign-in or run a previously untrusted local program.
func (a *Account) Confirm(ctx context.Context, s worker.Session) (*gpp.TestConfirmation, error) {
	if a.Source == "cli" {
		cmd, err := a.command(s)
		if err != nil {
			return nil, err
		}
		if cmd.fingerprint == a.trust {
			return nil, nil
		}
		return cmd.confirm(), nil
	}
	if a.Source != "deviceCode" {
		return nil, nil
	}
	d := a.device()
	d.Lock()
	defer d.Unlock()
	if d.refresh != "" {
		return nil, nil
	}
	if d.code != "" && time.Now().Before(d.expires) {
		reply, err := a.post(ctx, s, "token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {d.code}})
		if err == nil && reply.Refresh != "" {
			d.code = ""
			d.refresh = reply.Refresh
			return nil, nil
		}
		switch reply.Error {
		case "authorization_pending", "slow_down":
			return d.confirm(a.Tenant), nil
		case "expired_token", "code_expired", "bad_verification_code":
			d.code = ""
		default:
			d.code = ""
			return nil, denied
		}
	}
	reply, err := a.post(ctx, s, "devicecode", url.Values{"scope": {a.scope(ARM) + " offline_access openid profile"}})
	uri, parseErr := url.Parse(reply.URI)
	if err != nil || parseErr != nil || uri.Scheme != "https" || uri.Host == "" || uri.User != nil || reply.Code == "" || reply.Device == "" {
		return nil, denied
	}
	d.code = reply.Device
	d.userCode = reply.Code
	d.uri = reply.URI
	ttl := reply.Expires
	if ttl <= 0 {
		ttl = 900
	}
	d.expires = time.Now().UTC().Add(time.Duration(max(60, min(1800, ttl))) * time.Second)
	return d.confirm(a.Tenant), nil
}
func (d *device) confirm(tenant string) *gpp.TestConfirmation {
	return &gpp.TestConfirmation{Kind: "azure-sign-in", Text: fmt.Sprintf("Open %s and enter %s to sign in to tenant %s. Then test the connection again.", d.uri, d.userCode, tenant), Data: raw(map[string]any{"verificationUri": d.uri, "userCode": d.userCode, "tenant": tenant, "expiresAt": d.expires.Format(time.RFC3339)}), ConfigPatch: raw(map[string]any{})}
}
