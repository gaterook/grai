// Package gcpauth exchanges a user-selected local ADC file or a secret service
// account key at Google endpoints. It deliberately has no metadata fallback.
package gcpauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/worker"
)

const (
	CloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
	tokenURI      = "https://oauth2.googleapis.com/token"
	servicePath   = "projects/-/serviceAccounts/"
	iamEndpoint   = "https://iamcredentials.googleapis.com/v1/"
)
const (
	badSource = worker.PublicError("Choose a local Google sign-in or a valid service account key.")
	badADC    = worker.PublicError("No supported Google sign-in found. Run gcloud auth application-default login.")
	badToken  = worker.PublicError("Google rejected the credential or authorization scope. Check the sign-in and IAM permissions.")
	badHost   = worker.PublicError("Google credentials must use Google's own OAuth and IAM endpoints.")
)

var principal = regexp.MustCompile(`^(?:[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+|[0-9]{1,32})$`)
var project = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,255}$`)

type Spec struct {
	Source, Impersonate, QuotaProject string
	Delegates                         []string
	LifetimeSeconds                   int
	Identity                          string `json:"-"`
	pointer                           string
}

func Parse(data json.RawMessage, pointer string) (Spec, error) {
	v := Spec{Source: "adc", LifetimeSeconds: 900, pointer: pointer}
	if len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' || json.Unmarshal(data, &v) != nil || v.LifetimeSeconds < 300 || v.LifetimeSeconds > 3600 || v.QuotaProject != "" && !project.MatchString(v.QuotaProject) {
		return v, badSource
	}
	switch v.Source {
	case "adc":
		v.Identity = "Google sign-in on this computer"
	case "serviceAccountKey":
		v.Identity = "service account key"
	default:
		return v, badSource
	}
	if v.Impersonate != "" {
		if !principal.MatchString(v.Impersonate) {
			return v, badSource
		}
		v.Identity = v.Impersonate
	}
	return v, nil
}

type document struct {
	Type           string    `json:"type"`
	ClientID       string    `json:"client_id"`
	ClientEmail    string    `json:"client_email"`
	ClientSecret   string    `json:"client_secret"`
	PrivateKey     string    `json:"private_key"`
	PrivateKeyID   string    `json:"private_key_id"`
	RefreshToken   string    `json:"refresh_token"`
	QuotaProject   string    `json:"quota_project_id"`
	ProjectID      string    `json:"project_id"`
	TokenURI       string    `json:"token_uri"`
	Universe       string    `json:"universe_domain"`
	ImpersonateURL string    `json:"service_account_impersonation_url"`
	Delegates      []string  `json:"delegates"`
	Source         *document `json:"source_credentials"`
}

func adc(home string) ([]byte, error) {
	file := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	if file == "" {
		root := filepath.Join(home, ".config")
		if runtime.GOOS == "windows" && os.Getenv("APPDATA") != "" {
			root = os.Getenv("APPDATA")
		}
		file = filepath.Join(root, "gcloud", "application_default_credentials.json")
	}
	if !filepath.IsAbs(file) {
		return nil, badADC
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, badADC
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(data) > 1<<20 {
		return nil, badADC
	}
	return data, nil
}
func (v *Spec) read(ctx context.Context, s worker.Session) (document, error) {
	var data []byte
	var d document
	if v.Source == "adc" {
		b, e := adc(s.UserHome)
		if e != nil {
			return d, e
		}
		data = b
	} else {
		key, e := s.Secret(ctx, v.pointer+"/serviceAccountKey")
		if e != nil {
			return d, badSource
		}
		data = []byte(key)
	}
	if json.Unmarshal(data, &d) != nil || v.Source != "adc" && d.Type != "service_account" {
		return d, badSource
	}
	if !d.validHost() {
		return d, badHost
	}
	if v.QuotaProject == "" && project.MatchString(d.QuotaProject) {
		v.QuotaProject = d.QuotaProject
	}
	return d, nil
}
func (d document) validHost() bool {
	if d.Universe != "" && d.Universe != "googleapis.com" {
		return false
	}
	switch d.TokenURI {
	case "", tokenURI, "https://accounts.google.com/o/oauth2/token", "https://www.googleapis.com/oauth2/v4/token":
		return true
	}
	return false
}

// Local reports only non-secret hints without refreshing a token.
func (v Spec) Local(ctx context.Context, s worker.Session) (projectID, email string, ok bool) {
	d, e := v.read(ctx, s)
	if e != nil {
		return "", "", false
	}
	if project.MatchString(d.ProjectID) {
		projectID = d.ProjectID
	} else if project.MatchString(d.QuotaProject) {
		projectID = d.QuotaProject
	}
	if principal.MatchString(d.ClientEmail) {
		email = d.ClientEmail
	}
	return projectID, email, true
}

func remember(s worker.Session, values ...string) error {
	for _, value := range values {
		if value != "" && (s.Taint == nil || s.Taint(value) != nil) {
			return worker.PublicError("Google credential masking is unavailable.")
		}
	}
	return nil
}
func encoded(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}
func (d document) assertion(scopes []string) (string, error) {
	block, _ := pem.Decode([]byte(d.PrivateKey))
	if block == nil || !principal.MatchString(d.ClientEmail) {
		return "", badSource
	}
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		parsed, e = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if e != nil || !ok {
		return "", badSource
	}
	now := time.Now().Unix()
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if d.PrivateKeyID != "" {
		header["kid"] = d.PrivateKeyID
	}
	signed := encoded(header) + "." + encoded(map[string]any{"iss": d.ClientEmail, "aud": d.TokenURI, "scope": strings.Join(scopes, " "), "iat": now, "exp": now + 3600})
	h := sha256.Sum256([]byte(signed))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if e != nil {
		return "", badSource
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
func exchange(s worker.Session, req *http.Request, field string) (string, error) {
	res, e := s.Do(req)
	if e != nil {
		return "", badToken
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", badToken
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var data map[string]json.RawMessage
	var token string
	if e != nil || json.Unmarshal(b, &data) != nil || json.Unmarshal(data[field], &token) != nil || token == "" || strings.ContainsAny(token, "\r\n \t") {
		return "", badToken
	}
	if e = remember(s, token); e != nil {
		return "", e
	}
	return token, nil
}
func (d document) base(ctx context.Context, s worker.Session, scopes []string) (string, error) {
	if !d.validHost() {
		return "", badHost
	}
	if d.TokenURI == "" {
		d.TokenURI = tokenURI
	}
	form := url.Values{}
	switch d.Type {
	case "authorized_user":
		if d.RefreshToken == "" || d.ClientID == "" || d.ClientSecret == "" {
			return "", badSource
		}
		if e := remember(s, d.RefreshToken, d.ClientSecret); e != nil {
			return "", e
		}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", d.RefreshToken)
		form.Set("client_id", d.ClientID)
		form.Set("client_secret", d.ClientSecret)
	case "service_account":
		a, e := d.assertion(scopes)
		if e != nil {
			return "", e
		}
		if e = remember(s, a); e != nil {
			return "", e
		}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		form.Set("assertion", a)
	default:
		return "", badADC
	}
	req, e := http.NewRequestWithContext(ctx, "POST", d.TokenURI, strings.NewReader(form.Encode()))
	if e != nil {
		return "", badHost
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return exchange(s, req, "access_token")
}
func impersonate(ctx context.Context, s worker.Session, base, target string, delegates, scopes []string, lifetime int) (string, error) {
	if !principal.MatchString(target) {
		return "", badHost
	}
	chain := []string{}
	for _, d := range delegates {
		name := strings.TrimPrefix(d, servicePath)
		if !principal.MatchString(name) {
			return "", badSource
		}
		chain = append(chain, servicePath+name)
	}
	b, _ := json.Marshal(map[string]any{"scope": scopes, "delegates": chain, "lifetime": fmt.Sprintf("%ds", lifetime)})
	req, e := http.NewRequestWithContext(ctx, "POST", iamEndpoint+servicePath+target+":generateAccessToken", bytes.NewReader(b))
	if e != nil {
		return "", badHost
	}
	req.Header.Set("Authorization", "Bearer "+base)
	req.Header.Set("Content-Type", "application/json")
	return exchange(s, req, "accessToken")
}
func (v *Spec) Token(ctx context.Context, s worker.Session, scopes ...string) (string, error) {
	if len(scopes) == 0 {
		scopes = []string{CloudPlatform}
	}
	d, e := v.read(ctx, s)
	if e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	baseScopes := scopes
	if v.Impersonate != "" {
		baseScopes = []string{CloudPlatform}
	}
	var token string
	switch d.Type {
	case "impersonated_service_account":
		u, err := url.Parse(d.ImpersonateURL)
		if err != nil || u.Scheme != "https" || u.Host != "iamcredentials.googleapis.com" && u.Host != "iamcredentials.googleapis.com:443" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || d.Source == nil {
			return "", badHost
		}
		path, ok := strings.CutPrefix(u.Path, "/v1/"+servicePath)
		target, suffix := strings.CutSuffix(path, ":generateAccessToken")
		if !ok || !suffix || !principal.MatchString(target) {
			return "", badHost
		}
		token, e = d.Source.base(ctx, s, []string{CloudPlatform})
		if e == nil {
			token, e = impersonate(ctx, s, token, target, d.Delegates, baseScopes, 3600)
		}
		if v.Impersonate == "" {
			v.Identity = target
		}
	default:
		token, e = d.base(ctx, s, baseScopes)
		if v.Impersonate == "" && principal.MatchString(d.ClientEmail) {
			v.Identity = d.ClientEmail
		}
	}
	if e != nil {
		return "", e
	}
	if v.Impersonate != "" {
		return impersonate(ctx, s, token, v.Impersonate, v.Delegates, scopes, v.LifetimeSeconds)
	}
	return token, nil
}
