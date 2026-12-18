package firebase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

const (
	tokenURL   = "https://oauth2.googleapis.com/token"
	authFailed = worker.PublicError("Google credentials are unavailable or expired. Check the connection's sign-in.")
)

var databaseScopes = []string{"https://www.googleapis.com/auth/firebase.database", "https://www.googleapis.com/auth/userinfo.email"}

type credential struct {
	Type         string `json:"type"`
	Email        string `json:"client_email"`
	Key          string `json:"private_key"`
	KeyID        string `json:"private_key_id"`
	ClientID     string `json:"client_id"`
	Secret       string `json:"client_secret"`
	Refresh      string `json:"refresh_token"`
	Project      string `json:"project_id"`
	QuotaProject string `json:"quota_project_id"`
}
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (c config) credentials(ctx context.Context, s worker.Session) (credential, error) {
	var out credential
	if c.Advanced.Emulator != "" {
		return out, authFailed
	}
	var raw []byte
	if c.Credentials.Source == "serviceAccountKey" {
		value, err := s.Secret(ctx, "/credentials/serviceAccountKey")
		if err != nil {
			return out, authFailed
		}
		raw = []byte(value)
	} else {
		// The parent selects this well-known ADC file. No path comes from a call.
		name := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
		if !filepath.IsAbs(name) {
			return out, authFailed
		}
		file, err := os.Open(name)
		if err != nil {
			return out, authFailed
		}
		defer file.Close()
		fi, err := file.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			return out, authFailed
		}
		raw, err = io.ReadAll(io.LimitReader(file, 1<<20))
		if err != nil {
			return out, authFailed
		}
	}
	if json.Unmarshal(raw, &out) != nil || c.Credentials.Source == "serviceAccountKey" && out.Type != "service_account" {
		return out, authFailed
	}
	return out, nil
}

// Use fixed Google endpoints. Never trust a token URL in an imported key.
// All OAuth traffic uses the same pinned transport as database traffic.
func (c config) authorize(ctx context.Context, s worker.Session, scopes []string) (string, string, error) {
	if c.Advanced.Emulator != "" {
		return "owner", "emulator", nil
	}
	key, err := c.credentials(ctx, s)
	if err != nil {
		return "", "", err
	}
	client := &http.Client{Transport: roundTrip(s.Do), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	var source oauth2.TokenSource
	service := c.Credentials.Impersonate
	identity := key.Email
	switch key.Type {
	case "service_account":
		if key.Key == "" || key.Email == "" {
			return "", "", authFailed
		}
		cfg := jwt.Config{Email: key.Email, PrivateKey: []byte(key.Key), PrivateKeyID: key.KeyID, TokenURL: tokenURL, Scopes: scopes}
		if service != "" {
			cfg.Scopes = []string{"https://www.googleapis.com/auth/cloud-platform"}
		}
		source = cfg.TokenSource(ctx)
	case "authorized_user":
		if key.ClientID == "" || key.Secret == "" || key.Refresh == "" {
			return "", "", authFailed
		}
		identity = "Application Default Credentials"
		cfg := oauth2.Config{ClientID: key.ClientID, ClientSecret: key.Secret, Endpoint: oauth2.Endpoint{TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams}}
		source = cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: key.Refresh})
	default:
		return "", "", authFailed
	}
	token, err := source.Token()
	if err != nil || token.AccessToken == "" || s.Taint(token.AccessToken) != nil {
		return "", "", authFailed
	}
	if service == "" {
		return token.AccessToken, identity, nil
	}
	body := encode(object{"scope": scopes, "lifetime": strconv.Itoa(c.Credentials.LifetimeSeconds) + "s"})
	endpoint := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + service + ":generateAccessToken"
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "", authFailed
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.Do(req)
	if err != nil {
		return "", "", authFailed
	}
	defer resp.Body.Close()
	var result struct{ AccessToken string }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) != nil || result.AccessToken == "" || s.Taint(result.AccessToken) != nil {
		return "", "", authFailed
	}
	return result.AccessToken, service, nil
}

func (c config) send(ctx context.Context, s worker.Session, r request, limit int64) (any, string, error) {
	token, id, err := c.authorize(ctx, s, databaseScopes)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.address, bytes.NewReader(r.body))
	if err != nil {
		return nil, id, badConfig
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := s.Do(req)
	if err != nil {
		if r.tool == write {
			return nil, id, worker.PublicError("Write outcome unknown. Check the path before trying again.")
		}
		return nil, id, worker.PublicError("Could not reach the Realtime Database.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if r.tool == write && resp.StatusCode >= 500 {
			return nil, id, worker.PublicError("Write outcome unknown. Check the path before trying again.")
		}
		return nil, id, worker.PublicError(fmt.Sprintf("Realtime Database returned HTTP %d.", resp.StatusCode))
	}
	if r.tool == write && r.operation != "push" {
		return nil, id, nil
	}
	if limit <= 0 {
		limit = 1 << 20
	}
	limit = min(limit, 3<<20)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var v any
	if err != nil || int64(len(raw)) > limit || decode(raw, &v) != nil {
		if r.tool == write {
			return nil, id, worker.PublicError("The push succeeded but its key could not be read. Check the path before writing again.")
		}
		return nil, id, worker.PublicError("Invalid or oversized response. Read a smaller subtree.")
	}
	if r.location == "/" && len(c.Paths) > 0 {
		kept := object{}
		switch x := v.(type) {
		case object:
			for k, value := range x {
				if c.allows(k) {
					kept[k] = value
				}
			}
		case []any:
			for i, value := range x {
				if value != nil && c.allows(strconv.Itoa(i)) {
					kept[strconv.Itoa(i)] = value
				}
			}
		}
		v = kept
	}
	return v, id, nil
}

func (c config) place() string {
	if c.Advanced.Emulator != "" {
		return "namespace " + c.namespace + " in the Realtime Database emulator at " + strings.SplitN(c.origin, "://", 2)[1]
	}
	return c.host
}

// Discover databases only for explicit service suggestions. Emulator calls
// cannot enter the Google token flow.
func (c config) databases(ctx context.Context, s worker.Session) (gpp.SuggestedField, error) {
	var field gpp.SuggestedField
	if c.Advanced.Emulator != "" {
		return field, nil
	}
	cr, err := c.credentials(ctx, s)
	if err != nil {
		return field, err
	}
	project, ok := strings.CutSuffix(c.namespace, "-default-rtdb")
	if !ok {
		project = cr.Project
	}
	if project == "" {
		project = cr.QuotaProject
	}
	if project == "" || len(project) > 63 || strings.Trim(project, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return field, nil
	}
	token, _, err := c.authorize(ctx, s, []string{"https://www.googleapis.com/auth/firebase.readonly"})
	if err != nil {
		return field, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://firebasedatabase.googleapis.com/v1beta/projects/"+project+"/locations/-/instances?pageSize=100", nil)
	if err != nil {
		return field, badConfig
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.Do(req)
	if err != nil {
		return field, authFailed
	}
	defer resp.Body.Close()
	var page struct {
		Instances     []struct{ DatabaseURL, State, Name string }
		NextPageToken string
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&page) != nil {
		return field, worker.PublicError("Could not list databases for this project.")
	}
	field.Source = project
	field.Complete = page.NextPageToken == ""
	for _, item := range page.Instances {
		if item.State != "" && item.State != "ACTIVE" {
			continue
		}
		if db, ok := strings.CutPrefix(strings.TrimSuffix(item.DatabaseURL, "/"), "https://"); ok && databaseHost.MatchString(db) {
			field.Options = append(field.Options, gpp.SuggestedOption{Value: "https://" + db, Detail: item.Name})
		}
	}
	return field, nil
}
