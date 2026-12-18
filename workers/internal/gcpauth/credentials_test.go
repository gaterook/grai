package gcpauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/worker"
)

func reply(data string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}
}
func TestKeyAssertionAndImpersonation(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	doc := document{Type: "service_account", PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), ClientEmail: "account@example.org", ProjectID: "project-test"}
	v, e := Parse([]byte(`{"source":"serviceAccountKey","impersonate":"target@example.org","delegates":["bridge@example.org"],"lifetimeSeconds":600}`), "/credentials")
	if e != nil {
		t.Fatal(e)
	}
	var masked []string
	s := worker.Session{Secret: func(ctx context.Context, p string) (string, error) {
		if p != "/credentials/serviceAccountKey" {
			t.Fatal(p)
		}
		data, _ := json.Marshal(doc)
		return string(data), nil
	},
		Taint: func(v string) error { masked = append(masked, v); return nil },
		Do: func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case tokenURI:
				a := strings.Split(req.FormValue("assertion"), ".")
				if len(a) != 3 {
					t.Fatal("bad assertion")
				}
				claims, _ := base64.RawURLEncoding.DecodeString(a[1])
				sig, _ := base64.RawURLEncoding.DecodeString(a[2])
				hash := sha256.Sum256([]byte(a[0] + "." + a[1]))
				if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, hash[:], sig) != nil || !strings.Contains(string(claims), CloudPlatform) {
					t.Fatal("wrong key or scope")
				}
				return reply(`{"access_token":"subject"}`), nil
			case iamEndpoint + servicePath + "target@example.org:generateAccessToken":
				body, _ := io.ReadAll(req.Body)
				if req.Header.Get("Authorization") != "Bearer subject" || !strings.Contains(string(body), "600s") || !strings.Contains(string(body), "example-scope") || !strings.Contains(string(body), "projects/-/serviceAccounts/bridge@example.org") {
					t.Fatal("invalid delegation")
				}
				return reply(`{"accessToken":"impersonated"}`), nil
			default:
				t.Fatal(req.URL)
				return nil, nil
			}
		}}
	token, e := v.Token(t.Context(), s, "example-scope")
	if e != nil || token != "impersonated" || !slices.Contains(masked, token) {
		t.Fatal(e)
	}
	doc.TokenURI = "https://oauth2.googleapis.com.evil.example.org/token"
	if _, e = v.Token(t.Context(), s, "example-scope"); e != badHost {
		t.Fatal(e)
	}
	doc.TokenURI = ""
	doc.Universe = "example.org"
	if _, e = v.Token(t.Context(), s); e != badHost {
		t.Fatal(e)
	}
}
func TestLocalADC(t *testing.T) {
	file := filepath.Join(t.TempDir(), "adc.json")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", file)
	v, e := Parse([]byte(`{}`), "/credentials")
	if e != nil {
		t.Fatal(e)
	}
	source := document{Type: "authorized_user", ClientID: "test", RefreshToken: "test-token", ClientSecret: "test-secret"}
	write := func(d document) {
		data, _ := json.Marshal(d)
		if e := os.WriteFile(file, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	s := worker.Session{Taint: func(string) error { return nil }, Do: func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "iamcredentials.googleapis.com" {
			return reply(`{"accessToken":"borrowed"}`), nil
		}
		if r.URL.String() != tokenURI || r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != "test-token" {
			t.Fatal("invalid exchange")
		}
		return reply(`{"access_token":"access"}`), nil
	}}
	write(source)
	if token, e := v.Token(t.Context(), s); e != nil || token != "access" {
		t.Fatal(e)
	}
	d := document{Type: "impersonated_service_account", ImpersonateURL: iamEndpoint + servicePath + "user@example.org:generateAccessToken", Source: &source}
	write(d)
	if token, e := v.Token(t.Context(), s); e != nil || token != "borrowed" {
		t.Fatal(e)
	}
	d.ImpersonateURL += "?other=1"
	write(d)
	if _, e := v.Token(t.Context(), s); e != badHost {
		t.Fatal(e)
	}
}
