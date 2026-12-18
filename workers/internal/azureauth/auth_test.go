package azureauth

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
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const client = "11111111-1111-1111-1111-111111111111"

func account(t *testing.T, source string) *Account {
	t.Helper()
	a, err := New(gpp.ConnectionConfig{Config: raw(map[string]any{"tenantId": "demo.onmicrosoft.com", "credentials": map[string]string{"clientId": client, "source": source}})}, "AzureUSGovernment", "/credentials")
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func answerJSON(status int, v string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(v))}, nil
}
func TestServicePrincipal(t *testing.T) {
	a := account(t, "clientCertificate")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pair := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	s := worker.Session{Secret: func(ctx context.Context, ptr string) (string, error) {
		if ptr != "/credentials/certificate" {
			t.Fatal(ptr)
		}
		return pair, nil
	}, Do: func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "login.microsoftonline.us" || req.FormValue("scope") != "https://api.loganalytics.us/.default" || req.FormValue("grant_type") != "client_credentials" {
			t.Fatal("incorrect token request")
		}
		parts := strings.Split(req.FormValue("client_assertion"), ".")
		if len(parts) != 3 {
			t.Fatal(parts)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		if rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, digest[:], sig, nil) != nil {
			t.Fatal("bad signature")
		}
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if json.Unmarshal(payload, &claims) != nil || claims["aud"] != req.URL.String() || claims["sub"] != client {
			t.Fatal("bad assertion")
		}
		return answerJSON(200, `{"access_token":"access"}`)
	}}
	if tok, err := a.Token(t.Context(), s, LogAnalytics); err != nil || tok != "access" {
		t.Fatal(err)
	}
	if !a.checkTenant(client) || a.checkTenant("22222222-2222-2222-2222-222222222222") || a.TokenTenant() != client {
		t.Fatal("tenant drift")
	}
}
func TestDevice(t *testing.T) {
	a := account(t, "deviceCode")
	defer devices.Delete(a.deviceID)
	n := 0
	s := worker.Session{Do: func(req *http.Request) (*http.Response, error) {
		n++
		switch n {
		case 1:
			if !strings.HasSuffix(req.URL.Path, "/devicecode") {
				t.Fatal(req.URL)
			}
			return answerJSON(200, `{"user_code":"PUBLIC","device_code":"demo-secret","verification_uri":"https://microsoft.com/devicelogin","expires_in":120}`)
		case 2:
			return answerJSON(400, `{"error":"authorization_pending"}`)
		case 3:
			if req.FormValue("device_code") != "demo-secret" {
				t.Fatal("invalid device code")
			}
			return answerJSON(200, `{"refresh_token":"refresh"}`)
		default:
			if req.FormValue("refresh_token") != "refresh" || req.FormValue("scope") != "https://search.azure.us/.default offline_access" {
				t.Fatal("unexpected refresh")
			}
			return answerJSON(200, `{"access_token":"access"}`)
		}
	}}
	if _, err := a.Token(t.Context(), s, Search); err == nil || n > 0 {
		t.Fatal("started interactive sign in")
	}
	for range 2 {
		decision, err := a.Confirm(t.Context(), s)
		if err != nil || decision == nil || decision.Kind != "azure-sign-in" || strings.Contains(string(decision.Data), "demo-secret") {
			t.Fatal(decision, err)
		}
	}
	if decision, err := a.Confirm(t.Context(), s); decision != nil || err != nil {
		t.Fatal(decision, err)
	}
	if token, err := a.Token(t.Context(), s, Search); token != "access" || err != nil {
		t.Fatal(err)
	}
}
func TestCLITrust(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX fixture executable")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("AZURE_CONFIG_DIR", dir)
	script := "#!/bin/sh\n[ \"$6\" = 'https://management.usgovcloudapi.net/' ] || exit 1\nprintf '{\"accessToken\":\"stub\"}'\n"
	if err := os.WriteFile(filepath.Join(dir, "az"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	s := worker.Session{UserHome: dir}
	a := account(t, "cli")
	decision, err := a.Confirm(t.Context(), s)
	if err != nil || decision == nil || decision.Kind != "azure-cli" {
		t.Fatal(decision, err)
	}
	if _, err := a.Token(t.Context(), s, ARM); err == nil {
		t.Fatal("ran an untrusted command")
	}
	var patch struct{ TrustedCli string }
	if err := json.Unmarshal(decision.ConfigPatch, &patch); err != nil {
		t.Fatal(err)
	}
	a.trust = patch.TrustedCli
	if token, err := a.Token(t.Context(), s, ARM); err != nil || token != "stub" {
		t.Fatal(err)
	}
	a.Tenant = "another.example"
	if _, err := a.Token(t.Context(), s, ARM); err == nil {
		t.Fatal("trusted a different tenant")
	}
	if err := os.WriteFile(filepath.Join(dir, "azureProfile.json"), raw(map[string]any{"subscriptions": []any{map[string]string{"tenantId": client}}}), 0600); err != nil {
		t.Fatal(err)
	}
	if Local(s, "cli").Fields["/tenantId"].Value != "" || Local(s, "deviceCode").Fields["/tenantId"].Value != client {
		t.Fatal("tenant suggestions")
	}
}
