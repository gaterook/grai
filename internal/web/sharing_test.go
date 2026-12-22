package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/teams"
	"github.com/gaterook/grai/internal/teams/hub"
)

type sharingBrowser struct {
	base   string
	client *http.Client
	csrf   string
}

func (b sharingBrowser) call(t *testing.T, path, body string, want int) string {
	t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(t.Context(), method, b.base+"/api/sharing/"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(csrfHeaderName, b.csrf)
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw := readBody(t, res)
	if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, res.StatusCode, want, raw)
	}
	if want == http.StatusOK && body != "" && strings.TrimSpace(raw) != `{"ok":true}` {
		t.Fatal("sharing mutation should only report success")
	}
	return raw
}

func TestSharingRequiresLocalSignInAndCSRF(t *testing.T) {
	_, srv, base := newSignInTestServer(t)
	if code, _ := getNoSession(t, base+"/sharing"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous sharing page returned %d", code)
	}
	jar, _ := cookiejar.New(nil)
	b := sharingBrowser{base: base, client: &http.Client{Jar: jar}}
	check := func(want int) {
		for _, path := range []string{"status", "endpoints", "received-tools"} {
			b.call(t, path, "", want)
		}
		for _, path := range []string{"code", "login", "logout", "forget", "action", "received-tools"} {
			b.call(t, path, "{}", want)
		}
	}
	check(http.StatusUnauthorized)
	csrf := signIn(t, srv, b.client, "/sharing")
	check(http.StatusForbidden)
	b.csrf = csrf
	page, err := b.client.Get(base + "/sharing")
	if err != nil {
		t.Fatal(err)
	}
	html := readBody(t, page)
	if page.StatusCode != http.StatusOK || !strings.Contains(html, `id="sharing-page"`) || strings.Contains(html, csrf) {
		t.Fatal("expected a static, credential-free sharing page")
	}
	if raw := b.call(t, "status", "", http.StatusOK); strings.TrimSpace(raw) != "{}" {
		t.Fatal("expected an empty status when signed out of company sharing")
	}
	b.call(t, "endpoints", "", http.StatusOK)
	for _, c := range []struct{ path, body string }{
		{"logout", "null"},
		{"forget", "null"},
		{"logout", "{} {}"},
		{"logout?code=12345678", "{}"},
		{"login", `{"server":"http://127.0.0.1","code":"12345678"}`},
		{"code", `{"server":"https://example.org","email":"admin@example.com"}`},
		{"login", `{"code":"12345678","private":"echo-me"}`},
		{"code", `{"code":"12345678"}`},
		{"action", `{"kind":"offer","tools":[{"connection":"db","tool":"query","mode":"BYPASS"}]}`},
		{"received-tools", `{"token":"echo-me"}`},
	} {
		raw := b.call(t, c.path, c.body, http.StatusBadRequest)
		if !strings.Contains(raw, "Invalid sharing request.") || strings.Contains(raw, "echo-me") || strings.Contains(raw, "12345678") {
			t.Fatal("unexpected body or reflected credentials")
		}
	}
}

type sharingMail chan string

func (m sharingMail) SendCode(_ context.Context, email, code string) error {
	if email != "admin@example.com" {
		return fmt.Errorf("unexpected recipient")
	}
	m <- code
	return nil
}

func (m sharingMail) SendInvitation(_ context.Context, email string, invitation hub.Invitation) error {
	return fmt.Errorf("private SMTP failure for %s", email)
}

func TestSharingCompanySessionStaysInGRAI(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	codes := make(sharingMail, 1)
	company, err := hub.New(db, codes)
	if err != nil {
		t.Fatal(err)
	}
	remote := httptest.NewServer(company)
	t.Cleanup(remote.Close)
	_, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	b := sharingBrowser{base: base, client: &http.Client{Jar: jar}}
	b.csrf = signIn(t, srv, b.client, "/sharing")
	t.Setenv("GRAI_TEAMS_SERVER", remote.URL)
	b.call(t, "code", `{"email":"admin@example.com"}`, http.StatusOK)
	var code string
	select {
	case code = <-codes:
	default:
		t.Fatal("the company server did not issue a code")
	}
	b.call(t, "login", fmt.Sprintf(`{"email":"admin@example.com","code":%q}`, code), http.StatusOK)
	b.call(t, "action", `{"kind":"create-company","name":"Example"}`, http.StatusOK)
	raw := b.call(t, "status", "", http.StatusOK)
	var status teams.Status
	if err := json.Unmarshal([]byte(raw), &status); err != nil || status.Server != "" || status.Email != "admin@example.com" ||
		len(status.Companies) != 1 || status.Companies[0].Name != "Example" || status.Companies[0].Role != "admin" {
		t.Fatal("the browser did not receive its company membership")
	}
	if strings.Contains(raw, `"`+code+`"`) || strings.Contains(strings.ToLower(raw), "token") || strings.Contains(strings.ToLower(raw), "private") {
		t.Fatal("sharing credentials reached the browser")
	}
	invite := fmt.Sprintf(`{"kind":"invite","email":"guest@example.com","role":"host","company":%q}`, status.Companies[0].ID)
	failed := b.call(t, "action", invite, http.StatusServiceUnavailable)
	if !strings.Contains(failed, teams.ErrInvitationMail.Error()) || strings.Contains(failed, "SMTP") || strings.Contains(failed, "guest@example.com") {
		t.Fatal("expected a safe delivery error for the saved invitation")
	}
	if !strings.Contains(b.call(t, "status", "", http.StatusOK), "guest@example.com") {
		t.Fatal("delivery failure lost the pending invitation")
	}
	resend := fmt.Sprintf(`{"kind":"resend-invitation","email":"guest@example.com","company":%q}`, status.Companies[0].ID)
	if !strings.Contains(b.call(t, "action", resend, http.StatusTooManyRequests), teams.ErrInvitationLimited.Error()) {
		t.Fatal("expected invitation cooldown")
	}
	b.call(t, "received-tools", "", http.StatusOK)
	b.call(t, "logout", "{}", http.StatusOK)
	if strings.Contains(b.call(t, "status", "", http.StatusOK), "admin@example.com") {
		t.Fatal("company account remained signed in")
	}
}

func TestSharingErrorsDoNotEchoCode(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Do not show 12345678"}`))
	}))
	defer remote.Close()
	_, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	b := sharingBrowser{base: base, client: &http.Client{Jar: jar}}
	b.csrf = signIn(t, srv, b.client, "/sharing")
	t.Setenv("GRAI_TEAMS_SERVER", remote.URL)
	raw := b.call(t, "login", `{"email":"admin@example.com","code":"12345678"}`, http.StatusBadRequest)
	if strings.Contains(raw, "12345678") {
		t.Fatal("remote message exposed a sign-in code")
	}
}

func TestSharingDisconnectOfflineDevice(t *testing.T) {
	// Simulate a server that goes offline immediately after issuing a token.
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/login" {
			if r.URL.Path == "/v1/logout" {
				t.Error("local disconnect must not depend on contacting the server")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var request struct{ Device, Email string }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"device": request.Device, "email": request.Email, "token": strings.Repeat("a", 43),
		})
	}))
	t.Cleanup(remote.Close)
	eng, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	b := sharingBrowser{base: base, client: &http.Client{Jar: jar}}
	b.csrf = signIn(t, srv, b.client, "/sharing")
	t.Setenv("GRAI_TEAMS_SERVER", remote.URL)
	b.call(t, "login", `{"email":"test@example.com","code":"12345678"}`, http.StatusOK)
	b.call(t, "status", "", http.StatusServiceUnavailable)
	b.call(t, "forget", "{}", http.StatusOK)
	b.call(t, "status", "", http.StatusOK)
	if eng.SharingActive() {
		t.Fatal("device is still connected")
	}
}
