package hub

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type hubFixture struct {
	*Server
	nowTime             time.Time
	lastEmail, lastCode string
	failCode            bool
	onInvite            func(context.Context, string, Invitation) error
}

type testIdentity struct {
	Email, Device, Token string
}

func (f *hubFixture) SendCode(_ context.Context, email, code string) error {
	f.lastEmail, f.lastCode = email, code
	if f.failCode {
		return errors.New("canary smtp failure " + email + " " + code)
	}
	return nil
}

func (f *hubFixture) SendInvitation(ctx context.Context, email string, invitation Invitation) error {
	if f.onInvite != nil {
		return f.onInvite(ctx, email, invitation)
	}
	return nil
}

func newHubFixture(t *testing.T) *hubFixture {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &hubFixture{nowTime: time.Now()}
	f.Server, err = New(db, f)
	if err != nil {
		t.Fatal(err)
	}
	f.Server.now = func() time.Time { return f.nowTime }
	return f
}

func (f *hubFixture) request(t *testing.T, path, token string, payload any, want int) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	method := http.MethodPost
	if path == "/v1/status" || path == "/healthz" {
		method = http.MethodGet
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s: status %d, want %d", path, w.Code, want)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("authentication responses must be non-cacheable JSON")
	}
	if want >= 400 {
		var problem struct{ Error string }
		if json.Unmarshal(w.Body.Bytes(), &problem) != nil || problem.Error == "" {
			t.Fatal("expected an error message")
		}
	}
	return w.Body.Bytes()
}

func TestHealthChecksDatabaseWithoutExposingAccounts(t *testing.T) {
	f := newHubFixture(t)
	check := func() {
		t.Helper()
		got := f.request(t, "/healthz", "", nil, http.StatusOK)
		if string(bytes.TrimSpace(got)) != `{"service":"grai-teams","status":"ok"}` {
			t.Fatalf("unexpected health response %q", got)
		}
	}
	check()
	f.login(t, "private@example.org")
	check()
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	f.request(t, "/healthz", "", nil, http.StatusServiceUnavailable)
}

func (f *hubFixture) code(t *testing.T, email string) string {
	t.Helper()
	raw := f.request(t, "/v1/code", "", map[string]string{"email": email}, 200)
	if f.lastEmail != strings.ToLower(strings.TrimSpace(email)) || !regexp.MustCompile("^[0-9]{8}$").MatchString(f.lastCode) || bytes.Contains(raw, []byte(f.lastCode)) {
		t.Fatal("sign-in code must only go to the normalized mailbox")
	}
	return f.lastCode
}

func (f *hubFixture) login(t *testing.T, email string) testIdentity {
	t.Helper()
	code := f.code(t, email)
	device := newID() + newID()
	raw := f.request(t, "/v1/login", "", map[string]string{"email": email, "code": code, "device": device}, 200)
	var user testIdentity
	if json.Unmarshal(raw, &user) != nil || user.Device != device || user.Email != strings.ToLower(strings.TrimSpace(email)) || len(user.Token) != 43 {
		t.Fatal("unexpected sign-in response")
	}
	return user
}

func TestSessionLifecycle(t *testing.T) {
	f := newHubFixture(t)
	user := f.login(t, " Alice@Example.COM ")
	f.request(t, "/v1/status", "", nil, 401)
	f.request(t, "/v1/status", strings.Repeat("X", 43), nil, 401)
	f.request(t, "/v1/status", user.Token, nil, 200)
	f.request(t, "/v1/login", "", map[string]string{"email": user.Email, "code": f.lastCode, "device": newID() + newID()}, 401)

	var digest []byte
	if err := f.db.QueryRow("SELECT token_hash FROM hub_sessions WHERE device=?", user.Device).Scan(&digest); err != nil || len(digest) != 32 || bytes.Contains(digest, []byte(user.Token)) {
		t.Fatal("expected only a token digest")
	}
	if !f.deviceActive(user.Device) {
		t.Fatal("fresh device should be active")
	}
	f.request(t, "/v1/logout", user.Token, nil, 200)
	f.request(t, "/v1/status", user.Token, nil, 401)
	if f.deviceActive(user.Device) {
		t.Fatal("device remained active after logout")
	}
	// Signing in as the same or another person never reclaims the old key.
	f.nowTime = f.nowTime.Add(time.Minute)
	for _, email := range []string{user.Email, "eve@example.com"} {
		f.request(t, "/v1/login", "", map[string]string{"email": email, "code": f.code(t, email), "device": user.Device}, 409)
	}

	f.nowTime = f.nowTime.Add(time.Minute)
	next := f.login(t, user.Email)
	f.nowTime = f.nowTime.Add(30 * 24 * time.Hour)
	f.request(t, "/v1/status", next.Token, nil, 401)
	if f.deviceActive(next.Device) {
		t.Fatal("expiry must apply before cleanup")
	}
	f.expire(t.Context())
	var retained int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM hub_sessions WHERE email IS NOT NULL OR token_hash IS NOT NULL").Scan(&retained); err != nil || retained != 0 {
		t.Fatal("expired login data was retained")
	}
}

func TestServerRestartRetainsSessionsButDiscardsCodes(t *testing.T) {
	f := newHubFixture(t)
	user := f.login(t, "alice@example.com")
	pending := "pending@example.com"
	code := f.code(t, pending)
	restarted, err := New(f.db, f)
	if err != nil {
		t.Fatal(err)
	}
	f.Server = restarted
	f.request(t, "/v1/status", user.Token, nil, 200)
	f.request(t, "/v1/login", "", map[string]string{"email": pending, "code": code, "device": newID() + newID()}, 401)
}

func TestSignInLimitsAndExpiry(t *testing.T) {
	f := newHubFixture(t)
	email := "tester@example.com"
	code := f.code(t, email)
	f.request(t, "/v1/code", "", map[string]string{"email": "Tester@example.com"}, 429)
	payload := map[string]string{"email": email, "code": "wrong", "device": newID() + newID()}
	for range 5 {
		f.request(t, "/v1/login", "", payload, 401)
	}
	payload["code"] = code
	f.request(t, "/v1/login", "", payload, 401)
	f.nowTime = f.nowTime.Add(time.Minute)
	payload["code"] = f.code(t, email)
	f.nowTime = f.nowTime.Add(10 * time.Minute)
	f.request(t, "/v1/login", "", payload, 401)
	for range 3 {
		f.code(t, email)
		f.nowTime = f.nowTime.Add(time.Minute)
	}
	f.request(t, "/v1/code", "", map[string]string{"email": email}, 429)
	f.nowTime = f.nowTime.Add(time.Hour)
	for i := range 20 {
		f.code(t, fmt.Sprintf("user%d@example.com", i))
	}
	f.request(t, "/v1/code", "", map[string]string{"email": email}, 429)
}

func TestSignInRejectsUntrustedInput(t *testing.T) {
	f := newHubFixture(t)
	for _, email := range []string{"", "person", "Alice <alice@example.com>", "a@example.com\r\nBcc: b@example.com", "a@example.org,b@example.org"} {
		f.request(t, "/v1/code", "", map[string]string{"email": email}, 400)
	}
	f.request(t, "/v1/code", "", map[string]string{"email": "alice@example.com", "extra": "canary"}, 400)
	f.request(t, "/v1/code", "", map[string]string{"email": strings.Repeat("a", 5000)}, 400)
	req := httptest.NewRequest(http.MethodPost, "/v1/code", strings.NewReader(`{"email":"alice@example.com"}`))
	req.Header.Set("Origin", "https://example.org")
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	if w.Code != 403 || f.lastCode != "" {
		t.Fatal("untrusted request caused an email")
	}
	f.failCode = true
	body := f.request(t, "/v1/code", "", map[string]string{"email": "alice@example.com"}, 503)
	for _, secret := range []string{"canary", f.lastEmail, f.lastCode} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatal("delivery errors must not reveal SMTP details or codes")
		}
	}
	for _, device := range []string{"", strings.Repeat("F", 64), strings.Repeat("g", 64), strings.Repeat("1", 63)} {
		f.request(t, "/v1/login", "", map[string]string{"email": f.lastEmail, "code": f.lastCode, "device": device}, 400)
	}
	f.request(t, "/v1/login", "", map[string]string{"email": f.lastEmail, "code": f.lastCode, "device": newID() + newID()}, 401)
}

func TestConcurrentLoginConsumesCodeOnce(t *testing.T) {
	f := newHubFixture(t)
	email := "host@example.com"
	code := f.code(t, email)
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 8 {
		wg.Go(func() {
			body, _ := json.Marshal(map[string]string{"email": email, "code": code, "device": newID() + newID()})
			w := httptest.NewRecorder()
			f.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/login", bytes.NewReader(body)))
			if w.Code == 200 {
				successes.Add(1)
			} else if w.Code != 401 {
				t.Errorf("unexpected status %d", w.Code)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("the same code created %d sessions", successes.Load())
	}
}
