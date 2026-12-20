package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

// storeSignInKind is the kind that sign-in tickets had in grai.db's form_tickets. The
// server neither writes nor reads such rows; the tests plant them.
const storeSignInKind = "signin"

// signInLinkID returns the id of a sign-in link.
func signInLinkID(t *testing.T, link string) string {
	t.Helper()
	i := strings.LastIndex(link, "/t/")
	if i < 0 || link[i+3:] == "" {
		t.Fatalf("not a sign-in link: %s", link)
	}
	return link[i+3:]
}

// expireSignInLink makes a sign-in link expire now.
func expireSignInLink(t *testing.T, srv *Server, link string) {
	t.Helper()
	srv.linkMu.Lock()
	defer srv.linkMu.Unlock()
	l, ok := srv.signInLinks[signInLinkID(t, link)]
	if !ok {
		t.Fatalf("the server does not know %s", link)
	}
	l.expires = time.Now().Add(-time.Second)
}

func newSignInTestServer(t *testing.T) (*ops.Engine, *Server, string) {
	t.Helper()
	ctx := context.Background()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	t.Cleanup(func() { eng.Close(ctx) })
	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(ctx) })
	base, err := srv.EnsureStarted()
	if err != nil {
		t.Fatalf("EnsureStarted: %v", err)
	}
	return eng, srv, base
}

func TestSignInLinkWorksOnceAndOnlyForLocalPages(t *testing.T) {
	ctx := context.Background()
	_, srv, base := newSignInTestServer(t)

	for _, target := range []string{"", "console", "//evil.example/x", "http://evil.example/", "/\\evil.example", "/console\r\nX: y"} {
		if _, err := srv.OneTimeSignInURL(ctx, target); err == nil {
			t.Fatalf("expected a sign-in link to %q to be refused", target)
		}
	}

	link, err := srv.OneTimeSignInURL(ctx, "/approvals?id=ap_x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, base+"/t/") {
		t.Fatalf("unexpected sign-in link %s", link)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf, target := openSignInPage(t, client, link)
	if target != "/approvals?id=ap_x" {
		t.Fatalf("expected the sign-in page to lead to the approval, got %q", target)
	}
	srv.sessMu.Lock()
	if len(srv.sessions) != 1 {
		t.Fatalf("expected one session after sign-in, got %d", len(srv.sessions))
	}
	for _, sess := range srv.sessions {
		if sess.csrf != csrf {
			t.Fatal("the sign-in page must hand over the session's own CSRF token")
		}
	}
	srv.sessMu.Unlock()

	// The same link does not sign in a second browser.
	if code, cookies := getNoSession(t, link); code != http.StatusGone || cookies != 0 {
		t.Fatalf("a used sign-in link must not sign in again: status %d, %d cookies", code, cookies)
	}
	// The browser that used it, opening it again, gets its own token back and the page.
	if again, target := openSignInPage(t, client, link); again != csrf || target != "/approvals?id=ap_x" {
		t.Fatalf("expected a repeated open to restore the session's token and lead to the approval, got %q", target)
	}

	// An expired link does not sign in either.
	expired, err := srv.OneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	expireSignInLink(t, srv, expired)
	if code, cookies := getNoSession(t, expired); code != http.StatusGone || cookies != 0 {
		t.Fatalf("an expired sign-in link must not sign in: status %d, %d cookies", code, cookies)
	}

	// A browser that is already signed in keeps its session when GRAI opens another page.
	srv.sessMu.Lock()
	before := len(srv.sessions)
	srv.sessMu.Unlock()
	second, err := srv.OneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := openSignInPage(t, client, second)
	srv.sessMu.Lock()
	after := len(srv.sessions)
	srv.sessMu.Unlock()
	if again != csrf || before != 1 || after != 1 {
		t.Fatalf("expected the signed-in browser to reuse its session: sessions %d -> %d, same token %v", before, after, again == csrf)
	}
}

func TestEverySignInHasItsOwnCSRFToken(t *testing.T) {
	_, srv, base := newSignInTestServer(t)

	jarA, _ := cookiejar.New(nil)
	clientA := &http.Client{Jar: jarA}
	csrfA := signIn(t, srv, clientA, "/console")
	jarB, _ := cookiejar.New(nil)
	clientB := &http.Client{Jar: jarB}
	csrfB := signIn(t, srv, clientB, "/console")
	if csrfA == csrfB {
		t.Fatal("two sign-ins must not share a CSRF token")
	}

	post := func(client *http.Client, csrf string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/api/connections/health", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(clientB, csrfA); code != http.StatusForbidden {
		t.Fatalf("another session's CSRF token must be refused, got %d", code)
	}
	if code := post(clientB, csrfB); code != http.StatusOK {
		t.Fatalf("the session's own CSRF token must be accepted, got %d", code)
	}
}

func TestOnlyConnectionFormTicketsCarrySecrets(t *testing.T) {
	ctx := context.Background()
	eng, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/console")

	req, _ := http.NewRequest(http.MethodPost, base+"/api/form-tickets", strings.NewReader(`{"kind":"signin","type":"/console"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeaderName, csrf)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("the page must not mint other ticket kinds, got %d", resp.StatusCode)
	}

	ft, err := eng.CreateFormTicket(ctx, "loopback", storeSignInKind, "/console", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, nil); err == nil {
		t.Fatal("a sign-in ticket must not carry secrets")
	}
	if got, err := eng.Store().GetFormTicket(ctx, ft.Ticket); err != nil || got.Consumed {
		t.Fatalf("a refused ticket must stay unused, got %+v, %v", got, err)
	}
}

func TestRequestsForAnotherHostAreRefused(t *testing.T) {
	_, _, base := newSignInTestServer(t)
	// No spare connections: the server's shutdown would wait for them.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for host, want := range map[string]int{
		"evil.example":       http.StatusMisdirectedRequest,
		"evil.example:80":    http.StatusMisdirectedRequest,
		"127.0.0.1.nip.io:1": http.StatusMisdirectedRequest,
		"localhost:1":        http.StatusUnauthorized,
		"127.0.0.1:1":        http.StatusUnauthorized,
		"[::1]:1":            http.StatusUnauthorized,
		"[::1":               http.StatusMisdirectedRequest,
		"]localhost":         http.StatusMisdirectedRequest,
	} {
		req, err := http.NewRequest(http.MethodGet, base+"/console", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("Host %q: expected %d, got %d", host, want, resp.StatusCode)
		}
	}
}

func TestSessionsAreBoundedAndExpire(t *testing.T) {
	srv := &Server{}
	var first string
	for i := 0; i < maxSessions+5; i++ {
		id, _, err := srv.newSession()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = id
		}
	}
	if len(srv.sessions) != maxSessions {
		t.Fatalf("expected at most %d sessions, got %d", maxSessions, len(srv.sessions))
	}
	if _, ok := srv.sessions[first]; ok {
		t.Fatal("expected the least recently used session to be dropped")
	}

	id, _, err := srv.newSession()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/console", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: id})
	if _, ok := srv.sessionFromRequest(req); !ok {
		t.Fatal("expected a fresh session to be valid")
	}
	srv.sessions[id].lastSeen = time.Now().Add(-sessionIdleTimeout - time.Minute)
	if _, ok := srv.sessionFromRequest(req); ok {
		t.Fatal("expected an idle session to expire")
	}
	if _, ok := srv.sessions[id]; ok {
		t.Fatal("expected the expired session to be removed")
	}

	id, _, _ = srv.newSession()
	srv.sessions[id].created = time.Now().Add(-sessionMaxAge - time.Minute)
	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1/console", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: id})
	if _, ok := srv.sessionFromRequest(req); ok {
		t.Fatal("expected a session past its maximum age to expire")
	}
}

// Store M1: sign-in links live only in the web server's memory. A row in grai.db never
// signs a browser in, whoever wrote it, and the links GRAI makes never reach grai.db, so
// a program that reads it cannot race the person's browser to one.
func TestSignInLinksLiveOnlyInMemory(t *testing.T) {
	ctx := context.Background()
	eng, srv, base := newSignInTestServer(t)
	db := eng.Store().DB()
	countTickets := func(where string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM form_tickets`+where, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A sign-in row planted by a program that can write grai.db, raw or through the engine.
	const planted = "ft_planted0000000000000000"
	if _, err := db.ExecContext(ctx, `INSERT INTO form_tickets(id, client_id, kind, target_id, field, consumed, created_at, expires_at)
		VALUES(?, 'loopback', ?, '/console', '', 0, 0, 9999999999999)`, planted, storeSignInKind); err != nil {
		t.Fatal(err)
	}
	viaEngine, err := eng.CreateFormTicket(ctx, "loopback", storeSignInKind, "/approvals", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	signedIn := &http.Client{Jar: jar}
	csrf := signIn(t, srv, signedIn, "/console")
	for _, id := range []string{planted, viaEngine.Ticket} {
		for _, client := range []*http.Client{{}, signedIn} {
			resp, err := client.Get(base + "/t/" + id)
			if err != nil {
				t.Fatal(err)
			}
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusGone {
				t.Fatalf("a planted sign-in row %s: status %d", id, resp.StatusCode)
			}
			if len(resp.Cookies()) != 0 || resp.Header.Get("Set-Cookie") != "" || strings.Contains(body, "grai-signin") ||
				strings.Contains(body, "csrf") || strings.Contains(body, csrf) {
				t.Fatalf("a planted sign-in row %s gave a cookie or a token: %q", id, body)
			}
		}
	}
	srv.sessMu.Lock()
	sessions := len(srv.sessions)
	srv.sessMu.Unlock()
	if sessions != 1 {
		t.Fatalf("planted rows made %d sessions", sessions-1)
	}

	// The links GRAI makes never reach grai.db.
	before := countTickets("")
	link, err := srv.OneTimeSignInURL(ctx, "/approvals?id=ap_m1")
	if err != nil {
		t.Fatal(err)
	}
	id := signInLinkID(t, link)
	if n := countTickets(` WHERE id = ? OR target_id = ?`, id, "/approvals?id=ap_m1"); n != 0 || countTickets("") != before {
		t.Fatalf("a sign-in link reached grai.db: %d rows with its id or target", n)
	}
	if _, err := eng.Store().GetFormTicket(ctx, id); err == nil {
		t.Fatal("grai.db knows the sign-in link")
	}
	if len(id) != 64 {
		t.Fatalf("a sign-in link's id carries 256 random bits, got %q", id)
	}

	// The link works once, in one browser.
	freshJar, _ := cookiejar.New(nil)
	fresh := &http.Client{Jar: freshJar}
	if _, target := openSignInPage(t, fresh, link); target != "/approvals?id=ap_m1" {
		t.Fatalf("the link leads to %q", target)
	}
	if code, cookies := getNoSession(t, link); code != http.StatusGone || cookies != 0 {
		t.Fatalf("a used link: status %d, %d cookies", code, cookies)
	}
	// An id GRAI never made is unknown, and so is an unused link once GRAI's page has
	// stopped: the links die with the address.
	if code, cookies := getNoSession(t, base+"/t/"+strings.Repeat("0", 64)); code != http.StatusNotFound || cookies != 0 {
		t.Fatalf("an unknown link: status %d, %d cookies", code, cookies)
	}
	unused, err := srv.OneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(ctx); err != nil {
		t.Fatal(err)
	}
	restarted, err := srv.EnsureStarted()
	if err != nil {
		t.Fatal(err)
	}
	if code, cookies := getNoSession(t, restarted+"/t/"+signInLinkID(t, unused)); code != http.StatusNotFound || cookies != 0 {
		t.Fatalf("a link from before a restart: status %d, %d cookies", code, cookies)
	}
}

func TestSignInLinksAreBounded(t *testing.T) {
	srv := &Server{}
	now := time.Now()
	srv.addSignInLink("first", "/console", now)
	for i := 0; i < maxSignInLinks+10; i++ {
		srv.addSignInLink(fmt.Sprintf("link-%d", i), "/console", now.Add(time.Duration(i+1)*time.Millisecond))
	}
	if len(srv.signInLinks) != maxSignInLinks {
		t.Fatalf("the server remembers %d links, want at most %d", len(srv.signInLinks), maxSignInLinks)
	}
	if _, state := srv.useSignInLink("first", now); state != signInLinkUnknown {
		t.Fatal("the oldest link must be forgotten first")
	}
	newest := fmt.Sprintf("link-%d", maxSignInLinks+9)
	if target, state := srv.useSignInLink(newest, now); state != signInLinkFresh || target != "/console" {
		t.Fatalf("the newest link: %q %v", target, state)
	}
	if _, state := srv.useSignInLink(newest, now); state != signInLinkSpent {
		t.Fatal("a link works once")
	}

	// A link is spent when it expires, and forgotten a while after.
	srv = &Server{}
	srv.addSignInLink("old", "/console", now)
	if _, state := srv.useSignInLink("old", now.Add(signInTicketTTL)); state != signInLinkSpent {
		t.Fatal("a link must expire after its time")
	}
	srv.addSignInLink("new", "/console", now.Add(signInTicketTTL+spentSignInLinkMemory+time.Second))
	if _, state := srv.useSignInLink("old", now); state != signInLinkUnknown || len(srv.signInLinks) != 1 {
		t.Fatalf("a link long expired must be forgotten: %d links", len(srv.signInLinks))
	}
	if _, state := srv.useSignInLink("", now); state != signInLinkUnknown {
		t.Fatal("an empty id is no link")
	}
}
