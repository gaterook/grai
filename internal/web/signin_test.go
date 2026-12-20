package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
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

	// The same link does not sign in a second browser, and the browser that used it gets
	// sent to its page without a token (TestUsedSignInLinkGivesNoToken).
	if code, cookies := getNoSession(t, link); code != http.StatusGone || cookies != 0 {
		t.Fatalf("a used sign-in link must not sign in again: status %d, %d cookies", code, cookies)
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

}

// G-11 rotation: a fresh sign-in always starts a new session with a new token and ends
// the session the browser's cookie named, so copies of the old cookie stop working.
func TestSignInRotatesTheSession(t *testing.T) {
	_, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	baseURL, _ := url.Parse(base)
	cookieOf := func() string {
		t.Helper()
		for _, c := range jar.Cookies(baseURL) {
			if c.Name == srv.sessionCookieName() {
				return c.Value
			}
		}
		t.Fatal("no session cookie")
		return ""
	}
	tokenA := signIn(t, srv, client, "/console")
	cookieA := cookieOf()
	tokenB := signIn(t, srv, client, "/approvals")
	cookieB := cookieOf()
	if cookieB == cookieA || tokenB == tokenA {
		t.Fatalf("a second sign-in must rotate the session: same cookie %v, same token %v", cookieB == cookieA, tokenB == tokenA)
	}
	srv.sessMu.Lock()
	sessions := len(srv.sessions)
	srv.sessMu.Unlock()
	if sessions != 1 {
		t.Fatalf("the old session must end: %d sessions", sessions)
	}
	status := func(cookie, token string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+"/api/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: srv.sessionCookieName(), Value: cookie})
		req.Header.Set(csrfHeaderName, token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for name, code := range map[string]int{
		"old cookie, old token": status(cookieA, tokenA),
		"old cookie, new token": status(cookieA, tokenB),
		"new cookie, old token": status(cookieB, tokenA),
	} {
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("%s: status %d, want a refusal", name, code)
		}
	}
	if code := status(cookieB, tokenB); code != http.StatusOK {
		t.Fatalf("new cookie and token: status %d", code)
	}
}

// G-11 restore: a used or expired link opened again by a signed-in browser leads to its
// page with 303, no token and no page; without a session it is gone (410).
func TestUsedSignInLinkGivesNoToken(t *testing.T) {
	ctx := context.Background()
	_, srv, _ := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	browser := &http.Client{Jar: jar, CheckRedirect: noRedirect}
	link, err := srv.OneTimeSignInURL(ctx, "/approvals?id=ap_used")
	if err != nil {
		t.Fatal(err)
	}
	csrf, _ := openSignInPage(t, browser, link)
	expired, err := srv.OneTimeSignInURL(ctx, "/connections/cn_x")
	if err != nil {
		t.Fatal(err)
	}
	expireSignInLink(t, srv, expired)

	for spent, target := range map[string]string{link: "/approvals?id=ap_used", expired: "/connections/cn_x"} {
		resp, err := browser.Get(spent)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != target {
			t.Fatalf("a spent link in a signed-in browser: status %d, Location %q, want 303 to %s", resp.StatusCode, resp.Header.Get("Location"), target)
		}
		if body != "" || strings.Contains(body, "grai-signin") || strings.Contains(body, csrf) || len(resp.Cookies()) != 0 {
			t.Fatalf("a spent link must give no token, page or cookie: %q", body)
		}
		resp, err = (&http.Client{CheckRedirect: noRedirect}).Get(spent)
		if err != nil {
			t.Fatal(err)
		}
		body = readBody(t, resp)
		if resp.StatusCode != http.StatusGone || !strings.Contains(body, "This one-time link has expired or was already used.") ||
			strings.Contains(body, csrf) || len(resp.Cookies()) != 0 {
			t.Fatalf("a spent link without a session: status %d: %q", resp.StatusCode, body)
		}
	}
	// The browser's session still works with the token its page stored.
	srv.sessMu.Lock()
	sessions := len(srv.sessions)
	srv.sessMu.Unlock()
	if sessions != 1 {
		t.Fatalf("opening a spent link must not start or end sessions: %d", sessions)
	}
}

// G-11 cookie: the session cookie is named after the page's port, and a sign-in expires
// every other GRAI session cookie the browser sends, the legacy one included.
func TestSessionCookieNameCarriesThePort(t *testing.T) {
	ctx := context.Background()
	_, srv, base := newSignInTestServer(t)
	want := "grai_session_" + strconv.Itoa(srv.Port())
	if srv.sessionCookieName() != want {
		t.Fatalf("cookie name %q, want %q", srv.sessionCookieName(), want)
	}
	link, err := srv.OneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*http.Cookie{
		{Name: "grai_session", Value: "legacy"},
		{Name: "grai_session_1", Value: "earlier-port"},
		{Name: "grai_session_1", Value: "duplicate"},
		{Name: "other_app", Value: "keep"},
	} {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(t, resp)
	set := map[string]*http.Cookie{}
	for _, c := range resp.Cookies() {
		if set[c.Name] != nil {
			t.Fatalf("cookie %s set twice", c.Name)
		}
		set[c.Name] = c
	}
	session := set[want]
	if len(set) != 3 || session == nil || session.Value == "" || session.MaxAge != 0 || !session.HttpOnly ||
		session.SameSite != http.SameSiteStrictMode || session.Path != "/" {
		t.Fatalf("sign-in cookies: %v", resp.Header.Values("Set-Cookie"))
	}
	for _, name := range []string{"grai_session", "grai_session_1"} {
		if c := set[name]; c == nil || c.MaxAge >= 0 || c.Value != "" || c.Path != "/" {
			t.Fatalf("the sign-in must expire %s: %v", name, resp.Header.Values("Set-Cookie"))
		}
	}

	// Only the port's own cookie is a session.
	page := func(cookie *http.Cookie) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+"/console", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readBody(t, resp)
		return resp.StatusCode
	}
	if code := page(&http.Cookie{Name: want, Value: session.Value}); code != http.StatusOK {
		t.Fatalf("the port's cookie: status %d", code)
	}
	for _, name := range []string{"grai_session", "grai_session_" + strconv.Itoa(srv.Port()+1), "grai_session_0" + strconv.Itoa(srv.Port())} {
		if code := page(&http.Cookie{Name: name, Value: session.Value}); code != http.StatusUnauthorized {
			t.Fatalf("cookie %s must not be a session: status %d", name, code)
		}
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

// G-11 Host check: GRAI answers only requests made to its own address, 127.0.0.1 or
// localhost with its own port written exactly. Others get 421 before anything else
// happens: no page, no sign-in, no API.
func TestHostHeaderMustNameGRAIsPort(t *testing.T) {
	ctx := context.Background()
	_, srv, base := newSignInTestServer(t)
	p := strconv.Itoa(srv.Port())
	next := strconv.Itoa(srv.Port() + 1)
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	csrf := signIn(t, srv, browser, "/console")
	baseURL, _ := url.Parse(base)
	// The table goes to the handler of the running server, so that the Host header can be
	// anything, even empty; a few requests go through the network as well.
	h := srv.routes()
	do := func(host, path string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		for _, c := range jar.Cookies(baseURL) {
			req.AddCookie(c)
		}
		req.Header.Set(csrfHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusMisdirectedRequest && len(rec.Result().Cookies()) != 0 {
			t.Fatalf("Host %q: a refusal set a cookie", host)
		}
		return rec.Code
	}
	// No spare connections: the server's shutdown would wait for them.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for host, want := range map[string]int{"127.0.0.1:" + p: http.StatusOK, "localhost:" + p: http.StatusOK, "127.0.0.1:" + next: http.StatusMisdirectedRequest} {
		req, err := http.NewRequest(http.MethodGet, base+"/api/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		for _, c := range jar.Cookies(baseURL) {
			req.AddCookie(c)
		}
		req.Header.Set(csrfHeaderName, csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readBody(t, resp)
		if resp.StatusCode != want {
			t.Fatalf("Host %q over the network: status %d, want %d", host, resp.StatusCode, want)
		}
	}
	for _, host := range []string{"127.0.0.1:" + p, "localhost:" + p, "LOCALHOST:" + p, "LocalHost:" + p} {
		for _, path := range []string{"/console", "/api/status"} {
			if code := do(host, path); code != http.StatusOK {
				t.Fatalf("Host %q %s: status %d, want 200", host, path, code)
			}
		}
	}
	for _, host := range []string{
		"127.0.0.1", "localhost", "127.0.0.1:1", "127.0.0.1:" + next, "localhost:" + next, "[::1]:" + p, "[::1]",
		"127.0.0.1.:" + p, "localhost.:" + p, "evil.example:" + p, "127.0.0.1.nip.io:" + p, "127.0.0.1:0" + p,
		"127.0.0.1:+" + p, "127.0.0.1: " + p, "127.0.0.2:" + p, "0.0.0.0:" + p, "localhoſt:" + p, "Klocalhost:" + p,
		"127.0.0.1:" + p + ":" + p, "127.0.0.1:", ":" + p, "[127.0.0.1]:" + p, "]localhost", "[::1", "",
	} {
		for _, path := range []string{"/console", "/api/status"} {
			if code := do(host, path); code != http.StatusMisdirectedRequest {
				t.Fatalf("Host %q %s: status %d, want 421", host, path, code)
			}
		}
	}
	// A sign-in link sent to another host is refused before it is used.
	link, err := srv.OneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	if code := do("127.0.0.1:"+next, "/t/"+signInLinkID(t, link)); code != http.StatusMisdirectedRequest {
		t.Fatalf("a sign-in link through another port: status %d", code)
	}
	if code, cookies := getNoSession(t, link); code != http.StatusOK || cookies != 1 {
		t.Fatalf("the link must still work at GRAI's address: status %d, %d cookies", code, cookies)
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
	req.AddCookie(&http.Cookie{Name: srv.sessionCookieName(), Value: id})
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
	req.AddCookie(&http.Cookie{Name: srv.sessionCookieName(), Value: id})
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
