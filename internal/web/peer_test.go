package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
)

// The users of the peer check's tests: GRAI runs as testUID, and otherUID is another
// user of the computer. No test asks the system about another user's sockets.
const (
	testUID  = 501
	otherUID = 4242
)

// fakePeerLookup stands in for the system's lookup of who made a connection. It gives
// the answer it was set to, after failing failFirst calls, and records each call.
type fakePeerLookup struct {
	mu        sync.Mutex
	uid       uint32
	found     bool
	err       error
	failFirst int
	calls     int
	clients   []string
}

func (f *fakePeerLookup) set(uid uint32, found bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uid, f.found, f.err = uid, found, err
}

func (f *fakePeerLookup) failNext(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failFirst = n
}

func (f *fakePeerLookup) lookup(server, client *net.TCPAddr) (uint32, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.clients = append(f.clients, client.String())
	if f.failFirst > 0 {
		f.failFirst--
		return 0, false, errors.New("test: the socket list changed while it was read")
	}
	return f.uid, f.found, f.err
}

func (f *fakePeerLookup) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// selfTestRecorder stands in for the system's self-test: it returns the errors it was
// given, one per run and then nil, and records the address of each run.
type selfTestRecorder struct {
	mu    sync.Mutex
	errs  []error
	addrs []string
}

func (r *selfTestRecorder) run(server *net.TCPAddr) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addrs = append(r.addrs, server.String())
	if len(r.errs) == 0 {
		return nil
	}
	err := r.errs[0]
	r.errs = r.errs[1:]
	return err
}

func (r *selfTestRecorder) failNext(errs ...error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = errs
}

func (r *selfTestRecorder) runs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.addrs...)
}

// newPeerTestServer makes GRAI's page with the system parts of the peer check
// replaced: GRAI runs as testUID on a system other than Windows, lookups ask f, and the
// self-test is st. It does not start the page.
func newPeerTestServer(t *testing.T, f *fakePeerLookup, st *selfTestRecorder) *Server {
	t.Helper()
	ctx := context.Background()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(ctx) })
	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(ctx) })
	srv.peerHooks = peerHooks{goos: "linux", uid: testUID, lookup: f.lookup, selfTest: st.run}
	return srv
}

func startPage(t *testing.T, srv *Server) string {
	t.Helper()
	base, err := srv.EnsureStarted()
	if err != nil {
		t.Fatalf("EnsureStarted: %v", err)
	}
	return base
}

// freshConnection returns a client whose every request goes on a new connection.
func freshConnection() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// getStatus requests a page on a new connection and returns its status.
func getStatus(t *testing.T, rawURL string) int {
	t.Helper()
	resp, err := freshConnection().Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	readBody(t, resp)
	return resp.StatusCode
}

// stubConn is a connection with addresses and nothing else.
type stubConn struct {
	net.Conn
	local, remote net.Addr
}

func (c stubConn) LocalAddr() net.Addr  { return c.local }
func (c stubConn) RemoteAddr() net.Addr { return c.remote }

// G-11 peer check: the user who runs GRAI and root (whose relays, such as WSL's,
// forward the person's own browser) are let in; any other user is refused; a socket
// that is not found is let in; a failed lookup lets the connection in unchecked and
// marks the check degraded (OD-5).
func TestPeerVerdict(t *testing.T) {
	lookupErr := errors.New("test: the socket table cannot be read")
	rows := []struct {
		name  string
		self  uint32
		uid   uint32
		found bool
		err   error
		want  peerVerdict
	}{
		{"found, this user", testUID, testUID, true, nil, peerAllow},
		{"found, root", testUID, 0, true, nil, peerAllow},
		{"found, another user", testUID, otherUID, true, nil, peerRefuse},
		{"found, the user next to this one", testUID, testUID + 1, true, nil, peerRefuse},
		{"found, the overflow user of another user namespace", testUID, 65534, true, nil, peerRefuse},
		{"not found", testUID, 0, false, nil, peerAllow},
		{"not found, with another user's uid", testUID, otherUID, false, nil, peerAllow},
		{"lookup error", testUID, 0, false, lookupErr, peerAllowUnchecked},
		{"lookup error beside another user's uid", testUID, otherUID, true, lookupErr, peerAllowUnchecked},
		{"GRAI run by root, root", 0, 0, true, nil, peerAllow},
		{"GRAI run by root, another user", 0, otherUID, true, nil, peerRefuse},
	}
	for _, row := range rows {
		if got := judgePeer(row.self, row.uid, row.found, row.err); got != row.want {
			t.Errorf("%s: verdict %d, want %d", row.name, got, row.want)
		}
	}

	// The same rows through a guard, which also keeps the counts for status and doctor.
	server := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	client := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
	conn := stubConn{local: server, remote: client}
	for _, row := range rows {
		f := &fakePeerLookup{}
		f.set(row.uid, row.found, row.err)
		g := &peerGuard{mode: PeerCheckActive, uid: row.self, lookup: f.lookup}
		if got := g.allows(conn); got != (row.want != peerRefuse) {
			t.Errorf("%s through a guard: allowed %v", row.name, got)
		}
		st := g.state()
		wantRefused, wantFailures, wantCalls := 0, 0, 1
		switch row.want {
		case peerRefuse:
			wantRefused = 1
		case peerAllowUnchecked:
			wantFailures, wantCalls = 1, peerLookupAttempts
		}
		if st.Mode != PeerCheckActive || st.Refused != wantRefused || st.LookupFailures != wantFailures ||
			st.Degraded != (wantFailures > 0) || (wantFailures > 0) != (st.LastLookupError == lookupErr.Error()) {
			t.Errorf("%s through a guard: state %+v", row.name, st)
		}
		if f.count() != wantCalls || f.clients[0] != client.String() {
			t.Errorf("%s through a guard: %d lookups of %v, want %d of %s", row.name, f.count(), f.clients, wantCalls, client)
		}
	}

	// A connection that is not TCP has no socket to look up: let in unchecked.
	f := &fakePeerLookup{}
	f.set(otherUID, true, nil)
	g := &peerGuard{mode: PeerCheckActive, uid: testUID, lookup: f.lookup}
	if !g.allows(stubConn{local: &net.UnixAddr{Name: "/tmp/x", Net: "unix"}, remote: client}) || f.count() != 0 {
		t.Fatal("a connection that is not TCP must be let in without a lookup")
	}
	if st := g.state(); !st.Degraded || st.LookupFailures != 1 || st.LastLookupError == "" {
		t.Fatalf("a connection that is not TCP must mark the check degraded: %+v", st)
	}
	// A check that is off or not needed asks nobody.
	for _, mode := range []string{PeerCheckOff, PeerCheckNotNeeded} {
		g := &peerGuard{mode: mode, uid: testUID, lookup: f.lookup}
		if !g.allows(conn) || f.count() != 0 {
			t.Fatalf("a check that is %s must let every connection in without a lookup", mode)
		}
	}
}

// G-11 peer check: a connection that another user made gets 403 with the refusal and
// nothing else, on every page, API and sign-in route, and with a wrong Host header too,
// because the check comes before the Host check. Nothing it asked for happens.
func TestPeerRefusalMessage(t *testing.T) {
	ctx := context.Background()
	f := &fakePeerLookup{}
	f.set(testUID, true, nil)
	srv := newPeerTestServer(t, f, &selfTestRecorder{})
	base := startPage(t, srv)
	p := strconv.Itoa(srv.Port())
	baseURL, _ := url.Parse(base)

	// The person signs in on connections of their own, and GRAI holds an unused sign-in
	// link.
	browser := newJarClient(t)
	csrf := signIn(t, srv, browser, "/console")
	link, err := srv.oneTimeSignInURL(ctx, "/approvals")
	if err != nil {
		t.Fatal(err)
	}
	sessions := func() int {
		srv.sessMu.Lock()
		defer srv.sessMu.Unlock()
		return len(srv.sessions)
	}
	before := sessions()

	// From now on every new connection is another user's. It brings the person's cookie
	// and token, as if it had stolen them. The client would keep its connections open:
	// the refusal closes each one.
	f.set(otherUID, true, nil)
	keepAlive := &http.Transport{}
	t.Cleanup(keepAlive.CloseIdleConnections)
	other := &http.Client{
		Transport:     keepAlive,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	refused := 0
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/console"},
		{http.MethodGet, "/approvals"},
		{http.MethodGet, "/approvals?id=ap_x"},
		{http.MethodGet, "/connect?type=postgres"},
		{http.MethodGet, "/connections/conn_x"},
		{http.MethodGet, "/assets/integrations/postgres.svg"},
		{http.MethodGet, "/nowhere"},
		{http.MethodGet, "/api/status"},
		{http.MethodGet, "/api/approvals"},
		{http.MethodGet, "/api/connections"},
		{http.MethodGet, "/api/catalog"},
		{http.MethodPost, "/api/form-tickets"},
		{http.MethodPost, "/api/approvals/ap_x/decide"},
		{http.MethodGet, "/t/" + signInLinkID(t, link)},
	} {
		for _, host := range []string{"127.0.0.1:" + p, "localhost:" + p, "evil.example:" + p, "127.0.0.1:1", "[::1]:" + p} {
			var body io.Reader
			if target.method == http.MethodPost {
				body = strings.NewReader(`{"decision":"approve","via":"app"}`)
			}
			req, err := http.NewRequest(target.method, base+target.path, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			for _, c := range browser.Jar.Cookies(baseURL) {
				req.AddCookie(c)
			}
			req.Header.Set(csrfHeaderName, csrf)
			req.Header.Set("Content-Type", "application/json")
			resp, err := other.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got := readBody(t, resp)
			if resp.StatusCode != http.StatusForbidden || got != peerRefusal+"\n" {
				t.Fatalf("%s %s with Host %q from another user: status %d, body %q", target.method, target.path, host, resp.StatusCode, got)
			}
			if len(resp.Cookies()) != 0 || resp.Header.Get("Location") != "" || !resp.Close {
				t.Fatalf("%s %s with Host %q from another user: cookies %v, Location %q, closed %v",
					target.method, target.path, host, resp.Cookies(), resp.Header.Get("Location"), resp.Close)
			}
			refused++
		}
	}
	if st := srv.PeerCheckState(); st.Mode != PeerCheckActive || st.Refused != refused || st.Degraded {
		t.Fatalf("after %d refused connections: %+v", refused, st)
	}
	if sessions() != before {
		t.Fatalf("refused connections changed the sessions: %d, before %d", sessions(), before)
	}

	// The refused requests used nothing: the sign-in link still works on the person's own
	// connection, and there the Host check still answers a wrong Host header.
	f.set(testUID, true, nil)
	if _, target := openSignInPage(t, newJarClient(t), link); target != "/approvals" {
		t.Fatalf("the sign-in link leads to %q", target)
	}
	if code := getStatus(t, base+"/console"); code != http.StatusUnauthorized {
		t.Fatalf("this user without a session: status %d, want 401", code)
	}
	// A root relay's connection is served, and so is one whose socket is not found.
	for _, answer := range []struct {
		uid   uint32
		found bool
	}{{0, true}, {0, false}} {
		f.set(answer.uid, answer.found, nil)
		if code := getStatus(t, base+"/console"); code != http.StatusUnauthorized {
			t.Fatalf("a connection with lookup %+v: status %d, want 401", answer, code)
		}
	}
	f.set(testUID, true, nil)
	req, _ := http.NewRequest(http.MethodGet, base+"/console", nil)
	req.Host = "127.0.0.1:1"
	resp, err := freshConnection().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(t, resp); resp.StatusCode != http.StatusMisdirectedRequest || strings.Contains(body, peerRefusal) {
		t.Fatalf("this user with a wrong Host: status %d, body %q", resp.StatusCode, body)
	}
}

// G-11 peer check: the verdict is decided once per connection. Requests on one
// keep-alive connection make one lookup and keep the first answer; a new connection is
// looked up anew.
func TestPeerVerdictOncePerConnection(t *testing.T) {
	f := &fakePeerLookup{}
	f.set(testUID, true, nil)
	srv := newPeerTestServer(t, f, &selfTestRecorder{})
	base := startPage(t, srv)
	browser := newJarClient(t)
	csrf := signIn(t, srv, browser, "/console")

	transport := &http.Transport{MaxConnsPerHost: 1}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: browser.Jar}
	conns := map[string]bool{}
	reused := 0
	get := func(want int) {
		t.Helper()
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			conns[info.Conn.LocalAddr().String()] = true
			if info.Reused {
				reused++
			}
		}}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, base+"/api/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(csrfHeaderName, csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if body := readBody(t, resp); resp.StatusCode != want {
			t.Fatalf("status %d, want %d: %.200s", resp.StatusCode, want, body)
		}
	}
	before := f.count()
	for i := 0; i < 5; i++ {
		get(http.StatusOK)
	}
	if len(conns) != 1 || reused != 4 {
		t.Fatalf("the requests did not share one connection: %d connections, %d reused", len(conns), reused)
	}
	if n := f.count() - before; n != 1 {
		t.Fatalf("five requests on one connection made %d lookups, want 1", n)
	}
	// The connection keeps its verdict.
	f.set(otherUID, true, nil)
	get(http.StatusOK)
	if n := f.count() - before; n != 1 || len(conns) != 1 {
		t.Fatalf("a request on a decided connection made a lookup: %d lookups, %d connections", n, len(conns))
	}
	// A new connection is looked up, and refused now.
	if code := getStatus(t, base+"/console"); code != http.StatusForbidden {
		t.Fatalf("another user's new connection: status %d, want 403", code)
	}
	if n := f.count() - before; n != 2 {
		t.Fatalf("a new connection must be looked up: %d lookups in all, want 2", n)
	}
}

// OD-5: when the self-test fails as the page starts, the check is off for this run,
// with the reason kept for status and doctor, and the page serves every connection
// without asking who made it. A self-test that fails and then passes turns it on.
func TestPeerSelfTestFailureTurnsTheCheckOff(t *testing.T) {
	failure := errors.New("test: the socket table is hidden")
	f := &fakePeerLookup{}
	f.set(otherUID, true, nil) // every lookup would refuse
	st := &selfTestRecorder{errs: []error{failure, failure, failure}}
	srv := newPeerTestServer(t, f, st)
	if state := srv.PeerCheckState(); state.Mode != PeerCheckNotStarted {
		t.Fatalf("before the page starts: %+v", state)
	}
	base := startPage(t, srv)
	if state := srv.PeerCheckState(); state.Mode != PeerCheckOff || state.Reason != failure.Error() {
		t.Fatalf("after a failed self-test: %+v", state)
	}
	runs := st.runs()
	if len(runs) != peerSelfTestAttempts {
		t.Fatalf("self-test runs %v, want %d", runs, peerSelfTestAttempts)
	}
	for _, addr := range runs {
		if addr != "127.0.0.1:"+strconv.Itoa(srv.Port()) {
			t.Fatalf("a self-test ran at %s, not at GRAI's address", addr)
		}
	}
	browser := newJarClient(t)
	csrf := signIn(t, srv, browser, "/console")
	if code := getStatus(t, base+"/console"); code != http.StatusUnauthorized {
		t.Fatalf("a connection while the check is off: status %d, want 401", code)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	req.Header.Set(csrfHeaderName, csrf)
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK {
		t.Fatalf("the API while the check is off: status %d: %.200s", resp.StatusCode, body)
	}
	if n := f.count(); n != 0 {
		t.Fatalf("the check is off, yet it made %d lookups", n)
	}

	// The next start tests again; a self-test that fails once and then passes turns the
	// check on.
	if err := srv.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := srv.PeerCheckState(); state.Mode != PeerCheckNotStarted {
		t.Fatalf("after the page closed: %+v", state)
	}
	st.failNext(failure)
	base = startPage(t, srv)
	if state := srv.PeerCheckState(); state.Mode != PeerCheckActive || state.Reason != "" {
		t.Fatalf("after a self-test that passed on its second run: %+v", state)
	}
	if code := getStatus(t, base+"/console"); code != http.StatusForbidden || f.count() != 1 {
		t.Fatalf("another user's connection once the check is on: status %d, %d lookups", code, f.count())
	}

	// Where the system cannot look connections up, the self-test is not repeated and the
	// reason says so.
	unsupported := &selfTestRecorder{errs: []error{fmt.Errorf("peer self-test: %w", platform.ErrLoopbackPeerUnsupported)}}
	other := newPeerTestServer(t, f, unsupported)
	other.peerHooks.goos = "plan9"
	startPage(t, other)
	if state := other.PeerCheckState(); state.Mode != PeerCheckOff || !strings.Contains(state.Reason, "plan9") || len(unsupported.runs()) != 1 {
		t.Fatalf("on a system without the lookup: %+v after %d self-tests", state, len(unsupported.runs()))
	}
	// Nor does a system without user IDs run it.
	noIDs := &selfTestRecorder{}
	third := newPeerTestServer(t, f, noIDs)
	third.peerHooks.uid = -1
	startPage(t, third)
	if state := third.PeerCheckState(); state.Mode != PeerCheckOff || state.Reason == "" || len(noIDs.runs()) != 0 {
		t.Fatalf("on a system without user IDs: %+v after %d self-tests", state, len(noIDs.runs()))
	}
	if f.count() != 1 {
		t.Fatalf("the servers whose check is off made %d lookups", f.count()-1)
	}
}

// OD-5: a lookup that fails lets the connection in and marks the check degraded, with
// the error for status and doctor. A lookup that fails once and then answers decides on
// its answer.
func TestPeerLookupFailureLetsInAndDegrades(t *testing.T) {
	f := &fakePeerLookup{}
	f.set(0, false, errors.New("test: the socket table cannot be read"))
	srv := newPeerTestServer(t, f, &selfTestRecorder{})
	base := startPage(t, srv)
	if code := getStatus(t, base+"/console"); code != http.StatusUnauthorized {
		t.Fatalf("a connection whose lookup failed: status %d, want 401", code)
	}
	state := srv.PeerCheckState()
	if state.Mode != PeerCheckActive || !state.Degraded || state.LookupFailures != 1 ||
		state.LastLookupError != "test: the socket table cannot be read" || f.count() != peerLookupAttempts {
		t.Fatalf("after a failed lookup: %+v, %d lookups", state, f.count())
	}

	f.set(otherUID, true, nil)
	for i, failures := range []int{1, peerLookupAttempts - 1} {
		f.failNext(failures)
		if code := getStatus(t, base+"/console"); code != http.StatusForbidden {
			t.Fatalf("another user's connection after %d failed lookups: status %d, want 403", failures, code)
		}
		if state := srv.PeerCheckState(); state.LookupFailures != 1 || state.Refused != i+1 {
			t.Fatalf("a lookup that answered after %d failures: %+v", failures, state)
		}
	}
}

// On Windows GRAI does not look connections up: the check is not needed there, before
// and after the page starts, and no self-test or lookup runs.
func TestPeerCheckNotNeededOnWindows(t *testing.T) {
	f := &fakePeerLookup{}
	f.set(otherUID, true, nil)
	st := &selfTestRecorder{}
	srv := newPeerTestServer(t, f, st)
	srv.peerHooks.goos = "windows"
	srv.peerHooks.uid = -1 // os.Geteuid on Windows
	for _, started := range []bool{false, true} {
		if started {
			base := startPage(t, srv)
			if code := getStatus(t, base+"/console"); code != http.StatusUnauthorized {
				t.Fatalf("a connection on Windows: status %d, want 401", code)
			}
		}
		if state := srv.PeerCheckState(); state.Mode != PeerCheckNotNeeded || state.Reason != peerNotNeededReason {
			t.Fatalf("on Windows (started %v): %+v", started, state)
		}
	}
	if f.count() != 0 || len(st.runs()) != 0 {
		t.Fatalf("on Windows: %d lookups and %d self-tests, want none", f.count(), len(st.runs()))
	}
}

// A request that did not come through a listener, such as one a test hands to the
// routes, carries no connection: there is no socket to look up, so the check lets it on
// to the Host check unchanged. The server that EnsureStarted builds puts every
// connection it accepts into the context of its requests.
func TestRequestWithoutItsConnectionIsNotLookedUp(t *testing.T) {
	f := &fakePeerLookup{}
	f.set(otherUID, true, nil)
	srv := newPeerTestServer(t, f, &selfTestRecorder{})
	startPage(t, srv)
	p := strconv.Itoa(srv.Port())
	h := srv.routes()
	for host, want := range map[string]int{"127.0.0.1:" + p: http.StatusUnauthorized, "127.0.0.1:1": http.StatusMisdirectedRequest} {
		req := httptest.NewRequest(http.MethodGet, "/console", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("a request without its connection, Host %q: status %d, want %d", host, rec.Code, want)
		}
	}
	if f.count() != 0 {
		t.Fatalf("a request without its connection made %d lookups", f.count())
	}
	srv.mu.Lock()
	hasConnContext := srv.srv != nil && srv.srv.ConnContext != nil
	srv.mu.Unlock()
	if !hasConnContext {
		t.Fatal("the server that EnsureStarted builds must keep each connection in its requests' context")
	}
}

// G-11 peer check, live on Linux and macOS: through the server that EnsureStarted
// builds, with the system's own self-test and lookup, this user's request is served,
// and the lookup found this user's own socket at the connection's exact addresses.
func TestPeerCheckFindsOwnSocketLive(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("GRAI looks loopback connections up on Linux and macOS")
	}
	ctx := context.Background()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(ctx) })
	srv, err := New(eng)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(ctx) })
	type lookup struct {
		server, client string
		uid            uint32
		found          bool
		err            error
	}
	var mu sync.Mutex
	var lookups []lookup
	system := srv.peerHooks.lookup
	srv.peerHooks.lookup = func(server, client *net.TCPAddr) (uint32, bool, error) {
		uid, found, err := system(server, client)
		mu.Lock()
		lookups = append(lookups, lookup{server.String(), client.String(), uid, found, err})
		mu.Unlock()
		return uid, found, err
	}
	startPage(t, srv)
	if state := srv.PeerCheckState(); state.Mode != PeerCheckActive {
		t.Fatalf("the system's self-test did not pass: %+v", state)
	}

	link, err := srv.oneTimeSignInURL(ctx, "/console")
	if err != nil {
		t.Fatal(err)
	}
	var clientAddr string
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { clientAddr = info.Conn.LocalAddr().String() }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, link, nil)
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := freshConnection()
	client.Jar = jar
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, "grai-signin") {
		t.Fatalf("this user's sign-in: status %d: %.200s", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	want := lookup{server: "127.0.0.1:" + strconv.Itoa(srv.Port()), client: clientAddr, uid: uint32(os.Geteuid()), found: true}
	if len(lookups) != 1 || lookups[0] != want {
		t.Fatalf("lookups %+v, want one: %+v", lookups, want)
	}
	if state := srv.PeerCheckState(); state.Degraded || state.Refused != 0 {
		t.Fatalf("after this user's request: %+v", state)
	}
}
