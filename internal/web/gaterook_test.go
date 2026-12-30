package web

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

const workspaceRequest = `{"channel":"gaterook-console-v1","instance":"current","pairing":""}`
const developmentRequest = `{"channel":"gaterook-console-v1","instance":"current","pairing":"001234"}`

var (
	testBuildKey  = strings.Repeat("0123456789abcdef", 4)
	otherBuildKey = strings.Repeat("fedcba9876543210", 4)
)

func withKey(request, key string) string {
	return strings.TrimSuffix(request, "}") + `,"key":"` + key + `"}`
}

func TestGateRookAuthority(t *testing.T) {
	_, s, base := newSignInTestServer(t)
	release := gateRookPeer{pid: 12, parent: 11}
	dev := gateRookPeer{pid: 14, parent: 13, devPath: "/example/desktop/dist/workspace/gaterook-core"}
	none := gateRookPeer{}
	ctx := t.Context()
	for _, tc := range []struct {
		name, request string
		before, after gateRookPeer
		input, want   string
	}{
		{"unverified", workspaceRequest, none, none, "", "DENIED"},
		{"parent gone", workspaceRequest, release, none, "", "DENIED"},
		{"dev code on release", developmentRequest, release, release, "", "DENIED"},
		{"missing code", workspaceRequest, dev, dev, "", "DENIED"},
		{"malformed code", strings.Replace(developmentRequest, "001234", "ABCDEF", 1), dev, dev, "", "DENIED"},
		{"stale instance", strings.Replace(workspaceRequest, "current", "old", 1), release, release, "", "DENIED"},
		{"agent", strings.Replace(workspaceRequest, GateRookConsoleChannel, "cli", 1), release, release, "", "DENIED"},
		{"duplicate", `{"instance":"old",` + workspaceRequest[1:], release, release, "", "DENIED"},
		{"other target", `{"target":"/approvals",` + workspaceRequest[1:], release, release, "", "DENIED"},
		{"forged PID", `{"pid":12,` + workspaceRequest[1:], release, release, "", "DENIED"},
		{"wrong code", developmentRequest, dev, dev, "999999", "DENIED"},
		{"cancelled", developmentRequest, dev, dev, "cancel", "CANCELLED"},
		{"revoked", developmentRequest, dev, none, "001234", "DENIED"},
		{"paired", developmentRequest, dev, dev, "001234", ""},
		{"release", workspaceRequest, release, release, "", ""},
		{"release with a key", withKey(workspaceRequest, testBuildKey), release, release, "", "DENIED"},
		{"unverified with a key", withKey(workspaceRequest, testBuildKey), none, none, "", "DENIED"},
		{"unknown key", withKey(workspaceRequest, testBuildKey), dev, dev, "", "PAIRING"},
		{"empty key", withKey(workspaceRequest, ""), dev, dev, "", "DENIED"},
		{"short key", withKey(developmentRequest, testBuildKey[1:]), dev, dev, "", "DENIED"},
		{"upper-case key", withKey(developmentRequest, strings.ToUpper(testBuildKey)), dev, dev, "", "DENIED"},
		{"key with a new line", withKey(developmentRequest, testBuildKey+`\n`), dev, dev, "", "DENIED"},
		{"wrong code with a key", withKey(developmentRequest, testBuildKey), dev, dev, "999999", "DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.gateRookPairing.next = time.Time{}
			peer := tc.before
			inspect := func() gateRookPeer {
				out := peer
				peer = tc.after
				return out
			}
			prompts := 0
			prompt := func(ctx context.Context, path string, remember bool) string {
				prompts++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Minute || path != dev.devPath || tc.input == "" ||
					remember != strings.Contains(tc.request, `"key"`) {
					t.Fatal("unexpected prompt")
				}
				if tc.input == "cancel" {
					return ""
				}
				return tc.input
			}
			r := s.gateRookConsole(ctx, "current", []byte(tc.request), inspect, prompt)
			if r.Error != tc.want || (tc.input != "") != (prompts == 1) {
				t.Fatalf("error %q, prompts %d", r.Error, prompts)
			}
			if tc.want == "" {
				if r.Instance != "current" || !strings.HasPrefix(r.URL, base+"/t/") {
					t.Fatal("missing local sign-in link")
				}
				if tc.input != "" {
					retry := s.gateRookConsole(ctx, "current", []byte(tc.request), inspect, prompt)
					if retry.Error != "DENIED" || prompts != 1 {
						t.Fatal("repeated development prompt")
					}
				}
			} else if r.Instance != "" || r.URL != "" {
				t.Fatal("sign-in data returned on denial")
			}
		})
	}
}

// The person confirms a development build once. Its key then replaces only the
// dialog: every check of the peer stays.
func TestGateRookRemembersConfirmedBuild(t *testing.T) {
	t.Setenv("GRAI_KEYSTORE", "file")
	home := t.TempDir()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	var eng *ops.Engine
	var s *Server
	stop := func() {
		if s != nil {
			_ = s.Close(context.Background())
			_ = eng.Close(context.Background())
			s = nil
		}
	}
	start := func() {
		t.Helper()
		stop()
		var err error
		if eng, err = ops.Open(ops.Config{HomeDir: home, DisableSandbox: true}); err != nil {
			t.Fatal(err)
		}
		if s, err = New(eng); err != nil {
			t.Fatal(err)
		}
	}
	defer stop()
	start()

	dev := gateRookPeer{pid: 14, parent: 13, devPath: "/example/desktop/dist/workspace/gaterook-core"}
	ask := func(want, request, typed string, peers ...gateRookPeer) {
		t.Helper()
		prompts := 0
		r := s.gateRookConsole(t.Context(), "current", []byte(request), func() gateRookPeer {
			p := peers[0]
			if len(peers) > 1 {
				peers = peers[1:]
			}
			return p
		}, func(context.Context, string, bool) string {
			prompts++
			return typed
		})
		pairing := strings.Contains(request, "001234") && want != "PAIRING"
		if r.Error != want || (want == "") != (r.URL != "") || pairing != (prompts == 1) {
			t.Fatalf("error %q, link %t, %d prompts, want %q", r.Error, r.URL != "", prompts, want)
		}
		if pairing {
			s.gateRookPairing.next = time.Time{}
		}
	}
	signIns := func(want int) {
		t.Helper()
		rows, err := eng.Store().ListSetupChanges(t.Context(), 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, row := range rows {
			if row.What == "gaterook-build-sign-in" {
				n++
			}
		}
		if n != want {
			t.Fatalf("%d sign-ins without a dialog in the audit, want %d", n, want)
		}
	}
	known := withKey(workspaceRequest, testBuildKey)
	pair := withKey(developmentRequest, testBuildKey)

	// Only a confirmed pairing with a key is remembered.
	ask("DENIED", pair, "999999", dev)
	ask("CANCELLED", pair, "", dev)
	ask("DENIED", pair, "001234", dev, gateRookPeer{})
	ask("", developmentRequest, "001234", dev)
	ask("PAIRING", known, "", dev)

	ask("", pair, "001234", dev)
	signIns(0)
	ask("", known, "", dev)
	signIns(1)
	other := dev
	other.devPath = "/example/other" + dev.devPath
	ask("PAIRING", known, "", other)
	ask("PAIRING", withKey(workspaceRequest, otherBuildKey), "", dev)
	ask("DENIED", workspaceRequest, "", dev)
	ask("DENIED", known, "", gateRookPeer{})
	ask("DENIED", known, "", dev, gateRookPeer{})
	ask("DENIED", known, "", dev, gateRookPeer{pid: 15, parent: 13, devPath: dev.devPath})
	ask("DENIED", known, "", gateRookPeer{pid: 12, parent: 11})
	signIns(1)

	// No link without its audit row.
	if _, err := eng.Store().DB().ExecContext(t.Context(), `CREATE TRIGGER no_audit BEFORE INSERT ON audit_setup_changes BEGIN SELECT RAISE(ABORT, 'full'); END`); err != nil {
		t.Fatal(err)
	}
	ask("DENIED", known, "", dev)
	if _, err := eng.Store().DB().ExecContext(t.Context(), `DROP TRIGGER no_audit`); err != nil {
		t.Fatal(err)
	}

	// Neither key waits for a pairing in progress or delays the next one.
	s.gateRookPairing.mu.Lock()
	ask("PAIRING", withKey(workspaceRequest, otherBuildKey), "", dev)
	ask("", known, "", dev)
	s.gateRookPairing.mu.Unlock()
	if !s.gateRookPairing.next.IsZero() {
		t.Fatal("a request without a code delays a pairing")
	}

	start()
	ask("", known, "", dev)

	// A new pairing of the path replaces the key.
	ask("", withKey(developmentRequest, otherBuildKey), "001234", dev)
	ask("PAIRING", known, "", dev)
	ask("", withKey(workspaceRequest, otherBuildKey), "", dev)

	if forgot, err := s.ForgetGateRook(t.Context()); err != nil || !forgot {
		t.Fatalf("forget: %t %v", forgot, err)
	}
	ask("PAIRING", withKey(workspaceRequest, otherBuildKey), "", dev)
	start()
	ask("PAIRING", withKey(workspaceRequest, otherBuildKey), "", dev)

	stop()
	keys := [][]byte{[]byte(testBuildKey), []byte(otherBuildKey)}
	err := filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		for _, key := range keys {
			if bytes.Contains(raw, key) {
				t.Errorf("a key is stored in %s", filepath.Base(path))
			}
		}
		return err
	})
	if err != nil || bytes.Contains(logs.Bytes(), keys[0]) || bytes.Contains(logs.Bytes(), keys[1]) {
		t.Fatalf("a key is in the log, or %v", err)
	}
}

func TestForgetGateRookEndsOnlyDevelopmentAccess(t *testing.T) {
	_, s, base := newSignInTestServer(t)
	link := func(request string, peer gateRookPeer) string {
		t.Helper()
		s.gateRookPairing.next = time.Time{}
		r := s.gateRookConsole(t.Context(), "current", []byte(request), func() gateRookPeer { return peer },
			func(context.Context, string, bool) string { return "001234" })
		if r.URL == "" {
			t.Fatalf("no link: %s", r.Error)
		}
		return r.URL
	}
	browser := func() string {
		t.Helper()
		url, err := s.oneTimeSignInURL(t.Context(), "/console")
		if err != nil {
			t.Fatal(err)
		}
		return url
	}
	release := gateRookPeer{pid: 12, parent: 11}
	dev := gateRookPeer{pid: 14, parent: 13, devPath: "/example/desktop/dist/workspace/gaterook-core"}
	pair := withKey(developmentRequest, testBuildKey)
	known := withKey(workspaceRequest, testBuildKey)

	type access struct {
		name   string
		client *http.Client
		csrf   string
		unused string
		ends   bool
	}
	var all []access
	for _, tc := range []struct {
		name string
		link func() string
		ends bool
	}{
		{"browser", browser, false},
		{"signed GateRook", func() string { return link(workspaceRequest, release) }, false},
		{"build without a key", func() string { return link(developmentRequest, dev) }, true},
		{"build with a new key", func() string { return link(pair, dev) }, true},
		{"build with a known key", func() string { return link(known, dev) }, true},
	} {
		jar, _ := cookiejar.New(nil)
		a := access{name: tc.name, client: &http.Client{Jar: jar}, ends: tc.ends}
		a.csrf, _ = openSignInPage(t, a.client, tc.link())
		a.unused = tc.link()
		all = append(all, a)
	}
	check := func(forgotten bool) {
		t.Helper()
		for _, a := range all {
			ended := forgotten && a.ends
			if res := getAPI(t, a.client, base+"/api/status", a.csrf); (res.StatusCode == http.StatusOK) == ended {
				t.Errorf("%s: the session answers %d", a.name, res.StatusCode)
			}
		}
	}
	check(false)
	if forgot, err := s.ForgetGateRook(t.Context()); err != nil || !forgot {
		t.Fatalf("forget: %t %v", forgot, err)
	}
	check(true)
	for _, a := range all {
		status, cookies := getNoSession(t, a.unused)
		if a.ends && (status != http.StatusNotFound || cookies != 0) || !a.ends && (status != http.StatusOK || cookies == 0) {
			t.Errorf("%s: the unused link answers %d", a.name, status)
		}
	}
	if forgot, err := s.ForgetGateRook(t.Context()); err != nil || forgot {
		t.Fatalf("forget again: %t %v", forgot, err)
	}

	// Access without a remembered key counts too, and a link that is being used
	// at that moment starts no session.
	link(developmentRequest, dev)
	if forgot, err := s.ForgetGateRook(t.Context()); err != nil || !forgot {
		t.Fatalf("forget an unused link: %t %v", forgot, err)
	}
	ticket := signInLinkID(t, link(developmentRequest, dev))
	if _, state := s.useSignInLink(ticket, time.Now()); state != signInLinkFresh {
		t.Fatal("the link is not fresh")
	}
	session, _, err := s.newSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ForgetGateRook(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.bindSessionToLink(session, ticket) || s.sessions[session] != nil {
		t.Fatal("a link in use outlived ForgetGateRook")
	}
}

// In a hold GRAI can't remember a build: the dialog doesn't promise it, and a
// remembered key counts for nothing.
func TestGateRookDialogInAnIntegrityHold(t *testing.T) {
	t.Setenv("GRAI_KEYSTORE", "file")
	home := t.TempDir()
	dev := gateRookPeer{pid: 14, parent: 13, devPath: "/example/desktop/dist/workspace/gaterook-core"}
	for _, hold := range []bool{false, true} {
		eng, err := ops.Open(ops.Config{HomeDir: home, DisableSandbox: true})
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(eng)
		if err != nil {
			t.Fatal(err)
		}
		if (eng.Store().IntegrityHold() != nil) != hold {
			t.Fatalf("hold: %+v", eng.Store().IntegrityHold())
		}
		ask := func(request string) (consoleReply, []bool) {
			var promises []bool
			r := s.gateRookConsole(t.Context(), "current", []byte(request), func() gateRookPeer { return dev },
				func(_ context.Context, _ string, remember bool) string {
					promises = append(promises, remember)
					return "001234"
				})
			return r, promises
		}
		if r, promises := ask(withKey(developmentRequest, testBuildKey)); r.URL == "" || len(promises) != 1 || promises[0] == hold {
			t.Fatalf("hold %t: error %q, promises %v", hold, r.Error, promises)
		}
		if r, promises := ask(withKey(workspaceRequest, testBuildKey)); (r.Error == "PAIRING") != hold || len(promises) != 0 {
			t.Fatalf("hold %t: error %q, promises %v", hold, r.Error, promises)
		}
		_ = s.Close(context.Background())
		_ = eng.Close(context.Background())
		if !hold {
			// GRAI holds when its outside record is gone.
			if err := os.Remove(filepath.Join(home, "vault", "integrity-record.json")); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestGateRookTicket(t *testing.T) {
	_, s, base := newSignInTestServer(t)
	ctx := t.Context()
	issue := func() string {
		r := s.gateRookConsole(ctx, "current", []byte(workspaceRequest), func() gateRookPeer { return gateRookPeer{pid: 12, parent: 11} }, nil)
		if r.Error != "" || r.URL == "" {
			t.Fatal("no ticket")
		}
		return r.URL
	}
	link := issue()
	id := signInLinkID(t, link)
	access := func(method, query string, want int, ids ...string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+"/desktop-signin"+query, nil)
		if err != nil {
			t.Fatal("cannot create request")
		}
		for _, v := range ids {
			req.Header.Add("X-GRAI-Desktop-Ticket", v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("desktop sign-in failed")
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want || len(resp.Cookies()) != 0 || strings.Contains(string(body), id) {
			t.Fatalf("bad rejection, status %d", resp.StatusCode)
		}
	}
	access("GET", "", 404)
	access("GET", "?ticket="+id, 404, id)
	access("GET", "", 404, id, id)
	access("GET", "", 404, "A"+id[1:])
	access("GET", "", 404, id[:63])
	access("HEAD", "", 404, id)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: ticketHeader(id)}
	csrf, target := openSignInPage(t, client, base+"/desktop-signin")
	if target != "/console" {
		t.Fatal("unexpected target")
	}
	client.Transport = nil
	if res := getAPI(t, client, base+"/api/status", csrf); res.StatusCode != http.StatusOK {
		t.Fatal("console session cannot read status")
	}
	if res := getAPI(t, client, base+"/api/status", ""); res.StatusCode == http.StatusOK {
		t.Fatal("session cookie alone accessed an API")
	}
	access("GET", "", 410, id)
	if status, cookies := getNoSession(t, link); status != 410 || cookies != 0 {
		t.Fatal("desktop ticket replayed as link")
	}
	expired := issue()
	expireSignInLink(t, s, expired)
	access("GET", "", 410, signInLinkID(t, expired))
}

type ticketHeader string

func (id ticketHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("X-GRAI-Desktop-Ticket", string(id))
	return http.DefaultTransport.RoundTrip(req)
}
