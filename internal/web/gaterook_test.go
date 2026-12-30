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
	known := withKey(workspaceRequest, testBuildKey)
	pair := withKey(developmentRequest, testBuildKey)

	// Only a confirmed pairing with a key is remembered.
	ask("DENIED", pair, "999999", dev)
	ask("CANCELLED", pair, "", dev)
	ask("DENIED", pair, "001234", dev, gateRookPeer{})
	ask("", developmentRequest, "001234", dev)
	ask("PAIRING", known, "", dev)

	ask("", pair, "001234", dev)
	ask("", known, "", dev)
	other := dev
	other.devPath = "/example/other" + dev.devPath
	ask("PAIRING", known, "", other)
	ask("PAIRING", withKey(workspaceRequest, otherBuildKey), "", dev)
	ask("DENIED", workspaceRequest, "", dev)
	ask("DENIED", known, "", gateRookPeer{})
	ask("DENIED", known, "", dev, gateRookPeer{})
	ask("DENIED", known, "", dev, gateRookPeer{pid: 15, parent: 13, devPath: dev.devPath})
	ask("DENIED", known, "", gateRookPeer{pid: 12, parent: 11})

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

	if forgot, err := eng.Store().ForgetGateRookBuilds(t.Context()); err != nil || !forgot {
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
