package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

const workspaceRequest = `{"channel":"gaterook-console-v1","instance":"current","pairing":""}`
const developmentRequest = `{"channel":"gaterook-console-v1","instance":"current","pairing":"001234"}`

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
			prompt := func(ctx context.Context, path string) string {
				prompts++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Minute || path != dev.devPath || tc.input == "" {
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
