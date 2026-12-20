package netsafe

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestAllowedURL(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"https://example.com/releases/x.tar.gz", true},
		{"HTTPS://example.com/x", true},
		{"https://example.com:8443/x?sig=abc", true},
		{"http://127.0.0.1:8080/x", true},
		{"http://127.0.0.2/x", true},
		{"http://localhost/x", true},
		{"http://LOCALHOST:9/x", true},
		{"http://[::1]:8080/x", true},
		{"http://example.com/x", false},
		{"http://10.0.0.1/x", false},
		{"http://localhost.example.com/x", false},
		{"http://127.0.0.1.nip.io/x", false},
		{"http://localhost./x", false},
		{"https://user:pass@example.com/x", false},
		{"https://user@example.com/x", false},
		{"http://user@127.0.0.1/x", false},
		{"https://example.com/x#part", false},
		{"ftp://example.com/x", false},
		{"file:///etc/passwd", false},
		{"https:///path", false},
		{"https:opaque", false},
		{"javascript:alert(1)", false},
		{"//example.com/x", false},
	} {
		if got := AllowedURL(mustURL(t, tc.raw)); got != tc.want {
			t.Errorf("AllowedURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	if AllowedURL(nil) {
		t.Error("AllowedURL(nil) = true")
	}
}

// chain builds the requests a client already made, in order.
func chain(t *testing.T, raws ...string) []*http.Request {
	t.Helper()
	var via []*http.Request
	for _, raw := range raws {
		via = append(via, &http.Request{URL: mustURL(t, raw), Header: http.Header{}})
	}
	return via
}

func TestRedirectPolicy(t *testing.T) {
	githubOnly := func(u *url.URL) bool {
		h := strings.ToLower(u.Hostname())
		return h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com")
	}
	long := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, "https://example.com/hop")
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		via   []string
		next  string
		extra func(*url.URL) bool
		ok    bool
	}{
		{"https to https", []string{"https://example.com/a"}, "https://cdn.example.com/b", nil, true},
		{"loopback http to https", []string{"http://127.0.0.1:1/a"}, "https://example.com/b", nil, true},
		{"loopback http to loopback http", []string{"http://127.0.0.1:1/a"}, "http://localhost:2/b", nil, true},
		{"https to loopback http", []string{"https://example.com/a"}, "http://127.0.0.1:1/b", nil, false},
		{"https back to plain http after a loopback start", []string{"http://127.0.0.1:1/a", "https://example.com/b"}, "http://127.0.0.1:1/c", nil, false},
		{"https to remote http", []string{"https://example.com/a"}, "http://example.com/b", nil, false},
		{"loopback http to remote http", []string{"http://127.0.0.1:1/a"}, "http://example.com/b", nil, false},
		{"target with credentials", []string{"https://example.com/a"}, "https://u:p@example.com/b", nil, false},
		{"target with a fragment", []string{"https://example.com/a"}, "https://example.com/b#x", nil, false},
		{"non-http target", []string{"https://example.com/a"}, "ftp://example.com/b", nil, false},
		{"eighth request", long(7), "https://example.com/last", nil, true},
		{"ninth request", long(8), "https://example.com/last", nil, false},
		{"extra allows", []string{"https://github.com/a"}, "https://objects.githubusercontent.com/b", githubOnly, true},
		{"extra refuses", []string{"https://github.com/a"}, "https://evil.example/b", githubOnly, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{URL: mustURL(t, tc.next), Header: http.Header{"Referer": {"https://example.com/a?sig=secret"}}}
			err := RedirectPolicy(tc.extra)(req, chain(t, tc.via...))
			if tc.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if req.Header.Get("Referer") != "" {
					t.Fatal("the Referer header was kept")
				}
				return
			}
			if !errors.Is(err, ErrUnsafeRedirect) {
				t.Fatalf("err = %v, want ErrUnsafeRedirect", err)
			}
			if strings.Contains(err.Error(), tc.next) || strings.Contains(err.Error(), "sig=") {
				t.Fatalf("the refusal names the URL: %v", err)
			}
		})
	}
}

// A real client refuses a TLS server's redirect to plain http and never
// requests the plain-http target.
func TestRedirectPolicyRefusesDowngradeEndToEnd(t *testing.T) {
	plainHits := 0
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits++
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/archive?token=do-not-log", http.StatusFound)
	}))
	defer secure.Close()

	client := secure.Client()
	client.CheckRedirect = RedirectPolicy(nil)
	resp, err := client.Get(secure.URL + "/start")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the redirect to plain http was followed")
	}
	if !errors.Is(err, ErrUnsafeRedirect) {
		t.Fatalf("err = %v, want ErrUnsafeRedirect", err)
	}
	if plainHits != 0 {
		t.Fatalf("the plain-http server was asked %d times", plainHits)
	}
}

func TestOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://user:pass@example.com:8443/a/b?token=x#f": "https://example.com:8443",
		"http://127.0.0.1:9/x":                             "http://127.0.0.1:9",
		"https://[::1]/x":                                  "https://[::1]",
	} {
		if got := Origin(mustURL(t, raw)); got != want {
			t.Errorf("Origin(%q) = %q, want %q", raw, got, want)
		}
	}
	if Origin(nil) != "" {
		t.Error("Origin(nil) is not empty")
	}
}
