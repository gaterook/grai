package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The grai_e2e build writes browser launches to a private file. The CLI
// must never return these one-time links to an ordinary local caller.
func browserLog(home string) string { return filepath.Join(home, ".test-browser") }

func browserSignIn(t *testing.T, home, target string) (*http.Client, string, string) {
	t.Helper()
	path := browserLog(home)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(data))
	if len(lines) == 0 {
		t.Fatal("missing browser launch")
	}
	link := lines[len(lines)-1]
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || !strings.HasPrefix(u.Path, "/t/") {
		t.Fatal("unexpected sign-in address")
	}
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := browser.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sign in: %v %d", err, resp.StatusCode)
	}
	_, rest, _ := strings.Cut(string(page), `<script id="grai-signin" type="application/json">`)
	payload, _, _ := strings.Cut(rest, "</script>")
	var signed struct{ CSRF, Target string }
	if json.Unmarshal([]byte(payload), &signed) != nil || signed.CSRF == "" || signed.Target != target {
		t.Fatalf("unexpected sign-in target %q, want %q", signed.Target, target)
	}
	again, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Body.Close()
	if again.StatusCode != http.StatusGone {
		t.Fatal("sign-in link worked twice")
	}
	return browser, u.Scheme + "://" + u.Host, signed.CSRF
}

// approveInPage exercises the real signed-in API, including its digest and
// production-comment checks. The request must still be pending after --yes.
func approveInPage(t *testing.T, binary, home, handle string) {
	t.Helper()
	code, out, stderr := runCLI(t, binary, home, "", nil, "approvals", "approve", handle, "--yes")
	if code != 1 || !strings.Contains(stderr, "did not approve") || strings.Contains(out+stderr, "/t/") {
		t.Fatalf("CLI approval: %d %q %q", code, out, stderr)
	}
	browser, base, csrf := browserSignIn(t, home, "/approvals?id="+handle)
	api := base + "/api/approvals/" + handle
	call := func(method, uri string, body []byte, want int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, uri, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-GRAI-CSRF", csrf)
		req.Header.Set("Content-Type", "application/json")
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: got %d, want %d: %s %v", method, uri, resp.StatusCode, want, data, err)
		}
		return data
	}
	var card struct {
		Digest, Status  string
		CommentRequired bool
	}
	data := call(http.MethodGet, api, nil, http.StatusOK)
	if json.Unmarshal(data, &card) != nil || card.Status != "pending" || len(card.Digest) < 12 {
		t.Fatalf("unexpected pending card %s", data)
	}
	decide := func(digest, comment string, want int) []byte {
		t.Helper()
		data, _ := json.Marshal(map[string]string{"decision": "approve", "digest": digest, "comment": comment})
		return call(http.MethodPost, api+"/decide", data, want)
	}
	bad := "000000000000"
	if strings.HasPrefix(card.Digest, bad) {
		bad = "111111111111"
	}
	decide(bad, "reviewed", http.StatusBadRequest)
	if card.CommentRequired {
		decide(card.Digest, "", http.StatusBadRequest)
	}
	result := decide(card.Digest, "approved in GRAI", http.StatusOK)
	if json.Unmarshal(result, &card) != nil || card.Status != "completed" {
		t.Fatalf("decision: %s", result)
	}
}
