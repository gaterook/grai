package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// feedNet stands in for GRAI's site and GitHub, with releases that exist on
// github.com/gaterook/grai. Anything else answers 404.
type feedNet struct {
	t *testing.T
	// site and api answer DefaultManifestURL and githubLatestURL.
	site, api func(*http.Request) *http.Response
	files     map[string][]byte
	seen      []string
	keys      []ReleaseKey
	now       time.Time
	home      string
}

func answer(code int, body string, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func always(code int, body string, header ...string) func(*http.Request) *http.Response {
	return func(*http.Request) *http.Response { return answer(code, body, header...) }
}

func newFeedNet(t *testing.T, version string) *feedNet {
	t.Helper()
	for _, name := range []string{"GRAI_REPO", "GRAI_BASE_URL", "GRAI_UPDATE_URL", "GRAI_NO_AUTO_UPDATE"} {
		t.Setenv(name, "")
	}
	archive := platformArchive(t, "new")
	name := AssetName(version, runtime.GOOS, runtime.GOARCH)
	release := signTestRelease(t, name, archive)
	folder := releaseDownloads + version + "/"
	api, err := json.Marshal(map[string]any{"tag_name": "v" + version, "assets": []map[string]any{
		{"name": name, "browser_download_url": folder + name},
		{"name": "checksums.txt", "browser_download_url": folder + "checksums.txt"},
		{"name": "checksums.txt.sig", "browser_download_url": folder + "checksums.txt.sig"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return &feedNet{
		t: t, keys: release.keys, now: time.Unix(1_800_000_000, 0), home: t.TempDir(),
		site:  always(200, siteFile(version)),
		api:   always(200, string(api)),
		files: map[string][]byte{folder + name: archive, folder + "checksums.txt": release.sums, folder + "checksums.txt.sig": release.sig},
	}
}

// siteFile is a published manifest.json as scripts/release/verify.py writes it.
func siteFile(version string) string {
	name := AssetName(version, runtime.GOOS, runtime.GOARCH)
	return fmt.Sprintf(`{"version": %q, "assets": [{"os": %q, "arch": %q, "name": %q, "size": 3, "sha256": %q, "url": %q}], "releasedAt": "2026-12-30T00:00:00Z"}`,
		version, runtime.GOOS, runtime.GOARCH, name, strings.Repeat("0", 64), releaseDownloads+version+"/"+name)
}

func (n *feedNet) RoundTrip(r *http.Request) (*http.Response, error) {
	n.seen = append(n.seen, r.URL.String())
	resp := answer(404, "")
	switch b, ok := n.files[r.URL.String()]; {
	case r.URL.String() == DefaultManifestURL:
		resp = n.site(r)
	case r.URL.String() == githubLatestURL:
		resp = n.api(r)
	case ok:
		resp = answer(200, string(b))
	}
	resp.Request = r
	return resp, nil
}

func (n *feedNet) updater(current string, person bool) *Updater {
	return New(Options{CurrentVersion: current, GraiHome: n.home, Person: person, ExtraKeys: n.keys,
		HTTPClient: &http.Client{Transport: n}, Now: func() time.Time { return n.now }})
}

func (n *feedNet) asked(url string) int {
	count := 0
	for _, seen := range n.seen {
		if seen == url {
			count++
		}
	}
	return count
}

func TestSiteNamesTheNewestVersion(t *testing.T) {
	n := newFeedNet(t, "9.9.9")
	n.api = func(*http.Request) *http.Response { t.Error("asked GitHub's API"); return answer(500, "") }
	u := n.updater("1.0.0", false)
	got, err := u.Check(t.Context())
	if err != nil || !got.UpdateAvailable || got.LatestVersion != "9.9.9" || !u.state().SignatureVerified {
		t.Fatalf("check: %+v %v", got, err)
	}
	// The hash in the site's file is wrong. Only the signed list counts.
	target := writeTarget(t)
	if res, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err != nil || !res.SignatureVerified || targetBody(t, target) != "new" {
		t.Fatalf("apply: %+v %v", res, err)
	}
	// A version from a check a moment ago needs no second lookup.
	n.seen = nil
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target, Version: "9.9.9"}); err != nil || n.asked(DefaultManifestURL) != 0 {
		t.Fatalf("apply a known version: %v %v", err, n.seen)
	}
	for _, seen := range n.seen {
		if !strings.HasPrefix(seen, "https://github.com/gaterook/grai/") && seen != DefaultManifestURL {
			t.Errorf("asked %s", seen)
		}
	}
}

// A person can install the running version again, with GitHub or without it.
func TestReinstallThroughTheSite(t *testing.T) {
	for _, code := range []int{200, 403} {
		n := newFeedNet(t, "9.9.9")
		if code != 200 {
			n.api = always(code, "")
		}
		target := writeTarget(t)
		if _, err := n.updater("9.9.9", true).ApplyRelease(t.Context(), ReleaseRequest{Target: target, Reinstall: true}); err != nil || targetBody(t, target) != "new" {
			t.Fatalf("GitHub answers %d: %v", code, err)
		}
	}
}

// Whatever the site says, it cannot name another source, a pre-release, an
// older release or an unsigned one.
func TestSiteIsOnlyAHint(t *testing.T) {
	evil := "https://evil.example/"
	name := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	n := newFeedNet(t, "9.9.9")
	n.site = always(200, fmt.Sprintf(`{"version":"9.9.9","checksumsUrl":%q,"signatureUrl":%q,"tag_name":"v9.9.9","assets":[{"name":%q,"url":%q}]}`,
		evil+"checksums.txt", evil+"checksums.txt.sig", name, evil+name))
	target := writeTarget(t)
	if _, err := n.updater("1.0.0", false).ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err != nil || targetBody(t, target) != "new" {
		t.Fatalf("addresses in the site's file: %v", err)
	}
	if strings.Contains(strings.Join(n.seen, " "), "evil") {
		t.Fatalf("followed the site to %v", n.seen)
	}

	html := "<!doctype html><title>Sorry</title>"
	for what, site := range map[string]func(*http.Request) *http.Response{
		"HTML page":          always(200, html),
		"HTML error":         always(503, html),
		"missing":            always(404, html),
		"empty":              always(200, ""),
		"cut off":            always(200, siteFile("9.9.9")[:20]),
		"list":               always(200, `["9.9.9"]`),
		"no version":         always(200, `{}`),
		"number":             always(200, `{"version":9}`),
		"pre-release":        always(200, siteFile("9.9.9-beta.1")),
		"build metadata":     always(200, siteFile("9.9.9+evil")),
		"path":               always(200, siteFile("9.9.9/../../../evil/grai/releases/download/v9.9.9")),
		"leading v":          always(200, siteFile("v9.9.9")),
		"two parts":          always(200, siteFile("9.9")),
		"huge number":        always(200, siteFile("99999999999999999999.0.0")),
		"not published":      always(200, siteFile("9.9.10")),
		"too large":          always(200, siteFile("9.9.9")+strings.Repeat(" ", MaxManifestBytes)),
		"redirect elsewhere": always(302, "", "Location", evil+"manifest.json"),
		"redirect to GitHub": always(302, "", "Location", githubLatestURL),
		"redirect to http":   always(302, "", "Location", "http://grai.gaterook.com/update/manifest.json"),
		"unasked 304":        always(304, ""),
	} {
		n := newFeedNet(t, "9.9.9")
		n.site = site
		got, err := n.updater("1.0.0", false).Check(t.Context())
		if err != nil || !got.UpdateAvailable || n.asked(githubLatestURL) != 1 {
			t.Errorf("%s: no fallback to GitHub: %+v %v %v", what, got, err, n.seen)
		}
		// Without GitHub the answer is "no update", never something worse.
		n = newFeedNet(t, "9.9.9")
		n.site, n.api = site, always(500, "")
		target := writeTarget(t)
		got, err = n.updater("1.0.0", false).Check(t.Context())
		if err == nil || got.UpdateAvailable || strings.Contains(strings.Join(n.seen, " "), "evil.example") {
			t.Errorf("%s: %+v %v %v", what, got, err, n.seen)
		}
		if _, err := n.updater("1.0.0", false).ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err == nil || targetBody(t, target) != "old" {
			t.Errorf("%s: installed: %v", what, err)
		}
	}

	// A signature that does not verify ends the update. GitHub's API would
	// lead to the same release.
	n = newFeedNet(t, "9.9.9")
	n.files[releaseDownloads+"9.9.9/checksums.txt.sig"] = signTestRelease(t, name, platformArchive(t, "new")).sig
	target = writeTarget(t)
	if _, err := n.updater("1.0.0", false).ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrSignatureInvalid) || targetBody(t, target) != "old" {
		t.Fatalf("bad signature: %v", err)
	}
	// github.com unreachable for the files is no reason to ask the API.
	n = newFeedNet(t, "9.9.9")
	n.files = nil
	n.site = always(200, siteFile("9.9.9"))
	n.api = always(403, "", "Retry-After", "60")
	if got, err := n.updater("1.0.0", false).Check(t.Context()); err == nil || got.UpdateAvailable {
		t.Fatalf("no files: %+v %v", got, err)
	}
}

func TestStaleSite(t *testing.T) {
	n := newFeedNet(t, "9.9.9")
	n.site = always(200, siteFile("1.0.0"))
	got, err := n.updater("2.0.0", false).Check(t.Context())
	if err != nil || got.UpdateAvailable || n.asked(githubLatestURL) != 0 {
		t.Fatalf("automatic check with an older site: %+v %v %v", got, err, n.seen)
	}
	target := writeTarget(t)
	if _, err := n.updater("2.0.0", false).ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrNoUpdateAvailable) || targetBody(t, target) != "old" {
		t.Fatalf("downgrade through the site: %v", err)
	}
	// A person who asks also gets GitHub's answer, and the site's when GitHub
	// has none.
	if got, err := n.updater("2.0.0", true).ForceCheck(t.Context()); err != nil || !got.UpdateAvailable || n.asked(githubLatestURL) != 1 {
		t.Fatalf("person: %+v %v", got, err)
	}
	n.api = always(500, "")
	if got, err := n.updater("2.0.0", true).ForceCheck(t.Context()); err != nil || got.UpdateAvailable {
		t.Fatalf("person without GitHub: %+v %v", got, err)
	}
	// A site that names the running version can be behind too.
	n = newFeedNet(t, "9.9.9")
	n.site = always(200, siteFile("1.0.0"))
	if got, err := n.updater("1.0.0", true).ForceCheck(t.Context()); err != nil || !got.UpdateAvailable {
		t.Fatalf("same version: %+v %v", got, err)
	}
	if got, err := n.updater("1.0.0", false).ForceCheck(t.Context()); err != nil || got.UpdateAvailable || n.asked(githubLatestURL) != 1 {
		t.Fatalf("same version, automatic: %+v %v", got, err)
	}
}

// A check while the clock was ahead does not stop the checks until then.
func TestCheckAfterAWrongClock(t *testing.T) {
	n := newFeedNet(t, "1.0.0")
	n.now = n.now.Add(365 * 24 * time.Hour)
	if _, err := n.updater("1.0.0", false).Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	n.now = n.now.Add(-365 * 24 * time.Hour)
	if got, err := n.updater("1.0.0", false).Check(t.Context()); err != nil || got.Cached {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestGitHubIsAskedRarely(t *testing.T) {
	n := newFeedNet(t, "9.9.9")
	n.site = always(500, "")
	n.api = always(500, "")
	check := func(person bool) error {
		_, err := n.updater("1.0.0", person).ForceCheck(t.Context())
		return err
	}
	// Each failure doubles the pause, up to a week. Starts in between ask only
	// the site.
	for i, pause := range []time.Duration{12, 24, 48, 96, 168, 168} {
		if err := check(false); err == nil || errors.Is(err, ErrGitHubPaused) || n.asked(githubLatestURL) != i+1 {
			t.Fatalf("attempt %d: %v, %d requests", i, err, n.asked(githubLatestURL))
		}
		n.now = n.now.Add(pause*time.Hour - time.Minute)
		if err := check(false); !errors.Is(err, ErrGitHubPaused) || n.asked(githubLatestURL) != i+1 {
			t.Fatalf("attempt %d asked again early: %v", i, err)
		}
		n.now = n.now.Add(time.Minute)
	}
	// Success ends the long pauses.
	n = newFeedNet(t, "9.9.9")
	n.site = always(500, "")
	if err := check(false); err != nil {
		t.Fatal(err)
	}
	n.now = n.now.Add(githubPause)
	if err := check(false); err != nil || n.asked(githubLatestURL) != 2 {
		t.Fatalf("after success: %v", err)
	}
	// A person may ask at once.
	if err := check(true); err != nil || n.asked(githubLatestURL) != 3 {
		t.Fatalf("person: %v", err)
	}
	// A clock that was far ahead does not silence GRAI for good.
	n.now = n.now.Add(-365 * 24 * time.Hour)
	if err := check(false); err != nil || n.asked(githubLatestURL) != 4 {
		t.Fatalf("clock set back: %v", err)
	}
}

func TestGitHubRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		// header gets the current time.
		header func(time.Time) []string
		wait   time.Duration
	}{
		{"seconds", 429, func(time.Time) []string { return []string{"Retry-After", "3600"} }, time.Hour},
		{"date", 503, func(now time.Time) []string {
			return []string{"Retry-After", now.Add(2 * time.Hour).UTC().Format(http.TimeFormat)}
		}, 2 * time.Hour},
		{"reset", 403, func(now time.Time) []string {
			return []string{"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", fmt.Sprint(now.Add(40 * time.Minute).Unix())}
		}, 40 * time.Minute},
		{"nothing said", 403, func(time.Time) []string { return nil }, time.Minute},
		{"nonsense", 429, func(time.Time) []string { return []string{"Retry-After", "-5"} }, time.Minute},
		{"far future", 429, func(time.Time) []string { return []string{"Retry-After", "999999999"} }, maxGitHubPause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newFeedNet(t, "9.9.9")
			n.site = always(500, "")
			good := n.api
			n.api = always(tc.code, "", tc.header(n.now)...)
			// GitHub's limit holds even when a person asks.
			u := n.updater("1.0.0", true)
			if _, err := u.ForceCheck(t.Context()); err == nil {
				t.Fatal("limited answer accepted")
			}
			n.api = good
			n.now = n.now.Add(tc.wait - time.Second)
			if _, err := u.ForceCheck(t.Context()); !errors.Is(err, ErrGitHubPaused) || n.asked(githubLatestURL) != 1 {
				t.Fatalf("asked too early: %v", err)
			}
			n.now = n.now.Add(time.Second)
			if got, err := u.ForceCheck(t.Context()); err != nil || !got.UpdateAvailable {
				t.Fatalf("after the limit: %+v %v", got, err)
			}
		})
	}
}

func TestSiteConditionalRequests(t *testing.T) {
	n := newFeedNet(t, "9.9.9")
	var sent []string
	etag := `"6b2b0200-17a59"`
	n.site = func(r *http.Request) *http.Response {
		sent = append(sent, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == etag {
			return answer(304, "")
		}
		return answer(200, siteFile("9.9.9"), "ETag", etag)
	}
	for range 2 {
		if got, err := n.updater("1.0.0", false).ForceCheck(t.Context()); err != nil || !got.UpdateAvailable {
			t.Fatalf("%+v %v", got, err)
		}
	}
	if len(sent) != 2 || sent[0] != "" || sent[1] != etag {
		t.Fatalf("ETags sent: %q", sent)
	}
	// GRAI does not carry a long value of the site from check to check.
	etag = `"` + strings.Repeat("x", 100) + `"`
	for range 2 {
		if _, err := n.updater("1.0.0", false).ForceCheck(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if sent[len(sent)-1] != "" {
		t.Fatalf("repeated %q", sent[len(sent)-1])
	}
	// Requests say no more than the version of GRAI.
	for _, person := range []bool{false, true} {
		n.site = func(r *http.Request) *http.Response {
			for name := range r.Header {
				switch name {
				case "Accept", "Accept-Encoding", "User-Agent", "If-None-Match":
				default:
					t.Errorf("sent %s", name)
				}
			}
			if r.UserAgent() != "grai-updater/1.0.0" || r.URL.RawQuery != "" {
				t.Errorf("sent %q %q", r.UserAgent(), r.URL)
			}
			return answer(200, siteFile("9.9.9"))
		}
		if _, err := n.updater("1.0.0", person).ForceCheck(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// With another source the site is not asked.
func TestOtherSourcesSkipTheSite(t *testing.T) {
	for _, name := range []string{"GRAI_REPO", "GRAI_BASE_URL"} {
		n := newFeedNet(t, "9.9.9")
		t.Setenv(name, "https://mirror.example")
		got, err := n.updater("1.0.0", false).Check(t.Context())
		if err != nil || !got.UpdateAvailable || n.asked(DefaultManifestURL) != 0 || n.asked(githubLatestURL) != 1 {
			t.Fatalf("%s: %+v %v %v", name, got, err, n.seen)
		}
		t.Setenv(name, "")
	}
	n := newFeedNet(t, "9.9.9")
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: "https://mirror.example/feed.json", HTTPClient: &http.Client{Transport: n}})
	if _, err := u.ForceCheck(t.Context()); err == nil || n.asked(DefaultManifestURL)+n.asked(githubLatestURL) != 0 {
		t.Fatalf("custom feed: %v %v", err, n.seen)
	}
}

// The state of an earlier GRAI has none of the new fields, and a broken file
// costs only one more request.
func TestFeedStateSurvivesDamage(t *testing.T) {
	n := newFeedNet(t, "9.9.9")
	path := filepath.Join(n.home, "run", "update-state.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"{", `{"siteETag":"\"x\"","siteVersion":"../evil"}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		n.site = func(r *http.Request) *http.Response {
			if r.Header.Get("If-None-Match") != "" {
				return answer(304, "")
			}
			return answer(200, siteFile("9.9.9"))
		}
		if got, err := n.updater("1.0.0", false).Check(t.Context()); err != nil || !got.UpdateAvailable {
			t.Fatalf("%s: %+v %v", content, got, err)
		}
	}
}
