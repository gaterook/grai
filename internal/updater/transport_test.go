package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/netsafe"
)

// dialLog counts every connection a client opens.
type dialLog struct {
	mu    sync.Mutex
	addrs []string
}

// transport counts every connection attempt; attempts to leave this
// computer are refused (loopbackOnly), never made.
func (d *dialLog) transport(base *http.Transport) *http.Transport {
	tr := base.Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d.mu.Lock()
		d.addrs = append(d.addrs, addr)
		d.mu.Unlock()
		return loopbackOnly(ctx, network, addr)
	}
	return tr
}

func (d *dialLog) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.addrs)
}

func binaryName() string {
	if runtime.GOOS == "windows" {
		return "grai.exe"
	}
	return "grai"
}

func directManifest(t *testing.T, assetURL string, archive []byte) []byte {
	t.Helper()
	b, err := json.Marshal(ReleaseManifest{
		Version: "9.9.9",
		Assets: []AssetInfo{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, URL: assetURL,
			SHA256: sha256Hex(archive), Name: AssetName("9.9.9", runtime.GOOS, runtime.GOARCH),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpdateRefusesPlainHTTPFeed(t *testing.T) {
	var dials dialLog
	client := &http.Client{Transport: dials.transport(http.DefaultTransport.(*http.Transport))}
	for _, feed := range []string{
		"http://example.com/manifest.json",
		"http://192.168.1.20/manifest.json",
		"http://localhost.example.com/manifest.json",
		"http://0.0.0.0:1/manifest.json",
		"ftp://example.com/manifest.json",
		"file:///etc/manifest.json",
		"https://user:secret-password@example.com/manifest.json?token=secret-token",
		"https://example.com/manifest.json#frag-secret",
		"https:///manifest.json",
		"example.com/manifest.json",
	} {
		u := New(Options{CurrentVersion: "1.0.0", ManifestURL: feed, HTTPClient: client, GraiHome: t.TempDir()})
		_, err := u.ForceCheck(t.Context())
		if !errors.Is(err, ErrRefusedURL) {
			t.Fatalf("%s: want refusal, got %v", feed, err)
		}
		if dials.count() != 0 {
			t.Fatalf("%s: dialed %v", feed, dials.addrs)
		}
		for _, secret := range []string{"secret", "manifest.json", "token"} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("%s: message reveals %q: %v", feed, secret, err)
			}
		}
	}
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: "http://example.com/m.json", HTTPClient: client})
	_, err := u.ForceCheck(t.Context())
	if err == nil || !strings.Contains(err.Error(), "refused http://example.com") || !strings.Contains(err.Error(), "must use https://") {
		t.Fatalf("message: %v", err)
	}

	// Loopback plain http is accepted; an asset on another host over plain
	// http is refused before any connection is opened to it.
	archive := platformArchive(t, "new")
	release := signTestRelease(t, AssetName("9.9.9", runtime.GOOS, runtime.GOARCH), archive)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !release.serve(w, r) {
			w.Write(directManifest(t, "http://example.com/grai.tar.gz", archive))
		}
	}))
	defer srv.Close()
	u = New(Options{CurrentVersion: "1.0.0", ExtraKeys: release.keys, ManifestURL: srv.URL + "/m.json", HTTPClient: client})
	check, err := u.ForceCheck(t.Context())
	if err != nil || !check.UpdateAvailable {
		t.Fatalf("loopback feed: %+v %v", check, err)
	}
	before := dials.count()
	target := filepath.Join(t.TempDir(), binaryName())
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); !errors.Is(err, ErrRefusedURL) {
		t.Fatalf("plain http asset: %v", err)
	}
	if dials.count() != before {
		t.Fatalf("asset host dialed: %v", dials.addrs)
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatal("binary changed")
	}
}

func TestUpdateRefusesRedirectDowngrade(t *testing.T) {
	archive := platformArchive(t, "new")
	release := signTestRelease(t, AssetName("9.9.9", runtime.GOOS, runtime.GOARCH), archive)
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		w.Write(archive)
	}))
	defer plain.Close()
	var tlsURL string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if release.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/downgrade.json":
			http.Redirect(w, r, plain.URL+"/m.json?token=do-not-print", http.StatusFound)
		case "/m.json":
			w.Write(directManifest(t, tlsURL+"/asset", archive))
		case "/asset":
			http.Redirect(w, r, plain.URL+"/grai.tar.gz?token=do-not-print", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()
	tlsURL = tlsSrv.URL

	// The caller's redirect rule would allow everything: the updater must
	// replace it on its own copy and leave the caller's client alone.
	callerRule := false
	client := tlsSrv.Client()
	client.Transport.(*http.Transport).DialContext = loopbackOnly
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		callerRule = true
		return nil
	}
	u := New(Options{CurrentVersion: "1.0.0", ManifestURL: tlsURL + "/downgrade.json", HTTPClient: client})
	_, err := u.ForceCheck(t.Context())
	if !errors.Is(err, ErrRefusedURL) || !errors.Is(err, netsafe.ErrUnsafeRedirect) || strings.Contains(err.Error(), "do-not-print") {
		t.Fatalf("manifest redirect downgrade: %v", err)
	}

	u = New(Options{CurrentVersion: "1.0.0", ExtraKeys: release.keys, ManifestURL: tlsURL + "/m.json", HTTPClient: client})
	check, err := u.ForceCheck(t.Context())
	if err != nil || check.Asset == nil {
		t.Fatalf("https manifest: %v", err)
	}
	target := filepath.Join(t.TempDir(), binaryName())
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
	if !errors.Is(err, netsafe.ErrUnsafeRedirect) || strings.Contains(err.Error(), "do-not-print") {
		t.Fatalf("archive redirect downgrade: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatal("binary changed")
	}
	if plainHits.Load() != 0 || callerRule {
		t.Fatalf("plain server hits %d, caller rule used %t", plainHits.Load(), callerRule)
	}
}

// fakeNet answers requests without any network, keyed by URL without query,
// and records every URL that reached it.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]func() *http.Response
	seen   []string
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.seen = append(f.seen, r.URL.String())
	key := *r.URL
	key.RawQuery = ""
	route := f.routes[key.String()]
	f.mu.Unlock()
	if route == nil {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}
	resp := route()
	resp.Request = r
	return resp, nil
}

func (f *fakeNet) hostsSeen() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var hosts []string
	for _, s := range f.seen {
		u, _ := url.Parse(s)
		hosts = append(hosts, u.Host)
	}
	return strings.Join(hosts, ",")
}

func ok(body []byte) func() *http.Response {
	return func() *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body))}
	}
}

func redirect(to string) func() *http.Response {
	return func() *http.Response {
		return &http.Response{StatusCode: http.StatusFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": {to}}}
	}
}

// githubRelease builds a fake default-feed release whose archive and
// checksums live at the given URLs.
func fakeGitHub(t *testing.T, feed, archiveURL, checksumsURL string, archive []byte, release testRelease) *fakeNet {
	t.Helper()
	name := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	rel, err := json.Marshal(map[string]any{
		"tag_name": "v9.9.9",
		"assets": []map[string]any{
			{"name": name, "browser_download_url": archiveURL},
			{"name": "checksums.txt", "browser_download_url": checksumsURL},
			{"name": "checksums.txt.sig", "browser_download_url": checksumsURL + ".sig"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeNet{routes: map[string]func() *http.Response{
		feed:                  ok(rel),
		checksumsURL + ".sig": ok(release.sig),
		"https://github.com/gaterook/grai/releases/download/v9.9.9/" + name:       redirect("https://release-assets.githubusercontent.com/a/" + name + "?sig=1"),
		"https://release-assets.githubusercontent.com/a/" + name:                  ok(archive),
		"https://github.com/gaterook/grai/releases/download/v9.9.9/checksums.txt": redirect("https://objects.githubusercontent.com/c/checksums.txt"),
		"https://objects.githubusercontent.com/c/checksums.txt":                   ok(release.sums),
		"https://evil.example/" + name:                                            ok(archive),
		"https://evil.example/checksums.txt":                                      ok(release.sums),
		"https://github.com/gaterook/grai/releases/download/v9.9.9/off-host":      redirect("https://evil.example/" + name),
		"https://mirror.example/feed.json":                                        ok(rel),
	}}
}

func TestDefaultFeedHostRule(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"github.com", true}, {"api.github.com", true}, {"GitHub.COM", true},
		{"objects.githubusercontent.com", true}, {"release-assets.githubusercontent.com", true},
		{"githubusercontent.com", false}, {"evilgithub.com", false}, {"github.com.evil.example", false},
		{"notgithubusercontent.com", false}, {"github.co", false}, {"", false},
	} {
		if got := githubHost(tc.host); got != tc.want {
			t.Errorf("githubHost(%q) = %t", tc.host, got)
		}
	}
	if TagFeedURL("v9.9.9") != "https://api.github.com/repos/gaterook/grai/releases/tags/v9.9.9" || TagFeedURL("9.9.9") != TagFeedURL("v9.9.9") {
		t.Fatalf("TagFeedURL: %s", TagFeedURL("9.9.9"))
	}

	archive := platformArchive(t, "new")
	release := signTestRelease(t, AssetName("9.9.9", runtime.GOOS, runtime.GOARCH), archive)
	name := AssetName("9.9.9", runtime.GOOS, runtime.GOARCH)
	github := "https://github.com/gaterook/grai/releases/download/v9.9.9/"
	apply := func(t *testing.T, feed, archiveURL, checksumsURL string) (*fakeNet, error) {
		t.Helper()
		fake := fakeGitHub(t, feed, archiveURL, checksumsURL, archive, release)
		u := New(Options{CurrentVersion: "1.0.0", ManifestURL: feed, ExtraKeys: release.keys, HTTPClient: &http.Client{Transport: fake}})
		target := filepath.Join(t.TempDir(), binaryName())
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		check, err := u.ForceCheck(t.Context())
		if err == nil {
			if check.Asset == nil {
				t.Fatal("no asset")
			}
			_, err = u.ApplyRelease(t.Context(), ReleaseRequest{Target: target})
		}
		b, _ := os.ReadFile(target)
		if (err == nil) != (string(b) == "new") {
			t.Fatalf("binary %q after %v", b, err)
		}
		return fake, err
	}

	for _, feed := range []string{DefaultManifestURL, TagFeedURL("v9.9.9"), "https://api.github.com/repos/gaterook/grai/releases/tags/v9.9.9"} {
		// GitHub's own hosts and redirects are accepted.
		if _, err := apply(t, feed, github+name, github+"checksums.txt"); err != nil {
			t.Fatalf("%s: %v", feed, err)
		}
		// An archive on another host is refused before any request.
		fake, err := apply(t, feed, "https://evil.example/"+name, github+"checksums.txt")
		if !errors.Is(err, ErrRefusedURL) || strings.Contains(fake.hostsSeen(), "evil") {
			t.Fatalf("%s: off-host archive: %v (%s)", feed, err, fake.hostsSeen())
		}
		// So is a redirect from GitHub to another host.
		fake, err = apply(t, feed, github+"off-host", github+"checksums.txt")
		if !errors.Is(err, netsafe.ErrUnsafeRedirect) || strings.Contains(fake.hostsSeen(), "evil") {
			t.Fatalf("%s: off-host redirect: %v (%s)", feed, err, fake.hostsSeen())
		}
		// And checksums on another host.
		fake, err = apply(t, feed, github+name, "https://evil.example/checksums.txt")
		if !errors.Is(err, ErrRefusedURL) || strings.Contains(fake.hostsSeen(), "evil") {
			t.Fatalf("%s: off-host checksums: %v (%s)", feed, err, fake.hostsSeen())
		}
	}

	// A custom feed chosen by the person gets the scheme rules only.
	if _, err := apply(t, "https://mirror.example/feed.json", "https://evil.example/"+name, "https://evil.example/checksums.txt"); err != nil {
		t.Fatalf("custom feed: %v", err)
	}
}

func TestTransportSendsIdentityEncoding(t *testing.T) {
	archive := platformArchive(t, "new")
	release := signTestRelease(t, AssetName("9.9.9", runtime.GOOS, runtime.GOARCH), archive)
	var srvURL string
	var mu sync.Mutex
	var bad []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "identity" {
			mu.Lock()
			bad = append(bad, r.URL.Path+"="+got)
			mu.Unlock()
		}
		if release.serve(w, r) {
			return
		}
		if r.URL.Path == "/m.json" {
			w.Write(directManifest(t, srvURL+"/grai.tar.gz", archive))
			return
		}
		// A mirror that labels the gzip archive as gzip-encoded: Go's
		// transport would decode it unless the request asked for identity.
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(archive)
	}))
	defer srv.Close()
	srvURL = srv.URL
	u := New(Options{CurrentVersion: "1.0.0", ExtraKeys: release.keys, ManifestURL: srv.URL + "/m.json"})
	check, err := u.ForceCheck(t.Context())
	if err != nil || !check.UpdateAvailable {
		t.Fatalf("check: %+v %v", check, err)
	}
	target := filepath.Join(t.TempDir(), binaryName())
	if _, err := u.ApplyRelease(t.Context(), ReleaseRequest{Target: target}); err != nil {
		t.Fatalf("labelled archive: %v", err)
	}
	if len(bad) != 0 {
		t.Fatalf("requests without identity encoding: %v", bad)
	}
}

func TestDownloadTimeouts(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	wait := func(r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		switch r.URL.Path {
		case "/silent":
			wait(r)
		case "/stall":
			w.Write([]byte("partial"))
			flusher.Flush()
			wait(r)
		case "/trickle":
			for range 12 {
				w.Write([]byte("x"))
				flusher.Flush()
				time.Sleep(50 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()
	f := newFetcher(nil, "test", nil)
	f.metadataTimeout = 200 * time.Millisecond
	f.headerTimeout = 200 * time.Millisecond
	f.stallTimeout = 200 * time.Millisecond

	start := time.Now()
	if _, err := f.download(t.Context(), srv.URL+"/silent", "the archive", 1<<20, nil); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("silent server: %v", err)
	}
	if _, err := f.download(t.Context(), srv.URL+"/stall", "the archive", 1<<20, nil); err == nil || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("stalled body: %v", err)
	}
	if _, err := f.fetchMetadata(t.Context(), srv.URL+"/silent", "the manifest", "*/*", 1<<20); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Fatalf("silent metadata: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("timeouts took %s", time.Since(start))
	}
	// A slow body that keeps moving is never cut off, though it takes far
	// longer than the header and stall deadlines together.
	b, err := f.download(t.Context(), srv.URL+"/trickle", "the archive", 1<<20, nil)
	if err != nil || len(b) != 12 {
		t.Fatalf("trickle: %d bytes, %v", len(b), err)
	}
	// The size limit holds for bodies without a length.
	if _, err := f.download(t.Context(), srv.URL+"/trickle", "the archive", 5, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("size limit: %v", err)
	}
}
