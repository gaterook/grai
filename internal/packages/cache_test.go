package packages

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func digestOf(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func testPackage(t *testing.T) (Asset, []byte, []byte) {
	t.Helper()
	payload := bytes.Repeat([]byte("payload"), 2048)
	var archive bytes.Buffer
	z := gzip.NewWriter(&archive)
	if _, err := z.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return Asset{
		ID: "driver", File: "grai-runtime-driver.gz", Name: "driver.jar",
		Size: int64(archive.Len()), RawSize: int64(len(payload)),
		SHA256: digestOf(archive.Bytes()), RawSHA256: digestOf(payload),
	}, archive.Bytes(), payload
}

func TestPrefetchAndOfflineActivation(t *testing.T) {
	a, archive, payload := testPackage(t)
	home := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("unexpected encoding")
		}
		switch r.URL.Path {
		case "/release/" + a.File:
			http.Redirect(w, r, "/cdn?token=private", http.StatusFound)
		case "/cdn":
			w.Write(archive)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer srv.Close()
	if err := Prefetch(t.Context(), home, srv.URL+"/release/", a); err != nil {
		t.Fatal(err)
	}
	if !Cached(home, a) || Active(home, a) {
		t.Fatal("prefetch should only populate the compressed cache")
	}
	if received, total := Progress(home, a); received != a.Size || total != a.Size {
		t.Fatalf("cached progress: %d/%d", received, total)
	}
	srv.Close()
	name, err := Activate(t.Context(), home, "", a)
	if err != nil {
		t.Fatal(err)
	}
	if name != ActivePath(home, a) || !Active(home, a) || !Cached(home, a) {
		t.Fatal("both files should be available after activation")
	}
	if err := os.WriteFile(name, make([]byte, len(payload)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(t.Context(), home, "", a); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("corrupt active file was not repaired from the archive")
	}
	if err := os.Remove(ArchivePath(home, a)); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(t.Context(), home, "", a); err != nil {
		t.Fatal("active payload should work offline even if the archive was removed:", err)
	}
}

func TestPrefetchSharedAcrossProcesses(t *testing.T) {
	a, archive, _ := testPackage(t)
	if home := os.Getenv("GRAI_PACKAGE_CACHE_TEST_HOME"); home != "" {
		if err := Prefetch(t.Context(), home, os.Getenv("GRAI_PACKAGE_CACHE_TEST_MIRROR"), a); err != nil {
			t.Fatal(err)
		}
		return
	}
	home := t.TempDir()
	a.Name = "driver"
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		w.Write(archive)
	}))
	defer srv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPrefetchSharedAcrossProcesses$")
	cmd.Env = append(os.Environ(), "GRAI_PACKAGE_CACHE_TEST_HOME="+home, "GRAI_PACKAGE_CACHE_TEST_MIRROR="+srv.URL)
	out := new(bytes.Buffer)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("child did not start fetching")
	}
	waitCtx, stop := context.WithTimeout(ctx, 60*time.Millisecond)
	defer stop()
	if _, err := Activate(waitCtx, home, srv.URL, a); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected a cancelled waiter, got %v", err)
	}
	const users = 6
	done := make(chan error, users)
	for i := range users {
		go func() {
			alias := a
			alias.ID = fmt.Sprint(i)
			_, err := Activate(ctx, home, srv.URL, alias)
			done <- err
		}()
	}
	close(release)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v, %s", err, out.String())
	}
	for range users {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one shared transfer, got %d", calls.Load())
	}
	st, err := os.Stat(ActivePath(home, a))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0700 {
		t.Fatalf("worker should be owner-executable: %v", st.Mode())
	}
}

func TestCorruptArchiveAndRetry(t *testing.T) {
	home := t.TempDir()
	a, archive, _ := testPackage(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Write(make([]byte, len(archive)))
		case 2:
			w.Write(archive[:len(archive)/2])
		case 3:
			w.(http.Flusher).Flush() // no Content-Length
			w.Write(archive)
			w.Write([]byte{0})
		default:
			w.Write(archive)
		}
	}))
	defer srv.Close()
	for i := 0; i < 3; i++ {
		if _, err := Activate(t.Context(), home, srv.URL, a); !errors.Is(err, errIntegrity) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if Cached(home, a) || Active(home, a) {
			t.Fatal("bad archive was published")
		}
	}
	path := ArchivePath(home, a)
	stale := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".part-old")
	if err := os.WriteFile(stale, []byte("part"), 0600); err != nil {
		t.Fatal(err)
	}
	if received, total := Progress(home, a); received != 4 || total != a.Size {
		t.Fatalf("partial progress: %d/%d", received, total)
	}
	if err := os.WriteFile(path, make([]byte, len(archive)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(t.Context(), home, srv.URL, a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale partial file remained")
	}
	if calls.Load() != 4 {
		t.Fatal("did not replace the corrupt local archive")
	}
}

func TestRejectBadPayloadAndMetadata(t *testing.T) {
	a, archive, _ := testPackage(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(archive) }))
	defer srv.Close()
	for name, corrupt := range map[string]func(*Asset){
		"oversize":           func(b *Asset) { b.RawSize = 10 },
		"payload digest":     func(b *Asset) { b.RawSHA256 = digestOf(nil) },
		"target path":        func(b *Asset) { b.Name = "../other" },
		"asset file":         func(b *Asset) { b.File = "../other.gz" },
		"alternate platform": func(b *Asset) { b.Platform = "alien-arm64" },
		"bad hash":           func(b *Asset) { b.SHA256 = "../broken" },
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			corrupt(&b)
			home := t.TempDir()
			if _, err := Activate(t.Context(), home, srv.URL, b); err == nil || Active(home, b) {
				t.Fatal("unsafe payload accepted")
			}
		})
	}
}

// countingTransport records every request that reaches the network layer.
type countingTransport struct {
	next  http.RoundTripper
	hosts []string
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.hosts = append(c.hosts, r.URL.Host)
	return c.next.RoundTrip(r)
}

func useTransport(t *testing.T, rt http.RoundTripper) *countingTransport {
	t.Helper()
	c := &countingTransport{next: rt}
	old := downloadTransport
	downloadTransport = c
	t.Cleanup(func() { downloadTransport = old })
	return c
}

func TestPackageMirrors(t *testing.T) {
	a, archive, _ := testPackage(t)
	counter := useTransport(t, http.DefaultTransport)
	// Refused bases never reach the network.
	for _, raw := range []string{"http://example.com", "https://user:pass@localhost/a", "ftp://example.com", "https:///path", "https://example.com/a?x=1", "https://example.com/a?", "http://192.168.1.10/a", "http://localhost.example.com"} {
		err := Prefetch(t.Context(), t.TempDir(), raw, a)
		if err == nil || len(counter.hosts) != 0 {
			t.Fatalf("unexpected mirror acceptance: %v, %v, %v", raw, err, counter.hosts)
		}
		if strings.Contains(err.Error(), "pass") {
			t.Fatalf("error reveals credentials: %v", err)
		}
	}

	// A loopback http mirror may not redirect to plain http elsewhere; the
	// other host is never contacted and its signed query is never printed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/archive?token=do-not-log", http.StatusFound)
	}))
	defer srv.Close()
	err := Prefetch(t.Context(), t.TempDir(), srv.URL, a)
	if err == nil || strings.Contains(err.Error(), "do-not-log") || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("redirect not safely rejected: %v", err)
	}
	if len(counter.hosts) != 1 || !strings.Contains(err.Error(), "unsafe location") {
		t.Fatalf("redirect reached %v: %v", counter.hosts, err)
	}

	// An https mirror may not downgrade to plain http, even on loopback.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downgraded request sent")
		w.Write(archive)
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("Accept-Encoding = %q", r.Header.Get("Accept-Encoding"))
		}
		if r.URL.Path == "/next/"+a.File {
			w.Write(archive)
			return
		}
		target := plain.URL
		if r.URL.Query().Get("safe") == "1" {
			target = "/next"
		}
		http.Redirect(w, r, target+"/"+a.File, http.StatusFound)
	}))
	defer tlsSrv.Close()
	tlsTransport := tlsSrv.Client().Transport.(*http.Transport)
	tlsTransport.DialContext = loopbackOnly
	counter = useTransport(t, tlsTransport)
	if err := Prefetch(t.Context(), t.TempDir(), tlsSrv.URL, a); err == nil || len(counter.hosts) != 1 {
		t.Fatalf("https to http redirect accepted: %v, %v", err, counter.hosts)
	}

	// Redirects within https are followed, without a Referer.
	var referer atomic.Value
	referer.Store("")
	safe := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next/"+a.File {
			referer.Store(r.Header.Get("Referer"))
			w.Write(archive)
			return
		}
		http.Redirect(w, r, "/next/"+a.File, http.StatusFound)
	}))
	defer safe.Close()
	safeTransport := safe.Client().Transport.(*http.Transport)
	safeTransport.DialContext = loopbackOnly
	counter = useTransport(t, safeTransport)
	home := t.TempDir()
	if err := Prefetch(t.Context(), home, safe.URL, a); err != nil || !Cached(home, a) || len(counter.hosts) != 2 {
		t.Fatalf("https redirect refused: %v, %v", err, counter.hosts)
	}
	if got := referer.Load().(string); got != "" {
		t.Fatalf("Referer sent: %q", got)
	}
}

func TestArchiveOnlyJRE(t *testing.T) {
	archive := []byte("archive with pinned checksum")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(archive) }))
	defer srv.Close()
	home := t.TempDir()
	for _, file := range []string{"jre.tar.gz", "jre.zip"} {
		a := Asset{ID: "java", File: file, SHA256: digestOf(archive)}
		if err := Prefetch(t.Context(), home, srv.URL, a); err != nil || !Cached(home, a) {
			t.Fatalf("JRE prefetch: %v", err)
		}
		if _, err := Activate(t.Context(), home, srv.URL, a); err == nil {
			t.Fatal("JRE cannot be treated as a single executable")
		}
	}
}

func TestPackageDirectorySymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("may lack symlink privilege")
	}
	a, _, _ := testPackage(t)
	home := t.TempDir()
	other := t.TempDir()
	if err := os.Symlink(other, filepath.Join(home, "packages")); err != nil {
		t.Fatal(err)
	}
	if err := Prefetch(t.Context(), home, "", a); err == nil {
		t.Fatal("unexpected success")
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) > 0 {
		t.Fatal("followed a link outside the cache")
	}
}
