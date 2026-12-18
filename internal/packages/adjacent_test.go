package packages

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestAdjacentPackages(t *testing.T) {
	a, archive, payload := testPackage(t)
	a.Name, a.Platform = "driver", runtime.GOOS+"-"+runtime.GOARCH
	a.Manifest = []byte("{\"type\":\"fixture\"}")
	if os.Getenv("GRAI_TEST_ADJACENT") == "1" {
		idx := Index{Version: "test", Assets: []Asset{a}}
		home := t.TempDir()
		if err := idx.Prime(t.Context(), home, "fixture", io.Discard); err != nil {
			t.Fatal(err)
		}
		if !Cached(home, a) || Active(home, a) {
			t.Fatal("priming should only cache the archive")
		}
		for _, root := range []string{home, t.TempDir()} {
			if err := idx.Prepare(t.Context(), root, "fixture"); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(ActivePath(root, a))
			if err != nil || !bytes.Equal(b, payload) {
				t.Fatalf("wrong activated payload: %v", err)
			}
			source, err := os.Stat(filepath.Join(executableDir(), "packages", a.File))
			if err != nil {
				t.Fatal(err)
			}
			cached, err := os.Stat(ArchivePath(root, a))
			if err != nil || os.SameFile(source, cached) {
				t.Fatalf("expected a private cache copy: %v", err)
			}
		}
		return
	}

	// Exercise the real executable lookup with a different working directory.
	dist := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(dist, "grai")
	if runtime.GOOS == "windows" {
		cli += ".exe"
	}
	if err := os.WriteFile(cli, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dist, "packages"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "packages", a.File), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), cli, "-test.run=^TestAdjacentPackages$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GRAI_TEST_ADJACENT=1", "GRAI_BASE_URL=", "GRAI_REPO=", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestAdjacentSourcePrecedence(t *testing.T) {
	t.Setenv("GRAI_BASE_URL", "")
	t.Setenv("GRAI_REPO", "")
	home := t.TempDir()
	s := LoadSources(home, "test")
	if s.executableDir == "" {
		t.Fatal("no default sibling lookup")
	}
	// Even explicit settings pointing at the default release must win.
	t.Setenv("GRAI_REPO", "gaterook/grai")
	if LoadSources(home, "test").executableDir != "" {
		t.Fatal("repository setting ignored")
	}
	t.Setenv("GRAI_REPO", "")
	t.Setenv("GRAI_BASE_URL", s.BaseURL)
	if LoadSources(home, "test").executableDir != "" {
		t.Fatal("explicit base URL ignored")
	}
	t.Setenv("GRAI_BASE_URL", "")
	if err := s.Save(home, "test"); err != nil {
		t.Fatal(err)
	}
	if LoadSources(home, "test").executableDir != "" {
		t.Fatal("installer source ignored")
	}
}

func TestAdjacentValidationAndFallback(t *testing.T) {
	a, archive, _ := testPackage(t)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(archive)
	}))
	defer srv.Close()
	s := Sources{BaseURL: srv.URL, executableDir: t.TempDir()}
	if err := s.prefetch(t.Context(), t.TempDir(), a); err != nil || requests.Load() != 1 {
		t.Fatalf("missing packages directory should fall back: %v", err)
	}
	dir := filepath.Join(s.executableDir, "packages")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.prefetch(t.Context(), t.TempDir(), a); err != nil || requests.Load() != 2 {
		t.Fatalf("missing archive should fall back: %v", err)
	}
	java := Asset{ID: "java-25", File: "java.tar.gz", SHA256: a.SHA256}
	if err := os.WriteFile(filepath.Join(dir, java.File), []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.prefetch(t.Context(), t.TempDir(), java); err != nil || requests.Load() != 3 {
		t.Fatalf("JRE must use its own source: %v", err)
	}
	path := filepath.Join(dir, a.File)
	reject := func(bad Asset, cached bool) {
		t.Helper()
		home := t.TempDir()
		_, err := s.activate(t.Context(), home, bad)
		if !errors.Is(err, errIntegrity) || Active(home, bad) || Cached(home, bad) != cached || requests.Load() != 3 {
			t.Fatalf("incorrect rejection: %v, cached=%t active=%t requests=%d", err, Cached(home, bad), Active(home, bad), requests.Load())
		}
	}
	for _, invalid := range [][]byte{archive[1:], make([]byte, len(archive))} {
		if err := os.WriteFile(path, invalid, 0o600); err != nil {
			t.Fatal(err)
		}
		reject(a, false)
	}
	if err := os.WriteFile(path, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := a
	bad.RawSHA256 = digestOf(nil)
	reject(bad, true)
	bad = a
	bad.RawSize--
	reject(bad, true)
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	reject(a, false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a.File+".real", path); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("symlinks unavailable: %v", err)
			return
		}
		t.Fatal(err)
	}
	reject(a, false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("packages.real", dir); err != nil {
		t.Fatal(err)
	}
	reject(a, false)
}
