package packages

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func installTestJava(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "bin", "java")
	mkdirs(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho 'openjdk version \"26.0.1\"' >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveJavaUsesCompatibleRuntime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix test executable")
	}
	home := t.TempDir()
	t.Setenv("GRAI_JAVA_BASE_URL", "offline")
	path := installTestJava(t, filepath.Join(home, "runtime"))
	if err := PrefetchJava(t.Context(), home, "offline"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureJava(t.Context(), home, "offline"); err != nil {
		t.Fatal(err)
	}
	if got, major, err := ResolveJava(t.Context(), home, "duckdb"); err != nil || got != path || major != 26 {
		t.Fatalf("got %q, %d, %v", got, major, err)
	}
	if _, err := os.Stat(filepath.Join(home, "packages")); !os.IsNotExist(err) {
		t.Fatalf("unexpected package cache: %v", err)
	}
}

func TestResolveJavaAfterRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix test executable")
	}
	ctx, home := t.Context(), t.TempDir()
	a, err := javaAsset(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Use a small pinned test archive and a local mirror.
	name := strings.TrimSuffix(a.File, ".tar.gz")
	data := javaArchive(t, name, 25)
	key := strings.TrimPrefix(name, javaPrefix)
	javaPins[key] = digestOf(data)
	t.Cleanup(func() { javaPins[key] = a.SHA256 })
	var downloads atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		if r.URL.Path != "/"+a.File {
			t.Errorf("unexpected download: %s", r.URL.Path)
		}
		w.Write(data)
	}))
	defer mirror.Close()

	// Restrict the lookup to the two fixtures so a real host Java cannot
	// mask the disappearance of the installed JVM on the test machine.
	system := t.TempDir()
	installed := installTestJava(t, system)
	dir := filepath.Join(home, "runtime", privateJavaDir(a))
	launcher := filepath.Join(dir, "bin", "java")
	locate := func() (string, int, error) {
		if path, major, err := gpp.LocatePrivateJava(system, false); err == nil {
			return path, major, nil
		}
		return gpp.LocatePrivateJava(dir, false)
	}
	check := func(path string, major int, count int32) {
		t.Helper()
		got, version, err := resolveJava(ctx, home, mirror.URL, true, locate)
		if err != nil || got != path || version != major || downloads.Load() != count {
			t.Fatalf("got %q, Java %d, %d downloads, %v", got, version, downloads.Load(), err)
		}
	}
	check(installed, 26, 0)
	if err := os.Remove(installed); err != nil {
		t.Fatal(err)
	}
	check(launcher, 25, 1)
	mirror.Close()
	check(launcher, 25, 1)
	if err := os.Remove(launcher); err != nil {
		t.Fatal(err)
	}
	check(launcher, 25, 1) // Recover from the cached archive without the mirror.
}
