package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/updater/updatertest"
	"github.com/gaterook/grai/internal/version"
)

func TestRemoveOtherArchivesKeepsOnlyCurrent(t *testing.T) {
	dir := t.TempDir()
	keep := "grai-1.2.0-darwin-amd64.tar.gz"
	for _, name := range []string{
		keep,
		"grai-1.1.0-darwin-amd64.tar.gz", // earlier build for the same target
		"grai-1.2.0-darwin-arm64.tar.gz", // another architecture
		"grai-1.2.0-windows-amd64.zip",   // another platform
		"checksums.txt",
		".archive-123",
		"notes.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeOtherArchives(dir, keep); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{".archive-123", "checksums.txt", keep, "notes.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("files after cleanup = %v, want %v", got, want)
	}
}

// buildFakeGrai builds testdata/fakegrai into dir under the CLI's name,
// with the given -ldflags.
func buildFakeGrai(t *testing.T, dir, ldflags string) string {
	t.Helper()
	exe := filepath.Join(dir, "grai")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", exe, "-ldflags", ldflags, "./testdata/fakegrai")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return exe
}

func TestCheckReleaseBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	t.Setenv("GRAI_HOME", filepath.Join(t.TempDir(), "outer"))
	t.Setenv("FAKEGRAI_OUTER_HOME", os.Getenv("GRAI_HOME"))
	key := updatertest.NewKey(t)
	root := t.TempDir()
	dist := filepath.Join(root, "dist")
	if err := os.Mkdir(dist, 0o700); err != nil {
		t.Fatal(err)
	}
	clean := buildFakeGrai(t, dist, "")
	keyed := buildFakeGrai(t, t.TempDir(), "-X "+updatertest.LdflagsVariable+"="+updatertest.LdflagsValue(t, key))
	self := version.Current()
	if self.ExtraUpdateKeys {
		t.Fatal("the test binary trusts a test key")
	}
	t.Run("relative executable in dist", func(t *testing.T) {
		t.Chdir(root)
		relative := filepath.Join("dist", filepath.Base(clean))
		if err := checkReleaseBuild(self, relative, true); err != nil {
			t.Fatal(err)
		}
	})
	if err := checkReleaseBuild(self, keyed, true); err == nil || !strings.Contains(err.Error(), "test update key") {
		t.Fatalf("a build with -ldflags test key: %v", err)
	}
	// package-cli's own build information covers targets it cannot run.
	withKey := self
	withKey.ExtraUpdateKeys = true
	if err := checkReleaseBuild(withKey, clean, false); err == nil || !strings.Contains(err.Error(), "test update key") {
		t.Fatalf("own test key: %v", err)
	}
	if err := checkReleaseBuild(self, filepath.Join(t.TempDir(), "missing"), false); err != nil {
		t.Fatalf("a target the builder cannot run: %v", err)
	}
	old := versionTimeout
	versionTimeout = 500 * time.Millisecond
	t.Cleanup(func() { versionTimeout = old })
	for _, mode := range []string{"test-key", "fail", "json-then-fail", "garbage", "sleep", "other-version"} {
		t.Setenv("FAKEGRAI_MODE", mode)
		start := time.Now()
		if err := checkReleaseBuild(self, clean, true); err == nil {
			t.Errorf("%s: accepted", mode)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("%s: took %v", mode, time.Since(start))
		}
	}
	t.Setenv("FAKEGRAI_MODE", "")
	t.Setenv("FAKEGRAI_OUTER_HOME", "")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "0")
	if err := checkReleaseBuild(self, clean, true); err != nil {
		t.Fatalf("the check must set its own environment: %v", err)
	}
}

func TestPackRefusesTestKeyBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	t.Setenv("GRAI_HOME", filepath.Join(t.TempDir(), "outer"))
	idx := packages.Index{Version: version.Version, Assets: []packages.Asset{{ID: "go-sql", Platform: runtime.GOOS + "-" + runtime.GOARCH}}}
	archiveName := updater.AssetName(version.Version, runtime.GOOS, runtime.GOARCH)

	dist := t.TempDir()
	buildFakeGrai(t, dist, "-X "+updatertest.LdflagsVariable+"="+updatertest.LdflagsValue(t, updatertest.NewKey(t)))
	if err := pack(dist, runtime.GOOS, runtime.GOARCH, idx); err == nil || !strings.Contains(err.Error(), "test update key") {
		t.Fatalf("pack: %v", err)
	}
	for _, name := range []string{filepath.Join("cli", archiveName), filepath.Join("cli", "checksums.txt"), "grai.mcpb"} {
		if _, err := os.Stat(filepath.Join(dist, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was written: %v", name, err)
		}
	}

	dist = t.TempDir()
	buildFakeGrai(t, dist, "")
	if err := pack(dist, runtime.GOOS, runtime.GOARCH, idx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{filepath.Join("cli", archiveName), filepath.Join("cli", "checksums.txt"), "grai.mcpb"} {
		if _, err := os.Stat(filepath.Join(dist, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
