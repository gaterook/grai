//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeExecutable(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func useXDGOpenPaths(t *testing.T, paths ...string) {
	t.Helper()
	saved := xdgOpenPaths
	xdgOpenPaths = paths
	t.Cleanup(func() { xdgOpenPaths = saved })
}

func TestLinuxOpenerPrefersFixedPaths(t *testing.T) {
	dir := t.TempDir()
	fixed := filepath.Join(dir, "usr-bin", "xdg-open")
	notExec := filepath.Join(dir, "usr-local-bin", "xdg-open")
	inPath := filepath.Join(dir, "planted", "xdg-open")
	writeExecutable(t, fixed, "#!/bin/sh\n", 0o755)
	writeExecutable(t, notExec, "#!/bin/sh\n", 0o644)
	writeExecutable(t, inPath, "#!/bin/sh\n", 0o755)
	t.Setenv("PATH", filepath.Dir(inPath))

	useXDGOpenPaths(t, notExec, fixed)
	if p, err := findXDGOpen(); err != nil || p != fixed {
		t.Fatalf("with an installed xdg-open: %q %v, want %q", p, err, fixed)
	}
	// Without one at the usual places, PATH decides (the critique's M8).
	useXDGOpenPaths(t, notExec, filepath.Join(dir, "missing", "xdg-open"))
	if p, err := findXDGOpen(); err != nil || p != inPath {
		t.Fatalf("fallback: %q %v, want %q", p, err, inPath)
	}
	// A relative PATH entry never chooses the program.
	t.Chdir(dir)
	t.Setenv("PATH", "planted")
	if p, err := findXDGOpen(); err == nil {
		t.Fatalf("relative PATH entry accepted: %q", p)
	}
	t.Setenv("PATH", filepath.Join(dir, "empty"))
	if _, err := findXDGOpen(); err == nil {
		t.Fatal("no xdg-open anywhere, yet one was found")
	}
	if info := OpenerKind(); info.Err == nil || info.Kind != "xdg-open" {
		t.Fatalf("OpenerKind without xdg-open = %+v", info)
	}
}

// xdg-open gets the link as its only argument and GRAI's environment as is,
// including BROWSER.
func TestLinuxOpenerKeepsTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	fake := filepath.Join(dir, "bin", "xdg-open")
	writeExecutable(t, fake, "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$#\" \"$1\" \"$BROWSER\" > \"$GRAI_TEST_OPENER_OUT.tmp\" && mv \"$GRAI_TEST_OPENER_OUT.tmp\" \"$GRAI_TEST_OPENER_OUT\"\n", 0o755)
	useXDGOpenPaths(t, fake)
	openURL = systemOpenURL
	t.Cleanup(func() { openURL = testOpener })
	t.Setenv("BROWSER", "/opt/person/browser")
	t.Setenv("GRAI_TEST_OPENER_OUT", out)

	cmd, err := browserCommand("http://127.0.0.1:1/x")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != fake || cmd.Env != nil {
		t.Fatalf("command %q with env %q", cmd.Path, cmd.Env)
	}
	if err := OpenBrowser("http://127.0.0.1:43123/t/abc?x=1"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, err := os.ReadFile(out)
		if err == nil {
			if got := strings.TrimSpace(string(raw)); got != "1|http://127.0.0.1:43123/t/abc?x=1|/opt/person/browser" {
				t.Fatalf("xdg-open saw %q", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("xdg-open did not run")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
