package updater

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func recordOf(t *testing.T, path string) InstallRecord {
	t.Helper()
	sum, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return InstallRecord{Version: "9.9.9", Path: path, SHA256: sum, Source: SourceInstall}
}

func copyOf(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestOnlyGateRooksProgramCounts(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "darwin" {
		if err := CheckInstalled(t.Context(), recordOf(t, self)); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("got %v", err)
		}
		return
	}
	script := filepath.Join(t.TempDir(), "grai")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The right name does not replace the certificate.
	named := copyOf(t, self)
	if out, err := exec.CommandContext(t.Context(), "/usr/bin/codesign", "--force", "--sign", "-", "--identifier", "com.gaterook.grai", named).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for name, path := range map[string]string{"script": script, "local build": self, "same name": named, "a program of Apple": "/usr/bin/true"} {
		if err := CheckInstalled(t.Context(), recordOf(t, path)); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("%s: %v", name, err)
		}
	}
	rec := recordOf(t, self)
	rec.SHA256 = strings.Repeat("0", 64)
	if err := CheckInstalled(t.Context(), rec); err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Errorf("another file than the recorded one: %v", err)
	}
}

// scripts/release/test.sh runs this with the program of a release.
func TestReleaseIsSignedForTheExtension(t *testing.T) {
	cli := os.Getenv("GRAI_TEST_SIGNED_CLI")
	if cli == "" || runtime.GOOS != "darwin" {
		t.Skip("needs a signed release")
	}
	path := copyOf(t, cli)
	rec := recordOf(t, path)
	if err := CheckInstalled(t.Context(), rec); err == nil || !strings.Contains(err.Error(), "not the recorded 9.9.9") {
		t.Fatalf("an old release under the version of a new one: %v", err)
	}
	out, err := exec.CommandContext(t.Context(), path, "version", "--json").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &rec); err != nil {
		t.Fatal(err)
	}
	if err := CheckInstalled(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckInstalled(t.Context(), rec); err == nil {
		t.Error("accepted other bytes than the recorded ones")
	}
	if err := CheckInstalled(t.Context(), recordOf(t, path)); err == nil {
		t.Error("accepted a changed program with a new record")
	}
}
