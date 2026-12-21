//go:build windows

package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An older bridge or daemon still running from grai.exe.old must not block
// the next update. Go opens files without FILE_SHARE_DELETE, like a running
// image, so an open handle keeps the file from being deleted.
func TestReplaceBinaryWithOldInUse(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grai.exe")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(target, "v1")
	held := target + ".old"
	write(held, "v0")
	h, err := os.Open(held)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	write(target+".old-abcdefghijk2", "free")

	for _, body := range []string{"v2", "v3"} {
		staged := filepath.Join(dir, ".grai-update-"+body)
		write(staged, body)
		if err := replaceBinary(staged, target); err != nil {
			t.Fatalf("replace with %s: %v", body, err)
		}
		if b, _ := os.ReadFile(target); string(b) != body {
			t.Fatalf("target has %q", b)
		}
	}
	if err := CleanupOldBinaries(target); err == nil {
		t.Fatal("the held file should be reported")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if strings.Join(left, ",") != "grai.exe,grai.exe.old" {
		t.Fatalf("left %v", left)
	}

	// A failed move puts the old binary back.
	if err := replaceBinary(filepath.Join(dir, "missing"), target); err == nil {
		t.Fatal("missing staged file accepted")
	}
	if b, _ := os.ReadFile(target); string(b) != "v3" {
		t.Fatalf("rollback left %q", b)
	}
}
