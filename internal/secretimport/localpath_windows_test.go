//go:build windows

package secretimport

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/localpath"
)

// A smoke test of the order on real Windows: a share is refused at once,
// while an SMB connection attempt to 192.0.2.1 (TEST-NET-1) would block far
// longer. A runner that rejects the address quickly would pass anyway; the
// errors.Is checks prove the order.
func TestNetworkPathRefusedQuickly(t *testing.T) {
	const share = `\\192.0.2.1\share\x`
	start := time.Now()
	_, err := ReadSecretFile(share, filepath.Join(t.TempDir(), ".grai"))
	if !errors.Is(err, ErrNotLocal) || !errors.Is(err, localpath.ErrNetworkPath) {
		t.Fatalf("ReadSecretFile(%s) = %v", share, err)
	}
	if _, err := ScanRepo(share, filepath.Join(t.TempDir(), ".grai")); !errors.Is(err, localpath.ErrNetworkPath) {
		t.Fatalf("ScanRepo(%s) = %v", share, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refusing took %v", d)
	}
}

// Junctions are made by people and installers, never by Git or archive
// tools, so a junction parent is followed; a symlink parent is refused.
func TestReadSecretFileJunctionParent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "s.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v: %s", err, out)
	}
	if got, err := ReadSecretFile(filepath.Join(junction, "s.txt"), filepath.Join(dir, ".grai")); err != nil || string(got) != "secret" {
		t.Fatalf("through a junction: %q, %v", got, err)
	}
	link := filepath.Join(dir, "symlink")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := ReadSecretFile(filepath.Join(link, "s.txt"), filepath.Join(dir, ".grai")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("through a symlink: %v", err)
	}
}
