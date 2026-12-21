//go:build windows

package localpath

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func fakeDrives(t *testing.T, targets map[string]string, types map[string]uint32) {
	t.Helper()
	savedQuery, savedType := queryDosDevice, getDriveType
	queryDosDevice = func(drive string) (string, error) {
		if target, ok := targets[drive]; ok {
			return target, nil
		}
		return "", windows.ERROR_FILE_NOT_FOUND
	}
	getDriveType = func(root string) uint32 { return types[root] }
	t.Cleanup(func() { queryDosDevice, getDriveType = savedQuery, savedType })
}

func TestCheckLocalWindowsDrives(t *testing.T) {
	fakeDrives(t, map[string]string{
		"C:": `\Device\HarddiskVolume3`,
		"Z:": `\Device\LanmanRedirector\;Z:0000000000012345\server\share`,
		"Y:": `\??\C:\work`,
		"X:": `\??\Z:\`,
		"V:": `\Device\VeraCryptVolumeV`,
		"W:": `\Device\SomeNewRedirector\;W:1\s\sh`,
		"L:": `\??\M:\`,
		"M:": `\??\L:\`,
		"P:": `\Device\P9Rdr\;P:1\wsl.localhost\Ubuntu`,
	}, map[string]uint32{`V:\`: windows.DRIVE_FIXED, `W:\`: windows.DRIVE_REMOTE})
	for p, want := range map[string]error{
		`C:\data\app.db`: nil,
		`c:\data\app.db`: nil,
		`Z:\app.db`:      ErrNetworkPath,
		`Y:\app.db`:      nil,
		`X:\app.db`:      ErrNetworkPath,
		`V:\app.db`:      nil,
		`W:\app.db`:      ErrNetworkPath,
		`L:\app.db`:      ErrNetworkPath,
		`P:\app.db`:      ErrNetworkPath,
		`Q:\app.db`:      ErrNetworkPath,
		`\\server\share`: ErrNetworkPath,
	} {
		if err := CheckLocal(p); err != want {
			t.Errorf("CheckLocal(%q) = %v, want %v", p, err, want)
		}
	}
}

func TestCheckLocalSystemDrive(t *testing.T) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckLocal(dir); err != nil {
		t.Fatalf("CheckLocal(%q) = %v", dir, err)
	}
	if err := CheckLocal(t.TempDir()); err != nil {
		t.Fatalf("CheckLocal(temp) = %v", err)
	}
}

// Junctions are followed, also under RefuseLinks; symlinks are refused there.
func TestResolveRealJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	mustMkdir(t, target)
	mustWrite(t, filepath.Join(target, "x.db"))
	junction := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v: %s", err, out)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(target, "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []LinkRule{FollowLocalLinks, RefuseLinks} {
		got, err := Resolve(filepath.Join(junction, "x.db"), rule)
		if err != nil {
			t.Fatalf("rule %d: Resolve through a junction: %v", rule, err)
		}
		// EvalSymlinks expands 8.3 names in TEMP. Expand those in the
		// result too, without following a junction that Resolve missed.
		long, err := longPathName(got)
		if err != nil || !strings.EqualFold(long, want) {
			t.Errorf("rule %d: Resolve through a junction = %q (long %q, %v); want %q", rule, got, long, err, want)
		}
	}
	link := filepath.Join(base, "symlink")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := Resolve(filepath.Join(link, "x.db"), RefuseLinks); !errors.Is(err, ErrLink) {
		t.Errorf("a symlink under RefuseLinks: %v", err)
	}
}
