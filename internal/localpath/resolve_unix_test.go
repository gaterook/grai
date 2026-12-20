//go:build unix

package localpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestResolveRealLinks(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	mustMkdir(t, real)
	mustWrite(t, filepath.Join(real, "x"))
	if err := os.Symlink("real", filepath.Join(base, "rel")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "x"), filepath.Join(base, "file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop2", filepath.Join(base, "loop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop1", filepath.Join(base, "loop2")); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(real, "x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(base, "rel", "x"), filepath.Join(base, "file"), base + "/rel/../real/x"} {
		got, err := Resolve(p, FollowLocalLinks)
		if err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", p, got, err, want)
		}
		_, err = Resolve(p, RefuseLinks)
		var le *LinkError
		if os.Geteuid() != 0 && (!errors.As(err, &le) || le.Real != want) {
			t.Errorf("RefuseLinks %q = %#v, want a refusal naming %q", p, err, want)
		}
	}
	var le *LinkError
	if _, err := Resolve(filepath.Join(base, "loop1", "x"), FollowLocalLinks); !errors.As(err, &le) {
		t.Errorf("a loop: %v", err)
	}
	if _, err := Resolve(filepath.Join(base, "missing", "x"), FollowLocalLinks); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing folder: %v", err)
	}
}

// systemLink finds a link owned by root in a root-owned folder that others
// cannot write to, such as /tmp or /var on macOS and /bin/sh on Alpine.
func systemLink(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/tmp", "/var", "/etc", "/bin/sh", "/usr/bin/vi", "/sbin/init", "/lib", "/bin"} {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			continue
		}
		dir, err := os.Lstat(filepath.Dir(p))
		if err != nil || dir.Sys().(*syscall.Stat_t).Uid != 0 || dir.Mode().Perm()&0o022 != 0 && dir.Mode()&fs.ModeSticky == 0 {
			continue
		}
		return p
	}
	t.Skip("no root-owned system link here")
	return ""
}

func TestResolveTrustsOnlyRootsLinks(t *testing.T) {
	p := systemLink(t)
	want, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(p, RefuseLinks)
	if os.Geteuid() == 0 {
		// GRAI running as root cannot tell its own links from the system's.
		if !errors.Is(err, ErrLink) {
			t.Fatalf("as root, Resolve(%q, RefuseLinks) = %q, %v", p, got, err)
		}
		return
	}
	if err != nil || got != want {
		t.Fatalf("Resolve(%q, RefuseLinks) = %q, %v; want %q", p, got, err, want)
	}
}
