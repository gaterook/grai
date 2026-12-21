package secretimport

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/localpath"
)

// Paths that are not plain local paths are refused before any file-system
// call: on Unix-like systems "//server/share/x" names "/server/share/x", so a
// call would fail with "no such file" instead of a refusal.
func TestReadSecretFileRefusesNonLocalPaths(t *testing.T) {
	graiHome := filepath.Join(t.TempDir(), ".grai")
	err := func() error { _, err := ReadSecretFile("//server/share/x.db", graiHome); return err }()
	if !errors.Is(err, localpath.ErrRefused) {
		t.Fatalf("//server/share/x.db: %v", err)
	}
	want := ErrRelativePath
	if runtime.GOOS == "windows" {
		want = ErrNotLocal
	}
	if !errors.Is(err, want) {
		t.Fatalf("//server/share/x.db: %v, want it filed under %v", err, want)
	}
	if _, err := ReadSecretFile(filepath.Join(t.TempDir(), "a\nb"), graiHome); !errors.Is(err, ErrRelativePath) || !errors.Is(err, localpath.ErrPathForm) {
		t.Fatalf("a control character: %v", err)
	}
}

func TestReadSecretFileLinkRefusalNamesTheFile(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "s.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(dir, "link")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(realDir, "s.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ReadSecretFile(filepath.Join(dir, "link", "s.txt"), filepath.Join(dir, ".grai"))
	if !errors.Is(err, ErrSymlink) || !errors.Is(err, localpath.ErrLink) {
		t.Fatalf("err = %v, want a refused symlink", err)
	}
	named := strings.Contains(err.Error(), want)
	if runtime.GOOS == "windows" {
		// The link may retain a short TEMP directory (RUNNER~1), while
		// EvalSymlinks expands it. Require the actual target in either form.
		message := strings.ToLower(err.Error())
		named = strings.Contains(message, strings.ToLower(want)) ||
			strings.Contains(message, strings.ToLower(filepath.Join(realDir, "s.txt")))
	}
	if !named {
		t.Fatalf("err = %v, want ErrSymlink naming %s", err, want)
	}
	if got, err := ReadSecretFile(want, filepath.Join(dir, ".grai")); err != nil || string(got) != "secret" {
		t.Fatalf("the real path: %q, %v", got, err)
	}
}

// macOS keeps temporary folders under /var, a link owned by root in the
// root-owned "/": the person did not make it, so it is followed.
func TestReadSecretFileThroughSystemLink(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "darwin" || !strings.HasPrefix(dir, "/var/") || os.Geteuid() == 0 {
		t.Skip("needs macOS's /var link and a user other than root")
	}
	p := filepath.Join(dir, "s.txt")
	if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadSecretFile(p, filepath.Join(t.TempDir(), ".grai")); err != nil || string(got) != "secret" {
		t.Fatalf("ReadSecretFile(%q) = %q, %v", p, got, err)
	}
}

// GRAI's home is compared by identity, so another spelling of the same
// folder does not pass.
func TestReadSecretFileGraiHomeByIdentity(t *testing.T) {
	base := t.TempDir()
	nfc := filepath.Join(base, "caf\u00e9")
	nfd := filepath.Join(base, "cafe\u0301")
	if err := os.MkdirAll(filepath.Join(nfc, "vault"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nfc, "vault", "master.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nfd); err != nil {
		t.Skip("the file system here tells Unicode normalizations apart")
	}
	if _, err := ReadSecretFile(filepath.Join(nfd, "vault", "master.key"), nfc); !errors.Is(err, ErrInsideGraiHome) {
		t.Fatalf("err = %v, want ErrInsideGraiHome", err)
	}
}

func TestScanRepoRefusesNonLocalPaths(t *testing.T) {
	for _, p := range []string{"//server/share/repo", "/tmp/a\x00b"} {
		if _, err := ScanRepo(p, filepath.Join(t.TempDir(), ".grai")); !errors.Is(err, localpath.ErrRefused) {
			t.Errorf("ScanRepo(%q) = %v", p, err)
		}
	}
}

// The file itself is never a link, even one that root made and the walk
// would follow, such as /etc/localtime.
func TestReadSecretFileRefusesTrustedFinalLink(t *testing.T) {
	for _, p := range []string{"/etc/localtime", "/etc/ssl/cert.pem", "/etc/os-release"} {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if target, err := os.Stat(p); err != nil || !target.Mode().IsRegular() {
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadSecretFile(p, filepath.Join(t.TempDir(), ".grai"))
		if !errors.Is(err, ErrSymlink) || !errors.Is(err, localpath.ErrLink) || !strings.Contains(err.Error(), real) {
			t.Fatalf("ReadSecretFile(%s) = %v, want ErrSymlink naming %s", p, err, real)
		}
		return
	}
	t.Skip("no system link to a regular file here")
}
