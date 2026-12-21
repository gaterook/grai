package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
)

func uninstallFixture(t *testing.T) *App {
	t.Helper()
	user := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(key, user)
	}
	t.Setenv("CODEX_HOME", filepath.Join(user, ".codex"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(user, ".claude"))
	t.Setenv("GRAI_HOME", filepath.Join(user, "custom home"))
	exe := filepath.Join(user, "grai")
	if err := os.WriteFile(exe, []byte("test executable"), 0700); err != nil {
		t.Fatal(err)
	}
	return &App{ExePath: exe, Stdout: new(bytes.Buffer), Stderr: new(bytes.Buffer)}
}

func TestUninstallValidation(t *testing.T) {
	app := uninstallFixture(t)
	for _, args := range [][]string{{"--other"}, {"--purge", "extra"}, {"--purge", "--help"}} {
		code := Run(t.Context(), app, append([]string{"uninstall"}, args...))
		if (code == 0) != (args[len(args)-1] == "--help") {
			t.Fatalf("%v returned %d", args, code)
		}
	}
	if _, err := os.Stat(app.HomeDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("validation created a GRAI home: %v", err)
	}
	if code := Run(t.Context(), app, []string{"uninstall"}); code != 0 {
		t.Fatalf("unused installation: %v", app.Stderr)
	}
	for _, path := range []string{app.ExePath, app.HomeDir} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected %s: %v", path, err)
		}
	}
}

func TestUninstallRejectsUnsafeHomes(t *testing.T) {
	app := uninstallFixture(t)
	user := filepath.Dir(app.ExePath)
	project := filepath.Join(user, "project")
	if err := os.MkdirAll(filepath.Join(project, "plugin-data"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.VolumeName(user) + string(filepath.Separator), user, project} {
		app.HomeDir = path
		if Run(t.Context(), app, []string{"uninstall", "--purge"}) == 0 {
			t.Fatalf("unexpected success with %q", path)
		}
	}
	for _, path := range []string{app.ExePath, filepath.Join(project, "plugin-data")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUninstallRejectsSymlinkedState(t *testing.T) {
	app := uninstallFixture(t)
	user := filepath.Dir(app.ExePath)
	app.HomeDir = filepath.Join(user, ".grai")
	if err := os.Mkdir(app.HomeDir, 0700); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(app.HomeDir, "grai.db")
	if err := os.WriteFile(db, []byte("db"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(user, filepath.Join(app.HomeDir, "vault")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if Run(t.Context(), app, []string{"uninstall", "--purge"}) == 0 {
		t.Fatal("accepted redirected vault")
	}
	for _, path := range []string{db, app.ExePath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUninstallPreservesUnrelatedFiles(t *testing.T) {
	app := uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	keep := []string{"README", "runtime/jre.backup-old/bin/java", "runtime/modules/notes", "plugin-data/other", "vault/master.key"}
	remove := []string{"runtime/plugin-host.jar", "runtime/modules/demo.jar", "runtime/jre/bin/java", "clients/claude-desktop/grai.mcpb"}
	for _, name := range append(keep, remove...) {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if Run(t.Context(), app, []string{"uninstall", "--purge"}) != 0 {
		t.Fatal(app.Stderr)
	}
	for _, name := range keep {
		if _, err := os.Stat(filepath.Join(home, name)); err != nil {
			t.Error(err)
		}
	}
	for _, name := range remove {
		if _, err := os.Stat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: expected file to be gone, got %v", name, err)
		}
	}
}

func TestUninstallStopsOrphan(t *testing.T) {
	app := uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "grai.db"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := platform.AcquireEngineLock(t.Context(), home, platform.EngineLockOptions{Role: "daemon", Instance: "deadcafe"})
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	// A holder without an endpoint must not be mistaken for a stopped
	// daemon. This one is the test itself, so no signal may be sent.
	if err := stopForUninstall(t.Context(), home); err == nil || !strings.Contains(err.Error(), "cannot identify") {
		t.Fatalf("uninstall skipped orphan verification: %v", err)
	}
	if code := Run(t.Context(), app, []string{"status"}); code == 0 || !strings.Contains(app.Stderr.(*bytes.Buffer).String(), "not answering") {
		t.Fatalf("status: %d %s", code, app.Stderr)
	}
	if code := Run(t.Context(), app, []string{"uninstall", "--purge"}); code == 0 {
		t.Fatal("removed live installation")
	}
	if _, err := os.Stat(app.ExePath); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	// An explicit file-backed vault, never an OS keychain.
	t.Setenv("GRAI_KEYSTORE", "file")
	if err := platform.EnsureOwnerDir(filepath.Join(home, "vault")); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"keyring.json", "integrity-record.json", "integrity-registry.json"} {
		data := []byte(`{"formatVersion":1,"vaultId":"0123456789abcdef0123456789abcdef","mode":"file","keyProtection":"file","generation":1}`)
		if err := os.WriteFile(filepath.Join(home, "vault", file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"daemon-start.log", "installed.json"} {
		if err := os.WriteFile(filepath.Join(home, "run", file), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if code := Run(t.Context(), app, []string{"uninstall", "--purge"}); code != 0 {
		t.Fatal(app.Stderr)
	}
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("purge left runtime files: %v", err)
	}
}

func TestPurgePreservesUnverifiedPendingKeyring(t *testing.T) {
	uninstallFixture(t)
	home := os.Getenv("GRAI_HOME")
	if err := platform.EnsureOwnerDir(home); err != nil {
		t.Fatal(err)
	}
	if err := platform.EnsureOwnerDir(filepath.Join(home, "vault")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "vault", "keyring.pending")
	data := []byte(`{"formatVersion":1,"vaultId":"0123456789abcdef0123456789abcdef","mode":"file","keyProtection":"file","generation":1}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := uninstallHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := removeInstallation(root, true); err == nil || !strings.Contains(err.Error(), "interrupted vault upgrade") {
		t.Fatalf("unverified pending keyring: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(data, got) {
		t.Fatalf("pending metadata lost: %v", err)
	}
}
