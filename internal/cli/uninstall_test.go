package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
