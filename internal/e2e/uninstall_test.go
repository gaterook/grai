package e2e

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise a real self-removal, never the shared test build or a user's profile.
func TestUninstallAndReinstall(t *testing.T) {
	build, _ := getBuiltBinary(t)
	binary, err := os.ReadFile(build)
	if err != nil {
		t.Fatal(err)
	}
	user := t.TempDir()
	home := newIsolatedHome(t, build)
	exe := filepath.Join(user, filepath.Base(build))
	env := map[string]string{
		"HOME": user, "USERPROFILE": user, "XDG_CONFIG_HOME": user, "APPDATA": user,
		"GRAI_KEYSTORE": "file", "CLAUDE_CONFIG_DIR": filepath.Join(user, ".claude"),
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		code, out, stderr := runCLI(t, exe, home, "", env, args...)
		if code != 0 {
			t.Fatalf("%v failed (%d): %s %s", args, code, out, stderr)
		}
		return out
	}
	absent := func(paths ...string) {
		t.Helper()
		for _, p := range paths {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s still exists or cannot be checked: %v", p, err)
			}
		}
	}
	write(exe, binary)
	write(filepath.Join(home, "runtime", "plugin-host.jar"), []byte("jar"))
	write(filepath.Join(home, "runtime", "jre", "bin", "java"), []byte("private"))
	write(filepath.Join(home, "plugin-data", "db", "data"), []byte("local"))
	run("clients", "connect", "codex", "--no-cli")
	run("clients", "connect", "cursor")
	run("clients", "connect", "antigravity")
	var draft struct{ ID string }
	raw := run("connections", "draft", "--name", "keep-me", "--type", "postgres", "--json")
	if err := json.Unmarshal([]byte(raw), &draft); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(user, ".env")
	write(source, []byte("TEST_URL=postgres://test:fake-password@localhost/test\n"))
	raw = run("secret", "import", "--draft", draft.ID, "--from-file", source, "--dotenv", "TEST_URL", "--parse-dsn", "--apply", "--format", "json")
	var pending struct {
		Commit struct {
			Status, ChangeRequestHandle string
			Opened                      bool
		}
	}
	if json.Unmarshal([]byte(raw), &pending) != nil || pending.Commit.Status != "pending" || !pending.Commit.Opened || pending.Commit.ChangeRequestHandle == "" || strings.Contains(raw, "fake-password") {
		t.Fatal("secret import did not request approval safely")
	}
	approveInPage(t, exe, home, pending.Commit.ChangeRequestHandle)

	// Leave both host pipes open. Uninstall must stop the bridges itself,
	// without letting either of them relaunch the daemon.
	uninstall := func(args ...string) {
		t.Helper()
		bridges := []*liveMCPClient{
			startLiveMCP(t, exe, home, "codex"),
			startLiveMCP(t, exe, home, "cursor"),
		}
		for _, bridge := range bridges {
			bridge.Initialize("test-uninstall")
		}
		run(args...)
		for _, bridge := range bridges {
			done := make(chan error, 1)
			cmd := bridge.cmd
			bridge.cmd = nil
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("MCP bridge failed: %v, %s", err, bridge.stderr.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("MCP bridge kept running after uninstall")
			}
		}
	}
	uninstall("uninstall")
	absent(exe, filepath.Join(home, "runtime"), filepath.Join(home, "plugins"), filepath.Join(home, "run"))
	for _, cfg := range []string{".cursor/mcp.json", ".gemini/config/mcp_config.json"} {
		if raw, err := os.ReadFile(filepath.Join(user, cfg)); err != nil || strings.Contains(string(raw), "grai") {
			t.Fatalf("%s still has GRAI or is lost: %s, %v", cfg, raw, err)
		}
	}
	for _, path := range []string{"grai.db", "vault/master.key", "vault/keyring.json", "plugin-data/db/data"} {
		if _, err := os.Stat(filepath.Join(home, path)); err != nil {
			t.Fatal(err)
		}
	}
	write(exe, binary)
	if out := run("connections", "list", "--json"); !strings.Contains(out, "keep-me") {
		t.Fatalf("missing connection after reinstall: %s", out)
	}
	if out := run("activity", "--verify-chain"); !strings.Contains(out, "VALID") {
		t.Fatalf("audit verification failed: %s", out)
	}
	uninstall("uninstall", "--purge")
	absent(exe, home)
	if _, err := os.Stat(source); err != nil {
		t.Fatal("purge removed the external source file")
	}
}
