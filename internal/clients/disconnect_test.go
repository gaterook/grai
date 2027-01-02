package clients

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
)

func isolatedClients(t *testing.T) Options {
	t.Helper()
	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(key, home)
	}
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	t.Setenv("PATH", home)
	return Options{HomeDir: filepath.Join(home, ".grai"), BinaryPath: createDummyBinary(t, home, "grai")}
}

func TestDisconnectDefaults(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	opts.Mode = "toml"
	if _, err := ConnectCodex(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCursor(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectAntigravity(opts); err != nil {
		t.Fatal(err)
	}
	opts.ConfigJSON = true
	if _, err := ConnectClaudeDesktop(opts); err != nil {
		t.Fatal(err)
	}
	const other = `{"command":"keep","id":9876543210987654321}`
	for _, path := range []string{paths.CursorConfig, paths.AntigravityConfig, paths.ClaudeDesktopConfig} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		content := strings.Replace(string(raw), `"grai":`, `"other":`+other+`,"grai":`, 1)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const prefix, suffix = "# before\r\n", "[profiles.test]\r\nmodel = 'keep'\r\n"
	raw, err := os.ReadFile(paths.CodexConfig)
	if err != nil {
		t.Fatal(err)
	}
	block := strings.ReplaceAll(string(raw), "\n", "\r\n")
	if err := os.WriteFile(paths.CodexConfig, []byte(prefix+block+suffix), 0o600); err != nil {
		t.Fatal(err)
	}

	otherInstall := opts
	otherInstall.BinaryPath += ".elsewhere"
	if notes, err := Disconnect(t.Context(), otherInstall); err != nil || len(notes) != 4 {
		t.Fatalf("foreign install: %v %v", notes, err)
	}
	if notes, err := Disconnect(t.Context(), opts); err != nil || len(notes) != 4 {
		t.Fatalf("disconnect: %v %v", notes, err)
	}
	if got, err := os.ReadFile(paths.CodexConfig); err != nil || string(got) != prefix+suffix {
		t.Fatalf("Codex config: %q %v", got, err)
	}
	for _, path := range []string{paths.CursorConfig, paths.AntigravityConfig, paths.ClaudeDesktopConfig} {
		got, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(got), `"grai"`) || !strings.Contains(string(got), "9876543210987654321") {
			t.Fatalf("unexpected JSON config: %q %v", got, err)
		}
	}
	if notes, err := Disconnect(t.Context(), opts); err != nil || len(notes) != 0 {
		t.Fatalf("repeat disconnect: %v %v", notes, err)
	}
}

func TestDisconnectProtectsCustomEntries(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	bin, _ := json.Marshal(opts.BinaryPath)
	for path, body := range map[string]string{
		paths.CodexConfig:         codexTOMLBlock(opts.BinaryPath) + "\n# custom\nenabled = false\n",
		paths.CursorConfig:        `{"mcpServers":{"grai":{"command":` + string(bin) + `,"args":["mcp","--client","cursor"],"env":{}}}}`,
		paths.AntigravityConfig:   `{"mcpServers":{"grai":{"command":` + string(bin) + `,"args":["mcp","--client","antigravity"],"disabled":true}}}`,
		paths.ClaudeDesktopConfig: `{"mcpServers":{"grai":`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Disconnect(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != body {
			t.Fatalf("changed custom config %q: %q %v", path, got, err)
		}
	}
}

func TestDisconnectPluginOwnership(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake client CLIs use POSIX shell")
	}
	opts := isolatedClients(t)
	opts.NoCLI = true
	codex, err := ConnectCodex(opts)
	if err != nil {
		t.Fatal(err)
	}
	claude, err := ConnectClaudeCode(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.NoCLI = false
	if notes, err := Disconnect(t.Context(), opts); err != nil || len(notes) != 0 {
		t.Fatalf("unregistered stages: %v %v", notes, err)
	}
	paths := platform.ClientPaths()
	for cfg, raw := range map[string]string{
		filepath.Join(paths.ClaudeCodeDir, "plugins", "installed_plugins.json"): `{"plugins":{"grai@gaterook":[]}}`,
		paths.CodexConfig: "[marketplaces.gaterook]\nsource_type = \"local\"\nsource = \"" + codex.ArtifactPath + "\"\n",
		filepath.Join(paths.ClaudeCodeDir, "plugins", "known_marketplaces.json"): `{"gaterook":{"source":{"source":"directory","path":"` + claude.ArtifactPath + `"}}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if notes, err := Disconnect(t.Context(), opts); err != nil || len(notes) != 2 || !strings.Contains(notes[0], "manually") {
		t.Fatalf("missing CLIs: %v %v", notes, err)
	}
	home := filepath.Dir(opts.BinaryPath)
	for _, cli := range []string{"codex", "claude"} {
		script := `#!/bin/sh
if [ "$*" = 'plugin marketplace list --json' ]; then
  case "$0" in
    */codex) printf '%s' "$CODEX_LIST" ;;
    */claude) printf '%s' "$CLAUDE_LIST" ;;
  esac
else
  echo "${0##*/} $*" >> "$HOME/calls"
fi
`
		if err := os.WriteFile(filepath.Join(home, cli), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	list := func(codexDir, claudeDir string) {
		t.Setenv("CODEX_LIST", `{"marketplaces":[{"name":"gaterook","marketplaceSource":{"sourceType":"local","source":"`+codexDir+`"}}]}`)
		t.Setenv("CLAUDE_LIST", `[{"name":"gaterook","source":"directory","path":"`+claudeDir+`"}]`)
	}
	list(home, home)
	if _, err := Disconnect(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	list(codex.ArtifactPath, claude.ArtifactPath)
	if _, err := Disconnect(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	shared := []byte(`{"name":"gaterook","plugins":[{"name":"grai"},{"name":"other"}]}`)
	if err := os.WriteFile(filepath.Join(codex.ArtifactPath, ".agents/plugins/marketplace.json"), shared, 0o600); err != nil {
		t.Fatal(err)
	}
	if IsGRAIMarketplace(codex.ArtifactPath, "codex") {
		t.Fatal("shared marketplace identified as GRAI-only")
	}
	calls, err := os.ReadFile(filepath.Join(home, "calls"))
	want := []string{
		"codex plugin remove grai@gaterook",
		"codex plugin marketplace remove gaterook",
		"claude plugin uninstall grai@gaterook --keep-data",
		"claude plugin marketplace remove gaterook",
	}
	if err != nil || !slices.Equal(strings.Split(strings.TrimSpace(string(calls)), "\n"), want) {
		t.Fatalf("unexpected plugin commands: %q, %v", calls, err)
	}
}
