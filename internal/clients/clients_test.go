package clients

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createDummyBinary(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho grai\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnectClaudeDesktopDeterministicMCPBAndConfigJSON(t *testing.T) {
	home := t.TempDir()
	bin := createDummyBinary(t, t.TempDir(), "grai")

	out1 := filepath.Join(t.TempDir(), "grai1.mcpb")
	out2 := filepath.Join(t.TempDir(), "grai2.mcpb")

	r1, err := ConnectClaudeDesktop(Options{HomeDir: home, BinaryPath: bin, OutputPath: out1, NoOpen: true})
	if err != nil {
		t.Fatalf("ConnectClaudeDesktop #1: %v", err)
	}
	r2, err := ConnectClaudeDesktop(Options{HomeDir: home, BinaryPath: bin, OutputPath: out2, NoOpen: true})
	if err != nil {
		t.Fatalf("ConnectClaudeDesktop #2: %v", err)
	}
	b1, _ := os.ReadFile(r1.ArtifactPath)
	b2, _ := os.ReadFile(r2.ArtifactPath)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("expected deterministic .mcpb archive bytes")
	}

	zr, err := zip.NewReader(bytes.NewReader(b1), int64(len(b1)))
	if err != nil {
		t.Fatalf("open mcpb zip: %v", err)
	}
	foundManifest, foundBin := false, false
	for _, f := range zr.File {
		if f.Name == "manifest.json" {
			foundManifest = true
			rc, _ := f.Open()
			var m map[string]any
			_ = json.NewDecoder(rc).Decode(&m)
			_ = rc.Close()
			if m["manifest_version"] != "0.3" {
				t.Fatalf("unexpected manifest_version: %v", m["manifest_version"])
			}
			compat := m["compatibility"].(map[string]any)
			plats := compat["platforms"].([]any)
			if len(plats) != 3 {
				t.Fatalf("expected darwin/linux/win32 platforms, got %v", plats)
			}
		}
		if f.Name == "server/grai" {
			foundBin = true
			if f.Mode()&0o111 == 0 {
				t.Fatalf("expected executable bit on server/grai inside .mcpb")
			}
		}
	}
	if !foundManifest || !foundBin {
		t.Fatalf("missing manifest (%v) or server/grai (%v)", foundManifest, foundBin)
	}

	// Test Windows target produces server/grai.exe
	winOut := filepath.Join(t.TempDir(), "grai-win.mcpb")
	if _, err := ConnectClaudeDesktop(Options{HomeDir: home, BinaryPath: bin, TargetOS: "windows", OutputPath: winOut, NoOpen: true}); err != nil {
		t.Fatalf("ConnectClaudeDesktop windows: %v", err)
	}
	wb, _ := os.ReadFile(winOut)
	wzr, _ := zip.NewReader(bytes.NewReader(wb), int64(len(wb)))
	hasWinExe := false
	for _, f := range wzr.File {
		if f.Name == "server/grai.exe" {
			hasWinExe = true
		}
	}
	if !hasWinExe {
		t.Fatalf("expected server/grai.exe in Windows .mcpb")
	}

	// Test --config-json merges cleanly while preserving other servers.
	cfgPath := filepath.Join(t.TempDir(), "claude_desktop_config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"echo"}}}`), 0o600)
	if _, err := ConnectClaudeDesktop(Options{HomeDir: home, BinaryPath: bin, ConfigJSON: true, ConfigPath: cfgPath}); err != nil {
		t.Fatalf("ConnectClaudeDesktop config-json: %v", err)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), `"other"`) || !strings.Contains(string(raw), `"grai"`) {
		t.Fatalf("expected both other and grai in merged config: %s", string(raw))
	}
}

func TestConnectCodexClaudeCodeAndCursor(t *testing.T) {
	home := t.TempDir()
	bin := createDummyBinary(t, t.TempDir(), "grai")

	// 1. Codex plugin marketplace staging
	codexRes, err := ConnectCodex(Options{HomeDir: home, BinaryPath: bin, Mode: "plugin", NoCLI: true})
	if err != nil {
		t.Fatalf("ConnectCodex plugin: %v", err)
	}
	for _, rel := range []string{
		".agents/plugins/marketplace.json",
		"plugins/grai/.codex-plugin/plugin.json",
		"plugins/grai/.mcp.json",
		"plugins/grai/server/grai",
		"plugins/grai/skills/setup/SKILL.md",
	} {
		if _, err := os.Stat(filepath.Join(codexRes.ArtifactPath, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected staged Codex file %s: %v", rel, err)
		}
	}

	// 2. Codex TOML merge & idempotent update
	tomlPath := filepath.Join(t.TempDir(), "config.toml")
	_ = os.WriteFile(tomlPath, []byte("model = \"gpt-5\"\n"), 0o600)
	if _, err := ConnectCodex(Options{HomeDir: home, BinaryPath: bin, Mode: "toml", ConfigPath: tomlPath}); err != nil {
		t.Fatalf("ConnectCodex toml #1: %v", err)
	}
	if _, err := ConnectCodex(Options{HomeDir: home, BinaryPath: bin, Mode: "toml", ConfigPath: tomlPath}); err != nil {
		t.Fatalf("ConnectCodex toml #2: %v", err)
	}
	tomlRaw, _ := os.ReadFile(tomlPath)
	if strings.Count(string(tomlRaw), "[mcp_servers.grai]") != 1 || !strings.Contains(string(tomlRaw), `model = "gpt-5"`) {
		t.Fatalf("unexpected Codex config.toml: %s", string(tomlRaw))
	}

	// 3. Claude Code plugin marketplace (STRICTLY no top-level bin/ directory!)
	ccRes, err := ConnectClaudeCode(Options{HomeDir: home, BinaryPath: bin, NoCLI: true})
	if err != nil {
		t.Fatalf("ConnectClaudeCode: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ccRes.ArtifactPath, "bin")); err == nil {
		t.Fatalf("Claude Code marketplace must NOT contain a top-level bin/ directory")
	}
	if _, err := os.Stat(filepath.Join(ccRes.ArtifactPath, "plugins", "grai", "server", "grai")); err != nil {
		t.Fatalf("expected plugins/grai/server/grai: %v", err)
	}

	// 4. Cursor mcp.json merge preserving other servers
	cursorPath := filepath.Join(t.TempDir(), "mcp.json")
	_ = os.WriteFile(cursorPath, []byte(`{"mcpServers":{"existing":{"command":"foo"}}}`), 0o600)
	if _, err := ConnectCursor(Options{HomeDir: home, BinaryPath: bin, ConfigPath: cursorPath}); err != nil {
		t.Fatalf("ConnectCursor: %v", err)
	}
	cursorRaw, _ := os.ReadFile(cursorPath)
	if !strings.Contains(string(cursorRaw), `"existing"`) || !strings.Contains(string(cursorRaw), `"grai"`) {
		t.Fatalf("unexpected Cursor mcp.json: %s", string(cursorRaw))
	}
}
