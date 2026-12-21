package clients

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/version"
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
			if m["version"] != version.Version {
				t.Fatalf("unexpected manifest version: got %v, want %s", m["version"], version.Version)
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
		"plugins/grai/skills/setup/SKILL.md",
	} {
		if _, err := os.Stat(filepath.Join(codexRes.ArtifactPath, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected staged Codex file %s: %v", rel, err)
		}
	}
	// The plugin runs the installed CLI; the stage holds no copy of it.
	if _, err := os.Stat(filepath.Join(codexRes.ArtifactPath, "plugins", "grai", "server")); !os.IsNotExist(err) {
		t.Fatalf("the Codex stage holds a server folder: %v", err)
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
	if _, err := os.Stat(filepath.Join(ccRes.ArtifactPath, "plugins", "grai", "server")); !os.IsNotExist(err) {
		t.Fatalf("the Claude Code stage holds a server folder: %v", err)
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

func TestSyncRuntimeIfPresentOnClientConnect(t *testing.T) {
	distDir := t.TempDir()
	bin := createDummyBinary(t, distDir, "grai")
	srcRuntime := filepath.Join(distDir, "runtime")
	srcModules := filepath.Join(srcRuntime, "modules")
	if err := os.MkdirAll(srcModules, 0o755); err != nil {
		t.Fatal(err)
	}
	hostBytes := []byte("fake-plugin-host-jar-v1")
	sqlBytes := []byte("fake-sql-module-jar-v1")
	redisBytes := []byte("fake-redis-module-jar-v1")
	if err := os.WriteFile(filepath.Join(srcRuntime, "plugin-host.jar"), hostBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcModules, "sql-2.1.1.jar"), sqlBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcModules, "redis-2.1.1.jar"), redisBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// original-* and non-JAR files must be skipped.
	if err := os.WriteFile(filepath.Join(srcModules, "original-sql-2.1.1.jar"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcModules, "README.txt"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}

	// DryRun must not create or populate <home>/runtime.
	dryHome := t.TempDir()
	if _, err := ConnectCodex(Options{HomeDir: dryHome, BinaryPath: bin, Mode: "plugin", NoCLI: true, DryRun: true}); err != nil {
		t.Fatalf("ConnectCodex dry-run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dryHome, "runtime")); err == nil {
		t.Fatalf("DryRun must not create runtime directory")
	}

	// 1. ConnectCodex syncs plugin-host.jar + 2 module JARs into <home>/runtime.
	home := t.TempDir()
	codexRes, err := ConnectCodex(Options{HomeDir: home, BinaryPath: bin, Mode: "plugin", NoCLI: true})
	if err != nil {
		t.Fatalf("ConnectCodex: %v", err)
	}
	dstHost := filepath.Join(home, "runtime", "plugin-host.jar")
	dstSQL := filepath.Join(home, "runtime", "modules", "sql-2.1.1.jar")
	dstRedis := filepath.Join(home, "runtime", "modules", "redis-2.1.1.jar")
	gotHost, err := os.ReadFile(dstHost)
	if err != nil || !bytes.Equal(gotHost, hostBytes) {
		t.Fatalf("expected synced plugin-host.jar, err=%v got=%q", err, gotHost)
	}
	gotSQL, err := os.ReadFile(dstSQL)
	if err != nil || !bytes.Equal(gotSQL, sqlBytes) {
		t.Fatalf("expected synced sql-2.1.1.jar, err=%v got=%q", err, gotSQL)
	}
	gotRedis, err := os.ReadFile(dstRedis)
	if err != nil || !bytes.Equal(gotRedis, redisBytes) {
		t.Fatalf("expected synced redis-2.1.1.jar, err=%v got=%q", err, gotRedis)
	}
	if _, err := os.Stat(filepath.Join(home, "runtime", "modules", "original-sql-2.1.1.jar")); err == nil {
		t.Fatalf("original-*.jar should not be copied into runtime/modules")
	}
	if _, err := os.Stat(filepath.Join(home, "runtime", "modules", "README.txt")); err == nil {
		t.Fatalf("non-jar files should not be copied into runtime/modules")
	}
	if !strings.Contains(strings.Join(codexRes.Notes, "\n"), filepath.Join(home, "runtime")) {
		t.Fatalf("expected runtime sync note in ConnectCodex notes, got %v", codexRes.Notes)
	}

	// 2. Unchanged JARs are skipped (same underlying inode) on repeat sync via ConnectCursor.
	fiBefore, err := os.Stat(dstHost)
	if err != nil {
		t.Fatal(err)
	}
	cursorRes, err := ConnectCursor(Options{HomeDir: home, BinaryPath: bin, ConfigPath: filepath.Join(t.TempDir(), "mcp.json")})
	if err != nil {
		t.Fatalf("ConnectCursor: %v", err)
	}
	if !strings.Contains(strings.Join(cursorRes.Notes, "\n"), filepath.Join(home, "runtime")) {
		t.Fatalf("expected runtime sync note in ConnectCursor notes, got %v", cursorRes.Notes)
	}
	fiAfter, err := os.Stat(dstHost)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fiBefore, fiAfter) {
		t.Fatalf("expected unchanged plugin-host.jar to be skipped without rewriting")
	}

	// 3. Updated source JAR triggers atomic update via ConnectClaudeCode and ConnectClaudeDesktop.
	hostBytesV2 := []byte("fake-plugin-host-jar-v2-updated")
	if err := os.WriteFile(filepath.Join(srcRuntime, "plugin-host.jar"), hostBytesV2, 0o644); err != nil {
		t.Fatal(err)
	}
	ccRes, err := ConnectClaudeCode(Options{HomeDir: home, BinaryPath: bin, NoCLI: true})
	if err != nil {
		t.Fatalf("ConnectClaudeCode: %v", err)
	}
	if !strings.Contains(strings.Join(ccRes.Notes, "\n"), filepath.Join(home, "runtime")) {
		t.Fatalf("expected runtime sync note in ConnectClaudeCode notes, got %v", ccRes.Notes)
	}
	gotHostV2, _ := os.ReadFile(dstHost)
	if !bytes.Equal(gotHostV2, hostBytesV2) {
		t.Fatalf("expected updated plugin-host.jar bytes, got %q", gotHostV2)
	}

	cdHome := t.TempDir()
	cdRes, err := ConnectClaudeDesktop(Options{HomeDir: cdHome, BinaryPath: bin, OutputPath: filepath.Join(t.TempDir(), "grai.mcpb"), NoOpen: true})
	if err != nil {
		t.Fatalf("ConnectClaudeDesktop: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cdHome, "runtime", "plugin-host.jar")); err != nil {
		t.Fatalf("expected ConnectClaudeDesktop to sync plugin-host.jar: %v", err)
	}
	if !strings.Contains(strings.Join(cdRes.Notes, "\n"), filepath.Join(cdHome, "runtime")) {
		t.Fatalf("expected runtime sync note in ConnectClaudeDesktop notes, got %v", cdRes.Notes)
	}
}
