package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
)

func TestConsolePluginSetup(t *testing.T) {
	for _, target := range []string{"codex", "claude-code"} {
		t.Run(target, func(t *testing.T) {
			opts := isolatedClients(t)
			stage := filepath.Join(opts.HomeDir, "plugins", target)
			cli, action := "codex", "add"
			if target == "claude-code" {
				cli, action = "claude", "install"
			}
			var calls []string
			source := stage
			opts.Run = func(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
				if _, ok := ctx.Deadline(); !ok || !filepath.IsAbs(dir) || !isDir(dir) {
					t.Fatalf("missing deadline or temporary working directory: %q", dir)
				}
				calls = append(calls, program+" "+strings.Join(args, " "))
				if args[2] == "list" {
					path, _ := json.Marshal(source)
					if program == "codex" {
						return fmt.Appendf(nil, `{"marketplaces":[{"name":"gaterook","marketplaceSource":{"sourceType":"local","source":%s}}]}`, path), nil
					}
					return fmt.Appendf(nil, `[{"name":"gaterook","source":"directory","path":%s}]`, path), nil
				}
				return []byte("private output"), nil
			}
			want := []string{cli + " plugin marketplace add " + stage, cli + " plugin marketplace list --json", cli + " plugin " + action + " grai@gaterook"}
			res, err := connectFromConsole(t.Context(), target, opts)
			if err != nil || !res.CLIExecuted || !slices.Equal(calls, want) || pluginCommand(t, stage) != opts.BinaryPath {
				t.Fatalf("plugin setup: %v %+v %v", calls, res, err)
			}
			source, calls = t.TempDir(), nil
			res, err = connectFromConsole(t.Context(), target, opts)
			if err != nil || res.CLIExecuted || !slices.Equal(calls, want[:2]) {
				t.Fatalf("attempted install from unrelated marketplace: %v %+v %v", calls, res, err)
			}
			opts.Run = nil // PATH points only at isolatedClients' temporary directory.
			res, err = connectFromConsole(t.Context(), target, opts)
			if err != nil || res.CLIExecuted || !IsGRAIMarketplace(res.ArtifactPath, target) {
				t.Fatalf("expected staging only: %+v %v", res, err)
			}
		})
	}
}

func TestConsoleClientConfigAndBundle(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	for target, path := range map[string]string{"codex-toml": paths.CodexConfig, "cursor": paths.CursorConfig, "antigravity": paths.AntigravityConfig} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		before := `{"mcpServers":{"grai":{"command":"other"}}}`
		if target == "codex-toml" {
			before = "[mcp_servers.grai]\ncommand = \"other\"\n"
		}
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := connectFromConsole(t.Context(), target, opts); !errors.Is(err, ErrUnmarkedEntry) {
			t.Fatalf("expected custom %s entry to be refused: %v", target, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != before {
			t.Fatalf("changed %s custom config: %s, %v", target, data, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			res, err := connectFromConsole(t.Context(), target, opts)
			if err != nil || res.ConfigPath != path || !strings.Contains(res.Preview, "grai") {
				t.Fatalf("configure %s: %+v %v", target, res, err)
			}
		}
	}
	count := len(openedPaths())
	res, err := connectFromConsole(t.Context(), "claude-desktop", opts)
	if err != nil || res.Opened || len(openedPaths()) != count || res.Mode != "mcpb" || !regularFile(res.ArtifactPath) || exists(paths.ClaudeDesktopConfig) {
		t.Fatalf("expected bundle only: %+v %v", res, err)
	}
}

func TestConsoleDoesNotRegisterExtensionBinary(t *testing.T) {
	opts := isolatedClients(t)
	installed := opts.BinaryPath
	dir := filepath.Join(t.TempDir(), "server")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	opts.BinaryPath = createDummyBinary(t, dir, "grai")
	if _, err := connectFromConsole(t.Context(), "cursor", opts); !errors.Is(err, ErrNoStableCLI) {
		t.Fatalf("would register a private extension binary: %v", err)
	}
	if _, err := updater.RecordInstallation(opts.HomeDir, updater.RecordRequest{
		Version: "1.0.0", Source: updater.SourceInstall, Path: installed,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := connectFromConsole(t.Context(), "cursor", opts)
	if command, ok := graiJSONEntry([]byte(res.Preview), "cursor"); err != nil || !ok || command != installed {
		t.Fatalf("registered command %q, want %q: %v", command, installed, err)
	}
}
