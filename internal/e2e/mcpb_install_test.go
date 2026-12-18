//go:build unix

package e2e

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMCPBInstallCLI(t *testing.T) {
	bin, _ := getBuiltBinary(t)
	// isolatedEnv redirects both connector and JRE requests to loopback.
	if packageMirror != nil {
		t.Setenv("GRAI_SKIP_RUNTIME", "0")
	} else {
		t.Setenv("GRAI_SKIP_RUNTIME", "1")
	}
	t.Setenv("GRAI_PREFETCH_JOB", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv("BASH_ENV", "")
	t.Setenv("ENV", "")
	const install = "GRAI_MCPB_INSTALL_CLI"
	t.Setenv(install, "")
	if err := os.Unsetenv(install); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "grai.mcpb")
	code, out, stderr := runCLI(t, bin, newIsolatedHome(t, bin), "", nil,
		"clients", "connect", "claude-desktop", "--no-open", "--output", archive)
	if code != 0 {
		t.Fatalf("generate MCPB: %s %s", out, stderr)
	}
	zr, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	bundle := t.TempDir()
	if err := os.CopyFS(bundle, &zr.Reader); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		UserConfig struct {
			Install struct {
				Type    string
				Default bool
			} `json:"install_cli"`
		} `json:"user_config"`
		Server struct {
			Entry  string `json:"entry_point"`
			Config struct {
				Command string
				Args    []string
				Env     map[string]string
			} `json:"mcp_config"`
		}
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	option, config := manifest.UserConfig.Install, manifest.Server.Config
	const placeholder = "${user_config.install_cli}"
	if option.Type != "boolean" || !option.Default || config.Env[install] != placeholder {
		t.Fatalf("expected a checked install_cli checkbox wired to %s: %+v", install, manifest)
	}
	if manifest.Server.Entry != "server/grai" || config.Command != "${__dirname}/server/grai" ||
		!slices.Equal(config.Args, []string{"mcp", "--client", "claude-desktop"}) {
		t.Fatalf("unexpected MCPB invocation: %+v", manifest.Server)
	}
	server := strings.ReplaceAll(config.Command, "${__dirname}", bundle)
	checked := strconv.FormatBool(option.Default)
	for _, tc := range []struct{ name, selection, existing string }{
		{"default", checked, ""},
		{"unchecked", "false", ""},
		{"missing", "", ""},
		{"unsubstituted", placeholder, ""},
		{"existing-on-path", checked, "path"},
		{"existing-at-destination", checked, "dst"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, path := t.TempDir(), t.TempDir()
			t.Setenv("HOME", user)
			t.Setenv("CODEX_HOME", filepath.Join(user, ".codex"))
			home := newIsolatedHome(t, server)
			t.Setenv("PATH", path)
			if tc.selection != "" {
				t.Setenv(install, strings.ReplaceAll(config.Env[install], placeholder, tc.selection))
			}
			dst := filepath.Join(user, ".local", "bin", "grai")
			profile := filepath.Join(user, ".profile")
			existing := filepath.Join(path, "grai")
			if tc.existing == "dst" {
				existing = dst
			}
			const original = "#!/bin/sh\nexit 37\n"
			if tc.existing != "" {
				if err := os.MkdirAll(filepath.Dir(existing), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(existing, []byte(original), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			launch := func() {
				t.Helper()
				// The live client parses every stdout frame as JSON-RPC.
				mcp := startLiveMCP(t, server, home, config.Args[2])
				res := mcp.Initialize("claude-desktop")
				info, _ := res["serverInfo"].(map[string]any)
				if info["name"] != "grai" || res["protocolVersion"] != "2026-07-28" {
					t.Fatalf("bad initialize response: %v", res)
				}
				mcp.Call("ping", nil)
				mcp.Close()
			}
			read := func(file string) []byte {
				t.Helper()
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			launch()
			if tc.existing != "" && string(read(existing)) != original {
				t.Fatal("existing command was replaced")
			}
			if tc.selection != "true" || tc.existing != "" {
				if _, err := os.Stat(filepath.Join(home, "packages", "archives")); !os.IsNotExist(err) {
					t.Fatal("unexpected prefetch without a new CLI")
				}
				if _, err := os.Lstat(profile); !os.IsNotExist(err) {
					t.Fatalf("unexpected profile change: %v", err)
				}
				if _, err := os.Lstat(dst); tc.existing != "dst" && !os.IsNotExist(err) {
					t.Fatalf("unexpected CLI installation: %v", err)
				}
				return
			}

			installed, err := os.Lstat(dst)
			if err != nil || !installed.Mode().IsRegular() || !bytes.Equal(read(server), read(dst)) {
				t.Fatalf("expected a copy of the bundled CLI: %v", err)
			}
			if packageMirror != nil {
				// A detached downloader must see the parent installation's cache marker.
				until := time.Now().Add(30 * time.Second)
				for {
					files, err := filepath.Glob(filepath.Join(home, "packages", "archives", "*.gz"))
					if err != nil {
						t.Fatal(err)
					}
					if len(files) == 27 {
						break
					}
					if time.Now().After(until) {
						t.Fatalf("expected 27 cached connector archives, got %d", len(files))
					}
					time.Sleep(50 * time.Millisecond)
				}
				if _, err := os.Stat(filepath.Join(home, "packages", "active")); !os.IsNotExist(err) {
					t.Fatal("prefetch activated a connector")
				}
			}
			// A fresh terminal must resolve the copied command without a manual PATH edit.
			sh := exec.CommandContext(t.Context(), "/bin/sh", "-ec", `. "$HOME/.profile"; command -v grai; grai version`)
			sh.Env = isolatedEnv(home, user)
			if output, err := sh.CombinedOutput(); err != nil || !strings.HasPrefix(string(output), dst+"\ngrai v") {
				t.Fatalf("new terminal: %v: %s", err, output)
			}
			first := read(profile)
			launch()
			if packageMirror != nil {
				logs, err := filepath.Glob(filepath.Join(home, "packages", "prefetch-*.log"))
				if err != nil || len(logs) != 1 {
					t.Fatalf("expected one prefetch job: %v %v", logs, err)
				}
			}
			again, err := os.Lstat(dst)
			if err != nil || !os.SameFile(installed, again) || !installed.ModTime().Equal(again.ModTime()) || !bytes.Equal(first, read(profile)) {
				t.Fatalf("relaunch changed CLI or shell profile: %v", err)
			}
		})
	}
}
