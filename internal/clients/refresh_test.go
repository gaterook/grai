package clients

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/version"
)

func setVersion(t *testing.T, v string) {
	t.Helper()
	old := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = old })
}

// fakeRunner stands in for the codex and claude programs.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	dirs  []string
	// fail maps a command line to the error it returns.
	fail map[string]error
	// block makes every call wait for its deadline.
	block bool
	// then runs after a call, as the client would act.
	then func(line string)
}

func (f *fakeRunner) run(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	line := program + " " + strings.Join(args, " ")
	f.mu.Lock()
	f.calls = append(f.calls, line)
	f.dirs = append(f.dirs, dir)
	err := f.fail[line]
	then := f.then
	f.mu.Unlock()
	if then != nil && err == nil {
		then(line)
	}
	if f.block {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return nil, errors.New("the call had no deadline")
		}
	}
	return nil, err
}

func (f *fakeRunner) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

type mcpFile struct {
	MCPServers map[string]struct {
		Command           string
		Cwd               string
		Args              []string
		StartupTimeoutSec int `json:"startup_timeout_sec"`
	}
}

func pluginCommand(t *testing.T, stage string) string {
	t.Helper()
	var doc mcpFile
	readJSON(t, filepath.Join(stage, "plugins", "grai", ".mcp.json"), &doc)
	return doc.MCPServers["grai"].Command
}

func pluginVersion(t *testing.T, path string) string {
	t.Helper()
	var doc struct{ Version string }
	readJSON(t, path, &doc)
	return doc.Version
}

// registerStages makes the fake Codex and Claude Code configurations list
// GRAI's stages, as `plugin marketplace add` would.
func registerStages(t *testing.T, codexStage, claudeStage string) {
	t.Helper()
	paths := platform.ClientPaths()
	codexSource, _ := json.Marshal(codexStage)
	claudeSource, _ := json.Marshal(claudeStage)
	for cfg, raw := range map[string]string{
		paths.CodexConfig: "[marketplaces.gaterook]\nsource_type = \"local\"\nsource = " + string(codexSource) + "\n",
		filepath.Join(paths.ClaudeCodeDir, "plugins", "known_marketplaces.json"): `{"gaterook":{"source":{"source":"directory","path":` + string(claudeSource) + `}}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStagedPluginRunsInstalledCLI(t *testing.T) {
	opts := isolatedClients(t)
	setVersion(t, "9.8.7")
	opts.NoCLI = true
	codex, err := ConnectCodex(opts)
	if err != nil {
		t.Fatal(err)
	}
	claude, err := ConnectClaudeCode(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stage, client, manifest string
	}{
		{codex.ArtifactPath, "codex", ".codex-plugin/plugin.json"},
		{claude.ArtifactPath, "claude-code", ".claude-plugin/plugin.json"},
	} {
		var doc mcpFile
		readJSON(t, filepath.Join(c.stage, "plugins", "grai", ".mcp.json"), &doc)
		grai := doc.MCPServers["grai"]
		if grai.Command != opts.BinaryPath || !filepath.IsAbs(grai.Command) || !slices.Equal(grai.Args, []string{"mcp", "--client", c.client}) {
			t.Fatalf("%s runs %q %q, want the installed CLI %q", c.client, grai.Command, grai.Args, opts.BinaryPath)
		}
		if c.client == "codex" && (grai.Cwd != "." || grai.StartupTimeoutSec != 60) {
			t.Fatalf("codex entry: cwd %q, startup_timeout_sec %d", grai.Cwd, grai.StartupTimeoutSec)
		}
		if v := pluginVersion(t, filepath.Join(c.stage, "plugins", "grai", filepath.FromSlash(c.manifest))); v != "9.8.7" {
			t.Fatalf("%s plugin version %q", c.client, v)
		}
		if _, err := os.Stat(filepath.Join(c.stage, "plugins", "grai", "server")); !os.IsNotExist(err) {
			t.Fatalf("%s stage holds a server folder: %v", c.client, err)
		}
	}
	var market struct {
		Plugins []struct{ Name, Version string }
	}
	readJSON(t, filepath.Join(claude.ArtifactPath, ".claude-plugin", "marketplace.json"), &market)
	if len(market.Plugins) != 1 || market.Plugins[0].Name != "grai" || market.Plugins[0].Version != "9.8.7" {
		t.Fatalf("Claude Code marketplace entry: %+v", market.Plugins)
	}

	// A stage written before S-8 loses its copy of the binary.
	server := filepath.Join(codex.ArtifactPath, "plugins", "grai", "server")
	if err := os.MkdirAll(server, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(server, "grai"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCodex(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(server); !os.IsNotExist(err) {
		t.Fatalf("the old copy is still staged: %v", err)
	}

	if err := stagePluginMarketplace("codex", t.TempDir(), "grai"); err == nil || !strings.Contains(err.Error(), "absolute path") {
		t.Fatalf("relative CLI path: %v", err)
	}
}

func TestStageStaysInsideItsFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	opts := isolatedClients(t)
	opts.NoCLI = true
	outside := t.TempDir()
	stage := filepath.Join(opts.HomeDir, "plugins", "codex")
	if err := os.MkdirAll(filepath.Join(stage, "plugins", "grai"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(stage, "plugins", "grai", "skills")); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCodex(opts); err == nil {
		t.Fatal("staging wrote through a link that leaves the stage")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("staging wrote outside the stage: %v", entries)
	}

	// A file that links outside is not written through either.
	if err := os.Remove(filepath.Join(stage, "plugins", "grai", "skills")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "victim")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The first attempt wrote .mcp.json before it met the linked folder.
	if err := os.Remove(filepath.Join(stage, "plugins", "grai", ".mcp.json")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(stage, "plugins", "grai", ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCodex(opts); err == nil {
		t.Fatal("staging wrote through a linked file")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("staging changed a file outside the stage: %q", b)
	}
}

func TestRefreshRestagesPlugins(t *testing.T) {
	setup := func(t *testing.T) (Options, string, string, string) {
		opts := isolatedClients(t)
		setVersion(t, "1.0.0")
		opts.NoCLI = true
		codex, err := ConnectCodex(opts)
		if err != nil {
			t.Fatal(err)
		}
		claude, err := ConnectClaudeCode(opts)
		if err != nil {
			t.Fatal(err)
		}
		setVersion(t, "1.1.0")
		installed := createDummyBinary(t, t.TempDir(), "grai")
		return Options{HomeDir: opts.HomeDir, BinaryPath: installed}, codex.ArtifactPath, claude.ArtifactPath, installed
	}
	all := []string{"codex plugin add grai@gaterook", "claude plugin marketplace update gaterook", "claude plugin update grai@gaterook --scope user"}

	t.Run("registered", func(t *testing.T) {
		opts, codex, claude, installed := setup(t)
		registerStages(t, codex, claude)
		run := &fakeRunner{}
		opts.Run = run.run
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := run.called(); !slices.Equal(got, all) {
			t.Fatalf("client commands %q, want %q", got, all)
		}
		cwd, _ := os.Getwd()
		for _, dir := range run.dirs {
			if dir == "" || dir == cwd || !strings.Contains(filepath.Base(dir), "grai-refresh-") {
				t.Fatalf("client program ran in %q", dir)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("work folder %s was left behind: %v", dir, err)
			}
		}
		for _, stage := range []string{codex, claude} {
			if got := pluginCommand(t, stage); got != installed {
				t.Fatalf("%s runs %q, want %q", stage, got, installed)
			}
		}
		if v := pluginVersion(t, filepath.Join(codex, "plugins", "grai", ".codex-plugin", "plugin.json")); v != "1.1.0" {
			t.Fatalf("Codex plugin version %q", v)
		}
		if len(res.Commands) != 0 || !slices.ContainsFunc(res.Updated, func(s string) bool { return s == "Codex loaded GRAI 1.1.0; restart Codex to use it." }) {
			t.Fatalf("result: %+v", res)
		}
	})

	t.Run("cache checked", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		paths := platform.ClientPaths()
		codexCache := filepath.Join(paths.CodexHome, "plugins", "cache", "gaterook", "grai")
		claudeCache := filepath.Join(paths.ClaudeCodeDir, "plugins", "cache", "gaterook", "grai")
		// Codex installs the new version; Claude Code keeps the old one.
		run := &fakeRunner{then: func(line string) {
			if line == all[0] {
				_ = os.MkdirAll(filepath.Join(codexCache, "1.1.0"), 0o700)
			}
		}}
		_ = os.MkdirAll(filepath.Join(claudeCache, "1.0.0"), 0o700)
		opts.Run = run.run
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		notes := strings.Join(res.Notes, "\n")
		want := "Claude Code reported success, but " + claudeCache + " holds no GRAI 1.1.0 yet. If Claude Code still starts an older GRAI after a restart, run claude plugin uninstall grai@gaterook --keep-data, then claude plugin install grai@gaterook."
		if !strings.Contains(notes, want) || strings.Contains(notes, "Codex reported success") {
			t.Fatalf("notes:\n%s\nwant\n%s", notes, want)
		}
	})

	t.Run("local build", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		// A client may name the cache folder of a version with build
		// metadata differently, so GRAI does not look for it.
		setVersion(t, "1.1.0+3.gabcdef0")
		opts.Run = (&fakeRunner{}).run
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if notes := strings.Join(res.Notes, "\n"); strings.Contains(notes, "reported success") {
			t.Fatalf("notes: %s", notes)
		}
	})

	t.Run("not registered", func(t *testing.T) {
		opts, codex, _, installed := setup(t)
		run := &fakeRunner{}
		opts.Run = run.run
		if _, err := Refresh(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		if got := run.called(); len(got) != 0 {
			t.Fatalf("ran %q for stages the clients do not list", got)
		}
		if got := pluginCommand(t, codex); got != installed {
			t.Fatalf("stage not refreshed: %q", got)
		}
	})

	t.Run("not GRAI's stage", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		shared := []byte(`{"name":"gaterook","plugins":[{"name":"grai"},{"name":"other"}]}`)
		if err := os.WriteFile(filepath.Join(codex, ".agents", "plugins", "marketplace.json"), shared, 0o600); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(filepath.Join(codex, "plugins", "grai", ".mcp.json"))
		run := &fakeRunner{}
		opts.Run = run.run
		if _, err := Refresh(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(filepath.Join(codex, "plugins", "grai", ".mcp.json"))
		if !bytes.Equal(before, after) || slices.Contains(run.called(), all[0]) {
			t.Fatalf("a shared marketplace was changed: %q", run.called())
		}
	})

	t.Run("program missing", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		run := &fakeRunner{fail: map[string]error{all[0]: fmt.Errorf("%w: codex", ErrClientCLIMissing)}}
		opts.Run = run.run
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.Commands, all[:1]) || !strings.Contains(strings.Join(res.Notes, "\n"), "Codex's program codex is not on PATH. Run the commands above so that Codex loads GRAI 1.1.0.") {
			t.Fatalf("result: %+v", res)
		}
	})

	t.Run("program fails", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		run := &fakeRunner{fail: map[string]error{all[1]: errors.New("exit status 1")}}
		opts.Run = run.run
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := run.called(); slices.Contains(got, all[2]) {
			t.Fatalf("kept going after a failure: %q", got)
		}
		if !slices.Equal(res.Commands, all[1:]) || !strings.Contains(strings.Join(res.Notes, "\n"), "claude plugin marketplace update gaterook failed: exit status 1") {
			t.Fatalf("result: %+v", res)
		}
	})

	t.Run("no CLI", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		run := &fakeRunner{}
		opts.Run = run.run
		opts.NoCLI = true
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(run.called()) != 0 || !slices.Equal(res.Commands, all) {
			t.Fatalf("result: %+v, calls %q", res, run.called())
		}
	})

	t.Run("deadline", func(t *testing.T) {
		opts, codex, claude, _ := setup(t)
		registerStages(t, codex, claude)
		old := ClientCLITimeout
		ClientCLITimeout = 50 * time.Millisecond
		t.Cleanup(func() { ClientCLITimeout = old })
		run := &fakeRunner{block: true}
		opts.Run = run.run
		start := time.Now()
		res, err := Refresh(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > 10*time.Second || len(run.called()) != 2 {
			t.Fatalf("calls %q took %s", run.called(), time.Since(start))
		}
		if !strings.Contains(strings.Join(res.Notes, "\n"), "codex did not finish within 50ms") || !slices.Equal(res.Commands, all) {
			t.Fatalf("result: %+v", res)
		}
	})

	t.Run("dry run", func(t *testing.T) {
		opts, _, _, _ := setup(t)
		opts.DryRun = true
		if _, err := Refresh(t.Context(), opts); err == nil {
			t.Fatal("Refresh accepted a dry run it cannot do")
		}
	})
}

func TestClientProgramFromPath(t *testing.T) {
	isolatedClients(t) // PATH holds no programs
	if _, err := execClientCLI(t.Context(), "", "codex", "--version"); !errors.Is(err, ErrClientCLIMissing) {
		t.Fatalf("missing program: %v", err)
	}
}

func mcpbEntries(t *testing.T, path string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = b
	}
	return out
}

func writeExtension(t *testing.T, v string) string {
	t.Helper()
	dir := filepath.Join(platform.ClientPaths().ClaudeDesktopExtensionsDir, claudeDesktopExtensionID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"name":"grai","version":"`+v+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRefreshRebuildsMCPB(t *testing.T) {
	for _, tc := range []struct {
		name, extension, note string
	}{
		{"older extension", "1.0.0", "Claude Desktop runs its own copy of GRAI (1.0.0). To update it, open %s and confirm the update in Claude Desktop."},
		{"current extension", "1.1.0", ""},
		{"no extension", "", "If Claude Desktop runs GRAI's extension, open %s and confirm the update in Claude Desktop."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := isolatedClients(t)
			setVersion(t, "1.0.0")
			opts.NoOpen = true
			built, err := ConnectClaudeDesktop(opts)
			if err != nil {
				t.Fatal(err)
			}
			if tc.extension != "" {
				writeExtension(t, tc.extension)
			}
			setVersion(t, "1.1.0")
			installed := filepath.Join(t.TempDir(), "grai")
			if err := os.WriteFile(installed, []byte("installed grai 1.1.0"), 0o755); err != nil {
				t.Fatal(err)
			}
			opened := len(openedPaths())
			res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: installed, Run: (&fakeRunner{}).run})
			if err != nil {
				t.Fatal(err)
			}
			if len(openedPaths()) != opened {
				t.Fatal("refresh opened the .mcpb")
			}
			files := mcpbEntries(t, built.ArtifactPath)
			if string(files["server/"+binaryFilename(runtime.GOOS)]) != "installed grai 1.1.0" || !bytes.Contains(files["manifest.json"], []byte(`"version": "1.1.0"`)) {
				t.Fatalf("the .mcpb was not rebuilt: %q", files["manifest.json"])
			}
			notes := strings.Join(res.Notes, "\n")
			if tc.note == "" {
				if strings.Contains(notes, "Claude Desktop") {
					t.Fatalf("unexpected step: %s", notes)
				}
				return
			}
			if want := fmt.Sprintf(tc.note, built.ArtifactPath); !strings.Contains(notes, want) {
				t.Fatalf("notes %q lack %q", notes, want)
			}
		})
	}

	t.Run("no .mcpb", func(t *testing.T) {
		opts := isolatedClients(t)
		writeExtension(t, "1.0.0")
		res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: opts.BinaryPath, Run: (&fakeRunner{}).run})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(opts.HomeDir, "clients")); !os.IsNotExist(err) || strings.Contains(strings.Join(res.Notes, "\n"), "open ") {
			t.Fatalf("built a .mcpb nobody asked for: %v %+v", err, res)
		}
	})
}

func TestRefreshRewritesConfigEntries(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	old := opts.BinaryPath
	installed := createDummyBinary(t, t.TempDir(), "grai")
	if _, err := ConnectCodex(Options{HomeDir: opts.HomeDir, BinaryPath: old, Mode: "toml"}); err != nil {
		t.Fatal(err)
	}
	toml, _ := os.ReadFile(paths.CodexConfig)
	// An entry written before S-4 had a 15 second start-up timeout.
	toml = append([]byte("model = \"gpt-5\"\n\n"), bytes.Replace(toml, []byte("startup_timeout_sec = 60"), []byte("startup_timeout_sec = 15"), 1)...)
	if err := os.WriteFile(paths.CodexConfig, toml, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectCursor(Options{HomeDir: opts.HomeDir, BinaryPath: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := ConnectClaudeDesktop(Options{HomeDir: opts.HomeDir, BinaryPath: old, ConfigJSON: true}); err != nil {
		t.Fatal(err)
	}
	res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: installed, Run: (&fakeRunner{}).run})
	if err != nil {
		t.Fatal(err)
	}
	toml, _ = os.ReadFile(paths.CodexConfig)
	if !strings.Contains(string(toml), "\nstartup_timeout_sec = 60\n") {
		t.Fatalf("Codex waits less than 60 s for GRAI to start:\n%s", toml)
	}
	if !strings.HasPrefix(string(toml), "model = \"gpt-5\"\n") || strings.Count(string(toml), "[mcp_servers.grai]") != 1 || !strings.Contains(string(toml), codexTOMLBlock(installed)) {
		t.Fatalf("config.toml:\n%s", toml)
	}
	for _, c := range []struct{ path, client string }{{paths.CursorConfig, "cursor"}, {paths.ClaudeDesktopConfig, "claude-desktop"}} {
		raw, _ := os.ReadFile(c.path)
		if command, ok := graiJSONEntry(raw, c.client); !ok || command != installed {
			t.Fatalf("%s: %s", c.path, raw)
		}
	}
	if len(res.Updated) != 3 {
		t.Fatalf("updated: %q", res.Updated)
	}
	// Nothing left to change.
	if res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: installed, Run: (&fakeRunner{}).run}); err != nil || len(res.Updated) != 0 || len(res.Notes) != 0 {
		t.Fatalf("second refresh: %+v %v", res, err)
	}

	// Entries GRAI did not write, or that run something else, stay.
	for _, custom := range []string{
		`{"mcpServers":{"grai":{"command":"` + old + `","args":["mcp","--client","cursor"],"env":{"A":"1"}}}}`,
		`{"mcpServers":{"grai":{"command":"/usr/local/bin/grai-wrapper","args":["mcp","--client","cursor"]}}}`,
		`{"mcpServers":{"grai":{"command":"` + old + `","args":["mcp","--client","codex"]}}}`,
		`{"mcpServers":{"grai":{"command":"grai","args":["mcp","--client","cursor"]}}}`,
	} {
		custom = strings.ReplaceAll(custom, `\`, `\\`)
		if err := os.WriteFile(paths.CursorConfig, []byte(custom), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: installed, Run: (&fakeRunner{}).run}); err != nil {
			t.Fatal(err)
		}
		if raw, _ := os.ReadFile(paths.CursorConfig); string(raw) != custom {
			t.Fatalf("custom entry changed:\n%s\n%s", custom, raw)
		}
	}
}

func TestClientCopies(t *testing.T) {
	opts := isolatedClients(t)
	setVersion(t, "1.1.0")
	paths := platform.ClientPaths()
	mk := func(parts ...string) string {
		t.Helper()
		p := filepath.Join(parts...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	codexCache := filepath.Join(paths.CodexHome, "plugins", "cache", "gaterook", "grai")
	claudeCache := filepath.Join(paths.ClaudeCodeDir, "plugins", "cache", "gaterook", "grai")
	mk(codexCache, "0.5.0", "server", "grai")
	mk(codexCache, "1.1.0", ".mcp.json")
	mk(claudeCache, "0.4.0", ".mcp.json")
	mk(claudeCache, "0.3.0", ".orphaned_at")
	mk(claudeCache, "1.1.0", ".mcp.json")
	// Staged before S-8 with the same version: it still runs its own copy.
	mk(claudeCache, "1.1.0", "server", "grai")
	ext := writeExtension(t, "1.0.0")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(t.TempDir(), filepath.Join(codexCache, "0.2.0")); err != nil {
			t.Fatal(err)
		}
	}
	want := []ClientCopy{
		{Client: "codex", Path: filepath.Join(codexCache, "0.5.0"), Version: "0.5.0", Binary: true},
		{Client: "claude-code", Path: filepath.Join(claudeCache, "0.4.0"), Version: "0.4.0"},
		{Client: "claude-code", Path: filepath.Join(claudeCache, "1.1.0"), Version: "1.1.0", Binary: true},
		{Client: "claude-desktop", Path: ext, Version: "1.0.0", Binary: true},
	}
	if got := OlderClientCopies("1.1.0"); !slices.Equal(got, want) {
		t.Fatalf("older copies:\n%+v\nwant\n%+v", got, want)
	}
	if got := ClientCopies(); len(got) != 5 {
		t.Fatalf("copies: %+v", got)
	}
	res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: opts.BinaryPath, Run: (&fakeRunner{}).run})
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{
		"Codex still keeps the GRAI 0.5.0 plugin, with its own copy of GRAI, in " + filepath.Join(codexCache, "0.5.0") + ". GRAI does not change Codex's folders; once Codex runs GRAI 1.1.0, you can delete that folder.",
		"Claude Code still keeps the GRAI 0.4.0 plugin in " + filepath.Join(claudeCache, "0.4.0") + ".",
	} {
		if !strings.Contains(notes, want) {
			t.Fatalf("notes %q lack %q", notes, want)
		}
	}
	if !slices.Equal(res.OlderCopies, want) {
		t.Fatalf("result copies: %+v", res.OlderCopies)
	}
	// Reading the copies changed nothing.
	if _, err := os.Stat(filepath.Join(codexCache, "0.5.0", "server", "grai")); err != nil {
		t.Fatal(err)
	}
}
