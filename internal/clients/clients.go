// Package clients implements GRAI's cross-platform MCP client connectors for
// Claude Desktop (.mcpb + claude_desktop_config.json), Codex (local plugin
// marketplace + config.toml), Claude Code (local plugin marketplace), and Cursor
// (~/.cursor/mcp.json) across macOS, Linux, and Windows.
package clients

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/packaging"
)

const (
	tomlBeginMarker = "# BEGIN GRAI MCP"
	tomlEndMarker   = "# END GRAI MCP"
)

// Options configures client connection / packaging actions.
type Options struct {
	HomeDir    string
	BinaryPath string // path to grai / grai.exe executable
	TargetOS   string // optional override ("darwin"|"linux"|"windows"); defaults to runtime.GOOS
	OutputPath string // optional explicit output path for .mcpb or staging dir
	ConfigPath string // optional override for config.toml / mcp.json / claude_desktop_config.json
	Mode       string // for codex: "plugin" (default) | "toml"
	ConfigJSON bool   // for claude-desktop: also update claude_desktop_config.json
	NoOpen     bool   // do not launch OS open on .mcpb
	NoCLI      bool   // do not invoke external codex/claude CLI even if on PATH
	DryRun     bool   // preview changes without writing files or running commands
	// Replace lets codex --mode toml replace an [mcp_servers.grai] table
	// that GRAI did not write. Without it GRAI refuses and changes nothing.
	Replace bool
}

// Result reports what a Connect* operation produced or previewed.
type Result struct {
	Client       string   `json:"client"`
	Mode         string   `json:"mode"`
	DryRun       bool     `json:"dryRun"`
	ArtifactPath string   `json:"artifactPath,omitempty"`
	ConfigPath   string   `json:"configPath,omitempty"`
	Preview      string   `json:"preview,omitempty"`
	CLIExecuted  bool     `json:"cliExecuted,omitempty"`
	Opened       bool     `json:"opened,omitempty"`
	Commands     []string `json:"commands,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}

func resolveOpts(opts Options) (Options, error) {
	if strings.TrimSpace(opts.HomeDir) == "" {
		h, err := platform.GraiHome()
		if err != nil {
			return opts, err
		}
		opts.HomeDir = h
	}
	if strings.TrimSpace(opts.BinaryPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return opts, fmt.Errorf("clients: resolve grai binary: %w", err)
		}
		opts.BinaryPath = exe
	}
	if abs, err := filepath.Abs(opts.BinaryPath); err == nil {
		opts.BinaryPath = abs
	}
	if strings.TrimSpace(opts.TargetOS) == "" {
		opts.TargetOS = runtime.GOOS
	}
	return opts, nil
}

func binaryFilename(targetOS string) string {
	if targetOS == "windows" {
		return "grai.exe"
	}
	return "grai"
}

// ── Claude Desktop (.mcpb + optional claude_desktop_config.json) ────────────────────────────────

// ConnectClaudeDesktop builds a deterministic .mcpb ZIP bundle embedding the GRAI binary
// (supporting macOS, Linux, and Windows) and optionally updates claude_desktop_config.json.
func ConnectClaudeDesktop(opts Options) (Result, error) {
	opts, err := resolveOpts(opts)
	if err != nil {
		return Result{}, err
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		outPath = filepath.Join(opts.HomeDir, "clients", "claude-desktop", "grai.mcpb")
	}
	res := Result{
		Client:       "claude-desktop",
		Mode:         "mcpb",
		DryRun:       opts.DryRun,
		ArtifactPath: outPath,
	}

	if opts.ConfigJSON {
		cfgPath := strings.TrimSpace(opts.ConfigPath)
		if cfgPath == "" {
			cfgPath = platform.ClientPaths().ClaudeDesktopConfig
		}
		res.Mode = "config-json"
		res.ConfigPath = cfgPath
		preview, err := mergeMCPServersJSON(cfgPath, opts.BinaryPath, []string{"mcp", "--client", "claude-desktop"}, opts.DryRun)
		if err != nil {
			return res, err
		}
		res.Preview = preview
		if !opts.DryRun {
			if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
				return res, err
			}
		}
		res.Notes = append(res.Notes, "Restart Claude Desktop to load GRAI from claude_desktop_config.json.")
		return res, nil
	}

	manifestBytes, err := buildMCPBManifest(opts.TargetOS)
	if err != nil {
		return res, err
	}
	res.Preview = string(manifestBytes)

	if opts.DryRun {
		res.Notes = append(res.Notes, fmt.Sprintf("Dry run: would build deterministic .mcpb archive at %s embedding %s.", outPath, opts.BinaryPath))
		return res, nil
	}

	binBytes, err := os.ReadFile(opts.BinaryPath)
	if err != nil {
		return res, fmt.Errorf("clients: read binary %s: %w", opts.BinaryPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return res, err
	}

	archiveBytes, err := buildDeterministicMCPBZip(manifestBytes, binaryFilename(opts.TargetOS), binBytes)
	if err != nil {
		return res, err
	}
	if err := atomicWriteFile(outPath, archiveBytes, 0o600); err != nil {
		return res, err
	}

	if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
		return res, err
	}
	res.Notes = append(res.Notes, fmt.Sprintf("Built %s (%d bytes). Double-click or open in Claude Desktop to install.", outPath, len(archiveBytes)))
	if !opts.NoOpen {
		if err := openLocalFile(outPath); err == nil {
			res.Opened = true
		} else {
			res.Notes = append(res.Notes, "Could not auto-open .mcpb ("+err.Error()+"); open it manually in Claude Desktop.")
		}
	}
	return res, nil
}

func buildMCPBManifest(targetOS string) ([]byte, error) {
	raw, err := packaging.FS.ReadFile("claude-desktop/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("clients: read embedded claude-desktop manifest: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	doc["version"] = version.Version
	// Preserve the template's user configuration, environment and arguments.
	server, _ := doc["server"].(map[string]any)
	config, _ := server["mcp_config"].(map[string]any)
	if config == nil {
		return nil, errors.New("clients: missing MCPB server configuration")
	}
	entry := "server/" + binaryFilename(targetOS)
	server["entry_point"] = entry
	config["command"] = "${__dirname}/" + entry
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func buildDeterministicMCPBZip(manifestBytes []byte, binName string, binBytes []byte) ([]byte, error) {
	fixedTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	type entry struct {
		name string
		mode fs.FileMode
		data []byte
	}
	entries := []entry{
		{name: "manifest.json", mode: 0o644, data: manifestBytes},
		{name: "server/" + binName, mode: 0o755, data: binBytes},
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:     e.name,
			Method:   zip.Deflate,
			Modified: fixedTime,
		}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ── Codex (local plugin marketplace OR ~/.codex/config.toml) ────────────────────────────────────

// ConnectCodex stages the local Codex plugin marketplace (default) or updates ~/.codex/config.toml.
func ConnectCodex(opts Options) (Result, error) {
	opts, err := resolveOpts(opts)
	if err != nil {
		return Result{}, err
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "plugin"
	}

	if mode == "toml" {
		cfgPath := strings.TrimSpace(opts.ConfigPath)
		if cfgPath == "" {
			cfgPath = platform.ClientPaths().CodexConfig
		}
		preview, err := updateCodexTOML(cfgPath, opts.BinaryPath, opts.Replace, opts.DryRun)
		if err != nil {
			return Result{Client: "codex", Mode: "toml", DryRun: opts.DryRun, ConfigPath: cfgPath}, err
		}
		res := Result{
			Client:     "codex",
			Mode:       "toml",
			DryRun:     opts.DryRun,
			ConfigPath: cfgPath,
			Preview:    preview,
		}
		if !opts.DryRun {
			if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
				return res, err
			}
		}
		res.Notes = append(res.Notes, "Restart Codex to connect to GRAI via [mcp_servers.grai].")
		return res, nil
	}

	stageDir := strings.TrimSpace(opts.OutputPath)
	if stageDir == "" {
		stageDir = filepath.Join(opts.HomeDir, "plugins", "codex")
	}
	cmds := []string{
		fmt.Sprintf("codex plugin marketplace add %s", shellQuote(stageDir)),
		"codex plugin add grai@gaterook",
	}
	res := Result{
		Client:       "codex",
		Mode:         "plugin",
		DryRun:       opts.DryRun,
		ArtifactPath: stageDir,
		Commands:     cmds,
	}
	if opts.DryRun {
		res.Notes = append(res.Notes, "Dry run: would stage local Codex plugin marketplace at "+stageDir)
		return res, nil
	}

	if err := stagePluginMarketplace("codex", stageDir, opts.BinaryPath, opts.TargetOS, false); err != nil {
		return res, err
	}
	if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
		return res, err
	}
	res.Notes = append(res.Notes, "Staged Codex local marketplace at "+stageDir)

	if !opts.NoCLI {
		if codexBin, err := exec.LookPath("codex"); err == nil {
			_ = exec.Command(codexBin, "plugin", "marketplace", "add", stageDir).Run()
			if err := exec.Command(codexBin, "plugin", "add", "grai@gaterook").Run(); err == nil {
				res.CLIExecuted = true
				res.Notes = append(res.Notes, "Registered GRAI plugin via codex CLI.")
			} else {
				res.Notes = append(res.Notes, "Run the commands above to finish activating the plugin in Codex.")
			}
		} else {
			res.Notes = append(res.Notes, "Codex CLI not found on PATH; run the commands above (or use --mode toml).")
		}
	}
	return res, nil
}

func codexTOMLBlock(binaryPath string) string {
	escapedBin := strings.ReplaceAll(binaryPath, `\`, `\\`)
	escapedBin = strings.ReplaceAll(escapedBin, `"`, `\"`)
	return strings.Join([]string{
		tomlBeginMarker,
		"[mcp_servers.grai]",
		fmt.Sprintf(`command = "%s"`, escapedBin),
		`args = ["mcp", "--client", "codex"]`,
		"startup_timeout_sec = 15",
		"tool_timeout_sec = 600",
		tomlEndMarker,
	}, "\n")
}

// ── Claude Code (local plugin marketplace, strictly NO top-level bin/) ──────────────────────────

// ConnectClaudeCode stages the local Claude Code plugin marketplace (without any top-level bin/)
// and registers it via `claude plugin` if available.
func ConnectClaudeCode(opts Options) (Result, error) {
	opts, err := resolveOpts(opts)
	if err != nil {
		return Result{}, err
	}
	stageDir := strings.TrimSpace(opts.OutputPath)
	if stageDir == "" {
		stageDir = filepath.Join(opts.HomeDir, "plugins", "claude-code")
	}
	cmds := []string{
		fmt.Sprintf("claude plugin marketplace add %s", shellQuote(stageDir)),
		"claude plugin install grai@gaterook",
	}
	res := Result{
		Client:       "claude-code",
		Mode:         "plugin",
		DryRun:       opts.DryRun,
		ArtifactPath: stageDir,
		Commands:     cmds,
	}
	if opts.DryRun {
		res.Notes = append(res.Notes, "Dry run: would stage local Claude Code plugin marketplace at "+stageDir)
		return res, nil
	}

	if err := stagePluginMarketplace("claude-code", stageDir, opts.BinaryPath, opts.TargetOS, true); err != nil {
		return res, err
	}
	if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
		return res, err
	}
	res.Notes = append(res.Notes, "Staged Claude Code local marketplace at "+stageDir+" (no top-level bin/ directory).")

	if !opts.NoCLI {
		if claudeBin, err := exec.LookPath("claude"); err == nil {
			_ = exec.Command(claudeBin, "plugin", "marketplace", "add", stageDir).Run()
			if err := exec.Command(claudeBin, "plugin", "install", "grai@gaterook").Run(); err == nil {
				res.CLIExecuted = true
				res.Notes = append(res.Notes, "Installed GRAI plugin via claude CLI.")
			} else {
				res.Notes = append(res.Notes, "Run the commands above to finish installing GRAI in Claude Code.")
			}
		} else {
			res.Notes = append(res.Notes, "Claude Code CLI not found on PATH; run the commands above once installed.")
		}
	}
	return res, nil
}

// ── Cursor (~/.cursor/mcp.json) ─────────────────────────────────────────────────────────────────

// ConnectCursor previews or safely merges mcpServers.grai into ~/.cursor/mcp.json with atomic 0600 write.
func ConnectCursor(opts Options) (Result, error) {
	opts, err := resolveOpts(opts)
	if err != nil {
		return Result{}, err
	}
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = platform.ClientPaths().CursorConfig
	}
	preview, err := mergeMCPServersJSON(cfgPath, opts.BinaryPath, []string{"mcp", "--client", "cursor"}, opts.DryRun)
	if err != nil {
		return Result{Client: "cursor", Mode: "mcp-json", DryRun: opts.DryRun, ConfigPath: cfgPath}, err
	}
	res := Result{
		Client:     "cursor",
		Mode:       "mcp-json",
		DryRun:     opts.DryRun,
		ConfigPath: cfgPath,
		Preview:    preview,
	}
	if !opts.DryRun {
		if err := appendSyncedRuntimeNote(&res, opts.HomeDir, opts.BinaryPath); err != nil {
			return res, err
		}
	}
	res.Notes = append(res.Notes, "Reload MCP servers in Cursor to activate GRAI.")
	return res, nil
}

// ── Shared Staging & Config Merge Helpers ───────────────────────────────────────────────────────

func appendSyncedRuntimeNote(res *Result, homeDir, binaryPath string) error {
	if len(packages.Release().Assets) > 0 {
		return nil
	}
	synced, err := syncRuntimeIfPresent(homeDir, binaryPath)
	if err != nil {
		return err
	}
	if synced > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("Synced %d JVM runtime JAR(s) into %s.", synced, filepath.Join(homeDir, "runtime")))
	}
	return nil
}

// syncRuntimeIfPresent copies a sibling JVM runtime bundle (<dir(binaryPath)>/runtime/plugin-host.jar
// and <dir(binaryPath)>/runtime/modules/*.jar) into <homeDir>/runtime/ so staged clients always
// discover plugin-host.jar and connector modules via <homeDir>/runtime/.
// Unchanged files (matching size and modification time) are skipped without rewriting.
func syncRuntimeIfPresent(homeDir, binaryPath string) (int, error) {
	if strings.TrimSpace(homeDir) == "" || strings.TrimSpace(binaryPath) == "" {
		return 0, nil
	}
	srcRuntime := filepath.Join(filepath.Dir(binaryPath), "runtime")
	srcHost := filepath.Join(srcRuntime, "plugin-host.jar")
	hostInfo, err := os.Stat(srcHost)
	if err != nil || hostInfo.IsDir() {
		return 0, nil
	}

	dstRuntime := filepath.Join(homeDir, "runtime")
	if sameDirPath(srcRuntime, dstRuntime) {
		return 0, nil
	}
	if err := os.MkdirAll(dstRuntime, 0o700); err != nil {
		return 0, fmt.Errorf("clients: create runtime dir %s: %w", dstRuntime, err)
	}

	synced := 0
	if _, err := copyFileAtomicIfChanged(srcHost, filepath.Join(dstRuntime, "plugin-host.jar"), 0o644); err != nil {
		return synced, fmt.Errorf("clients: sync plugin-host.jar: %w", err)
	}
	synced++

	srcModulesDir := filepath.Join(srcRuntime, "modules")
	entries, err := os.ReadDir(srcModulesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return synced, nil
		}
		return synced, fmt.Errorf("clients: read runtime modules dir %s: %w", srcModulesDir, err)
	}
	dstModulesDir := filepath.Join(dstRuntime, "modules")
	if err := os.MkdirAll(dstModulesDir, 0o700); err != nil {
		return synced, fmt.Errorf("clients: create runtime modules dir %s: %w", dstModulesDir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".jar") || strings.HasPrefix(name, "original-") {
			continue
		}
		if _, err := copyFileAtomicIfChanged(filepath.Join(srcModulesDir, name), filepath.Join(dstModulesDir, name), 0o644); err != nil {
			return synced, fmt.Errorf("clients: sync runtime module %s: %w", name, err)
		}
		synced++
	}
	return synced, nil
}

func sameDirPath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		if runtime.GOOS == "windows" {
			if strings.EqualFold(filepath.Clean(absA), filepath.Clean(absB)) {
				return true
			}
		} else if filepath.Clean(absA) == filepath.Clean(absB) {
			return true
		}
	}
	fiA, errA := os.Stat(a)
	fiB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fiA, fiB)
}

func copyFileAtomicIfChanged(src, dst string, perm os.FileMode) (bool, error) {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return false, err
	}
	if dstInfo, err := os.Stat(dst); err == nil && !dstInfo.IsDir() {
		if dstInfo.Size() == srcInfo.Size() && sameModTime(srcInfo.ModTime(), dstInfo.ModTime()) {
			return false, nil
		}
	}

	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".grai-rt-*")
	if err != nil {
		return false, err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return false, err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			return false, err
		}
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	modTime := srcInfo.ModTime()
	_ = os.Chtimes(tmpPath, modTime, modTime)
	if err := os.Rename(tmpPath, dst); err != nil {
		return false, err
	}
	ok = true
	return true, nil
}

func sameModTime(a, b time.Time) bool {
	if a.Equal(b) {
		return true
	}
	return b.Nanosecond() == 0 && a.Truncate(time.Second).Equal(b.Truncate(time.Second))
}

func stagePluginMarketplace(embedRoot, destDir, binaryPath, targetOS string, claudeRootVar bool) error {
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	err := fs.WalkDir(packaging.FS, embedRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel := strings.TrimPrefix(p, embedRoot)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			return nil
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := packaging.FS.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		return fmt.Errorf("clients: stage %s marketplace: %w", embedRoot, err)
	}

	// Copy GRAI binary into plugins/grai/server/grai (or grai.exe on Windows).
	binName := binaryFilename(targetOS)
	serverDir := filepath.Join(destDir, "plugins", "grai", "server")
	if err := os.MkdirAll(serverDir, 0o755); err != nil {
		return err
	}
	binDst := filepath.Join(serverDir, binName)
	if err := copyExecutable(binaryPath, binDst); err != nil {
		return fmt.Errorf("clients: copy binary to %s: %w", binDst, err)
	}

	// Update plugins/grai/.mcp.json if Windows (.exe suffix) so command points accurately to grai.exe.
	if targetOS == "windows" {
		mcpPath := filepath.Join(destDir, "plugins", "grai", ".mcp.json")
		if raw, err := os.ReadFile(mcpPath); err == nil {
			var doc map[string]any
			if json.Unmarshal(raw, &doc) == nil {
				if servers, ok := doc["mcpServers"].(map[string]any); ok {
					if grai, ok := servers["grai"].(map[string]any); ok {
						if claudeRootVar {
							grai["command"] = "${CLAUDE_PLUGIN_ROOT}/server/grai.exe"
						} else {
							grai["command"] = "./server/grai.exe"
						}
					}
				}
				if out, err := json.MarshalIndent(doc, "", "  "); err == nil {
					_ = os.WriteFile(mcpPath, append(out, '\n'), 0o644)
				}
			}
		}
	}
	return nil
}

// mergeMCPServersJSON sets mcpServers.grai in a client's JSON configuration.
// Every other value stays raw JSON, so numbers keep their exact digits and
// strings their characters. A root or mcpServers value that is not an
// object refuses the write and leaves the file unchanged.
func mergeMCPServersJSON(cfgPath, command string, args []string, dryRun bool) (string, error) {
	entry, err := encodeJSON(map[string]any{"command": command, "args": args}, "")
	if err != nil {
		return "", err
	}
	indented, err := encodeJSON(map[string]json.RawMessage{"grai": entry}, "  ")
	if err != nil {
		return "", err
	}
	hint := "Under \"mcpServers\":\n" + string(indented)
	doc := map[string]json.RawMessage{}
	raw, err := readConfigFile(cfgPath, hint)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
			return "", fmt.Errorf("%s is not a JSON object. GRAI left the file unchanged; fix the file and run the command again", cfgPath)
		}
	}
	servers := map[string]json.RawMessage{}
	if rawServers, ok := doc["mcpServers"]; ok {
		if err := json.Unmarshal(rawServers, &servers); err != nil || servers == nil {
			return "", fmt.Errorf("%s: \"mcpServers\" is not a JSON object. GRAI left the file unchanged; fix the file and run the command again", cfgPath)
		}
	}
	servers["grai"] = entry
	if doc["mcpServers"], err = encodeJSON(servers, ""); err != nil {
		return "", err
	}
	out, err := encodeJSON(doc, "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			return "", err
		}
		if err := writeConfigFile(cfgPath, out, hint); err != nil {
			return "", err
		}
	}
	return string(out), nil
}

// encodeJSON encodes v without escaping <, > and &, so values copied from
// the person's file keep their characters. indent "" encodes compactly.
func encodeJSON(v any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent != "" {
		enc.SetIndent("", indent)
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".grai-bin-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o755); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".grai-cfg-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// openLocalFile hands a file to the system opener. Tests replace it so
// that they never open a real file or application.
var openLocalFile = openWithSystem

func openWithSystem(path string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", path)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " \t'\"\\") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
