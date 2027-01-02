package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// Runner runs a client's program (codex or claude) in dir and returns its
// combined output. ctx carries the deadline of the call.
type Runner func(ctx context.Context, dir, program string, args ...string) ([]byte, error)

// ErrClientCLIMissing means a client's program is not on PATH.
var ErrClientCLIMissing = errors.New("clients: client program not found on PATH")

// ClientCLITimeout bounds every call of a client's program, so a client that
// hangs cannot hold up an update or an installer (S-19).
var ClientCLITimeout = 30 * time.Second

func execClientCLI(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	cmd, err := clientCommand(ctx, dir, program, args...)
	if err != nil {
		return nil, err
	}
	return cmd.CombinedOutput()
}

func clientCommand(ctx context.Context, dir, program string, args ...string) (*exec.Cmd, error) {
	exe, err := exec.LookPath(program)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrClientCLIMissing, program)
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	return cmd, nil
}

func (o Options) runClient(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	run := o.Run
	if run == nil {
		run = execClientCLI
	}
	ctx, cancel := context.WithTimeout(ctx, ClientCLITimeout)
	defer cancel()
	out, err := run(ctx, dir, program, args...)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%s did not finish within %s", program, ClientCLITimeout)
	}
	return out, err
}

// RefreshResult reports what Refresh changed and what is left to the person.
type RefreshResult struct {
	BinaryPath string `json:"binaryPath"`
	Version    string `json:"version"`
	// Updated lists what GRAI changed.
	Updated []string `json:"updated,omitempty"`
	// Commands are client commands the person still has to run.
	Commands []string `json:"commands,omitempty"`
	// Notes are steps and warnings for the person.
	Notes []string `json:"notes,omitempty"`
	// OlderCopies are copies of GRAI that the clients still keep (S-19).
	OlderCopies []ClientCopy `json:"olderCopies,omitempty"`
}

type pluginTarget struct {
	client, name, program string
	// refresh makes the client load the plugin version GRAI staged.
	refresh [][]string
	// reinstall is the person's fallback when the client keeps the old
	// version after refresh.
	reinstall []string
}

var pluginTargets = []pluginTarget{
	{client: "codex", name: "Codex", program: "codex",
		refresh:   [][]string{{"plugin", "add", "grai@gaterook"}},
		reinstall: []string{"codex plugin remove grai@gaterook", "codex plugin add grai@gaterook"},
	},
	{client: "claude-code", name: "Claude Code", program: "claude",
		refresh: [][]string{
			{"plugin", "marketplace", "update", "gaterook"},
			{"plugin", "update", "grai@gaterook", "--scope", "user"},
		},
		reinstall: []string{"claude plugin uninstall grai@gaterook --keep-data", "claude plugin install grai@gaterook"},
	},
}

// Refresh points the client setups that GRAI made at the CLI in
// opts.BinaryPath, the installed one. grai update --apply and the installers
// run it through grai clients refresh. It changes only what GRAI set up:
//
//   - GRAI's own Codex and Claude Code marketplaces are staged again, and the
//     clients load the new plugin version through their programs, each call
//     with a deadline. When a program is missing or fails, its commands are
//     returned for the person;
//   - a GRAI .mcpb is rebuilt with the installed CLI, and the person is told
//     how to update Claude Desktop's own copy;
//   - GRAI's entries in Codex's config.toml, Cursor's mcp.json, Antigravity's
//     mcp_config.json and claude_desktop_config.json that run another binary
//     are rewritten.
//
// Last, it lists the copies of GRAI that the clients still keep. It never
// writes into a client's own folders.
func Refresh(ctx context.Context, opts Options) (RefreshResult, error) {
	if opts.DryRun {
		return RefreshResult{}, errors.New("clients: refresh has no dry run")
	}
	opts, err := resolveOpts(opts)
	if err != nil {
		return RefreshResult{}, err
	}
	paths := platform.ClientPaths()
	res := RefreshResult{BinaryPath: opts.BinaryPath, Version: version.Version}
	workDir := ""
	defer func() {
		if workDir != "" {
			_ = os.RemoveAll(workDir)
		}
	}()

	for _, t := range pluginTargets {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		stage := filepath.Join(opts.HomeDir, "plugins", t.client)
		if !IsGRAIMarketplace(stage, t.client) {
			continue
		}
		if err := stagePluginMarketplace(t.client, stage, opts.BinaryPath); err != nil {
			return res, err
		}
		res.Updated = append(res.Updated, fmt.Sprintf("Staged GRAI %s for %s at %s.", version.Version, t.name, stage))
		if !pluginRegistered(paths, t.client, stage) {
			continue
		}
		var cmds []string
		for _, args := range t.refresh {
			cmds = append(cmds, t.program+" "+strings.Join(args, " "))
		}
		if opts.NoCLI {
			res.Commands = append(res.Commands, cmds...)
			res.Notes = append(res.Notes, fmt.Sprintf("Run the commands above so that %s loads GRAI %s.", t.name, version.Version))
			continue
		}
		if workDir == "" {
			// Outside any project, so that no project settings apply.
			if workDir, err = os.MkdirTemp("", "grai-refresh-*"); err != nil {
				return res, err
			}
		}
		failed := ""
		for _, args := range t.refresh {
			if _, err := opts.runClient(ctx, workDir, t.program, args...); err != nil {
				if errors.Is(err, ErrClientCLIMissing) {
					failed = fmt.Sprintf("%s's program %s is not on PATH", t.name, t.program)
				} else {
					failed = fmt.Sprintf("%s %s failed: %v", t.program, strings.Join(args, " "), err)
				}
				break
			}
		}
		if failed != "" {
			res.Commands = append(res.Commands, cmds...)
			res.Notes = append(res.Notes, fmt.Sprintf("%s. Run the commands above so that %s loads GRAI %s.", failed, t.name, version.Version))
			continue
		}
		res.Updated = append(res.Updated, fmt.Sprintf("%s loaded GRAI %s; restart %s to use it.", t.name, version.Version, t.name))
		// The clients keep plugins in a cache keyed by version. Whether a
		// client switches versions here could not be run against the real
		// programs, so check its cache for the new version.
		if cache := pluginCacheDir(paths, t.client); cache != "" && updater.ReleaseVersion(version.Version) && !isDir(filepath.Join(cache, version.Version)) {
			res.Notes = append(res.Notes, fmt.Sprintf("%s reported success, but %s holds no GRAI %s yet. If %s still starts an older GRAI after a restart, run %s.",
				t.name, cache, version.Version, t.name, strings.Join(t.reinstall, ", then ")))
		}
	}

	mcpb := filepath.Join(opts.HomeDir, "clients", "claude-desktop", "grai.mcpb")
	if info, err := os.Lstat(mcpb); err == nil && info.Mode().IsRegular() {
		running := claudeDesktopExtensionVersion(paths)
		if _, err := ConnectClaudeDesktop(Options{HomeDir: opts.HomeDir, BinaryPath: opts.BinaryPath, TargetOS: opts.TargetOS, NoOpen: true}); err != nil {
			return res, err
		}
		res.Updated = append(res.Updated, fmt.Sprintf("Rebuilt %s with GRAI %s.", mcpb, version.Version))
		switch {
		case running == "":
			res.Notes = append(res.Notes, fmt.Sprintf("If Claude Desktop runs GRAI's extension, open %s and confirm the update in Claude Desktop.", mcpb))
		case updater.CompareSemver(running, version.Version) != 0:
			res.Notes = append(res.Notes, fmt.Sprintf("Claude Desktop runs its own copy of GRAI (%s). To update it, open %s and confirm the update in Claude Desktop.", running, mcpb))
		}
	}

	if line, note := refreshCodexTOML(paths.CodexConfig, opts.BinaryPath); line != "" || note != "" {
		res.Updated = appendNonEmpty(res.Updated, line)
		res.Notes = appendNonEmpty(res.Notes, note)
	}
	for _, c := range []struct{ client, path string }{
		{"cursor", paths.CursorConfig},
		{"antigravity", paths.AntigravityConfig},
		{"antigravity", paths.AntigravityOldConfig},
		{"claude-desktop", paths.ClaudeDesktopConfig},
	} {
		line, note := refreshJSONEntry(c.path, c.client, opts.BinaryPath)
		res.Updated = appendNonEmpty(res.Updated, line)
		res.Notes = appendNonEmpty(res.Notes, note)
	}

	// S-19: a client that keeps old plugin versions keeps old copies.
	for _, c := range olderClientCopies(clientCopies(paths), version.Version) {
		res.OlderCopies = append(res.OlderCopies, c)
		if c.Client == "claude-desktop" {
			continue // the .mcpb step above covers it
		}
		name := "Codex"
		if c.Client == "claude-code" {
			name = "Claude Code"
		}
		with := ""
		if c.Binary {
			with = ", with its own copy of GRAI,"
		}
		res.Notes = append(res.Notes, fmt.Sprintf("%s still keeps the GRAI %s plugin%s in %s. GRAI does not change %s's folders; once %s runs GRAI %s, you can delete that folder.", name, c.Version, with, c.Path, name, name, version.Version))
	}
	return res, ctx.Err()
}

func appendNonEmpty(list []string, s string) []string {
	if s == "" {
		return list
	}
	return append(list, s)
}

func claudeCodeDir(paths platform.ClientConfigPaths) string {
	if dir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); dir != "" {
		return dir
	}
	return paths.ClaudeCodeDir
}

// pluginRegistered reports whether the client's own configuration lists
// GRAI's stage as a marketplace. Refresh runs no client program otherwise.
func pluginRegistered(paths platform.ClientConfigPaths, client, stage string) bool {
	registry := paths.CodexConfig
	if client == "claude-code" {
		registry = filepath.Join(claudeCodeDir(paths), "plugins", "known_marketplaces.json")
	}
	raw, err := readClientConfig(registry)
	if err != nil {
		return false
	}
	quoted, _ := json.Marshal(stage)
	return bytes.Contains(raw, []byte("gaterook")) && (bytes.Contains(raw, []byte(stage)) || bytes.Contains(raw, quoted))
}

// refreshCodexTOML rewrites GRAI's marked block in Codex's config.toml when
// it differs from the block for the installed CLI: another binary, or an
// older form such as a shorter startup timeout.
func refreshCodexTOML(cfg, binary string) (updated, note string) {
	if cfg == "" {
		return "", ""
	}
	raw, err := readClientConfig(cfg)
	if errors.Is(err, os.ErrNotExist) {
		return "", ""
	}
	if err != nil {
		return "", "Could not read " + cfg + ": " + err.Error() + ". Check GRAI's entry there."
	}
	scan := scanCodexTOML(string(raw))
	if scan.blockStart < 0 {
		return "", ""
	}
	block := strings.ReplaceAll(string(raw[scan.blockStart:scan.blockEnd]), "\r\n", "\n")
	if strings.TrimRight(block, "\n") == codexTOMLBlock(binary) {
		return "", ""
	}
	if _, err := updateCodexTOML(cfg, binary, false, false); err != nil {
		return "", "Could not update GRAI's entry in " + cfg + ": " + err.Error()
	}
	return "Updated GRAI's entry in " + cfg + " for " + binary + ".", ""
}

// refreshJSONEntry points mcpServers.grai in a client's JSON configuration
// at the installed CLI when the entry has exactly the form GRAI writes and
// runs another GRAI binary.
func refreshJSONEntry(cfg, client, binary string) (updated, note string) {
	if cfg == "" {
		return "", ""
	}
	raw, err := readClientConfig(cfg)
	if errors.Is(err, os.ErrNotExist) {
		return "", ""
	}
	if err != nil {
		return "", "Could not read " + cfg + ": " + err.Error() + ". Check GRAI's entry there."
	}
	command, ok := graiJSONEntry(raw, client)
	if !ok || command == binary {
		return "", ""
	}
	if _, err := mergeMCPServersJSON(cfg, Options{BinaryPath: binary}, client); err != nil {
		return "", "Could not update GRAI's entry in " + cfg + ": " + err.Error()
	}
	return "Pointed GRAI's entry in " + cfg + " at " + binary + " (it ran " + command + ").", ""
}

// graiJSONEntry returns the command of mcpServers.grai when the entry is
// exactly what GRAI writes: a GRAI binary with mcp --client <client>.
func graiJSONEntry(raw []byte, client string) (string, bool) {
	var doc, servers, entry map[string]json.RawMessage
	var command string
	var args []string
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["mcpServers"], &servers) != nil ||
		json.Unmarshal(servers["grai"], &entry) != nil || len(entry) != 2 ||
		json.Unmarshal(entry["command"], &command) != nil ||
		json.Unmarshal(entry["args"], &args) != nil || !slices.Equal(args, []string{"mcp", "--client", client}) {
		return "", false
	}
	base := filepath.Base(command)
	if runtime.GOOS == "windows" {
		base = strings.ToLower(base)
	}
	if !filepath.IsAbs(command) || (base != "grai" && base != "grai.exe") {
		return "", false
	}
	return command, true
}

// ClientCopy is a copy of GRAI that a client keeps in its own folders.
type ClientCopy struct {
	Client  string `json:"client"` // codex, claude-code or claude-desktop
	Path    string `json:"path"`
	Version string `json:"version"`
	// Binary means the copy holds its own GRAI binary. Plugins staged since
	// S-8 hold none; Claude Desktop's extension always does.
	Binary bool `json:"binary"`
}

// StartsInstalled reports whether the copy leaves the work to the installed GRAI,
// so that it may stay behind when GRAI updates itself. Claude Desktop's extension
// does so from GRAI 0.7.7 on, and only on macOS, where it can check who signed the
// installed one (daemon.daemonExecutable).
func (c ClientCopy) StartsInstalled() bool {
	return c.Client == "claude-desktop" && runtime.GOOS == "darwin" && updater.CompareSemver(c.Version, "0.7.7") >= 0
}

// claudeDesktopExtensionID is the folder Claude Desktop installs GRAI's
// .mcpb into: local.mcpb.<author>.<name>.
const claudeDesktopExtensionID = "local.mcpb.gaterook.grai"

// ClientCopies lists the copies of GRAI that Codex, Claude Code and Claude
// Desktop keep in their own folders. It only reads; it never runs a client.
func ClientCopies() []ClientCopy {
	return clientCopies(platform.ClientPaths())
}

// pluginCacheDir is the folder in which a client keeps the versions of
// GRAI's plugin: <client home>/plugins/cache/<marketplace>/<plugin>.
func pluginCacheDir(paths platform.ClientConfigPaths, client string) string {
	dir := paths.CodexHome
	if client == "claude-code" {
		dir = claudeCodeDir(paths)
	}
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "plugins", "cache", "gaterook", "grai")
}

func clientCopies(paths platform.ClientConfigPaths) []ClientCopy {
	var out []ClientCopy
	for _, client := range []string{"codex", "claude-code"} {
		cache := pluginCacheDir(paths, client)
		if cache == "" {
			continue
		}
		entries, err := os.ReadDir(cache)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() { // links are not followed
				continue
			}
			dir := filepath.Join(cache, e.Name())
			if client == "claude-code" && exists(filepath.Join(dir, ".orphaned_at")) {
				continue // Claude Code removes versions it marked itself
			}
			out = append(out, ClientCopy{
				Client:  client,
				Path:    dir,
				Version: e.Name(),
				Binary:  regularFile(filepath.Join(dir, "server", "grai")) || regularFile(filepath.Join(dir, "server", "grai.exe")),
			})
		}
	}
	if v := claudeDesktopExtensionVersion(paths); v != "" {
		out = append(out, ClientCopy{
			Client:  "claude-desktop",
			Path:    filepath.Join(paths.ClaudeDesktopExtensionsDir, claudeDesktopExtensionID),
			Version: v,
			Binary:  true,
		})
	}
	return out
}

// OlderClientCopies lists the copies that are not GRAI v: plugin versions
// other than v, plugins that still hold their own binary, and a Claude
// Desktop extension of another version.
func OlderClientCopies(v string) []ClientCopy {
	return olderClientCopies(ClientCopies(), v)
}

func olderClientCopies(copies []ClientCopy, v string) []ClientCopy {
	var out []ClientCopy
	for _, c := range copies {
		if updater.CompareSemver(c.Version, v) != 0 || (c.Binary && c.Client != "claude-desktop") {
			out = append(out, c)
		}
	}
	return out
}

// claudeDesktopExtensionVersion reads the version of GRAI's extension in
// Claude Desktop, or "" when GRAI cannot see one.
func claudeDesktopExtensionVersion(paths platform.ClientConfigPaths) string {
	if paths.ClaudeDesktopExtensionsDir == "" {
		return ""
	}
	manifest := filepath.Join(paths.ClaudeDesktopExtensionsDir, claudeDesktopExtensionID, "manifest.json")
	info, err := os.Lstat(manifest)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return ""
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return ""
	}
	var m struct{ Version string }
	if json.Unmarshal(raw, &m) != nil || len(m.Version) > 64 {
		return ""
	}
	return m.Version
}

func isDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
