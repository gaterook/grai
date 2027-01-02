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
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

// Disconnect undoes default client registrations made by this installation.
// Custom entries and client-managed extensions are left for the user to review.
func Disconnect(ctx context.Context, opts Options) ([]string, error) {
	opts, err := resolveOpts(opts)
	if err != nil {
		return nil, err
	}
	paths := platform.ClientPaths()
	var notices []string
	for _, cfg := range []struct{ client, path string }{
		{"codex", paths.CodexConfig},
		{"cursor", paths.CursorConfig},
		{"antigravity", paths.AntigravityConfig},
		{"antigravity", paths.AntigravityOldConfig},
		{"claude-desktop", paths.ClaudeDesktopConfig},
	} {
		if err := ctx.Err(); err != nil {
			return notices, err
		}
		notice, err := disconnectConfig(cfg.path, cfg.client, opts.BinaryPath)
		if err != nil {
			return notices, fmt.Errorf("disconnect %s: %w", cfg.client, err)
		}
		if notice != "" {
			notices = append(notices, notice)
		}
	}

	if _, err := os.Stat(filepath.Join(opts.HomeDir, "clients", "claude-desktop", "grai.mcpb")); err == nil {
		notices = append(notices, "If you installed the GRAI extension in Claude Desktop, remove it in Claude Desktop settings.")
	}
	for _, client := range []string{"codex", "claude-code"} {
		note, err := disconnectPlugin(ctx, opts, paths, client)
		if err != nil {
			return notices, err
		}
		if note != "" {
			notices = append(notices, note)
		}
	}
	return notices, ctx.Err()
}

// readClientConfig reads a client configuration the way connect writes it:
// through symbolic links, refusing anything but a regular file.
func readClientConfig(path string) ([]byte, error) {
	_, info, err := configTarget(path)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, os.ErrNotExist
	}
	if !info.Mode().IsRegular() {
		return nil, platform.ErrNotRegularFile
	}
	return readConfigFile(path, "")
}

func disconnectConfig(path, client, binary string) (string, error) {
	raw, err := readClientConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "Could not safely edit " + path + ". Check for a GRAI registration there.", nil
	}
	var updated []byte
	if client == "codex" {
		if !bytes.Contains(raw, []byte("[mcp_servers.grai]")) {
			return "", nil
		}
		// Require the entire marked block, including its executable and arguments.
		for _, nl := range []string{"\n", "\r\n"} {
			block := strings.ReplaceAll(codexTOMLBlock(binary), "\n", nl)
			before, after, found := strings.Cut(string(raw), block)
			if !found || (before != "" && !strings.HasSuffix(before, "\n")) || (after != "" && !strings.HasPrefix(after, nl)) {
				continue
			}
			// Keys appended after the marker still belong to [mcp_servers.grai].
			for line := range strings.Lines(after) {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if !strings.HasPrefix(line, "[") || strings.HasPrefix(line, "[mcp_servers.grai.") {
					return "Review custom GRAI settings in " + path + " manually.", nil
				}
				break
			}
			updated = []byte(before + strings.TrimPrefix(after, nl))
			break
		}
	} else {
		if !bytes.Contains(raw, []byte(`"grai"`)) {
			return "", nil
		}
		updated = withoutMCPServer(raw, client, binary)
	}
	if updated == nil {
		return "Left " + path + " unchanged. Review any custom GRAI entry manually.", nil
	}
	if err := writeConfigFile(path, updated, ""); err != nil {
		var linked *LinkedConfigError
		if errors.As(err, &linked) {
			return "Could not safely edit " + linked.Target + ", which " + path + " links to. Remove the GRAI entry there yourself.", nil
		}
		return "", err
	}
	return "Removed GRAI from " + path, nil
}

// Keep other client fields as raw JSON, including numbers larger than 2^53.
func withoutMCPServer(raw []byte, client, binary string) []byte {
	var doc, servers, entry map[string]json.RawMessage
	var command string
	var args []string
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["mcpServers"], &servers) != nil ||
		json.Unmarshal(servers["grai"], &entry) != nil || len(entry) != 2 ||
		json.Unmarshal(entry["command"], &command) != nil || command != binary ||
		json.Unmarshal(entry["args"], &args) != nil || !slices.Equal(args, []string{"mcp", "--client", client}) {
		return nil
	}
	delete(servers, "grai")
	var err error
	if doc["mcpServers"], err = encodeJSON(servers, ""); err != nil {
		return nil
	}
	out, err := encodeJSON(doc, "  ")
	if err != nil {
		return nil
	}
	return append(out, '\n')
}

// IsGRAIMarketplace identifies a local stage dedicated to the GRAI plugin.
func IsGRAIMarketplace(stage, client string) bool {
	var manifest string
	switch client {
	case "codex":
		manifest = ".agents/plugins/marketplace.json"
	case "claude-code":
		manifest = ".claude-plugin/marketplace.json"
	default:
		return false
	}
	for _, dir := range []string{filepath.Dir(stage), stage} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return false
		}
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		return false
	}
	defer root.Close()
	if info, err := root.Lstat(manifest); err != nil || !info.Mode().IsRegular() {
		return false
	}
	raw, err := root.ReadFile(manifest)
	var market struct {
		Name    string
		Plugins []struct{ Name string }
	}
	return err == nil && json.Unmarshal(raw, &market) == nil && market.Name == "gaterook" &&
		len(market.Plugins) == 1 && market.Plugins[0].Name == "grai"
}

// A marketplace name alone is not proof of ownership. Require a GRAI-only
// staged manifest and a matching local source reported by the client itself.
func disconnectPlugin(ctx context.Context, opts Options, paths platform.ClientConfigPaths, client string) (string, error) {
	cli, cfg := "codex", paths.CodexConfig
	uninstall := []string{"plugin", "remove", "grai@gaterook"}
	remove := []string{"plugin", "marketplace", "remove", "gaterook"}
	if client == "claude-code" {
		dir := os.Getenv("CLAUDE_CONFIG_DIR")
		if dir == "" {
			dir = paths.ClaudeCodeDir
		}
		cli, cfg = "claude", filepath.Join(dir, "plugins", "known_marketplaces.json")
		uninstall = []string{"plugin", "uninstall", "grai@gaterook", "--keep-data"}
	}
	stage := filepath.Join(opts.HomeDir, "plugins", client)
	if _, err := os.Lstat(stage); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	manual := fmt.Sprintf("Check %s plugins and remove grai@gaterook manually if registered from %s.", client, stage)
	// Staging with --no-cli alone should never launch a host application.
	raw, err := readClientConfig(cfg)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return manual, nil
	}
	quoted, _ := json.Marshal(stage)
	if !bytes.Contains(raw, []byte("gaterook")) || (!bytes.Contains(raw, []byte(stage)) && !bytes.Contains(raw, quoted)) {
		return "", nil
	}
	if !IsGRAIMarketplace(stage, client) {
		return "Unrecognized or shared marketplace. " + manual, nil
	}
	path, err := exec.LookPath(cli)
	if opts.NoCLI || err != nil {
		return cli + " CLI unavailable. " + manual, nil
	}
	// Claude's --scope user leaves a stale entry in known_marketplaces.json.
	// Remove the verified marketplace from outside any user project instead.
	workDir, err := os.MkdirTemp("", "grai-disconnect-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(workDir)
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir = workDir
		return cmd.Output()
	}
	list, err := run("plugin", "marketplace", "list", "--json")
	if err != nil {
		return "Could not list marketplaces. " + manual, nil
	}
	match, err := ownsMarketplace(list, cli, stage)
	if err != nil {
		return "Could not verify marketplace. " + manual, nil
	}
	if !match {
		return "", nil
	}
	// Claude errors on uninstall when just the marketplace remains.
	if cli == "claude" {
		installed, err := readClientConfig(filepath.Join(filepath.Dir(cfg), "installed_plugins.json"))
		if errors.Is(err, os.ErrNotExist) || (err == nil && !bytes.Contains(installed, []byte("grai@gaterook"))) {
			uninstall = nil
		}
	}
	for _, args := range [][]string{uninstall, remove} {
		if args == nil {
			continue
		}
		if _, err := run(args...); err != nil {
			return "", fmt.Errorf("could not finish %s cleanup: %w. Run '%s %s' and retry uninstall", client, err, cli, strings.Join(args, " "))
		}
	}
	return "Removed grai@gaterook and its local marketplace from " + client + ".", nil
}

func ownsMarketplace(list []byte, cli, stage string) (bool, error) {
	var out struct {
		Marketplaces []struct {
			Name              string
			MarketplaceSource struct{ SourceType, Source string } // Codex
			Source, Path      string                              // Claude Code
		}
	}
	var target any = &out
	if cli == "claude" {
		target = &out.Marketplaces
	}
	if err := json.Unmarshal(list, target); err != nil {
		return false, err
	}
	for _, m := range out.Marketplaces {
		if m.Name != "gaterook" {
			continue
		}
		var source string
		switch {
		case cli == "codex" && m.MarketplaceSource.SourceType == "local":
			source = m.MarketplaceSource.Source
		case cli == "claude" && m.Source == "directory":
			source = m.Path
		}
		return filepath.IsAbs(source) && sameDirPath(source, stage), nil
	}
	return false, nil
}
