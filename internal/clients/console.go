package clients

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
)

var (
	ErrUnknownTarget = errors.New("clients: unsupported console setup target")
	ErrNoStableCLI   = errors.New("clients: no stable GRAI executable for client setup")
)

// ConnectFromConsole uses the daemon's own CLI and the current user's default
// paths. The browser can name a target, never a command, file or set of flags.
func ConnectFromConsole(ctx context.Context, home, target string) (Result, error) {
	exe, err := os.Executable()
	if err != nil {
		return Result{}, ErrNoStableCLI
	}
	return connectFromConsole(ctx, target, Options{HomeDir: home, BinaryPath: exe})
}

func connectFromConsole(ctx context.Context, target string, opts Options) (Result, error) {
	var connect func(Options) (Result, error)
	paths := platform.ClientPaths()
	opts.NoOpen = true
	switch target {
	case "codex":
		connect = ConnectCodex
	case "claude-code":
		connect = ConnectClaudeCode
	case "claude-desktop":
		connect = ConnectClaudeDesktop
	case "codex-toml":
		connect = ConnectCodex
		opts.Mode, opts.ConfigPath = "toml", paths.CodexConfig
	case "cursor":
		connect = ConnectCursor
		opts.KeepCustomJSON, opts.ConfigPath = true, paths.CursorConfig
	case "antigravity":
		connect = ConnectAntigravity
		opts.KeepCustomJSON, opts.ConfigPath = true, antigravityConfig(paths)
	default:
		return Result{}, ErrUnknownTarget
	}

	if (target == "codex-toml" || target == "cursor" || target == "antigravity") && !filepath.IsAbs(opts.ConfigPath) {
		return Result{}, errors.New("clients: no absolute client config path")
	}
	binary, err := consoleBinary(opts.HomeDir, opts.BinaryPath, target)
	if err != nil {
		return Result{}, err
	}
	opts.BinaryPath = binary
	if target == "codex" || target == "claude-code" {
		// The daemon may have inherited a project as its working directory.
		// Keep project-local client settings out of this user's installation.
		dir, err := os.MkdirTemp("", "grai-connect-*")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir)
		ctx, cancel := context.WithTimeout(ctx, ClientCLITimeout)
		defer cancel()
		opts.Run = consoleRunner(ctx, dir, filepath.Join(opts.HomeDir, "plugins", target), opts.Run)
	}
	return connect(opts)
}

func consoleBinary(home, binary, target string) (string, error) {
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > updater.MaxBinaryBytes ||
		!filepath.IsAbs(binary) || strings.ContainsAny(binary, "\r\n") {
		return "", ErrNoStableCLI
	}
	// A Claude Desktop extension can itself start the daemon. Its private
	// server copy disappears on uninstall. Register only an identical installed
	// CLI with other apps, never a path taken on trust from installed.json.
	if target != "claude-desktop" && filepath.Base(filepath.Dir(binary)) == "server" {
		installed := updater.InspectInstallation(home)
		if !installed.InPlace || strings.ContainsAny(installed.Record.Path, "\r\n") {
			return "", ErrNoStableCLI
		}
		f, err := os.Open(binary)
		if err != nil {
			return "", ErrNoStableCLI
		}
		h := sha256.New()
		_, err = io.Copy(h, io.LimitReader(f, updater.MaxBinaryBytes+1))
		f.Close()
		if err != nil || hex.EncodeToString(h.Sum(nil)) != installed.Record.SHA256 {
			return "", ErrNoStableCLI
		}
		binary = installed.Record.Path
	}
	return binary, nil
}

func consoleRunner(ctx context.Context, dir, stage string, run Runner) Runner {
	if run == nil {
		run = runConsoleClient
	}
	return func(_ context.Context, _, program string, args ...string) ([]byte, error) {
		// A pre-existing marketplace with the same name might point at
		// someone else's source. Verify it before installing by name.
		if !slices.Equal(args, []string{"plugin", "marketplace", "add", stage}) {
			list, err := run(ctx, dir, program, "plugin", "marketplace", "list", "--json")
			if err != nil {
				return nil, err
			}
			if owned, err := ownsMarketplace(list, program, stage); err != nil || !owned {
				return nil, errors.New("clients: unverified local marketplace")
			}
		}
		return run(ctx, dir, program, args...)
	}
}

// Only the marketplace list is needed. Keep CLI diagnostics out of the JSON
// parser and discard install output, including anything printed to stderr.
func runConsoleClient(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	cmd, err := clientCommand(ctx, dir, program, args...)
	if err != nil {
		return nil, err
	}
	var list marketplaceOutput
	if slices.Equal(args, []string{"plugin", "marketplace", "list", "--json"}) {
		cmd.Stdout = &list
	}
	err = cmd.Run()
	return list, err
}

type marketplaceOutput []byte

func (out *marketplaceOutput) Write(p []byte) (int, error) {
	if len(*out)+len(p) > 1<<20 {
		return 0, errors.New("clients: marketplace list is too large")
	}
	*out = append(*out, p...)
	return len(p), nil
}
