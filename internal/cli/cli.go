// Package cli implements the `grai` command-line interface across macOS, Linux, and Windows.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/version"
	"golang.org/x/term"
)

// App holds injectable IO and paths for testable CLI execution.
type App struct {
	HomeDir string
	ExePath string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

func (a *App) initDefaults() error {
	if a.Stdin == nil {
		a.Stdin = os.Stdin
	}
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}
	if strings.TrimSpace(a.HomeDir) == "" {
		h, err := platform.GraiHome()
		if err != nil {
			return err
		}
		a.HomeDir = h
	}
	if strings.TrimSpace(a.ExePath) == "" {
		if exe, err := os.Executable(); err == nil {
			a.ExePath = exe
		}
	}
	return nil
}

// Run dispatches a `grai` invocation and returns an exit code (0 on success).
func Run(ctx context.Context, app *App, args []string) int {
	if app == nil {
		app = &App{}
	}
	if err := app.initDefaults(); err != nil {
		fmt.Fprintf(os.Stderr, "grai: %v\n", err)
		return 1
	}

	if len(args) == 0 || isHelpArg(args[0]) {
		app.printRootHelp()
		return 0
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	var err error
	switch cmd {
	case "version", "--version", "-v":
		err = app.cmdVersion(rest)
	case "mcp":
		err = app.cmdMCP(ctx, rest)
	case "daemon":
		err = app.cmdDaemon(ctx, rest)
	case "status":
		err = app.cmdStatus(ctx, rest)
	case "stop":
		err = app.cmdStop(ctx)
	case "doctor":
		err = app.cmdDoctor(ctx, rest)
	case "packages":
		err = app.cmdPackages(ctx, rest)
	case "scan":
		err = app.cmdScan(rest)
	case "connections", "connection", "conn":
		err = app.cmdConnections(ctx, rest)
	case "secret", "secrets":
		err = app.cmdSecret(ctx, rest)
	case "tools", "tool":
		err = app.cmdTools(ctx, rest)
	case "approvals", "approval":
		err = app.cmdApprovals(ctx, rest)
	case "activity", "audit":
		err = app.cmdActivity(ctx, rest)
	case "logs":
		err = app.cmdLogs(ctx, rest)
	case "clients", "client":
		err = app.cmdClients(ctx, rest)
	case "ui", "open":
		err = app.cmdOpen(ctx, cmd, rest)
	case "update":
		err = app.cmdUpdate(ctx, rest)
	case "uninstall":
		err = app.cmdUninstall(ctx, rest)
	default:
		fmt.Fprintf(app.Stderr, "grai: unknown command %q\n\n", cmd)
		app.printRootHelp()
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(app.Stderr, "Error: %v\n", err)
		var startErr *daemon.StartError
		if cmd != "mcp" && errors.As(err, &startErr) && startErr.LastLine != "" {
			if stderr, ok := app.Stderr.(*os.File); ok && term.IsTerminal(int(stderr.Fd())) {
				fmt.Fprintf(stderr, "Last daemon log line: %q\n", startErr.LastLine)
			}
		}
		return 1
	}
	return 0
}

func (a *App) printRootHelp() {
	fmt.Fprintf(a.Stdout, `GRAI — GateRook AI Development Kit (v%s)

Usage:
  grai <command> [subcommand] [flags]

Core commands:
  mcp           Run stdio MCP bridge to the shared local GRAI daemon
  daemon        Start or inspect the shared local GRAI daemon
  status        Show daemon, vault, JVM runtime, connections, and update status
  stop          Gracefully stop the running GRAI daemon
  doctor        Run local diagnostics (permissions, vault, audit chain, Java 25+, modules)
  packages      Cache or activate connector archives (status|prefetch|prepare)
  scan [path]   Safely scan a repo for databases/services (ZERO secrets disclosed)
  connections   Manage connections (list|show|draft|test|health|enable|disable|delete)
  secret        Import or set connection secrets safely (import|set)
  tools         Inspect or tighten connector tools (list|find|mode)
  approvals     List or decline requests, or open one in GRAI for approval
  activity      Inspect audit activity & verify cryptographic hash chain
  logs          Show this daemon's recent connection tests and database discovery
  clients       Manage & connect MCP clients (list|refresh|connect <codex|claude-desktop|claude-code|antigravity|cursor>|revoke|forget-gaterook)
  ui            Open the local settings overview in your browser
  open          Open the authenticated local Web UI (console|connect|approvals|sharing)
  update        Check for or apply verified GRAI binary updates
  uninstall     Remove GRAI, keeping local data unless --purge is specified
  version       Print version and build metadata

Run 'grai <command> --help' for command-specific flags.
`, version.Version)
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	return fs
}

// parseFlags parses args allowing flags to appear either before or after positional arguments
// (e.g. `grai approvals approve ap_123 --digest abcdef12` or `grai connections test dr_1 --json`),
// while still honoring `--` as the explicit end-of-flags delimiter.
func parseFlags(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name := strings.TrimLeft(arg, "-")
			hasEq := false
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
				hasEq = true
			}
			flagArgs = append(flagArgs, arg)
			if f := fs.Lookup(name); f != nil && !hasEq && !isBoolFlag(f) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, arg)
	}
	reordered := make([]string, 0, len(flagArgs)+len(posArgs)+1)
	reordered = append(reordered, flagArgs...)
	if len(posArgs) > 0 {
		reordered = append(reordered, "--")
		reordered = append(reordered, posArgs...)
	}
	return fs.Parse(reordered)
}

func isBoolFlag(f *flag.Flag) bool {
	type boolFlagger interface{ IsBoolFlag() bool }
	bf, ok := f.Value.(boolFlagger)
	return ok && bf.IsBoolFlag()
}

func (a *App) writeJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) callDaemon(ctx context.Context, method string, params any, out any) error {
	return daemon.CallCLI(ctx, a.HomeDir, a.ExePath, method, params, out)
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func absOrCwd(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return os.Getwd()
	}
	return filepath.Abs(p)
}
