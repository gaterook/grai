package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/disclaim"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/secretimport"
	"github.com/gaterook/grai/internal/vault"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/internal/web"
	"golang.org/x/term"
)

// ── version / mcp / daemon / status / stop / doctor / scan ──────────────────────────────────────

func (a *App) cmdVersion(args []string) error {
	fs := a.newFlagSet("version")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	info := version.Current()
	if *asJSON {
		return a.writeJSON(struct {
			version.Info
			GateRookConsole int  `json:"gateRookConsole,omitempty"`
			GateRookKeys    bool `json:"gateRookKeys,omitempty"`
		}{info, web.GateRookConsoleVersion, web.GateRookConsoleKeys})
	}
	fmt.Fprintf(a.Stdout, "grai v%s (protocol v%d, commit %s)\n", info.Version, info.ProtocolVersion, info.Commit)
	return nil
}

func (a *App) cmdMCP(ctx context.Context, args []string) error {
	fs := a.newFlagSet("mcp")
	client := fs.String("client", "mcp-client", "MCP client name (e.g. codex, claude-desktop, claude-code, antigravity, cursor)")
	endpoint := fs.String("endpoint", "default", "Target endpoint slug")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	// The opt-in belongs to this extension launch, never to the shared daemon.
	optIn := os.Getenv("GRAI_MCPB_INSTALL_CLI")
	if optIn != "" {
		_ = os.Unsetenv("GRAI_MCPB_INSTALL_CLI")
		if err := a.setupBundleCLI(ctx, *client, optIn); err != nil {
			fmt.Fprintf(a.Stderr, "grai: optional CLI setup: %v\n", err)
		}
	}
	return daemon.ProxyMCPStdio(ctx, a.HomeDir, a.ExePath, *client, *endpoint, a.Stdin, a.Stdout)
}

func (a *App) cmdDaemon(ctx context.Context, args []string) error {
	fs := a.newFlagSet("daemon")
	foreground := fs.Bool("foreground", false, "Run daemon in foreground (blocks until stopped)")
	runtimeDir := fs.String("runtime-dir", "", "JVM reference runtime (unpackaged development builds only)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *runtimeDir != "" && len(packages.Release().Assets) > 0 {
		return errors.New("--runtime-dir is only available in unpackaged development builds")
	}
	if *foreground {
		if output := daemon.StartLogWriter(a.HomeDir, os.Stderr); output != nil {
			defer log.SetOutput(log.Writer())
			log.SetOutput(output)
			a.Stderr = output
		}
		if err := disclaim.Check(); err != nil {
			return err
		}
		err := daemon.Run(ctx, daemon.RunConfig{
			HomeDir:    a.HomeDir,
			RuntimeDir: *runtimeDir,
		})
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil // It was asked to stop before it was ready.
		}
		return err
	}
	meta, err := daemon.EnsureDaemon(ctx, a.HomeDir, a.ExePath)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "GRAI daemon running (PID %d, v%s) at %s\n", meta.PID, meta.Version, meta.Address)
	return nil
}

func (a *App) cmdStatus(ctx context.Context, args []string) error {
	fs := a.newFlagSet("status")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	var st struct {
		daemon.Status
		installationInfo
	}
	st.installationInfo = inspectCLI(a.HomeDir)
	err := daemon.CallCLIIfRunning(ctx, a.HomeDir, "status", nil, &st)
	if err == nil {
		st.LastAutomaticUpdate = "" // The daemon says it in AutomaticUpdates.
	} else {
		if daemon.ConnectionRefused(err) {
			return err
		}
		holder, held, lockErr := platform.EngineLockHolder(a.HomeDir)
		if lockErr != nil {
			return lockErr
		}
		if held {
			if holder.Role != "daemon" {
				return &platform.HomeInUseError{Home: a.HomeDir, PID: holder.PID, Role: holder.Role}
			}
			return fmt.Errorf("GRAI daemon (PID %d) is running but not answering; run grai stop.", holder.PID)
		}
		st.StatusReport = ops.StatusReport{
			Running:         false,
			Version:         version.Version,
			ProtocolVersion: version.ProtocolVersion,
			HomeDir:         a.HomeDir,
			SocketPath:      platform.DaemonAddress(a.HomeDir),
		}
		if *asJSON {
			return a.writeJSON(st)
		}
		fmt.Fprintf(a.Stdout, "GRAI daemon: stopped (v%s, home %s)\n", version.Version, a.HomeDir)
		fmt.Fprintf(a.Stdout, "Start it automatically via any command or `grai daemon`.\n")
		if st.LastAutomaticUpdate != "" {
			fmt.Fprintln(a.Stdout, "Updates:     "+terminalText(st.LastAutomaticUpdate))
		}
		a.printDiagnostics(st.installationInfo.checks())
		return nil
	}
	if *asJSON {
		return a.writeJSON(st)
	}
	fmt.Fprintf(a.Stdout, "GRAI daemon: running (PID %d, v%s, protocol v%d)\n", st.PID, st.Version, st.ProtocolVersion)
	fmt.Fprintf(a.Stdout, "Home:        %s\n", st.HomeDir)
	fmt.Fprintf(a.Stdout, "IPC:         %s\n", st.SocketPath)
	fmt.Fprintf(a.Stdout, "Vault:       %s (gen %d)\n", st.VaultStatus, st.VaultGeneration)
	fmt.Fprintf(a.Stdout, "Connectors:  %d types, %d active modules\n", st.ModuleTypesLoaded, st.ModulesDiscovered)
	fmt.Fprintf(a.Stdout, "Go workers:  %d running\n", len(st.RunningGoWorkers))
	fmt.Fprintf(a.Stdout, "JVM host:    %s\n", st.JVMHostStatus)
	fmt.Fprintf(a.Stdout, "Connections: %d  |  Pending approvals: %d  |  Active clients: %d\n", st.ConnectionCount, st.PendingApprovals, st.ActiveClients)
	fmt.Fprintln(a.Stdout, "Integrity:   "+terminalText(integrityLine(st.Status)))
	if len(st.EnvironmentSettings) > 0 {
		fmt.Fprintln(a.Stdout, "Environment: "+strings.Join(st.EnvironmentSettings, ", "))
	}
	a.printDiagnostics(append(pageChecks(st.PageStatus), st.installationInfo.checks()...))
	if st.AutomaticUpdates != nil {
		fmt.Fprintln(a.Stdout, "Updates:     "+terminalText(automaticLine(*st.AutomaticUpdates)))
	}
	if st.Update != nil && st.Update.UpdateAvailable {
		fmt.Fprintf(a.Stdout, "Update:      v%s available — run `grai update --apply`\n", st.Update.LatestVersion)
	}
	return nil
}

func (a *App) cmdStop(ctx context.Context) error {
	result, err := daemon.Stop(ctx, a.HomeDir, false)
	if err != nil {
		return err
	}
	switch {
	case result.PID == 0:
		fmt.Fprintln(a.Stdout, "GRAI daemon is not running.")
	case result.Unreachable:
		fmt.Fprintf(a.Stdout, "Stopped an unreachable GRAI daemon (PID %d).\n", result.PID)
	default:
		fmt.Fprintln(a.Stdout, "GRAI daemon stopped.")
	}
	return nil
}

func (a *App) cmdDoctor(ctx context.Context, args []string) error {
	fs := a.newFlagSet("doctor")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	var rep daemon.Doctor
	online := true
	if err := daemon.CallCLIIfRunning(ctx, a.HomeDir, "doctor", nil, &rep); err != nil {
		if daemon.ConnectionRefused(err) {
			return err
		}
		online = false
		eng, oerr := ops.OpenContext(ctx, ops.Config{HomeDir: a.HomeDir, ReadOnly: true, Role: "doctor"})
		if oerr != nil {
			switch {
			case errors.Is(oerr, vault.ErrNoVault), errors.Is(oerr, os.ErrNotExist):
				return fmt.Errorf("GRAI must start once before an offline check: %w", oerr)
			case errors.Is(oerr, platform.ErrBadPermissions):
				return fmt.Errorf("GRAI needs owner-only permissions for an offline check: %w", oerr)
			}
			return oerr
		}
		defer eng.Close(context.Background())
		rep.DoctorReport, err = eng.Doctor(ctx)
		if err != nil {
			return err
		}
		if busy := eng.HomeInUse(); busy != nil {
			detail := busy.Error()
			if busy.Role == "daemon" {
				detail = fmt.Sprintf("GRAI is in use by daemon %d, which is not answering. Run grai stop, then try again.", busy.PID)
			}
			rep.OK = false
			rep.Checks = append(rep.Checks, ops.DoctorCheck{Name: "daemon", Detail: detail})
		}
	}
	extras := inspectCLI(a.HomeDir).checks()
	if online {
		extras = append(extras, pageChecks(rep.PageStatus)...)
	}
	for _, check := range extras {
		rep.Checks = append(rep.Checks, check)
		rep.OK = rep.OK && check.OK
	}
	if *asJSON {
		return a.writeJSON(rep)
	}
	for _, c := range rep.Checks {
		mark := "OK  "
		if !c.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(a.Stdout, "[%s] %-18s %s\n", mark, c.Name, terminalText(c.Detail))
		if c.Fix != "" && !c.OK {
			fmt.Fprintf(a.Stdout, "       Fix: %s\n", c.Fix)
		}
	}
	if !rep.OK {
		return errors.New("doctor detected one or more issues")
	}
	return nil
}

func (a *App) cmdScan(args []string) error {
	fs := a.newFlagSet("scan")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	absPath, err := absOrCwd(target)
	if err != nil {
		return err
	}
	var scanRes ops.RepoScanResult
	usedDaemon := false
	if derr := daemon.CallCLIIfRunning(context.Background(), a.HomeDir, "scan", map[string]string{"path": absPath}, &scanRes); derr == nil && scanRes.RepoScanReport != nil {
		usedDaemon = true
	} else {
		rep, serr := secretimport.ScanRepo(absPath, a.HomeDir)
		if serr != nil {
			return serr
		}
		scanRes = ops.RepoScanResult{
			RepoScanReport:    rep,
			UnconfiguredCount: len(rep.Connectors),
			MissingConnectors: []string{},
		}
		for _, c := range rep.Connectors {
			scanRes.MissingConnectors = append(scanRes.MissingConnectors, c.SuggestedName)
		}
	}
	if *asJSON {
		if usedDaemon {
			return a.writeJSON(scanRes)
		}
		return a.writeJSON(scanRes.RepoScanReport)
	}
	fmt.Fprintf(a.Stdout, "Scanned %s (%d files, zero secret values disclosed):\n", terminalText(scanRes.RepoPath), scanRes.FilesScanned)
	if usedDaemon && len(scanRes.Connectors) > 0 {
		fmt.Fprintf(a.Stdout, "Status: %d already configured in GRAI, %d ready to connect.\n", scanRes.ConfiguredCount, scanRes.UnconfiguredCount)
	}
	if len(scanRes.Connectors) == 0 {
		fmt.Fprintf(a.Stdout, "  No supported database/service definitions detected.\n")
		return nil
	}
	for _, c := range scanRes.Connectors {
		statusTag := "new"
		if c.AlreadyConfigured {
			statusTag = "already configured: " + c.MatchedConnection
		}
		fmt.Fprintf(a.Stdout, "\n- %s (%s, confidence=%s, %s)\n", terminalText(c.SuggestedName), terminalText(c.Type), terminalText(c.Confidence), terminalText(statusTag))
		evidence := make([]string, 0, len(c.EvidenceFiles))
		for _, f := range c.EvidenceFiles {
			evidence = append(evidence, terminalText(f))
		}
		fmt.Fprintf(a.Stdout, "  Evidence: %s\n", strings.Join(evidence, ", "))
		for _, h := range c.SecretHints {
			if h.CLITemplate == "" {
				fmt.Fprintf(a.Stdout, "  Import secret (%s): GRAI suggests no command for this file's name or key; enter the secret in GRAI's page (grai open)\n", h.Pointer)
				continue
			}
			fmt.Fprintf(a.Stdout, "  Import secret (%s): %s\n", terminalText(h.Pointer), terminalText(h.CLITemplate))
		}
	}
	return nil
}

// terminalText returns text a repository wrote for printing on a terminal: as it is when
// every character is visible, otherwise quoted with escapes, so control sequences cannot
// move the cursor or rewrite what the person reads.
func terminalText(s string) string {
	for _, r := range s {
		if r != ' ' && !unicode.IsGraphic(r) {
			return strconv.QuoteToGraphic(s)
		}
	}
	return s
}

// ── connections ─────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdConnections(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai connections <list|show|draft|test|health|enable|disable|delete> [args]")
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "list":
		fs := a.newFlagSet("connections list")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		var items []ops.ConnectionSummary
		if err := a.callDaemon(ctx, "connections/list", nil, &items); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(items)
		}
		if len(items) == 0 {
			fmt.Fprintln(a.Stdout, "No connections configured. Run `grai open connect` or `grai scan`.")
			return nil
		}
		for _, c := range items {
			state := "enabled"
			if !c.Enabled {
				state = "disabled"
			}
			healthStr := "unknown"
			if c.Health != nil && c.Health.State != "" {
				healthStr = c.Health.State
				if (c.Health.State == "healthy" || c.Health.State == "degraded") && !c.Health.CheckedAt.IsZero() {
					healthStr = fmt.Sprintf("%s(%dms)", c.Health.State, c.Health.LatencyMs)
				}
			}
			fmt.Fprintf(a.Stdout, "%-20s %-12s %-6s %-9s %-16s %-24s tools=%d creds=%s\n",
				c.Name, c.Type, strings.ToUpper(c.Env), state, healthStr, c.Target, c.ToolCount, c.CredentialsStatus)
		}
		return nil

	case "show":
		fs := a.newFlagSet("connections show")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: grai connections show <name>")
		}
		var det ops.ConnectionDetail
		if err := a.callDaemon(ctx, "connections/show", map[string]string{"name": fs.Arg(0)}, &det); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(det)
		}
		return a.writeJSON(det)

	case "draft":
		fs := a.newFlagSet("connections draft")
		name := fs.String("name", "", "Connection name")
		connType := fs.String("type", "", "Connector type")
		env := fs.String("env", "dev", "Environment (dev|stage|prod)")
		cfgJSON := fs.String("config", "{}", "Non-secret config JSON")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(*cfgJSON), &cfg); err != nil {
			return fmt.Errorf("invalid --config JSON: %w", err)
		}
		var draft ops.DraftSummary
		if err := a.callDaemon(ctx, "connections/draft", ops.CreateDraftRequest{
			Name: *name, Type: *connType, Env: *env, Config: cfg,
		}, &draft); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(draft)
		}
		fmt.Fprintf(a.Stdout, "Draft created: %s (%s, %s, %s)\n", draft.ID, draft.Name, draft.Type, draft.Env)
		if draft.CLISecretHint != "" {
			fmt.Fprintf(a.Stdout, "Next: %s\n", draft.CLISecretHint)
		}
		return nil

	case "test":
		fs := a.newFlagSet("connections test")
		trust := fs.Bool("trust", false, "Open the saved connection for host key confirmation in GRAI's page (exits 1)")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: grai connections test <name-or-draft-id> [--trust]")
		}
		var res gpp.TestResult
		if err := a.callDaemon(ctx, "connections/test", map[string]any{"name": fs.Arg(0), "trust": *trust}, &res); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(res)
		}
		for _, tk := range res.AutoTrustedHostKeys {
			fmt.Fprintf(a.Stdout, "Auto-trusted SSH host key: %s:%d (%s %s)\n", tk.Host, tk.Port, tk.KeyType, tk.Fingerprint)
		}
		if res.OK {
			fmt.Fprintf(a.Stdout, "OK (%d ms) %s\n", res.LatencyMs, res.ServerVersion)
			return nil
		}
		if res.NeedsConfirmation != nil {
			fmt.Fprintf(a.Stdout, "Host key confirmation required: %s\n", res.NeedsConfirmation.Text)
			var data struct {
				Host        string `json:"host"`
				Port        int    `json:"port"`
				KeyType     string `json:"keyType"`
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal(res.NeedsConfirmation.Data, &data) == nil && data.Fingerprint != "" {
				fmt.Fprintf(a.Stdout, "  Host: %s:%d  Type: %s  Fingerprint: %s\n", data.Host, data.Port, data.KeyType, data.Fingerprint)
			}
			fmt.Fprintln(a.Stdout, "  Run grai open console to review the SSH host key in GRAI's page.")
			return errors.New("SSH host key confirmation required")
		}
		msg := "connection test failed"
		if res.Error != nil && res.Error.Message != "" {
			msg = res.Error.Message
		}
		return errors.New(msg)

	case "health":
		fs := a.newFlagSet("connections health")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() >= 1 {
			var out struct {
				Health     ops.ConnectionHealth   `json:"health"`
				Connection *ops.ConnectionSummary `json:"connection,omitempty"`
			}
			if err := a.callDaemon(ctx, "connections/health", map[string]string{"name": fs.Arg(0)}, &out); err != nil {
				return err
			}
			if *asJSON {
				return a.writeJSON(out)
			}
			name := fs.Arg(0)
			if out.Connection != nil && out.Connection.Name != "" {
				name = out.Connection.Name
			}
			detail := out.Health.Message
			if detail == "" && out.Health.ServerVersion != "" {
				detail = out.Health.ServerVersion
			}
			if out.Health.State == "healthy" || out.Health.State == "degraded" {
				fmt.Fprintf(a.Stdout, "%-20s %-10s %4dms  %s\n", name, out.Health.State, out.Health.LatencyMs, detail)
			} else {
				fmt.Fprintf(a.Stdout, "%-20s %-10s         %s\n", name, out.Health.State, detail)
			}
			return nil
		}
		var out struct {
			Health      map[string]ops.ConnectionHealth `json:"health"`
			Connections []ops.ConnectionSummary         `json:"connections"`
		}
		if err := a.callDaemon(ctx, "connections/health", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(out)
		}
		if len(out.Connections) == 0 {
			fmt.Fprintln(a.Stdout, "No connections configured. Run `grai open connect` or `grai scan`.")
			return nil
		}
		for _, c := range out.Connections {
			h := out.Health[c.ID]
			if h.State == "" && c.Health != nil {
				h = *c.Health
			}
			detail := h.Message
			if detail == "" && h.ServerVersion != "" {
				detail = h.ServerVersion
			}
			if h.State == "healthy" || h.State == "degraded" {
				fmt.Fprintf(a.Stdout, "%-20s %-12s %-5s %-10s %4dms  %s\n",
					c.Name, c.Type, strings.ToUpper(c.Env), h.State, h.LatencyMs, detail)
			} else {
				fmt.Fprintf(a.Stdout, "%-20s %-12s %-5s %-10s         %s\n",
					c.Name, c.Type, strings.ToUpper(c.Env), h.State, detail)
			}
		}
		return nil

	case "enable", "disable":
		fs := a.newFlagSet("connections " + sub)
		reason := fs.String("reason", "", "Reason for audit log")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: grai connections %s <name>", sub)
		}
		var out map[string]any
		if err := a.callDaemon(ctx, "connections/"+sub, map[string]string{"name": fs.Arg(0), "reason": *reason}, &out); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Connection %s %sd.\n", fs.Arg(0), sub)
		return nil

	case "delete":
		fs := a.newFlagSet("connections delete")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: grai connections delete <name>")
		}
		var out map[string]any
		if err := a.callDaemon(ctx, "connections/delete", map[string]string{"name": fs.Arg(0)}, &out); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Connection %s disabled. ", fs.Arg(0))
		if out["opened"] == true {
			fmt.Fprintln(a.Stdout, "Confirm deletion in GRAI's page.")
		} else {
			fmt.Fprintln(a.Stdout, "Run grai open console to confirm deletion.")
		}
		return nil

	default:
		return fmt.Errorf("unknown connections subcommand %q", sub)
	}
}

func (a *App) printReview(result map[string]any) {
	handle, _ := result["changeRequestHandle"].(string)
	if result["opened"] == true {
		fmt.Fprintf(a.Stdout, "GRAI opened request %s in your browser.\n", handle)
	} else {
		fmt.Fprintf(a.Stdout, "Run grai open approvals to review request %s.\n", handle)
	}
}

// ── secret import / set ─────────────────────────────────────────────────────────────────────────

func (a *App) cmdSecret(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai secret <import|set> [flags]")
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "import":
		fs := a.newFlagSet("secret import")
		draftID := fs.String("draft", "", "Target connection draft ID (dr_...)")
		field := fs.String("field", "", "Secret field JSON pointer (e.g. /credentials/password)")
		fromFile := fs.String("from-file", "", "Absolute path to local secret file (read directly by daemon)")
		whole := fs.Bool("whole", false, "Read entire file as secret value")
		dotenvKey := fs.String("dotenv", "", "Extract key from .env file")
		propsKey := fs.String("properties", "", "Extract key from .properties file")
		yamlPath := fs.String("yaml", "", "Extract dotted/pointer path from YAML file")
		jsonPtr := fs.String("json", "", "Extract RFC 6901 JSON pointer from JSON file")
		pgpassSpec := fs.String("pgpass", "", "Extract password from .pgpass (host:port:db:user)")
		fromEnv := fs.String("from-env", "", "Import from environment variable name")
		fromRef := fs.String("from-ref", "", "Import from external store URI (vault://, aws-sm://, gcp-sm://, azure-kv://)")
		parseDSN := fs.Bool("parse-dsn", false, "Parse DSN URL (DATABASE_URL/REDIS_URL/MONGODB_URI), merging non-secret config and storing password")
		apply := fs.Bool("apply", false, "Request approval to save the draft after importing")
		endpoint := fs.String("endpoint", "default", "Endpoint slug when --apply is used")
		format := fs.String("format", "text", "Output format: text|json")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*draftID) == "" {
			return errors.New("secret import requires --draft <draft_id>")
		}

		selType := secretimport.SelectorWhole
		selector := ""
		switch {
		case *dotenvKey != "":
			selType = secretimport.SelectorDotEnv
			selector = *dotenvKey
		case *propsKey != "":
			selType = secretimport.SelectorProperties
			selector = *propsKey
		case *yamlPath != "":
			selType = secretimport.SelectorYAML
			selector = *yamlPath
		case *jsonPtr != "":
			selType = secretimport.SelectorJSON
			selector = *jsonPtr
		case *pgpassSpec != "":
			selType = secretimport.SelectorPgPass
			selector = *pgpassSpec
		case *whole:
			selType = secretimport.SelectorWhole
		}

		var resp map[string]any
		if err := a.callDaemon(ctx, "secret/import", map[string]any{
			"draftId":      *draftID,
			"field":        *field,
			"fromFile":     *fromFile,
			"selectorType": selType,
			"selector":     selector,
			"fromEnv":      *fromEnv,
			"fromRef":      *fromRef,
			"parseDsn":     *parseDSN,
			"apply":        *apply,
			"endpointSlug": *endpoint,
		}, &resp); err != nil {
			return err
		}
		if strings.EqualFold(*format, "json") {
			return a.writeJSON(resp)
		}
		fmt.Fprintf(a.Stdout, "Secret imported into draft %s and encrypted in the vault.\n", *draftID)
		if imported, _ := resp["import"].(map[string]any); imported["notice"] != nil {
			fmt.Fprintln(a.Stdout, imported["notice"])
		}
		if *apply {
			commit, _ := resp["commit"].(map[string]any)
			fmt.Fprintf(a.Stdout, "Saving the connection needs your approval. ")
			a.printReview(commit)
		}
		return nil

	case "set":
		fs := a.newFlagSet("secret set")
		draftID := fs.String("draft", "", "Target connection draft ID (dr_...)")
		field := fs.String("field", "/credentials/password", "Secret field JSON pointer")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*draftID) == "" {
			return errors.New("secret set requires --draft <draft_id>")
		}

		secretBytes, err := a.readSecretFromStdin(fmt.Sprintf("Enter secret for %s (%s): ", *draftID, *field))
		if err != nil {
			return err
		}
		defer vault.ZeroBytes(secretBytes)
		if len(secretBytes) == 0 {
			return errors.New("empty secret value")
		}

		var draft ops.DraftSummary
		err = a.callDaemon(ctx, "secret/set", map[string]string{
			"draftId": *draftID,
			"field":   *field,
			"value":   string(secretBytes),
		}, &draft)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Secret stored encrypted for draft %s (%s).\n", draft.ID, *field)
		return nil

	default:
		return fmt.Errorf("unknown secret subcommand %q", sub)
	}
}

func (a *App) readSecretFromStdin(prompt string) ([]byte, error) {
	if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(a.Stderr, prompt)
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.Stderr)
		return pw, err
	}
	br := bufio.NewReader(a.Stdin)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	trimmed := strings.TrimRight(string(line), "\r\n")
	vault.ZeroBytes(line)
	return []byte(trimmed), nil
}

// ── tools ───────────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdTools(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai tools <list|find|mode> [flags]")
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "list":
		fs := a.newFlagSet("tools list")
		conn := fs.String("connection", "", "Filter by connection name")
		ep := fs.String("endpoint", "default", "Endpoint slug (default: unified 'default' endpoint)")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		connFilter := strings.TrimSpace(*conn)
		if connFilter == "" && fs.NArg() > 0 {
			connFilter = strings.TrimSpace(fs.Arg(0))
		}
		var items []ops.ToolSummary
		if err := a.callDaemon(ctx, "tools/list", map[string]string{"endpoint": *ep, "connection": connFilter}, &items); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(items)
		}
		for _, t := range items {
			fmt.Fprintf(a.Stdout, "%-20s %-30s %-10s %s\n", t.ConnectionName, t.ToolName, t.Mode, t.Title)
		}
		return nil

	case "find":
		fs := a.newFlagSet("tools find")
		conn := fs.String("connection", "", "Filter by connection name")
		ep := fs.String("endpoint", "default", "Endpoint slug")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		query := strings.Join(fs.Args(), " ")
		var items []ops.ToolSummary
		if err := a.callDaemon(ctx, "tools/find", map[string]string{"endpoint": *ep, "query": query, "connection": *conn}, &items); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(items)
		}
		for _, t := range items {
			fmt.Fprintf(a.Stdout, "%-20s %-30s %-10s %s\n", t.ConnectionName, t.ToolName, t.Mode, t.Description)
		}
		return nil

	case "mode":
		fs := a.newFlagSet("tools mode")
		conn := fs.String("connection", "", "Connection name")
		tool := fs.String("tool", "", "Tool name")
		mode := fs.String("mode", "", "Target mode (OFF|APPROVAL|READ_ONLY|BYPASS)")
		ep := fs.String("endpoint", "default", "Endpoint slug")
		reason := fs.String("reason", "", "Reason")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		var out map[string]any
		if err := a.callDaemon(ctx, "tools/mode", map[string]string{
			"endpoint": *ep, "connection": *conn, "tool": *tool, "mode": *mode, "reason": *reason,
		}, &out); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(out)
		}
		if out["status"] == "pending_approval" {
			a.printReview(out)
			return nil
		}
		fmt.Fprintf(a.Stdout, "Tool mode result: %v\n", out["status"])
		return nil

	default:
		return fmt.Errorf("unknown tools subcommand %q", sub)
	}
}

// ── approvals ───────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdApprovals(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai approvals <list|show|approve|reject> [args]")
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "list":
		fs := a.newFlagSet("approvals list")
		status := fs.String("status", "", "Filter status (PENDING|COMPLETED|REJECTED|EXPIRED|FAILED)")
		limit := fs.Int("limit", 50, "Max items")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		var cards []ops.ApprovalCardView
		if err := a.callDaemon(ctx, "approvals/list", map[string]any{"status": *status, "limit": *limit}, &cards); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(cards)
		}
		if len(cards) == 0 {
			fmt.Fprintln(a.Stdout, "No matching approvals.")
			return nil
		}
		for _, c := range cards {
			dig := c.Digest
			if len(dig) > 12 {
				dig = dig[:12]
			}
			if dig != "" {
				dig = " digest=" + dig
			}
			fmt.Fprintf(a.Stdout, "%-28s %-10s %-16s %-18s%s\n", c.Handle, c.Status, c.Connection, c.Tool, dig)
		}
		return nil

	case "show":
		fs := a.newFlagSet("approvals show")
		fs.Usage = func() {
			fmt.Fprintln(a.Stdout, "Usage: grai approvals show <id> [--json]")
			fmt.Fprintln(a.Stdout, "Shows the model's version. Run grai open approvals to review the full request in GRAI.")
		}
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: grai approvals show <id>")
		}
		var card ops.ApprovalCardView
		if err := a.callDaemon(ctx, "approvals/show", map[string]string{"id": fs.Arg(0)}, &card); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(card)
		}
		return a.writeJSON(card)

	case "approve", "reject":
		fs := a.newFlagSet("approvals " + sub)
		digest := fs.String("digest", "", "Legacy option. Only the signed-in page can approve a request")
		fs.Bool("yes", false, "Legacy option. Open the request in GRAI for review")
		comment := fs.String("comment", "", "Reviewer comment")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: grai approvals %s <id> [--digest <prefix>|--yes] [--comment ...]", sub)
		}
		id := fs.Arg(0)
		dig := strings.TrimSpace(*digest)
		var card ops.ApprovalCardView
		if err := a.callDaemon(ctx, "approvals/"+sub, map[string]string{
			"id": id, "digest": dig, "comment": *comment,
		}, &card); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(card)
		}
		fmt.Fprintf(a.Stdout, "Approval %s -> %s\n", card.Handle, card.Status)
		return nil

	default:
		return fmt.Errorf("unknown approvals subcommand %q", sub)
	}
}

// ── activity ────────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdLogs(ctx context.Context, args []string) error {
	fs := a.newFlagSet("logs")
	limit := fs.Int("limit", ops.MaxConnectionLogs, "Maximum entries, newest first")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *limit < 1 || *limit > ops.MaxConnectionLogs {
		return fmt.Errorf("usage: grai logs [--limit 1-%d] [--json]", ops.MaxConnectionLogs)
	}
	var entries []ops.ConnectionLog
	if err := a.callDaemon(ctx, "connections/logs", map[string]int{"limit": *limit}, &entries); err != nil {
		return err
	}
	if *asJSON {
		return a.writeJSON(entries)
	}
	if len(entries) == 0 {
		fmt.Fprintln(a.Stdout, "No connection tests or database discovery since this daemon started.")
	}
	for _, item := range entries {
		fmt.Fprintf(a.Stdout, "%s  %s %s  %s (%d ms)", item.Time.Format(time.RFC3339), item.Operation, item.Type, item.Code, item.DurationMs)
		if item.Database != "" {
			fmt.Fprintf(a.Stdout, "  database=%s", item.Database)
		}
		if item.SSH != "" {
			fmt.Fprintf(a.Stdout, "  ssh=%s", item.SSH)
		}
		if item.SSLMode != "" {
			fmt.Fprintf(a.Stdout, "  sslMode=%s", item.SSLMode)
		}
		if item.AllowPublicKeyRetrieval != nil {
			fmt.Fprintf(a.Stdout, "  allowPublicKeyRetrieval=%t", *item.AllowPublicKeyRetrieval)
		}
		fmt.Fprintln(a.Stdout)
		if item.Message != "" {
			fmt.Fprintln(a.Stdout, " ", item.Message)
		}
	}
	return nil
}

func (a *App) cmdActivity(ctx context.Context, args []string) error {
	fs := a.newFlagSet("activity")
	limit := fs.Int("limit", 50, "Max entries")
	verify := fs.Bool("verify-chain", false, "Verify cryptographic SHA-256 audit hash chain")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	var rep ops.ActivityReport
	if err := a.callDaemon(ctx, "activity/list", map[string]any{"limit": *limit, "verifyChain": *verify}, &rep); err != nil {
		return err
	}
	if *asJSON {
		return a.writeJSON(rep)
	}
	for _, e := range rep.Items {
		label := e.Tool
		if label == "" {
			label = e.Event
		}
		fmt.Fprintf(a.Stdout, "%s  %-12s %-22s %-14s %s\n", e.Timestamp, e.Kind, label, e.Connection, e.Outcome)
	}
	if rep.Chain != nil {
		status := "VALID"
		if !rep.Chain.Valid {
			status = "TAMPERED"
		}
		fmt.Fprintf(a.Stdout, "\nAudit hash chain: %s (%d entries)\n", status, rep.Chain.Entries)
		if !rep.Chain.Valid {
			return errors.New("audit hash chain verification failed")
		}
	}
	return nil
}

// ── clients ─────────────────────────────────────────────────────────────────────────────────────

func (a *App) reportForgetGateRook(out daemon.ForgetGateRookResult) error {
	if out.Forgotten {
		fmt.Fprintln(a.Stdout, "GateRook development builds forgotten and signed out. GRAI asks for the code at the next sign-in.")
	} else {
		fmt.Fprintln(a.Stdout, "GRAI remembers no GateRook development build.")
	}
	if out.Warning != "" {
		return fmt.Errorf("a forgotten build could come back. %s. Check grai status, then run grai clients forget-gaterook again", out.Warning)
	}
	return nil
}

func (a *App) cmdClients(ctx context.Context, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintln(a.Stdout, "Usage: grai clients <list|refresh|connect <codex|claude-desktop|claude-code|antigravity|cursor>|revoke <id>|forget-gaterook> [flags]")
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "list":
		fs := a.newFlagSet("clients list")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		var items []ops.ClientSummary
		if err := a.callDaemon(ctx, "clients/list", nil, &items); err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(items)
		}
		if len(items) == 0 {
			fmt.Fprintln(a.Stdout, "No client grants recorded yet.")
			return nil
		}
		for _, c := range items {
			fmt.Fprintf(a.Stdout, "%-28s %-18s %-10s %-10s last=%s\n", c.ID, c.Name, c.Endpoint, c.Status, c.LastSeenAt)
		}
		return nil

	case "revoke":
		fs := a.newFlagSet("clients revoke")
		reason := fs.String("reason", "", "Reason")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: grai clients revoke <grant-id-or-name>")
		}
		var out map[string]any
		if err := a.callDaemon(ctx, "clients/revoke", map[string]string{"id": fs.Arg(0), "reason": *reason}, &out); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Client grant %s revoked.\n", fs.Arg(0))
		return nil

	case "forget-gaterook":
		fs := a.newFlagSet("clients forget-gaterook")
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: grai clients forget-gaterook")
		}
		var out daemon.ForgetGateRookResult
		if err := a.callDaemon(ctx, "clients/forget-gaterook", nil, &out); err != nil {
			return err
		}
		return a.reportForgetGateRook(out)

	case "refresh":
		return a.refreshClients(ctx, rest)

	case "connect":
		if len(rest) == 0 || isHelpArg(rest[0]) {
			fmt.Fprintln(a.Stdout, "Usage: grai clients connect <codex|claude-desktop|claude-code|antigravity|cursor> [--output ...] [--no-open] [--dry-run] [--mode plugin|toml] [--replace] [--config-json]")
			return nil
		}
		target := strings.ToLower(strings.TrimSpace(rest[0]))
		fs := a.newFlagSet("clients connect " + target)
		output := fs.String("output", "", "Output path for .mcpb archive or marketplace directory")
		configPath := fs.String("config", "", "Override client config file path")
		replace := fs.Bool("replace", false, "Allow replacing an existing Codex GRAI configuration")
		mode := fs.String("mode", "plugin", "Codex connection mode: plugin|toml")
		configJSON := fs.Bool("config-json", false, "For claude-desktop: merge into claude_desktop_config.json instead of .mcpb")
		noOpen := fs.Bool("no-open", false, "Do not auto-open generated .mcpb archive")
		noCLI := fs.Bool("no-cli", false, "Stage marketplace/bundle without invoking external codex/claude CLI")
		dryRun := fs.Bool("dry-run", false, "Preview without writing files")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := parseFlags(fs, rest[1:]); err != nil {
			return err
		}
		opts := clients.Options{
			HomeDir:    a.HomeDir,
			BinaryPath: a.ExePath,
			OutputPath: *output,
			ConfigPath: *configPath,
			Mode:       *mode,
			Replace:    *replace,
			ConfigJSON: *configJSON,
			NoOpen:     *noOpen,
			NoCLI:      *noCLI,
			DryRun:     *dryRun,
		}
		var (
			res clients.Result
			err error
		)
		switch target {
		case "claude-desktop", "claude":
			res, err = clients.ConnectClaudeDesktop(opts)
		case "codex":
			res, err = clients.ConnectCodex(opts)
		case "claude-code":
			res, err = clients.ConnectClaudeCode(opts)
		case "antigravity":
			res, err = clients.ConnectAntigravity(opts)
		case "cursor", "grok-build": // Cursor calls itself Grok Build now.
			res, err = clients.ConnectCursor(opts)
		default:
			return fmt.Errorf("unsupported client %q (supported: codex, claude-desktop, claude-code, antigravity, cursor)", target)
		}
		if err != nil {
			return err
		}
		if *asJSON {
			return a.writeJSON(res)
		}
		if res.ArtifactPath != "" {
			fmt.Fprintf(a.Stdout, "Artifact: %s\n", res.ArtifactPath)
		}
		if res.ConfigPath != "" {
			fmt.Fprintf(a.Stdout, "Config:   %s\n", res.ConfigPath)
		}
		for _, c := range res.Commands {
			fmt.Fprintf(a.Stdout, "  $ %s\n", c)
		}
		for _, n := range res.Notes {
			fmt.Fprintf(a.Stdout, "%s\n", n)
		}
		return nil

	default:
		return fmt.Errorf("unknown clients subcommand %q", sub)
	}
}

// ── open ────────────────────────────────────────────────────────────────────────────────────────

func (a *App) cmdOpen(ctx context.Context, cmd string, args []string) error {
	const uiUsage = "grai ui [--no-browser]"
	fs := a.newFlagSet(cmd)
	if cmd == "ui" {
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage:", uiUsage)
			fmt.Fprintln(fs.Output(), "Open the local settings overview in your browser.")
			fs.PrintDefaults()
		}
	}
	noBrowser := fs.Bool("no-browser", false, "Print the page address. Linux checks for a browser before offering a headless sign-in link")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	screen := "console"
	if fs.NArg() > 0 {
		if cmd == "ui" {
			return errors.New("usage: " + uiUsage)
		}
		screen = fs.Arg(0)
	}
	var res daemon.OpenPageResult
	if err := a.callDaemon(ctx, "open", map[string]any{"screen": screen, "noBrowser": *noBrowser}, &res); err != nil {
		return err
	}
	switch {
	case res.TerminalMessage != "":
		fmt.Fprint(a.Stdout, res.TerminalMessage)
	case res.Opened:
		fmt.Fprintf(a.Stdout, "Opened GRAI in your browser at %s.\n", res.URL)
	default:
		if cmd == "open" {
			cmd += " " + screen
		}
		fmt.Fprintf(a.Stdout, "GRAI is at %s. To sign in, run grai %s on this computer.\n", res.URL, cmd)
	}
	return nil
}
