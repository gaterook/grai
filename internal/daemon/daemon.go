// Package daemon implements GRAI's single-user shared local daemon (Unix domain
// socket on macOS/Linux, owner-only Named Pipe on Windows), client multiplexer
// for concurrent MCP sessions and CLI RPC commands, graceful drain/restart handoff,
// and background maintenance loops.
package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/mcp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/vault"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/internal/web"
)

// Meta is persisted atomically at <home>/run/daemon.json while the daemon is listening.
type Meta struct {
	PageApproval    bool      `json:"pageApproval,omitempty"`
	GateRookConsole int       `json:"gateRookConsole,omitempty"`
	GateRookKeys    bool      `json:"gateRookKeys,omitempty"`
	Instance        string    `json:"instance,omitempty"`
	PID             int       `json:"pid"`
	Version         string    `json:"version"`
	ProtocolVersion int       `json:"protocolVersion"`
	GoWorkers       bool      `json:"goWorkers,omitempty"`
	Address         string    `json:"address"`
	StartedAt       time.Time `json:"startedAt"`
}

func hasGoWorkers(index packages.Index) bool {
	for _, asset := range index.Assets {
		if asset.Platform != "" {
			return true
		}
	}
	return false
}

// RunConfig configures daemon startup.
type RunConfig struct {
	HomeDir                      string
	RuntimeDir                   string
	JavaPath                     string
	UpdateURL                    string
	DisableSandbox               bool
	DisableBackgroundUpdateCheck bool
	OnReady                      func(Meta)
	OnHomeBusy                   func(platform.LockHolder)
	BrowserOpener                func(string) error // injected by in-process tests only

	testReady                 func(*Daemon)
	testHookBeforeEngineClose func()
	testWatchdogExit          func(int)
	testWatchdogLimit         time.Duration
}

type handshakeMsg struct {
	ExitOnUninstall bool   `json:"exitOnUninstall,omitempty"`
	Channel         string `json:"channel"`  // "mcp" | "cli"
	Client          string `json:"client"`   // for "mcp"
	Endpoint        string `json:"endpoint"` // for "mcp"
}

type cliRequest struct {
	ID     int64           `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type cliResponse struct {
	Code   string `json:"code,omitempty"`
	ID     int64  `json:"id,omitempty"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// ForgetGateRookResult answers clients/forget-gaterook. With a warning the access
// is gone, but an older copy of grai.db could still bring it back.
type ForgetGateRookResult struct {
	Forgotten bool   `json:"forgotten"`
	Warning   string `json:"warning,omitempty"`
}

type mcpBridge struct {
	conn            net.Conn
	exitOnUninstall bool
}

type Daemon struct {
	homeDir string
	engine  *ops.Engine
	webSrv  *web.Server
	ln      net.Listener
	meta    Meta
	gate    *gate

	mu           sync.Mutex
	socket       os.FileInfo
	stopping     bool
	fault        error // why the daemon stops by itself
	conns        map[net.Conn]struct{}
	connWG       sync.WaitGroup
	backgroundWG sync.WaitGroup
	stopCh       chan struct{}

	sessMu   sync.Mutex
	sessions map[*mcp.Session]mcpBridge
}

// Run starts the shared GRAI daemon in the foreground and blocks until ctx is cancelled
// or a shutdown / drain_restart CLI RPC is received.
func Run(ctx context.Context, cfg RunConfig) error {
	home := strings.TrimSpace(cfg.HomeDir)
	if home == "" {
		var err error
		home, err = platform.GraiHome()
		if err != nil {
			return err
		}
	}

	floor := updater.CheckFloor(home, updater.CurrentBuild())
	if floor.Refusal != nil {
		return floor.Refusal
	}
	if floor.Warning != "" {
		log.Print(floor.Warning)
	}
	if exe, err := os.Executable(); err == nil {
		_ = updater.CleanupOldBinaries(exe)
	}

	bindLock, err := platform.AcquireBindLock(home)
	if err != nil {
		return fmt.Errorf("daemon: acquire bind lock: %w", err)
	}
	locked := true
	releaseLock := func() {
		if locked {
			locked = false
			_ = bindLock.Close()
		}
	}
	defer releaseLock()

	// Refuse starting a duplicate daemon if one is already actively listening.
	if conn, derr := platform.DialDaemon(home, 150*time.Millisecond); derr == nil {
		_ = conn.Close()
		return fmt.Errorf("daemon: %w", platform.ErrDaemonAlreadyRunning)
	} else if err := endpointError(home, derr); err != nil {
		return err
	}
	if err := waitForLegacy(ctx, home); err != nil {
		return err
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	instance := fmt.Sprintf("%x", id)
	if cfg.OnHomeBusy == nil {
		cfg.OnHomeBusy = func(h platform.LockHolder) {
			log.Printf("waiting for GRAI process %d to stop", h.PID)
		}
	}

	var webSrv *web.Server
	corePortsFn := func() []int {
		if webSrv != nil {
			if p := webSrv.Port(); p > 0 {
				return []int{p}
			}
		}
		return nil
	}

	eng, err := ops.OpenContext(ctx, ops.Config{
		HomeLockWait:   engineWait,
		Instance:       instance,
		Role:           "daemon",
		OnHomeBusy:     cfg.OnHomeBusy,
		HomeDir:        home,
		RuntimeDir:     cfg.RuntimeDir,
		JavaPath:       cfg.JavaPath,
		UpdateURL:      cfg.UpdateURL,
		DisableSandbox: cfg.DisableSandbox,
		CorePorts:      corePortsFn,
	})
	if err != nil {
		return err
	}

	webSrv, err = web.New(eng)
	if err != nil {
		_ = eng.Close(context.Background())
		return err
	}

	if cfg.BrowserOpener != nil {
		webSrv.SetBrowserOpener(cfg.BrowserOpener)
	}
	d := &Daemon{
		homeDir: home,
		engine:  eng,
		webSrv:  webSrv,
		conns:   make(map[net.Conn]struct{}),
		meta: Meta{
			PageApproval:    true,
			GateRookConsole: web.GateRookConsoleVersion,
			GateRookKeys:    web.GateRookConsoleKeys,
			Instance:        instance,
			PID:             os.Getpid(),
			Version:         version.Version,
			ProtocolVersion: version.ProtocolVersion,
			GoWorkers:       cfg.RuntimeDir == "" && hasGoWorkers(packages.Release()),
			Address:         platform.DaemonAddress(home),
			StartedAt:       time.Now().UTC(),
		},
		stopCh:   make(chan struct{}),
		sessions: make(map[*mcp.Session]mcpBridge),
		gate:     newGate(autoupdate.DefaultTiming(), time.Now),
	}
	webSrv.SetGate(d.gate.enterPage)
	eng.SetCallGate(d.gate.enterCall)

	if err := d.listen(); err != nil {
		_ = webSrv.Close(context.Background())
		_ = eng.Close(context.Background())
		return fmt.Errorf("daemon: listen: %w", err)
	}
	eng.SetApprovalsURLFunc(webSrv.ApprovalsURL)
	eng.SetToolsChangedCallback(d.broadcastToolsChanged)

	if err := writeMetaAtomic(platform.DaemonMetaPath(home), d.meta); err != nil {
		_ = webSrv.Close(context.Background())
		d.unlinkSocketIfOwned()
		_ = d.ln.Close()
		_ = eng.Close(context.Background())
		return fmt.Errorf("daemon: write daemon.json: %w", err)
	}

	// Listening and daemon.json written — release bind lock so subsequent checks proceed immediately.
	releaseLock()
	probationEnded := d.probation()

	bgCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go d.accept(bgCtx, d.ln)
	d.backgroundWG.Go(func() { d.backgroundLoops(bgCtx) })
	if !cfg.DisableBackgroundUpdateCheck {
		auto := newAutomatic(d)
		d.backgroundWG.Go(func() { auto.loop(bgCtx, d.stopCh) })
	}
	if cfg.testReady != nil {
		cfg.testReady(d)
	}
	if cfg.OnReady != nil {
		cfg.OnReady(d.meta)
	}
	select {
	case <-ctx.Done():
		d.initiateShutdown()
	case <-d.stopCh:
	}
	err = d.shutdown(cancel, cfg)
	if fault := d.failed(); fault != nil {
		return errors.Join(fault, err)
	}
	probationEnded()
	return err
}

func (d *Daemon) broadcastToolsChanged() {
	d.sessMu.Lock()
	list := make([]*mcp.Session, 0, len(d.sessions))
	for s := range d.sessions {
		list = append(list, s)
	}
	d.sessMu.Unlock()
	for _, s := range list {
		s.NotifyToolsChanged()
	}
}

func (d *Daemon) backgroundLoops(ctx context.Context) {
	repairTicker := time.NewTicker(5 * time.Second)
	defer repairTicker.Stop()
	expireTicker := time.NewTicker(15 * time.Second)
	anchorTicker := time.NewTicker(60 * time.Second)
	defer expireTicker.Stop()
	defer anchorTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stopCh:
			return
		case <-repairTicker.C:
			d.repair(ctx)
		case <-expireTicker.C:
			_, _ = d.engine.ExpirePendingApprovals(ctx)
		case <-anchorTicker.C:
			_ = d.engine.AnchorAuditHead(ctx)
		}
	}
}

func (d *Daemon) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 64*1024)
	d.mu.Lock()
	if d.stopping {
		d.mu.Unlock()
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	d.mu.Unlock()
	line, err := br.ReadSlice('\n')
	if err != nil {
		return
	}
	d.mu.Lock()
	if d.stopping {
		d.mu.Unlock()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	d.mu.Unlock()

	var hs handshakeMsg
	if err := json.Unmarshal(line, &hs); err != nil {
		return
	}

	switch strings.ToLower(strings.TrimSpace(hs.Channel)) {
	case web.GateRookConsoleChannel:
		leave, ok := d.gate.enterPage()
		if !ok {
			return
		}
		defer leave()
		// A single bounded handshake on the original socket. Never route
		// this channel through a CLI request or an agent session.
		if br.Buffered() == 0 {
			d.webSrv.ServeGateRookConsole(ctx, conn, d.meta.Instance, line)
		}
	case "hello":
		_ = json.NewEncoder(conn).Encode(d.meta)
	case "mcp":
		_ = mcp.ServeSession(ctx, d.engine, d.webSrv, br, conn, mcp.SessionOptions{
			ClientName:   hs.Client,
			EndpointSlug: hs.Endpoint,
			Gate:         d.gate.enterTool,
			Restarting:   restartingMessage,
			OnSessionStart: func(s *mcp.Session) {
				d.sessMu.Lock()
				d.sessions[s] = mcpBridge{conn: conn, exitOnUninstall: hs.ExitOnUninstall}
				d.sessMu.Unlock()
			},
			OnSessionEnd: func(s *mcp.Session) {
				d.sessMu.Lock()
				delete(d.sessions, s)
				d.sessMu.Unlock()
			},
		})

	case "cli":
		d.serveCLIConn(ctx, br, conn)
	}
}

// Drop GRAI transports only. Never signal the host application or rely on
// a PID supplied by the client. Older stdio bridges reconnect on any EOF.
func (d *Daemon) disconnectForUninstall() bool {
	// Keep legacy pipe handles pinned by preventing OnSessionEnd from
	// returning to handleConn's deferred Close during peer identification.
	d.sessMu.Lock()
	var cooperative []net.Conn
	stopped := true
	for _, b := range d.sessions {
		if b.exitOnUninstall {
			cooperative = append(cooperative, b.conn)
		} else if !stopLegacyBridge(b.conn) {
			stopped = false
		}
	}
	d.sessMu.Unlock()
	for _, conn := range cooperative {
		_ = conn.Close()
	}
	return stopped
}

func (d *Daemon) serveCLIConn(ctx context.Context, br *bufio.Reader, w io.Writer) {
	enc := json.NewEncoder(w)
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		var req cliRequest
		if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
			_ = enc.Encode(cliResponse{OK: false, Error: "invalid request: " + err.Error()})
			continue
		}

		if req.Method == "shutdown" || req.Method == "drain_restart" {
			var options struct{ Uninstall, WhenIdle bool }
			stopped := false
			if req.Method == "drain_restart" && json.Unmarshal(req.Params, &options) == nil && options.WhenIdle {
				if why := d.closeWhenIdle(ctx); why != "" {
					_ = enc.Encode(cliResponse{ID: req.ID, OK: false, Error: why})
					continue
				}
			}
			if req.Method == "shutdown" && json.Unmarshal(req.Params, &options) == nil && options.Uninstall && uninstalling(d.homeDir) {
				stopped = d.disconnectForUninstall()
			}
			_ = enc.Encode(cliResponse{ID: req.ID, OK: true, Result: map[string]any{
				"stopping": true, "pid": os.Getpid(), "instance": d.meta.Instance, "bridgesStopped": stopped,
			}})
			go d.initiateShutdown()
			return
		}

		res, callErr := d.runCLI(ctx, req.Method, req.Params)

		if callErr != nil {
			resp := cliResponse{ID: req.ID, OK: false, Error: callErr.Error()}
			if errors.Is(callErr, ops.ErrNeedsPerson) {
				resp.Code = needsPersonCode
			}
			_ = enc.Encode(resp)
		} else {
			_ = enc.Encode(cliResponse{ID: req.ID, OK: true, Result: res})
		}
	}
}

func (d *Daemon) dispatchCLI(ctx context.Context, method string, params json.RawMessage) (any, error) {
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}

	switch method {
	case "status":
		report, err := d.engine.Status(ctx)
		return Status{StatusReport: report, Instance: d.meta.Instance, PageStatus: d.pageStatus()}, err

	case "doctor":
		report, err := d.engine.Doctor(ctx)
		return Doctor{DoctorReport: report, PageStatus: d.pageStatus()}, err

	case "scan":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.ScanRepo(p.Path)

	case "connections/list":
		return d.engine.ListConnections(ctx)

	case "connections/logs":
		var p struct {
			Limit int `json:"limit"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.engine.ConnectionLogs(p.Limit), nil

	case "connections/show":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.DescribeConnection(ctx, p.Name)

	case "connections/draft":
		var p ops.CreateDraftRequest
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.engine.CreateDraft(ctx, p)

	case "drafts/show":
		var p struct {
			DraftID string `json:"draftId"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.GetDraft(ctx, p.DraftID)

	case "drafts/patch":
		var p struct {
			DraftID     string         `json:"draftId"`
			ConfigPatch map[string]any `json:"configPatch"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.engine.PatchDraft(ctx, p.DraftID, p.ConfigPatch, false)

	case "drafts/test":
		var p struct {
			DraftID string `json:"draftId"`
			Trust   bool   `json:"trust"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.testDraft(ctx, p.DraftID, p.Trust)

	case "drafts/commit":
		var p struct {
			DraftID      string `json:"draftId"`
			EndpointSlug string `json:"endpointSlug"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.requestDraft(ctx, p.DraftID, p.EndpointSlug)

	case "connections/test":
		var p struct {
			Name  string `json:"name"`
			Trust bool   `json:"trust"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		p.Name = strings.TrimSpace(p.Name)
		if strings.HasPrefix(p.Name, "dr_") {
			return d.testDraft(ctx, p.Name, p.Trust)
		}
		if p.Trust {
			conn, err := d.engine.DescribeConnection(ctx, p.Name)
			if err != nil {
				return nil, err
			}
			return nil, d.needsPerson(ctx, web.ScreenConnection, conn.ID, trustNeedsPerson)
		}
		return d.engine.TestConnection(ctx, p.Name)

	case "connections/health":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(params, &p)
		if strings.TrimSpace(p.Name) != "" {
			h, err := d.engine.CheckConnectionHealth(ctx, p.Name)
			if err != nil {
				return nil, err
			}
			out := map[string]any{"health": h}
			if det, derr := d.engine.DescribeConnection(ctx, p.Name); derr == nil {
				out["connection"] = det.ConnectionSummary
			}
			return out, nil
		}
		healthMap := d.engine.CheckAllConnectionsHealth(ctx)
		conns, err := d.engine.ListConnections(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"health":      healthMap,
			"connections": conns,
		}, nil

	case "connections/enable":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		conn, err := d.engine.DescribeConnection(ctx, p.Name)
		if err != nil {
			return nil, err
		}
		return nil, d.needsPerson(ctx, web.ScreenConnection, conn.ID,
			fmt.Sprintf("GRAI did not enable %s. Only the person can turn a connection back on in GRAI's page.", conn.Name))

	case "connections/disable", "connections/delete":
		var p struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if method == "connections/delete" {
			p.Reason = "Deletion requested"
		}
		conn, err := d.engine.DisableConnection(ctx, p.Name, "cli-user", p.Reason)
		if err != nil {
			return nil, err
		}
		if method == "connections/delete" {
			_, openErr := d.webSrv.OpenInBrowser(ctx, web.ScreenDeleteConnection, conn.ID, "")
			return map[string]any{"disabled": true, "deleted": false, "opened": openErr == nil}, nil
		}
		return map[string]any{"id": conn.ID, "name": conn.Name, "enabled": conn.Enabled}, nil

	case "secret/import":
		var p struct {
			ops.ImportDraftSecretRequest
			Apply        bool   `json:"apply"`
			EndpointSlug string `json:"endpointSlug"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		impRes, err := d.engine.ImportDraftSecret(ctx, p.ImportDraftSecretRequest)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"import": impRes}
		if p.Apply {
			commitRes, err := d.requestDraft(ctx, p.DraftID, p.EndpointSlug)
			if err != nil {
				return nil, fmt.Errorf("secrets imported into draft %s, but GRAI could not request approval: %w", p.DraftID, err)
			}
			commitRes["status"] = "pending"
			out["commit"] = commitRes
		}
		return out, nil

	case "secret/set":
		var p struct {
			DraftID string `json:"draftId"`
			Field   string `json:"field"`
			Value   string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		pt := []byte(p.Value)
		p.Value = ""
		defer vault.ZeroBytes(pt)
		return d.engine.SetDraftSecretDirect(ctx, p.DraftID, p.Field, pt, "cli-direct")

	case "tools/list":
		var p struct {
			Endpoint   string `json:"endpoint"`
			Connection string `json:"connection"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.ListTools(ctx, p.Endpoint, p.Connection)

	case "tools/find":
		var p struct {
			Endpoint   string `json:"endpoint"`
			Query      string `json:"query"`
			Connection string `json:"connection"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.FindTools(ctx, p.Endpoint, p.Query, p.Connection)

	case "tools/mode":
		var p struct {
			Endpoint   string `json:"endpoint"`
			Connection string `json:"connection"`
			Tool       string `json:"tool"`
			Mode       string `json:"mode"`
			Reason     string `json:"reason"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		// The CLI can restrict access directly. More access needs the person's approval.
		tp, err := d.engine.TightenToolMode(ctx, p.Endpoint, p.Connection, p.Tool, p.Mode, "cli-user", p.Reason)
		if errors.Is(err, ops.ErrCannotWeaken) {
			card, ap, rerr := d.engine.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
				EndpointSlug: p.Endpoint,
				ClientName:   "cli",
				Connection:   p.Connection,
				ToolName:     p.Tool,
				ChangeType:   "mode_weakening",
				TargetMode:   p.Mode,
				Reason:       p.Reason,
			})
			if rerr != nil {
				return nil, rerr
			}
			_, openErr := d.webSrv.OpenInBrowser(ctx, web.ScreenApproval, ap.ID, "")
			return map[string]any{
				"status": "pending_approval", "changeRequestHandle": ap.ID,
				"card": card, "opened": openErr == nil,
			}, nil
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "updated", "toolPair": tp}, nil

	case "approvals/list":
		var p struct {
			Status string `json:"status"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(params, &p)
		rows, err := d.engine.ListApprovals(ctx, store.ApprovalStatus(strings.ToUpper(strings.TrimSpace(p.Status))), p.Limit)
		if err != nil {
			return nil, err
		}
		cards := make([]ops.ApprovalCardView, 0, len(rows))
		for _, a := range rows {
			cards = append(cards, d.engine.BuildApprovalCard(ctx, a))
		}
		return cards, nil

	case "approvals/show":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		ap, err := d.engine.GetApproval(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return d.engine.BuildApprovalCard(ctx, ap), nil

	case "approvals/approve", "approvals/reject":
		var p struct {
			ID      string `json:"id"`
			Digest  string `json:"digest"`
			Comment string `json:"comment"`
		}
		_ = json.Unmarshal(params, &p)
		if method == "approvals/approve" {
			return nil, d.reviewApproval(ctx, p.ID)
		}
		ap, err := d.engine.DecideApproval(ctx, ops.DecideApprovalRequest{
			IDOrHandle:   p.ID,
			Decision:     "decline",
			DigestPrefix: p.Digest,
			Comment:      p.Comment,
			Via:          "cli",
			Actor:        "cli-user",
		})
		if err != nil {
			return nil, err
		}
		return d.engine.BuildApprovalCard(ctx, ap), nil

	case "activity/list":
		var p struct {
			Limit       int  `json:"limit"`
			VerifyChain bool `json:"verifyChain"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.ListActivityModelView(ctx, p.Limit, p.VerifyChain)

	case "activity/verify":
		return d.engine.VerifyAuditChainForModel(ctx)

	case "clients/list":
		return d.engine.ListClients(ctx)

	case "clients/revoke":
		var p struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"revoked": true}, d.engine.RevokeClientGrant(ctx, p.ID, "cli-user", p.Reason)

	case "clients/forget-gaterook":
		var out ForgetGateRookResult
		var err error
		out.Forgotten, err = d.webSrv.ForgetGateRook(ctx)
		if errors.Is(err, store.ErrRecordNotSaved) {
			out.Warning, err = err.Error(), nil
		}
		return out, err

	case "open":
		var p struct {
			Screen    string `json:"screen"`
			NoBrowser bool   `json:"noBrowser"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.openPage(ctx, p.Screen, p.NoBrowser)

	case "update/check":
		var p struct {
			Force bool `json:"force"`
		}
		_ = json.Unmarshal(params, &p)
		return d.engine.CheckUpdate(ctx, p.Force)

	case "update/automatic":
		// grai update --automatic, which asks for a terminal.
		var p struct {
			On *bool `json:"on"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.On == nil {
			return nil, errors.New("choose on or off")
		}
		return d.engine.SetAutomaticUpdates(ctx, *p.On, "cli-user")

	default:
		return nil, fmt.Errorf("unknown daemon CLI method: %s", method)
	}
}

func writeMetaAtomic(path string, meta Meta) error {
	dir := filepath.Dir(path)
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dir, ".daemon-meta-*")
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
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(b); err != nil {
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

// ReadMeta reads <home>/run/daemon.json if present.
func ReadMeta(homeDir string) (Meta, error) {
	path := platform.DaemonMetaPath(homeDir)
	info, err := os.Lstat(path)
	if err != nil {
		return Meta{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return Meta{}, errors.New("daemon: invalid daemon.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return Meta{}, err
	}
	return m, nil
}
