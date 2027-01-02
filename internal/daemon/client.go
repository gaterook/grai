package daemon

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// EnsureDaemon ensures a shared GRAI daemon of at least the current version & protocol
// is running for homeDir. If an older daemon is running, it triggers drain_restart and
// launches exePath detached. Concurrent callers synchronize via platform.AcquireStartLockContext.
func EnsureDaemon(ctx context.Context, homeDir, exePath string) (Meta, error) {
	if strings.TrimSpace(homeDir) == "" {
		var err error
		homeDir, err = platform.GraiHome()
		if err != nil {
			return Meta{}, err
		}
	}
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return Meta{}, fmt.Errorf("daemon: resolve executable: %w", err)
		}
	}

	if meta, alive, err := probeAfterRepair(ctx, homeDir); err != nil {
		return Meta{}, err
	} else if alive && !outdated(homeDir, exePath, meta) {
		return meta, nil
	}
	return startLocked(ctx, homeDir, exePath, "", false)
}

// RestartAfterUpdate replaces a running daemon, even for a reinstall of
// the same version. Leave an idle home idle. The caller supplies the path
// it just installed, never a path read from installed.json.
func RestartAfterUpdate(ctx context.Context, homeDir string, installed updater.ApplyResult) error {
	if installed.NewVersion == "" || installed.TargetPath == "" {
		return errors.New("daemon: missing installed release or executable")
	}
	_, err := startLocked(ctx, homeDir, installed.TargetPath, installed.NewVersion, installed.Downgrade)
	return err
}

// Retain the start lock across drain, verified exit and startup. The old
// CLI is still executing during update, so compare against the new release.
func startLocked(ctx context.Context, homeDir, exePath, installed string, downgrade bool) (Meta, error) {
	lock, found, err := lockOrFind(ctx, homeDir, exePath, installed)
	if err != nil {
		return Meta{}, fmt.Errorf("daemon: acquire start lock: %w", err)
	}
	if lock == nil {
		return found, nil
	}
	defer lock.Close()
	replaced := ""
	if meta, alive, err := probeAfterRepair(ctx, homeDir); err != nil {
		return Meta{}, err
	} else if !alive && installed != "" {
		return Meta{}, nil
	} else if alive {
		if installed != "" && !downgrade && updater.CompareSemver(meta.Version, installed) > 0 {
			return meta, nil
		}
		if installed == "" && !outdated(homeDir, exePath, meta) {
			return meta, nil
		}
		var old Meta
		rpc, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := CallCLIIfRunning(rpc, homeDir, "drain_restart", nil, &old); err != nil {
			return Meta{}, err
		}
		if old.PID == 0 {
			old = meta
		}
		if err := waitUntilStopped(ctx, homeDir, old, engineWait, systemControl()); err != nil {
			return Meta{}, err
		}
		replaced = meta.Version
	}
	return spawnForCaller(ctx, homeDir, exePath, installed, replaced)
}

// lockOrFind takes the start lock, or returns the daemon that works meanwhile.
// An automatic update holds the lock while it watches the new daemon, which
// answers already.
func lockOrFind(ctx context.Context, homeDir, exePath, installed string) (io.Closer, Meta, error) {
	for {
		step, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		lock, err := platform.AcquireStartLockContext(step, homeDir)
		cancel()
		if err == nil || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
			return lock, Meta{}, err
		}
		if installed != "" {
			continue
		}
		if meta, alive, err := probeDaemon(ctx, homeDir); err == nil && alive && !outdated(homeDir, exePath, meta) {
			return nil, meta, nil
		}
	}
}

// outdated reports whether this process should replace the running daemon with
// one of exe. That is never so after GRAI went back to an earlier release: a
// bridge that started before still runs the newer code, but its executable is
// the earlier release now. It would stop the good daemon again and again.
//
// It is not so either for Claude Desktop's extension while the daemon is one of
// the installed GRAI, which the extension would start again (daemonExecutable).
func outdated(home, exe string, meta Meta) bool {
	return needsRestart(meta) && !wentBack(home, exe) && !ofInstalled(home, exe, meta)
}

func wentBack(home, exe string) bool {
	rec, err := updater.ReadInstallRecord(home)
	if err != nil || updater.CompareSemver(rec.Version, version.Version) >= 0 {
		return false
	}
	return sameFile(rec.Path, exe)
}

func needsRestart(meta Meta) bool {
	// A previous build with the same version may still accept a CLI
	// approval. Replace it before forwarding any CLI request.
	current := version.Current()
	if !meta.PageApproval && meta.ProtocolVersion <= current.ProtocolVersion && updater.CompareSemver(meta.Version, current.Version) == 0 {
		return true
	}
	return needsRestartFor(meta, current, packages.Release())
}

func needsRestartFor(meta Meta, current version.Info, index packages.Index) bool {
	if meta.Version == "" {
		return false
	}
	cmp := updater.CompareSemver(meta.Version, current.Version)
	if cmp > 0 || meta.ProtocolVersion > current.ProtocolVersion {
		return false
	}
	if cmp < 0 || (meta.ProtocolVersion > 0 && meta.ProtocolVersion < current.ProtocolVersion) {
		return true
	}
	// A JVM-only build can have the same SemVer and IPC protocol as the
	// installed Go release. Older daemon.json files omit this capability.
	return !meta.GoWorkers && hasGoWorkers(index)
}

func bridgeError(err error) error {
	if ConnectionRefused(err) {
		return errors.New("GRAI is unavailable: its local connection point is held by a process GRAI does not trust. The person can see the details with grai status.")
	}
	var failed *StartError
	if errors.As(err, &failed) {
		return errors.New(failed.Error())
	}
	return err
}

func uninstalling(home string) bool {
	info, err := os.Lstat(platform.UninstallMarker(home))
	return err == nil && info.IsDir()
}

// ProxyMCPStdio ensures the shared daemon is running, connects an MCP channel over the
// local IPC socket/pipe, and proxies JSON-RPC NDJSON bidirectionally between stdin/stdout and the daemon.
// If the daemon restarts while host stdin is still open, ProxyMCPStdio automatically reconnects,
// replays the cached initialize handshake transparently, and keeps the MCP session alive.
func ProxyMCPStdio(ctx context.Context, homeDir, exePath, clientName, endpointSlug string, stdin io.Reader, stdout io.Writer) error {
	if uninstalling(homeDir) {
		return nil
	}
	// Leave time for attachment and initialize within Codex's 60 s startup budget.
	start, cancel := context.WithTimeout(ctx, 50*time.Second)
	_, err := EnsureDaemon(start, homeDir, exePath)
	cancel()
	if err != nil {
		return bridgeError(err)
	}
	return proxyMCPStdio(ctx, mcpProxyOptions{
		homeDir:         homeDir,
		exePath:         exePath,
		clientName:      clientName,
		endpointSlug:    endpointSlug,
		autoSpawnDaemon: true,
		reconnectBudget: defaultMCPReconnectBudget,
	}, stdin, stdout)
}

// ProxyMCPStdioDirect connects directly to an already-running daemon's IPC endpoint and proxies MCP stdio,
// transparently reconnecting and replaying the cached initialize handshake if the daemon restarts while
// host stdin remains open.
func ProxyMCPStdioDirect(ctx context.Context, homeDir, clientName, endpointSlug string, stdin io.Reader, stdout io.Writer) error {
	return proxyMCPStdio(ctx, mcpProxyOptions{
		homeDir:         homeDir,
		clientName:      clientName,
		endpointSlug:    endpointSlug,
		autoSpawnDaemon: false,
		reconnectBudget: defaultMCPReconnectBudget,
	}, stdin, stdout)
}

const (
	maxProxyFrameBytes        = 8 * 1024 * 1024
	defaultMCPReconnectBudget = 10 * time.Second
)

// WaitForLegacyBridges allows the reconnect budget of bridges predating the
// uninstall protocol to elapse while the CLI still holds the startup lock.
func WaitForLegacyBridges(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(defaultMCPReconnectBudget + 250*time.Millisecond):
		return nil
	}
}

type mcpProxyOptions struct {
	homeDir         string
	exePath         string
	clientName      string
	endpointSlug    string
	autoSpawnDaemon bool
	reconnectBudget time.Duration
}

type daemonEvent struct {
	connID uint64
	line   []byte
	err    error
}

// inflightRequest is a host request the daemon has not answered yet.
type inflightRequest struct {
	id       string // normalizeRPCID(idRaw)
	seq      uint64 // arrival order, set by inflightTable.add
	rawLine  []byte
	idRaw    json.RawMessage
	method   string
	toolName string
	retried  bool
}

// inflightTable holds the host's requests that wait for the daemon's answer, each id
// once, so a reconnect replays or fails each of them once, in the order the host sent
// them. Only the bridge's loop uses it.
type inflightTable struct {
	next    uint64
	entries map[string]inflightRequest
}

// add holds req under its id. A request that uses the id of one still waiting replaces
// it, so the id is still replayed or failed once.
func (t *inflightTable) add(req inflightRequest) {
	if t.entries == nil {
		t.entries = make(map[string]inflightRequest)
	}
	t.next++
	req.seq = t.next
	t.entries[req.id] = req
}

// answered forgets the request the daemon answered.
func (t *inflightTable) answered(id string) {
	delete(t.entries, id)
}

// cancelled forgets a request the host cancelled. The daemon sends no answer to it
// (MCP), so the bridge neither replays, fails nor waits for it. An answer that comes
// anyway still goes to the host, which ignores it.
func (t *inflightTable) cancelled(id string) {
	delete(t.entries, id)
}

func (t *inflightTable) empty() bool {
	return len(t.entries) == 0
}

// drain removes every request and returns them in the order the host sent them.
func (t *inflightTable) drain() []inflightRequest {
	out := make([]inflightRequest, 0, len(t.entries))
	for _, req := range t.entries {
		out = append(out, req)
	}
	clear(t.entries)
	slices.SortFunc(out, func(a, b inflightRequest) int { return cmp.Compare(a.seq, b.seq) })
	return out
}

type rpcEnvelope struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

// idempotentReadOnlyTools are the GRAI tools a reconnect may send again. Each only reads
// GRAI's own state or, for scan_repo_connectors, a repository's files, so a second run
// changes nothing the first did not (at most a client grant's last-seen time).
// call_read_tool is not here: whether a connector call only reads is decided at call
// time, from GRAI's policy and the connector's or external server's metadata, and the
// daemon that went away may already have run it.
var idempotentReadOnlyTools = map[string]bool{
	"grai_status":           true,
	"list_connections":      true,
	"describe_connection":   true,
	"list_connector_types":  true,
	"get_connector_schema":  true,
	"scan_repo_connectors":  true,
	"find_tools":            true,
	"approval_card":         true,
	"approval_status":       true,
	"list_approvals":        true,
	"list_activity":         true,
	"verify_audit_chain":    true,
	"list_clients":          true,
	"console_state":         true,
	"grai_console_snapshot": true,
	"activity_detail":       true,
}

func isIdempotentMCPRequest(method, toolName string) bool {
	switch method {
	case "initialize", "ping", "tools/list", "resources/list", "resources/read", "prompts/list", "prompts/get":
		return true
	case "tools/call":
		return idempotentReadOnlyTools[toolName]
	default:
		return false
	}
}

func normalizeRPCID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	return s
}

// cancelledRequestID returns the normalized id of the request a notifications/cancelled
// names, or "" when it names none.
func cancelledRequestID(params json.RawMessage) string {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if len(params) == 0 || json.Unmarshal(params, &p) != nil {
		return ""
	}
	return normalizeRPCID(p.RequestID)
}

func extractToolCallName(params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	var p struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.Name)
}

func readProxyLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return buf, nil
			}
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return nil, fmt.Errorf("daemon: mcp frame exceeds %d bytes", limit)
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

func proxyMCPStdio(ctx context.Context, opts mcpProxyOptions, stdin io.Reader, stdout io.Writer) error {
	if opts.reconnectBudget <= 0 {
		opts.reconnectBudget = defaultMCPReconnectBudget
	}

	hsBytes, err := json.Marshal(handshakeMsg{
		ExitOnUninstall: true,
		Channel:         "mcp",
		Client:          opts.clientName,
		Endpoint:        opts.endpointSlug,
	})
	if err != nil {
		return err
	}
	hsLine := append(hsBytes, '\n')

	proxyCtx, cancelProxy := context.WithCancel(ctx)
	defer cancelProxy()

	hostLines := make(chan []byte, 64)
	hostEOF := make(chan struct{})
	go func() {
		defer close(hostLines)
		defer close(hostEOF)
		br := bufio.NewReaderSize(stdin, 64*1024)
		for {
			line, rerr := readProxyLine(br, maxProxyFrameBytes)
			if len(line) > 0 {
				cp := append([]byte(nil), line...)
				select {
				case hostLines <- cp:
				case <-proxyCtx.Done():
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	reconnectCtx, cancelReconnect := context.WithCancel(proxyCtx)
	defer cancelReconnect()
	go func() {
		select {
		case <-hostEOF:
			cancelReconnect()
		case <-proxyCtx.Done():
			cancelReconnect()
		}
	}()

	daemonEvents := make(chan daemonEvent, 64)
	var (
		activeConn           net.Conn
		activeConnID         uint64
		initReqLine          []byte
		initReqID            string
		initAnswered         bool
		initializedNotifLine []byte
		inflight             inflightTable
		hostClosed           bool
		stdoutMu             sync.Mutex
	)

	closeActiveConn := func() {
		if activeConn != nil {
			_ = activeConn.Close()
			activeConn = nil
		}
	}
	defer closeActiveConn()

	writeHostLine := func(line []byte) error {
		stdoutMu.Lock()
		defer stdoutMu.Unlock()
		out := make([]byte, len(line)+1)
		copy(out, line)
		out[len(line)] = '\n'
		_, werr := stdout.Write(out)
		return werr
	}

	writeHostRPCError := func(idRaw json.RawMessage, msg string) error {
		if normalizeRPCID(idRaw) == "" {
			return nil
		}
		payload, merr := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      idRaw,
			"error": map[string]any{
				"code":    -32000,
				"message": msg,
			},
		})
		if merr != nil {
			return merr
		}
		return writeHostLine(payload)
	}

	startDaemonReader := func(conn net.Conn, br *bufio.Reader, connID uint64) {
		go func() {
			for {
				line, rerr := readProxyLine(br, maxProxyFrameBytes)
				if len(line) > 0 {
					cp := append([]byte(nil), line...)
					select {
					case daemonEvents <- daemonEvent{connID: connID, line: cp}:
					case <-proxyCtx.Done():
						return
					}
				}
				if rerr != nil {
					select {
					case daemonEvents <- daemonEvent{connID: connID, err: rerr}:
					case <-proxyCtx.Done():
					}
					return
				}
			}
		}()
	}

	dialAndAttach := func(dialTimeout time.Duration, replayInit bool) error {
		conn, derr := platform.DialDaemon(opts.homeDir, dialTimeout)
		if derr != nil {
			if refusal := endpointError(opts.homeDir, derr); refusal != nil {
				return refusal
			}
			return derr
		}
		if _, werr := conn.Write(hsLine); werr != nil {
			_ = conn.Close()
			return werr
		}
		br := bufio.NewReaderSize(conn, 64*1024)

		if replayInit && len(initReqLine) > 0 {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, werr := conn.Write(append(append([]byte(nil), initReqLine...), '\n')); werr != nil {
				_ = conn.Close()
				return werr
			}
			// Consume the daemon's initialize response without emitting a duplicate to the host.
			for {
				respLine, rerr := readProxyLine(br, maxProxyFrameBytes)
				if rerr != nil {
					_ = conn.Close()
					return rerr
				}
				trimmed := strings.TrimSpace(string(respLine))
				if trimmed == "" {
					continue
				}
				var env rpcEnvelope
				if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Method == "" && normalizeRPCID(env.ID) == initReqID {
					if !initAnswered {
						if werr := writeHostLine([]byte(trimmed)); werr != nil {
							_ = conn.Close()
							return werr
						}
						initAnswered = true
						inflight.answered(initReqID)
					}
					break
				}
			}
			if len(initializedNotifLine) > 0 {
				if _, werr := conn.Write(append(append([]byte(nil), initializedNotifLine...), '\n')); werr != nil {
					_ = conn.Close()
					return werr
				}
			}
			_ = conn.SetDeadline(time.Time{})
		}

		activeConnID++
		activeConn = conn
		startDaemonReader(conn, br, activeConnID)
		return nil
	}

	reconnectAndReplay := func() error {
		deadline := time.Now().Add(opts.reconnectBudget)
		backoff := 50 * time.Millisecond
		for {
			if reconnectCtx.Err() != nil {
				return reconnectCtx.Err()
			}
			// Unlike a routine stop or upgrade, uninstall must end the bridge
			// while the host still has its stdin open. A delayed reader can
			// miss the temporary marker after all the run files are removed.
			if _, err := os.Lstat(platform.BindLockPath(opts.homeDir)); errors.Is(err, os.ErrNotExist) || uninstalling(opts.homeDir) {
				return io.ErrClosedPipe
			}
			if opts.autoSpawnDaemon {
				remaining := time.Until(deadline)
				if remaining < 500*time.Millisecond {
					remaining = 500 * time.Millisecond
				}
				stepCtx, cancelStep := context.WithTimeout(reconnectCtx, remaining)
				_, startErr := EnsureDaemon(stepCtx, opts.homeDir, opts.exePath)
				cancelStep()
				if ConnectionRefused(startErr) {
					return startErr
				}
			}
			if err := dialAndAttach(500*time.Millisecond, true); err == nil {
				return nil
			} else if ConnectionRefused(err) {
				return err
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("daemon: reconnect timed out after %s", opts.reconnectBudget)
			}
			select {
			case <-reconnectCtx.Done():
				return reconnectCtx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > 500*time.Millisecond {
				backoff = 500 * time.Millisecond
			}
		}
	}

	failAllInflight := func(msg string) error {
		for _, req := range inflight.drain() {
			if err := writeHostRPCError(req.idRaw, msg); err != nil {
				return err
			}
		}
		return nil
	}

	handleDaemonDisconnect := func() error {
		closeActiveConn()
		if hostClosed || reconnectCtx.Err() != nil {
			return nil
		}
		if rerr := reconnectAndReplay(); rerr != nil {
			if ConnectionRefused(rerr) {
				return failAllInflight(bridgeError(rerr).Error())
			}
			if errors.Is(rerr, io.ErrClosedPipe) {
				return rerr
			}
			return failAllInflight("GRAI daemon restarted; please retry")
		}
		// Replay each idempotent request once, in the order the host sent it, and answer
		// any other interrupted request with a clean JSON-RPC error the host can retry.
		for _, req := range inflight.drain() {
			if activeConn != nil && !req.retried && isIdempotentMCPRequest(req.method, req.toolName) {
				if _, werr := activeConn.Write(append(append([]byte(nil), req.rawLine...), '\n')); werr == nil {
					req.retried = true
					inflight.add(req)
					continue
				}
			}
			if err := writeHostRPCError(req.idRaw, "GRAI daemon restarted; please retry"); err != nil {
				return err
			}
		}
		return nil
	}

	// Initial connection to the daemon.
	if err := dialAndAttach(5*time.Second, false); err != nil {
		return bridgeError(err)
	}

	for {
		select {
		case <-ctx.Done():
			closeActiveConn()
			return nil

		case line, ok := <-hostLines:
			if !ok {
				hostClosed = true
				hostLines = nil
				if activeConn != nil {
					if cw, ok := activeConn.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
				if inflight.empty() {
					closeActiveConn()
					return nil
				}
				continue
			}

			trimmed := strings.TrimSpace(string(line))
			if trimmed == "" {
				continue
			}
			rawLine := []byte(trimmed)

			var env rpcEnvelope
			_ = json.Unmarshal(rawLine, &env)
			idKey := normalizeRPCID(env.ID)

			if activeConn == nil {
				if rerr := reconnectAndReplay(); rerr != nil {
					if errors.Is(rerr, io.ErrClosedPipe) {
						return nil
					}
					if idKey != "" && env.Method != "" {
						message := "GRAI daemon unavailable; please retry"
						if ConnectionRefused(rerr) {
							message = bridgeError(rerr).Error()
						}
						if err := writeHostRPCError(env.ID, message); err != nil {
							return err
						}
					}
					continue
				}
			}

			switch env.Method {
			case "initialize":
				initReqLine = append([]byte(nil), rawLine...)
				initReqID = idKey
				initAnswered = false
			case "notifications/initialized":
				initializedNotifLine = append([]byte(nil), rawLine...)
			case "notifications/cancelled":
				// The daemon still gets the notification, and stops or drops the request.
				if idKey == "" {
					inflight.cancelled(cancelledRequestID(env.Params))
				}
			}

			if idKey != "" && env.Method != "" {
				toolName := ""
				if env.Method == "tools/call" {
					toolName = extractToolCallName(env.Params)
				}
				inflight.add(inflightRequest{
					id:       idKey,
					rawLine:  rawLine,
					idRaw:    append(json.RawMessage(nil), env.ID...),
					method:   env.Method,
					toolName: toolName,
				})
			}

			if _, werr := activeConn.Write(append(append([]byte(nil), rawLine...), '\n')); werr != nil {
				if herr := handleDaemonDisconnect(); herr != nil {
					if errors.Is(herr, io.ErrClosedPipe) {
						return nil
					}
					return herr
				}
			}

		case ev := <-daemonEvents:
			if ev.connID != activeConnID {
				continue
			}
			if ev.err != nil {
				if hostClosed {
					closeActiveConn()
					return nil
				}
				if herr := handleDaemonDisconnect(); herr != nil {
					if errors.Is(herr, io.ErrClosedPipe) {
						return nil
					}
					return herr
				}
				continue
			}

			trimmed := strings.TrimSpace(string(ev.line))
			if trimmed == "" {
				continue
			}
			var env rpcEnvelope
			if json.Unmarshal([]byte(trimmed), &env) == nil && env.Method == "" {
				if idKey := normalizeRPCID(env.ID); idKey != "" {
					inflight.answered(idKey)
					if idKey == initReqID {
						initAnswered = true
					}
				}
			}
			if werr := writeHostLine([]byte(trimmed)); werr != nil {
				closeActiveConn()
				if errors.Is(werr, io.ErrClosedPipe) || errors.Is(werr, net.ErrClosed) {
					return nil
				}
				return werr
			}
			if hostClosed && inflight.empty() {
				closeActiveConn()
				return nil
			}
		}
	}
}

// CallCLI ensures the daemon is running and executes one typed CLI RPC method over IPC.
func CallCLI(ctx context.Context, homeDir, exePath, method string, params any, out any) error {
	if _, err := EnsureDaemon(ctx, homeDir, exePath); err != nil {
		return err
	}
	return CallCLIIfRunning(ctx, homeDir, method, params, out)
}

// CallCLIIfRunning executes one CLI RPC method against an already-running daemon without spawning one.
func CallCLIIfRunning(ctx context.Context, homeDir, method string, params any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := platform.DialDaemon(homeDir, 2*time.Second)
	if err != nil {
		if refusal := endpointError(homeDir, err); refusal != nil {
			return refusal
		}
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	}

	hs, _ := json.Marshal(handshakeMsg{Channel: "cli"})
	if _, err := conn.Write(append(hs, '\n')); err != nil {
		return err
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	reqBytes, err := json.Marshal(cliRequest{ID: 1, Method: method, Params: rawParams})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(reqBytes, '\n')); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return err
	}
	var resp struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
		Code   string          `json:"code"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("daemon: decode CLI response: %w", err)
	}
	if !resp.OK {
		if resp.Code == needsPersonCode {
			return ops.NeedsPersonf("%s", resp.Error)
		}
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Result) > 0 && string(resp.Result) != "null" {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}

func setEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			out = append(out, prefix+val)
			replaced = true
		} else {
			out = append(out, kv)
		}
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}
