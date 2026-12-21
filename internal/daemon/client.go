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
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// EnsureDaemon ensures a shared GRAI daemon of at least the current version & protocol
// is running for homeDir. If an older daemon is running, it triggers drain_restart and
// launches exePath detached. Concurrent callers synchronize via platform.AcquireStartLock.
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

	// Fast path: check if an up-to-date daemon is already listening.
	if meta, alive := probeDaemon(homeDir); alive && !needsRestart(meta) {
		return meta, nil
	}

	// Synchronized startup / upgrade handoff across concurrent MCP hosts (Codex + Claude Desktop).
	lock, err := platform.AcquireStartLock(homeDir)
	if err != nil {
		return Meta{}, fmt.Errorf("daemon: acquire start lock: %w", err)
	}
	defer lock.Close()

	if meta, alive := probeDaemon(homeDir); alive {
		if !needsRestart(meta) {
			return meta, nil
		}
		// Graceful daemon handoff: ask older daemon to drain active calls and exit!
		var dummy map[string]any
		_ = CallCLIIfRunning(ctx, homeDir, "drain_restart", nil, &dummy)
		waitUntilStopped(homeDir, 5*time.Second)
	}

	cmd := exec.Command(exePath, "daemon", "--foreground")
	platform.ConfigureDetached(cmd)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Env = setEnvVar(os.Environ(), "GRAI_HOME", homeDir)

	if err := cmd.Start(); err != nil {
		return Meta{}, fmt.Errorf("daemon: spawn detached daemon (%s): %w", exePath, err)
	}
	_ = cmd.Process.Release()

	// Hold daemon.lock until the spawned daemon is listening AND daemon.json is written,
	// so concurrent MCP hosts (Codex + Claude Desktop) serialize cleanly and attach to the
	// exact same single daemon PID without spawning duplicate daemons.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if meta, alive := probeDaemon(homeDir); alive && !needsRestart(meta) {
			return meta, nil
		}
		select {
		case <-ctx.Done():
			return Meta{}, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return Meta{}, fmt.Errorf("daemon: timed out waiting for GRAI daemon at %s", platform.DaemonAddress(homeDir))
}

func probeDaemon(homeDir string) (Meta, bool) {
	conn, err := platform.DialDaemon(homeDir, 250*time.Millisecond)
	if err != nil {
		return Meta{}, false
	}
	_ = conn.Close()
	meta, err := ReadMeta(homeDir)
	if err != nil || meta.PID <= 0 {
		return Meta{}, false
	}
	return meta, true
}

func needsRestart(meta Meta) bool {
	return needsRestartFor(meta, version.Current(), packages.Release())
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

func waitUntilStopped(homeDir string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := platform.DialDaemon(homeDir, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(30 * time.Millisecond)
	}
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
	if _, err := EnsureDaemon(ctx, homeDir, exePath); err != nil {
		return err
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
				_, _ = EnsureDaemon(stepCtx, opts.homeDir, opts.exePath)
				cancelStep()
			}
			if err := dialAndAttach(500*time.Millisecond, true); err == nil {
				return nil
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
		return err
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
						if err := writeHostRPCError(env.ID, "GRAI daemon unavailable; please retry"); err != nil {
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
	conn, err := platform.DialDaemon(homeDir, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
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
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("daemon: decode CLI response: %w", err)
	}
	if !resp.OK {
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
