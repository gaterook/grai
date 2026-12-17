package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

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
		if meta, alive := probeDaemon(homeDir); alive {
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
	if meta.Version == "" {
		return false
	}
	if updater.CompareSemver(meta.Version, version.Version) < 0 {
		return true
	}
	if meta.ProtocolVersion > 0 && meta.ProtocolVersion < version.ProtocolVersion {
		return true
	}
	return false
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

// ProxyMCPStdio ensures the shared daemon is running, connects an MCP channel over the
// local IPC socket/pipe, and proxies JSON-RPC NDJSON bidirectionally between stdin/stdout and the daemon.
func ProxyMCPStdio(ctx context.Context, homeDir, exePath, clientName, endpointSlug string, stdin io.Reader, stdout io.Writer) error {
	if _, err := EnsureDaemon(ctx, homeDir, exePath); err != nil {
		return err
	}
	return ProxyMCPStdioDirect(ctx, homeDir, clientName, endpointSlug, stdin, stdout)
}

// ProxyMCPStdioDirect connects directly to an already-running daemon's IPC endpoint and proxies MCP stdio.
func ProxyMCPStdioDirect(ctx context.Context, homeDir, clientName, endpointSlug string, stdin io.Reader, stdout io.Writer) error {
	conn, err := platform.DialDaemon(homeDir, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	hs, err := json.Marshal(handshakeMsg{
		Channel:  "mcp",
		Client:   clientName,
		Endpoint: endpointSlug,
	})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(hs, '\n')); err != nil {
		return err
	}

	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() { _ = conn.Close() })
	}
	go func() {
		<-ctx.Done()
		closeConn()
	}()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(stdout, conn)
		errCh <- err
	}()

	err1 := <-errCh
	closeConn()
	err2 := <-errCh
	if err1 != nil && !errors.Is(err1, net.ErrClosed) && !errors.Is(err1, io.EOF) {
		return err1
	}
	if err2 != nil && !errors.Is(err2, net.ErrClosed) && !errors.Is(err2, io.EOF) {
		return err2
	}
	return nil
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
