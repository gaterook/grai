package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "grai-d-*")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	return dir
}

func TestDaemonCLIRPCAndConcurrentMCPSessions(t *testing.T) {
	home := shortTempDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan Meta, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, RunConfig{
			HomeDir:                      home,
			DisableSandbox:               true,
			DisableBackgroundUpdateCheck: true,
			OnReady: func(m Meta) {
				readyCh <- m
			},
		})
	}()

	select {
	case meta := <-readyCh:
		if meta.PID == 0 || meta.Address == "" {
			t.Fatalf("unexpected daemon meta: %+v", meta)
		}
	case err := <-errCh:
		t.Fatalf("daemon exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for daemon OnReady")
	}

	// 1. CLI RPC status & open loopback console URL.
	var st ops.StatusReport
	if err := CallCLIIfRunning(ctx, home, "status", nil, &st); err != nil {
		t.Fatalf("CLI status failed: %v", err)
	}
	if !st.Running || st.HomeDir != home {
		t.Fatalf("unexpected status: %+v", st)
	}

	var openRes map[string]string
	if err := CallCLIIfRunning(ctx, home, "open", map[string]string{"screen": "console"}, &openRes); err != nil {
		t.Fatalf("CLI open failed: %v", err)
	}
	if openRes["url"] == "" {
		t.Fatalf("expected non-empty loopback URL from open RPC")
	}

	// 2. Concurrent MCP session multiplexed over the SAME shared daemon socket!
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- ProxyMCPStdioDirect(ctx, home, "codex", "default", inR, outW)
	}()

	initReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2026-07-28",
			"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
		},
	})
	if _, err := inW.Write(append(initReq, '\n')); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(outR)
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read MCP initialize response: %v", err)
	}
	var initResp map[string]any
	if err := json.Unmarshal(line, &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["error"] != nil {
		t.Fatalf("unexpected MCP initialize error: %v", initResp["error"])
	}
	_ = inW.Close()
	<-proxyDone

	// 3. Graceful shutdown via CLI RPC.
	var shut map[string]any
	if err := CallCLIIfRunning(ctx, home, "shutdown", nil, &shut); err != nil {
		t.Fatalf("CLI shutdown failed: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon Run returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("daemon did not exit promptly after shutdown RPC")
	}
}

func TestProxyMCPStdioAutoReconnectAcrossDaemonRestart(t *testing.T) {
	home := shortTempDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	startDaemon := func() (<-chan error, Meta) {
		t.Helper()
		readyCh := make(chan Meta, 1)
		errCh := make(chan error, 1)
		go func() {
			errCh <- Run(ctx, RunConfig{
				HomeDir:                      home,
				DisableSandbox:               true,
				DisableBackgroundUpdateCheck: true,
				OnReady: func(m Meta) {
					readyCh <- m
				},
			})
		}()
		select {
		case m := <-readyCh:
			return errCh, m
		case err := <-errCh:
			t.Fatalf("daemon exited early: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for daemon OnReady")
		}
		return nil, Meta{}
	}

	errCh1, _ := startDaemon()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- ProxyMCPStdioDirect(ctx, home, "codex", "default", inR, outW)
	}()

	br := bufio.NewReader(outR)
	sendRPC := func(id int, method string, params any) map[string]any {
		t.Helper()
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		if _, err := inW.Write(append(req, '\n')); err != nil {
			t.Fatalf("write %s: %v", method, err)
		}
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read %s response: %v", method, err)
		}
		var resp map[string]any
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("decode %s response: %v", method, err)
		}
		if resp["error"] != nil {
			t.Fatalf("unexpected RPC error on %s: %v", method, resp["error"])
		}
		if gotID := int(resp["id"].(float64)); gotID != id {
			t.Fatalf("expected response id %d (no duplicate initialize!), got %d: %s", id, gotID, string(line))
		}
		return resp["result"].(map[string]any)
	}

	// 1. Initialize + initialized + tools/list against daemon #1.
	initRes := sendRPC(1, "initialize", map[string]any{
		"protocolVersion": "2026-07-28",
		"clientInfo":      map[string]any{"name": "codex", "version": "1.0.0"},
	})
	if initRes["protocolVersion"] != "2026-07-28" {
		t.Fatalf("unexpected protocolVersion: %v", initRes["protocolVersion"])
	}
	notif, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized", "params": map[string]any{}})
	if _, err := inW.Write(append(notif, '\n')); err != nil {
		t.Fatal(err)
	}

	tools1 := sendRPC(2, "tools/list", map[string]any{})
	if len(tools1["tools"].([]any)) < 20 {
		t.Fatalf("expected tools before restart, got %d", len(tools1["tools"].([]any)))
	}

	// 2. Restart the daemon cleanly while keeping the EXACT SAME stdio pipes open!
	var shut map[string]any
	if err := CallCLIIfRunning(ctx, home, "shutdown", nil, &shut); err != nil {
		t.Fatalf("shutdown daemon #1: %v", err)
	}
	select {
	case err := <-errCh1:
		if err != nil {
			t.Fatalf("daemon #1 returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("daemon #1 did not stop promptly")
	}

	// Brief pause to prove proxy waits cleanly during daemon downtime instead of exiting!
	time.Sleep(150 * time.Millisecond)
	select {
	case err := <-proxyDone:
		t.Fatalf("ProxyMCPStdioDirect exited during daemon restart instead of reconnecting: %v", err)
	default:
	}

	errCh2, _ := startDaemon()

	// 3. Subsequent tools/list and grai_status succeed seamlessly over the EXACT SAME stdio pipes!
	tools2 := sendRPC(3, "tools/list", map[string]any{})
	if len(tools2["tools"].([]any)) < 20 {
		t.Fatalf("expected tools after reconnect, got %d", len(tools2["tools"].([]any)))
	}
	statusRes := sendRPC(4, "tools/call", map[string]any{
		"name":      "grai_status",
		"arguments": map[string]any{},
	})
	if statusRes["isError"] == true {
		t.Fatalf("grai_status failed after reconnect: %+v", statusRes)
	}

	_ = inW.Close()
	select {
	case err := <-proxyDone:
		if err != nil {
			t.Fatalf("ProxyMCPStdioDirect exited with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ProxyMCPStdioDirect did not exit after host stdin closed")
	}

	_ = CallCLIIfRunning(ctx, home, "shutdown", nil, &shut)
	select {
	case <-errCh2:
	case <-time.After(5 * time.Second):
		t.Fatalf("daemon #2 did not exit after shutdown")
	}
}
