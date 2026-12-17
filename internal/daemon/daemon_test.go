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
