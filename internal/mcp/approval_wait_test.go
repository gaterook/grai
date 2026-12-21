package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
)

// pipeClient is an MCP client of a session served over pipes.
type pipeClient struct {
	t     *testing.T
	w     *io.PipeWriter
	lines chan map[string]any
	done  chan error
}

// startPipeSession serves a session of eng over pipes until ctx ends or the client stops
// writing.
func startPipeSession(t *testing.T, ctx context.Context, eng *ops.Engine, opts SessionOptions) *pipeClient {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	pc := &pipeClient{t: t, w: c2sW, lines: make(chan map[string]any, 256), done: make(chan error, 1)}
	go func() {
		err := ServeSession(ctx, eng, nil, c2sR, s2cW, opts)
		_ = s2cW.Close()
		pc.done <- err
	}()
	go func() {
		reader := bufio.NewReader(s2cR)
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				close(pc.lines)
				return
			}
			var msg map[string]any
			_ = json.Unmarshal(line, &msg)
			pc.lines <- msg
		}
	}()
	t.Cleanup(func() { _ = c2sW.Close() })
	return pc
}

func (pc *pipeClient) write(msg map[string]any) {
	pc.t.Helper()
	msg["jsonrpc"] = "2.0"
	b, _ := json.Marshal(msg)
	if _, err := pc.w.Write(append(b, '\n')); err != nil {
		pc.t.Fatal(err)
	}
}

func (pc *pipeClient) call(id any, tool string, args map[string]any) {
	pc.t.Helper()
	pc.write(map[string]any{"id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
}

// next returns the next message, which must come within d.
func (pc *pipeClient) next(d time.Duration) map[string]any {
	pc.t.Helper()
	select {
	case msg, ok := <-pc.lines:
		if !ok {
			pc.t.Fatal("the session ended")
		}
		return msg
	case <-time.After(d):
		pc.t.Fatalf("no answer within %s", d)
	}
	return nil
}

// answer returns the next message, which must answer id within d.
func (pc *pipeClient) answer(id any, d time.Duration) map[string]any {
	pc.t.Helper()
	msg := pc.next(d)
	if fmt.Sprint(msg["id"]) != fmt.Sprint(id) || msg["error"] != nil {
		pc.t.Fatalf("expected the answer to %v, got %v", id, msg)
	}
	return msg
}

// structured returns the structured result of the next message, the answer to id.
func (pc *pipeClient) structured(id any, d time.Duration) map[string]any {
	pc.t.Helper()
	res, _ := pc.answer(id, d)["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	if sc == nil || res["isError"] == true {
		pc.t.Fatalf("answer to %v: %v", id, res)
	}
	return sc
}

// quiet fails when a message comes within d.
func (pc *pipeClient) quiet(d time.Duration) {
	pc.t.Helper()
	select {
	case msg, ok := <-pc.lines:
		if ok {
			pc.t.Fatalf("unexpected message: %v", msg)
		}
	case <-time.After(d):
	}
}

func (pc *pipeClient) initialize(name string) {
	pc.t.Helper()
	pc.write(map[string]any{"id": "init", "method": "initialize", "params": map[string]any{"protocolVersion": "2026-07-28", "clientInfo": map[string]any{"name": name, "version": "1"}}})
	pc.answer("init", 10*time.Second)
	pc.write(map[string]any{"method": "notifications/initialized"})
}

// pendingApproval asks for the approval of a new connection and returns its handle.
func (pc *pipeClient) pendingApproval(name string) string {
	pc.t.Helper()
	pc.call("draft-"+name, "create_connection_draft", map[string]any{"name": name, "type": "postgres", "env": "dev",
		"config": map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}}})
	draft := pc.structured("draft-"+name, 10*time.Second)
	pc.call("commit-"+name, "commit_connection_draft", map[string]any{"draft_id": draft["id"]})
	handle, _ := pc.structured("commit-"+name, 10*time.Second)["handle"].(string)
	if handle == "" {
		pc.t.Fatal("no pending approval")
	}
	return handle
}

// approveInGRAI approves handle as the person does in GRAI's page.
func approveInGRAI(t *testing.T, eng *ops.Engine, handle string) {
	t.Helper()
	ctx := context.Background()
	ap, err := eng.GetApproval(ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	digest := eng.BuildApprovalCardInFull(ctx, ap).Digest
	if len(digest) < 12 {
		t.Fatalf("no digest for %s", handle)
	}
	approveAsPerson(t, ctx, eng, handle, digest[:12], "")
}

func openWaitEngine(t *testing.T) *ops.Engine {
	t.Helper()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	return eng
}

// G-13 (critique M4): a long approval_status runs beside the session's queue. Requests
// queued behind it, the card's status polls and ping are answered at once, and none of
// them cuts the wait short.
func TestApprovalWaitDoesNotHoldTheSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	var gate atomic.Pointer[chan struct{}]
	pc := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "codex", EndpointSlug: "default",
		OnActiveCallInc: func() {
			if ch := gate.Swap(nil); ch != nil {
				<-*ch
			}
		}})
	pc.initialize("codex")
	handle := pc.pendingApproval("wait-db")

	// Hold the loop in request 10, so the wait and tools/list are queued behind it.
	release := make(chan struct{})
	gate.Store(&release)
	pc.call(10, "grai_status", map[string]any{})
	pc.call(11, "approval_status", map[string]any{"handle": handle, "wait_seconds": 30})
	pc.write(map[string]any{"id": 12, "method": "tools/list"})
	pc.quiet(200 * time.Millisecond)
	pc.write(map[string]any{"id": 13, "method": "ping"})
	pc.answer(13, time.Second) // ping is answered while the loop is busy
	close(release)
	pc.answer(10, 5*time.Second)
	pc.answer(12, 2*time.Second) // queued when the wait started, answered at once

	// The card's status polls, and a ping, during the model's wait.
	for id := 14; id < 17; id++ {
		pc.call(id, "approval_status", map[string]any{"handle": handle})
		if st := pc.structured(id, 2*time.Second)["status"]; st != "pending" {
			t.Fatalf("status poll %d: %v", id, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
	pc.write(map[string]any{"id": 17, "method": "ping"})
	pc.answer(17, time.Second)
	pc.quiet(200 * time.Millisecond) // the wait goes on

	approveInGRAI(t, eng, handle)
	if st := pc.structured(11, 5*time.Second)["status"]; st == "pending" {
		t.Fatalf("the wait answered %v after the approval", st)
	}
	pc.write(map[string]any{"id": 18, "method": "ping"})
	pc.answer(18, time.Second) // the wait was answered once
}

// Waits beside the loop end with the session, unanswered, and leave no call counted.
func TestApprovalWaitsEndWithTheSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	var calls atomic.Int32
	pc := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "codex", EndpointSlug: "default",
		OnActiveCallInc: func() { calls.Add(1) }, OnActiveCallDec: func() { calls.Add(-1) }})
	pc.initialize("codex")
	handle := pc.pendingApproval("end-db")
	pc.call(20, "approval_status", map[string]any{"handle": handle, "waitSeconds": 30})
	pc.quiet(200 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected the wait to count as one call, got %d", n)
	}
	cancel()
	select {
	case <-pc.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the session did not end with its context")
	}
	for msg := range pc.lines {
		t.Fatalf("a wait was answered after the session ended: %v", msg)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("calls still counted after the session: %d", n)
	}
}

// A client that stops writing still gets the answer of the wait it asked for.
func TestApprovalWaitIsAnsweredAfterTheClientStopsWriting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	pc := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "codex", EndpointSlug: "default"})
	pc.initialize("codex")
	handle := pc.pendingApproval("eof-db")
	pc.call(30, "approval_status", map[string]any{"handle": handle, "wait_seconds": 30})
	pc.quiet(200 * time.Millisecond)
	_ = pc.w.Close()
	pc.quiet(200 * time.Millisecond)
	approveInGRAI(t, eng, handle)
	if st := pc.structured(30, 5*time.Second)["status"]; st == "pending" {
		t.Fatalf("the wait answered %v after the approval", st)
	}
	select {
	case err := <-pc.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session did not end after its last answer")
	}
}

// At most maxWaitsBeside waits run beside the loop; one more gives the status at once.
func TestApprovalWaitsBesideTheLoopAreBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := openWaitEngine(t)
	pc := startPipeSession(t, ctx, eng, SessionOptions{ClientName: "codex", EndpointSlug: "default"})
	pc.initialize("codex")
	handle := pc.pendingApproval("many-db")
	for id := range maxWaitsBeside + 1 {
		pc.call(100+id, "approval_status", map[string]any{"handle": handle, "wait_seconds": 30})
	}
	if st := pc.structured(100+maxWaitsBeside, 2*time.Second)["status"]; st != "pending" {
		t.Fatalf("the extra wait answered %v", st)
	}
	pc.quiet(200 * time.Millisecond)
	approveInGRAI(t, eng, handle)
	seen := map[string]bool{}
	for range maxWaitsBeside {
		msg := pc.next(5 * time.Second)
		seen[fmt.Sprint(msg["id"])] = true
	}
	for id := range maxWaitsBeside {
		if !seen[fmt.Sprint(100+id)] {
			t.Fatalf("wait %d was not answered: %v", 100+id, seen)
		}
	}

	// Answered waits make room again.
	next := pc.pendingApproval("more-db")
	pc.call(200, "approval_status", map[string]any{"handle": next, "wait_seconds": 30})
	pc.quiet(300 * time.Millisecond)
	approveInGRAI(t, eng, next)
	if st := pc.structured(200, 5*time.Second)["status"]; st == "pending" {
		t.Fatalf("the wait answered %v after the approval", st)
	}
}
