package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

// The bridge tests play both ends of `grai mcp`: the AI host on the bridge's stdin and
// stdout, and a fake daemon listening where the daemon of a temporary home would. They
// never start GRAI, and never reach a running daemon or open anything.

const bridgeTestWait = 5 * time.Second

const retryMessage = "GRAI daemon restarted; please retry"

func TestInflightTable(t *testing.T) {
	request := func(id string) inflightRequest {
		return inflightRequest{id: id, idRaw: json.RawMessage(id), method: "tools/call", toolName: "grai_status"}
	}
	ids := func(reqs []inflightRequest) []string {
		out := make([]string, 0, len(reqs))
		for _, r := range reqs {
			out = append(out, r.id)
		}
		return out
	}

	var table inflightTable
	for i := range 10000 {
		id := strconv.Itoa(i)
		table.add(request(id))
		table.answered(id)
	}
	if got := table.drain(); len(got) != 0 {
		t.Fatalf("%d answered requests are still held", len(got))
	}

	// An id the host uses again after its answer is held once, so a reconnect cannot
	// replay or fail it twice. So is an id used again before its answer.
	table.add(request("1"))
	table.answered("1")
	table.add(request("1"))
	if got := ids(table.drain()); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("held %v, want [1]", got)
	}
	table.add(request("2"))
	table.add(request("2"))
	if got := ids(table.drain()); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("held %v, want [2]", got)
	}

	// The daemon never answers a cancelled request, so nothing holds it.
	table.add(request("7"))
	table.cancelled("7")
	if !table.empty() {
		t.Fatal("a cancelled request is still held")
	}
	if got := table.drain(); len(got) != 0 {
		t.Fatalf("drain returned the cancelled request: %v", ids(got))
	}

	// drain returns what is left in arrival order, whatever the ids, and empties the table.
	var arrival []string
	for i := range 64 {
		id := strconv.Itoa((i*37 + 11) % 64) // a permutation of 0..63
		if i%3 == 0 {
			id = strconv.Quote("r" + id)
		}
		arrival = append(arrival, id)
		table.add(request(id))
	}
	table.answered(arrival[10])
	table.cancelled(arrival[20])
	want := slices.Concat(arrival[:10], arrival[11:20], arrival[21:])
	if got := ids(table.drain()); !slices.Equal(got, want) {
		t.Fatalf("drain order\n got %v\nwant %v", got, want)
	}
	if !table.empty() {
		t.Fatal("drain left requests in the table")
	}
}

func TestBridgeDoesNotReplayCallReadTool(t *testing.T) {
	home := shortTempDir(t)
	daemon := startFakeDaemon(t, home)
	bridge := startTestBridge(t, home)
	first := daemon.accept(t)
	initialize(t, bridge, first)

	bridge.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_read_tool","arguments":{"connection":"shop-db","tool":"sql_query","arguments":{"sql":"select 1"}}}}`)
	first.expect(t, "tools/call", "2")
	first.close() // The daemon goes away after it got the call, before it answers.

	second := daemon.accept(t)
	reinitialize(t, second)
	bridge.send(t, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if f := second.read(t); f.Method != "ping" {
		t.Fatalf("the restarted daemon got %s: the bridge ran the interrupted call_read_tool again", f.line)
	}
	second.reply(t, "3", `{}`)

	if f := bridge.next(t); f.id() != "2" || f.Error == nil || f.Error.Message != retryMessage {
		t.Fatalf("the host got %s, want the retry error for call 2", f.line)
	}
	if f := bridge.next(t); f.id() != "3" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to ping 3", f.line)
	}
	if rest := bridge.hangUp(t, 2*time.Second); len(rest) != 0 {
		t.Fatalf("the host got more frames: %v", frameLines(rest))
	}
}

func TestBridgeExitsAfterHostCloseWithCancelledRequest(t *testing.T) {
	home := shortTempDir(t)
	daemon := startFakeDaemon(t, home)
	bridge := startTestBridge(t, home)
	conn := daemon.accept(t)
	initialize(t, bridge, conn)

	bridge.send(t, toolCall(5, "call_tool"))
	conn.expect(t, "tools/call", "5")
	bridge.send(t, cancelRequest(5))
	if f := conn.expect(t, "notifications/cancelled", ""); cancelledRequestID(f.Params) != "5" {
		t.Fatalf("the daemon got %s, want the cancellation of request 5", f.line)
	}
	// The daemon never answers the cancelled call and keeps its connection open.
	if rest := bridge.hangUp(t, 2*time.Second); len(rest) != 0 {
		t.Fatalf("the host got more frames: %v", frameLines(rest))
	}
}

func TestBridgeForgetsCancelledRequests(t *testing.T) {
	home := shortTempDir(t)
	daemon := startFakeDaemon(t, home)
	bridge := startTestBridge(t, home)
	first := daemon.accept(t)
	initialize(t, bridge, first)

	// A late answer to a cancelled request still reaches the host, which ignores it.
	bridge.send(t, toolCall(4, "call_tool"))
	first.expect(t, "tools/call", "4")
	bridge.send(t, cancelRequest(4))
	first.expect(t, "notifications/cancelled", "")
	first.reply(t, "4", `{"content":[],"isError":false}`)
	if f := bridge.next(t); f.id() != "4" || f.Result == nil {
		t.Fatalf("the host got %s, want the late answer to call 4", f.line)
	}

	// A cancelled request is neither replayed nor failed after a reconnect, even one the
	// bridge would send again (tools/list only reads).
	bridge.send(t, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
	first.expect(t, "tools/list", "5")
	bridge.send(t, cancelRequest(5))
	first.expect(t, "notifications/cancelled", "")
	first.close()

	second := daemon.accept(t)
	reinitialize(t, second)
	bridge.send(t, `{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if f := second.read(t); f.Method != "ping" {
		t.Fatalf("the restarted daemon got %s, want only the ping: request 5 was cancelled", f.line)
	}
	second.reply(t, "6", `{}`)
	if f := bridge.next(t); f.id() != "6" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to ping 6: request 5 was cancelled", f.line)
	}
	if rest := bridge.hangUp(t, 2*time.Second); len(rest) != 0 {
		t.Fatalf("the host got more frames: %v", frameLines(rest))
	}
}

func TestBridgeAnswersReusedIDOnceAfterReconnect(t *testing.T) {
	home := shortTempDir(t)
	daemon := startFakeDaemon(t, home)
	bridge := startTestBridge(t, home)
	first := daemon.accept(t)
	initialize(t, bridge, first)

	bridge.send(t, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	first.expect(t, "tools/list", "7")
	first.reply(t, "7", `{"tools":[]}`)
	if f := bridge.next(t); f.id() != "7" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to tools/list 7", f.line)
	}

	// The host uses id 7 again, and the daemon goes away before it answers.
	bridge.send(t, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	first.expect(t, "tools/list", "7")
	first.close()

	second := daemon.accept(t)
	reinitialize(t, second)
	second.expect(t, "tools/list", "7") // tools/list only reads, so the bridge sends it again
	second.reply(t, "7", `{"tools":[]}`)
	if f := bridge.next(t); f.id() != "7" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to the second tools/list 7", f.line)
	}
	bridge.send(t, `{"jsonrpc":"2.0","id":8,"method":"ping"}`)
	if f := second.read(t); f.Method != "ping" {
		t.Fatalf("the restarted daemon got %s: the bridge sent request 7 twice", f.line)
	}
	second.reply(t, "8", `{}`)
	if f := bridge.next(t); f.id() != "8" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to ping 8: request 7 was answered once", f.line)
	}
	if rest := bridge.hangUp(t, 2*time.Second); len(rest) != 0 {
		t.Fatalf("the host got more frames: %v", frameLines(rest))
	}
}

func TestBridgeReplaysReadOnlyRequestOnce(t *testing.T) {
	home := shortTempDir(t)
	daemon := startFakeDaemon(t, home)
	bridge := startTestBridge(t, home)
	first := daemon.accept(t)
	initialize(t, bridge, first)

	bridge.send(t, toolCall(4, "grai_status"))
	first.expect(t, "tools/call", "4")
	first.close()

	second := daemon.accept(t)
	reinitialize(t, second)
	second.expect(t, "tools/call", "4") // grai_status only reads GRAI's state: sent again
	second.close()                      // and this daemon goes away too before it answers

	third := daemon.accept(t)
	reinitialize(t, third)
	bridge.send(t, `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	if f := third.read(t); f.Method != "ping" {
		t.Fatalf("the third daemon got %s: the bridge sends a request again only once", f.line)
	}
	third.reply(t, "5", `{}`)
	if f := bridge.next(t); f.id() != "4" || f.Error == nil || f.Error.Message != retryMessage {
		t.Fatalf("the host got %s, want the retry error for call 4", f.line)
	}
	if f := bridge.next(t); f.id() != "5" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to ping 5", f.line)
	}
	if rest := bridge.hangUp(t, 2*time.Second); len(rest) != 0 {
		t.Fatalf("the host got more frames: %v", frameLines(rest))
	}
}

const (
	initializeRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-host","version":"1.0.0"}}}`
	initializeResult  = `{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake-daemon","version":"0"}}`
)

// initialize runs MCP's handshake from the host through the bridge to daemon c.
func initialize(t *testing.T, b *testBridge, c *fakeDaemonConn) {
	t.Helper()
	b.send(t, initializeRequest)
	c.expect(t, "initialize", "1")
	c.reply(t, "1", initializeResult)
	if f := b.next(t); f.id() != "1" || f.Result == nil {
		t.Fatalf("the host got %s, want the answer to initialize", f.line)
	}
	b.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	c.expect(t, "notifications/initialized", "")
}

// reinitialize plays a restarted daemon's side of the handshake that the bridge
// replays when it reconnects. The host sees none of it.
func reinitialize(t *testing.T, c *fakeDaemonConn) {
	t.Helper()
	c.expect(t, "initialize", "1")
	c.reply(t, "1", initializeResult)
	c.expect(t, "notifications/initialized", "")
}

func toolCall(id int, tool string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, id, tool)
}

func cancelRequest(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d,"reason":"the person stopped it"}}`, id)
}

// rpcFrame is one JSON-RPC message as the host or the daemon receives it.
type rpcFrame struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	line string
}

func (f rpcFrame) id() string { return normalizeRPCID(f.ID) }

func decodeFrame(t *testing.T, line []byte) rpcFrame {
	t.Helper()
	var f rpcFrame
	if err := json.Unmarshal(line, &f); err != nil {
		t.Fatalf("decode %q: %v", line, err)
	}
	f.line = strings.TrimSpace(string(line))
	return f
}

func frameLines(frames []rpcFrame) []string {
	out := make([]string, 0, len(frames))
	for _, f := range frames {
		out = append(out, f.line)
	}
	return out
}

// fakeDaemon listens on the daemon address of a temporary home and hands each
// connection to the test, which plays the daemon's side frame by frame.
type fakeDaemon struct {
	conns chan net.Conn
}

func startFakeDaemon(t *testing.T, home string) *fakeDaemon {
	t.Helper()
	// The bridge reconnects only while the bind lock file exists: without it, GRAI is
	// being uninstalled.
	lock, err := platform.AcquireBindLock(home)
	if err != nil {
		t.Fatal(err)
	}
	_ = lock.Close()
	ln, _, err := platform.ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDaemon{conns: make(chan net.Conn)}
	var (
		mu  sync.Mutex
		all []net.Conn
	)
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			all = append(all, c)
			mu.Unlock()
			select {
			case d.conns <- c:
			case <-stop:
				return
			}
		}
	}()
	// Registered before the bridge's cleanup, so this runs after the bridge stopped.
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
		<-stopped
		mu.Lock()
		defer mu.Unlock()
		for _, c := range all {
			_ = c.Close()
		}
	})
	return d
}

type fakeDaemonConn struct {
	conn net.Conn
	br   *bufio.Reader
}

// accept returns the bridge's next connection after checking its handshake.
func (d *fakeDaemon) accept(t *testing.T) *fakeDaemonConn {
	t.Helper()
	select {
	case conn := <-d.conns:
		c := &fakeDaemonConn{conn: conn, br: bufio.NewReader(conn)}
		var hs handshakeMsg
		if line := c.readLine(t); json.Unmarshal(line, &hs) != nil || hs.Channel != "mcp" {
			t.Fatalf("the bridge's handshake was %q", line)
		}
		return c
	case <-time.After(bridgeTestWait):
		t.Fatal("the bridge did not connect to the daemon")
		return nil
	}
}

func (c *fakeDaemonConn) readLine(t *testing.T) []byte {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(bridgeTestWait))
	line, err := c.br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the daemon got nothing from the bridge: %v", err)
	}
	return line
}

// read returns the next frame the bridge sent to the daemon.
func (c *fakeDaemonConn) read(t *testing.T) rpcFrame {
	t.Helper()
	return decodeFrame(t, c.readLine(t))
}

// expect reads the next frame and checks its method and id ("" for a notification).
func (c *fakeDaemonConn) expect(t *testing.T, method, id string) rpcFrame {
	t.Helper()
	f := c.read(t)
	if f.Method != method || f.id() != id {
		t.Fatalf("the daemon got %s, want %s with id %q", f.line, method, id)
	}
	return f
}

// reply answers request id with result.
func (c *fakeDaemonConn) reply(t *testing.T, id, result string) {
	t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(bridgeTestWait))
	if _, err := fmt.Fprintf(c.conn, `{"jsonrpc":"2.0","id":%s,"result":%s}`+"\n", id, result); err != nil {
		t.Fatalf("answer %s: %v", id, err)
	}
}

// close makes this daemon go away without answering what it got.
func (c *fakeDaemonConn) close() {
	_ = c.conn.Close()
}

// testBridge runs the bridge for a temporary home over pipes, as an AI host runs
// `grai mcp`.
type testBridge struct {
	stdin  *io.PipeWriter
	lines  chan []byte
	exited chan struct{}
	err    error
}

func startTestBridge(t *testing.T, home string) *testBridge {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	b := &testBridge{stdin: inW, lines: make(chan []byte, 32), exited: make(chan struct{})}
	go func() {
		defer close(b.exited)
		b.err = proxyMCPStdio(ctx, mcpProxyOptions{
			homeDir:         home,
			clientName:      "test-host",
			endpointSlug:    "default",
			reconnectBudget: 3 * time.Second,
		}, inR, outW)
		_ = outW.Close()
	}()
	stop := make(chan struct{})
	go func() {
		defer close(b.lines)
		br := bufio.NewReader(outR)
		for {
			line, err := br.ReadBytes('\n')
			if err != nil {
				return
			}
			select {
			case b.lines <- line:
			case <-stop:
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		close(stop)
		_ = inW.Close()
		_ = outR.Close()
		// A reconnect in progress waits up to 5 s for the replayed initialize.
		select {
		case <-b.exited:
		case <-time.After(2 * bridgeTestWait):
			t.Error("the bridge did not stop")
		}
	})
	return b
}

// send writes one frame to the bridge's stdin.
func (b *testBridge) send(t *testing.T, frame string) {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(b.stdin, frame+"\n")
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("send %s: %v", frame, err)
		}
	case <-time.After(bridgeTestWait):
		t.Fatalf("the bridge did not read %s", frame)
	}
}

// next returns the next frame the bridge wrote to the host.
func (b *testBridge) next(t *testing.T) rpcFrame {
	t.Helper()
	select {
	case line, ok := <-b.lines:
		if !ok {
			t.Fatal("the bridge stopped writing to the host")
		}
		return decodeFrame(t, line)
	case <-time.After(bridgeTestWait):
		t.Fatal("the bridge wrote nothing to the host")
		return rpcFrame{}
	}
}

// hangUp closes the host's end of stdin, checks that the bridge returns within limit
// without an error, and returns the frames it wrote to the host meanwhile.
func (b *testBridge) hangUp(t *testing.T, limit time.Duration) []rpcFrame {
	t.Helper()
	_ = b.stdin.Close()
	select {
	case <-b.exited:
	case <-time.After(limit):
		t.Fatalf("the bridge did not return within %s after the host closed stdin", limit)
	}
	if b.err != nil {
		t.Fatalf("the bridge returned %v", b.err)
	}
	var rest []rpcFrame
	for line := range b.lines {
		rest = append(rest, decodeFrame(t, line))
	}
	return rest
}
