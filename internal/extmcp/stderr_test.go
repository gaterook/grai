package extmcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// noisyLines is how many short lines a noisy server writes before its long
// line on each call.
const noisyLines = 40

// TestHelperStdioNoisy is a stdio MCP server started by
// TestStdioServerWithLongStderrLinesKeepsAnswering. Before it answers a tool
// call it writes noisyLines short lines, a line of 1 MiB and two more short
// lines to its standard error.
func TestHelperStdioNoisy(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_STDIO_NOISY") != "1" {
		return
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 4096), 4*1024*1024)
	out := json.NewEncoder(os.Stdout)
	answer := func(id json.RawMessage, result any) {
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	calls := 0
	for in.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(in.Bytes(), &msg) != nil || len(msg.ID) == 0 {
			continue
		}
		switch msg.Method {
		case "initialize":
			answer(msg.ID, map[string]any{"protocolVersion": ProtocolVersionLatest, "serverInfo": map[string]any{"name": "noisy", "version": "1"}, "capabilities": map[string]any{"tools": map[string]any{}}})
		case "tools/list":
			answer(msg.ID, map[string]any{"tools": []map[string]any{{"name": "echo", "inputSchema": map[string]any{"type": "object"}}}})
		case "tools/call":
			calls++
			var b strings.Builder
			for i := range noisyLines {
				fmt.Fprintf(&b, "call %d line %d\n", calls, i)
			}
			b.WriteString(strings.Repeat("x", 1<<20) + "\n")
			fmt.Fprintf(&b, "call %d tail 0\r\ncall %d tail 1\n", calls, calls)
			_, _ = os.Stderr.WriteString(b.String())
			answer(msg.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}})
		}
	}
}

func TestStdioServerWithLongStderrLinesKeepsAnswering(t *testing.T) {
	// The scanner that read a server's standard error stopped at the first
	// line over 32 KiB. The server's next write then blocked, and with it
	// every call it served.
	ctx := t.Context()
	cl, err := NewClient(Config{
		Name: "noisy", Transport: TransportStdio, Command: os.Args[0], Args: []string{"-test.run=^TestHelperStdioNoisy$"},
		Env: map[string]string{"GO_WANT_HELPER_STDIO_NOISY": "1"}, CallTimeoutSeconds: 20,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	if _, err := cl.ListTools(ctx); err != nil {
		t.Fatal(err)
	}
	const calls = 3
	for call := range calls {
		if res, err := cl.CallTool(ctx, "noisy_echo", json.RawMessage(`{}`)); err != nil || res.IsError {
			t.Fatalf("call %d: %v %+v", call+1, err, res)
		}
	}
	// The last lines are kept, the long one cut. Standard error is read in
	// the background, so wait for the last line the server wrote.
	cl.mu.Lock()
	tr, _ := cl.tr.(*stdioTransport)
	cl.mu.Unlock()
	if tr == nil {
		t.Fatal("no stdio transport")
	}
	last := fmt.Sprintf("call %d tail 1", calls)
	for deadline := time.Now().Add(10 * time.Second); !strings.HasSuffix(tr.stderrSummary(), last); {
		if time.Now().After(deadline) {
			t.Fatalf("the last line never came; kept %d bytes", len(tr.stderrSummary()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	var want []string
	for i := noisyLines + 3 - keptStderrLines; i < noisyLines; i++ {
		want = append(want, fmt.Sprintf("call %d line %d", calls, i))
	}
	want = append(want, strings.Repeat("x", keptStderrBytes), fmt.Sprintf("call %d tail 0", calls), last)
	if got := tr.stderrSummary(); got != strings.Join(want, "\n") {
		t.Fatalf("kept %d lines: %.300q", strings.Count(got, "\n")+1, got)
	}
}
