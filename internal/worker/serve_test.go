package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

type refuseCallbacks struct{}

func (refuseCallbacks) HandleNotification(string, json.RawMessage) {}
func (refuseCallbacks) HandleRequest(context.Context, string, json.RawMessage) (any, error) {
	return nil, errors.New("no callbacks in this test")
}

// TestServeKeepsPrintsOffTheFrames runs Serve in a child process whose driver
// prints during a call, as go-ora prints each query's ID. The core drops a
// line of its frame stream that is not a frame, and a print in the middle of
// a frame breaks the frame.
func TestServeKeepsPrintsOffTheFrames(t *testing.T) {
	if os.Getenv("GRAI_TEST_SERVE_PRINTS") == "1" {
		d := serveTestDriver()
		d.Execute = func(context.Context, Session, gpp.ExecuteParams) (gpp.ToolResult, error) {
			fmt.Println("query ID: 1")
			return gpp.ToolResult{}, nil
		}
		Serve(`[{"id":"a","tools":[{"name":"read"}]}]`, map[string]Driver{"a": d})
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeKeepsPrintsOffTheFrames$")
	cmd.Env = append(os.Environ(), "GRAI_TEST_SERVE_PRINTS=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var stray atomic.Int32
	peer := gpp.NewPeer(stdout, stdin, refuseCallbacks{}, gpp.PeerOptions{OnStrayLine: func(string) { stray.Add(1) }}).Start()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	hello := gpp.HelloParams{Protocol: gpp.ProtocolVersion}
	hello.Core.ConnectorAPI = gpp.ConnectorAPIVersion
	for _, step := range []struct {
		method string
		params any
	}{
		{gpp.MethodHostHello, hello},
		{gpp.MethodPluginLoad, gpp.LoadParams{Generation: "one", DataDir: t.TempDir()}},
		{gpp.MethodConnectorExecute, gpp.ExecuteParams{Generation: "one", Connection: gpp.ConnectionConfig{Type: "a"}, CallToken: "ok", Tool: "read"}},
	} {
		if _, err := peer.Call(ctx, step.method, step.params); err != nil {
			t.Fatalf("%s: %v", step.method, err)
		}
	}
	peer.Close()
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v: %s", err, stderr.String())
	}
	if stray.Load() != 0 {
		t.Fatal("the driver's print reached the frame stream")
	}
	if !strings.Contains(stderr.String(), "query ID: 1") {
		t.Fatalf("the driver's print is not on standard error: %q", stderr.String())
	}
}
