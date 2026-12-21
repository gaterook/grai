package neo4j

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// panicConn is a server connection whose methods panic, as a broken
// connection from another package might.
type panicConn struct {
	net.Conn
	mode string
}

func (c panicConn) Read(p []byte) (int, error) {
	if c.mode == "read" {
		panic("read")
	}
	return c.Conn.Read(p)
}

func (c panicConn) Write(p []byte) (int, error) {
	if c.mode == "write" {
		panic("write")
	}
	return c.Conn.Write(p)
}

func (c panicConn) Close() error {
	c.Conn.Close()
	if c.mode == "close" {
		panic("close")
	}
	return nil
}

// TestRelayPanics runs, in a child process each, a call whose server
// connection panics in the relay's goroutines. The child must end normally:
// the relay turns each panic into the call's refusal.
func TestRelayPanics(t *testing.T) {
	if mode := os.Getenv("GRAI_NEO4J_PANIC"); mode != "" {
		panicChild(t, mode)
		return
	}
	for _, mode := range []string{"dial", "read", "write", "close"} {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRelayPanics$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "GRAI_NEO4J_PANIC="+mode)
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || cmd.ProcessState.ExitCode() != 0 || !bytes.Contains(out, []byte("relay survived "+mode)) {
			t.Fatalf("%s: %v\n%s", mode, err, out[max(0, len(out)-2000):])
		}
	}
}

func panicChild(t *testing.T, mode string) {
	f := (&boltServer{}).start(t)
	w := f.session()
	dial := w.Dial
	w.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
		if mode == "dial" {
			panic("dial")
		}
		c, err := dial(ctx, addr)
		if err != nil {
			return nil, err
		}
		return panicConn{c, mode}, nil
	}
	s, err := parseSettings(demo())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c, err := open(ctx, w, s, testLimits, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.lookup("demo", "test", "RETURN 1 AS x", nil, 1)
	c.close()
	switch {
	case mode == "close" && err != nil:
		t.Fatalf("the read failed: %v", err)
	case mode != "close" && (!errors.Is(err, errRelay) || !errors.Is(c.guard.refusal(), errRelay)):
		t.Fatalf("the call failed with %v, refusal %v", err, c.guard.refusal())
	case mode == "close" && !errors.Is(c.guard.refusal(), errRelay):
		t.Fatalf("refusal %v", c.guard.refusal())
	}
	fmt.Println("relay survived", mode)
}
