package gpp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestPumpStderrReadsEveryLineToItsEnd(t *testing.T) {
	// The scanner that read a host's standard error stopped at the first line
	// over 64 KiB. The host's next write then blocked for good, and with it
	// the call that wrote.
	input := "first\r\n\n" + strings.Repeat("x", 1<<20) + "\nafter\n" +
		strings.Repeat("y", maxStderrLine-1) + "\n" + strings.Repeat("z", maxStderrLine) + "\nlast"
	var lines []string
	r := &countingReader{r: strings.NewReader(input)}
	pumpStderr("host", r, func(specID, line string) {
		if specID != "host" {
			t.Errorf("a line of %q", specID)
		}
		lines = append(lines, line)
	})
	want := []string{"first", "", strings.Repeat("x", maxStderrLine) + stderrCutMark, "after",
		strings.Repeat("y", maxStderrLine-1), strings.Repeat("z", maxStderrLine) + stderrCutMark, "last"}
	if r.n != len(input) {
		t.Fatalf("read %d of %d bytes", r.n, len(input))
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines, want %d", len(lines), len(want))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d has %d bytes and ends with %q, want %d bytes", i, len(lines[i]), lines[i][max(len(lines[i])-12, 0):], len(want[i]))
		}
	}
	// Without a callback, as in production, everything is read as well.
	r = &countingReader{r: strings.NewReader(input)}
	pumpStderr("host", r, nil)
	if r.n != len(input) {
		t.Fatalf("without a callback, read %d of %d bytes", r.n, len(input))
	}
}

// noisyLines is how many short lines a noisy host writes after its long one.
const noisyLines = 1000

// TestHostKeepsAnsweringAfterLongStderrLines runs a host in a child process
// whose every answer follows a line of 1 MiB and then short lines on its
// standard error, which the parent reads with pumpStderr, as the core does.
func TestHostKeepsAnsweringAfterLongStderrLines(t *testing.T) {
	if os.Getenv("GRAI_GPP_TEST_NOISY_HOST") == "1" {
		serveNoisyHost()
		os.Exit(0)
	}
	for _, collect := range []bool{false, true} {
		t.Run(fmt.Sprintf("callback=%v", collect), func(t *testing.T) {
			var mu sync.Mutex
			var lines []string
			var cb func(string, string)
			if collect {
				cb = func(_, line string) {
					mu.Lock()
					defer mu.Unlock()
					lines = append(lines, line)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHostKeepsAnsweringAfterLongStderrLines$")
			cmd.Env = append(os.Environ(), "GRAI_GPP_TEST_NOISY_HOST=1")
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			stderr, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pumped := make(chan struct{})
			go func() {
				defer close(pumped)
				pumpStderr("noisy", stderr, cb)
			}()
			peer := NewPeer(stdout, stdin, funcHandler{req: func(context.Context, string, json.RawMessage) (any, error) {
				return nil, errors.New("no callbacks")
			}}, PeerOptions{}).Start()
			t.Cleanup(func() {
				peer.Close()
				stdin.Close()
				select {
				case <-pumped:
				case <-time.After(10 * time.Second):
					cmd.Process.Kill()
					<-pumped
				}
				cmd.Wait()
			})
			// Each call takes milliseconds; a call that waits for a write
			// nobody reads never answers.
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			const calls = 3
			for call := range calls {
				raw, err := peer.Call(ctx, "noisy", nil)
				if err != nil || string(raw) != fmt.Sprint(call+1) {
					t.Fatalf("call %d: %s %v", call+1, raw, err)
				}
			}
			if !collect {
				return
			}
			peer.Close()
			stdin.Close()
			select {
			case <-pumped:
			case <-time.After(10 * time.Second):
				t.Fatal("standard error did not end after the host exited")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(lines) != calls*(1+noisyLines) {
				t.Fatalf("got %d lines, want %d", len(lines), calls*(1+noisyLines))
			}
			for call := range calls {
				got := lines[call*(1+noisyLines):]
				if got[0] != strings.Repeat("x", maxStderrLine)+stderrCutMark {
					t.Fatalf("call %d: the long line came as %d bytes", call+1, len(got[0]))
				}
				for i := range noisyLines {
					if want := fmt.Sprintf("call %d line %d", call+1, i); got[1+i] != want {
						t.Fatalf("got %q, want %q", got[1+i], want)
					}
				}
			}
		})
	}
}

// serveNoisyHost answers each "noisy" request with its number, after writing
// a line of 1 MiB and then noisyLines short lines to standard error.
func serveNoisyHost() {
	var calls int
	var mu sync.Mutex
	handler := funcHandler{req: func(_ context.Context, method string, _ json.RawMessage) (any, error) {
		if method != "noisy" {
			return nil, errors.New("unknown method")
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		os.Stderr.WriteString(strings.Repeat("x", 1<<20) + "\n")
		var b strings.Builder
		for i := range noisyLines {
			fmt.Fprintf(&b, "call %d line %d\n", calls, i)
		}
		os.Stderr.WriteString(b.String())
		return calls, nil
	}}
	<-NewPeer(os.Stdin, os.Stdout, handler, PeerOptions{HostIDs: true}).Start().Closed()
}
