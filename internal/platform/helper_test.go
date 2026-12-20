package platform

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// helperEnv makes the test binary act as a helper child process instead of
// running tests. Its value names what the child does.
const helperEnv = "GRAI_PLATFORM_TEST_HELPER"

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		os.Exit(runHelper(mode))
	}
	os.Exit(m.Run())
}

func runHelper(mode string) int {
	switch mode {
	case "wait-stdin":
		// Say "ready", then stay alive until the parent closes stdin.
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	case "exit":
		return 0
	default:
		if h, ok := extraHelpers[mode]; ok {
			return h()
		}
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		return 2
	}
}

// extraHelpers lets OS-specific test files add helper modes.
var extraHelpers = map[string]func() int{}

// helperProcess is a running helper child.
type helperProcess struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

// startHelper starts this test binary as a helper in the given mode with the
// given arguments, waits for its "ready" line when wantReady is set, and ends
// the child when the test ends.
func startHelper(t *testing.T, mode string, wantReady bool, args ...string) *helperProcess {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, append([]string{"-test.run=^$"}, args...)...)
	cmd.Env = append(os.Environ(), helperEnv+"="+mode)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &helperProcess{cmd: cmd, stdin: stdin}
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	if wantReady {
		lines := make(chan string, 1)
		go func() {
			line, _ := bufio.NewReader(stdout).ReadString('\n')
			lines <- strings.TrimSpace(line)
		}()
		select {
		case line := <-lines:
			if line != "ready" {
				t.Fatalf("helper said %q, want ready", line)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("helper did not start")
		}
	}
	return h
}

// stop ends the helper by closing its stdin and waits for it.
func (h *helperProcess) stop() error {
	_ = h.stdin.Close()
	return h.cmd.Wait()
}
