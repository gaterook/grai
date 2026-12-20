package platform

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// helperEnv makes the test binary act as a helper child process instead of
// running tests. Its value names what the child does.
const helperEnv = "GRAI_PLATFORM_TEST_HELPER"

// errTestOpener is what OpenBrowser returns in tests. No test may hand a link
// to the real system opener: one that needs the opener's code path sets
// openURL to systemOpenURL itself, with a fake program behind it.
var errTestOpener = errors.New("platform tests: the system opener is disabled")

func testOpener(string) error { return errTestOpener }

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		os.Exit(runHelper(mode))
	}
	openURL = testOpener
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
	case "serve-daemon":
		// Listen on the daemon endpoint of the home in the first argument and
		// keep accepted connections open until stdin closes.
		ln, _, err := ListenDaemon(helperArg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		go func() {
			var conns []net.Conn
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				conns = append(conns, conn)
			}
		}()
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = ln.Close()
		return 0
	case "dial-daemon":
		// Connect to the daemon endpoint of the home in the first argument and
		// stay connected until stdin closes.
		conn, err := DialDaemon(helperArg(0), 10*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = conn.Close()
		return 0
	case "dial-tcp":
		// Connect to the TCP address in the first argument and stay connected
		// until stdin closes.
		conn, err := net.Dial("tcp", helperArg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = conn.Close()
		return 0
	case "dial-unix":
		// Connect to the Unix socket in the first argument and stay connected
		// until stdin closes.
		conn, err := net.Dial("unix", helperArg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = conn.Close()
		return 0
	default:
		if h, ok := extraHelpers[mode]; ok {
			return h()
		}
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		return 2
	}
}

// helperArg returns the i-th argument that startHelper passed to the helper.
func helperArg(i int) string {
	if len(os.Args) < 3+i {
		return ""
	}
	return os.Args[2+i]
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
	return startHelperWith(t, mode, wantReady, nil, args...)
}

// startHelperWith is startHelper with a function that adjusts the command
// before it starts, such as to run it as another user.
func startHelperWith(t *testing.T, mode string, wantReady bool, adjust func(*exec.Cmd), args ...string) *helperProcess {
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
	if adjust != nil {
		adjust(cmd)
	}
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
