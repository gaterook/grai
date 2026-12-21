//go:build windows

package platform

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// These tests run only on Windows. Batch 11 runs them on the Windows release
// runners; they gate the release (S-13).

// acceptAll accepts connections on ln until it closes and hands them out.
func acceptAll(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	conns := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				close(conns)
				return
			}
			conns <- conn
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		for conn := range conns {
			_ = conn.Close()
		}
	})
	return conns
}

func TestDialDaemonChecksOwnPipe(t *testing.T) {
	home := t.TempDir()
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	acceptAll(t, ln)
	var facts pipeFacts
	testHookPipeFact = func(f pipeFacts) { facts = f }
	t.Cleanup(func() { testHookPipeFact = nil })

	conn, err := DialDaemon(home, 5*time.Second)
	if err != nil {
		t.Fatalf("DialDaemon refused its own daemon: %v", err)
	}
	defer conn.Close()
	if facts.PIDErr != nil || int(facts.PID) != os.Getpid() {
		t.Fatalf("server PID = %d (%v), want %d", facts.PID, facts.PIDErr, os.Getpid())
	}
	if facts.OwnerErr != nil || !(sameSID(facts.Owner, selfSID()) || sameSID(facts.Owner, administratorsSID)) {
		t.Fatalf("owner = %q (%v), want %q or Administrators", facts.Owner, facts.OwnerErr, selfSID())
	}
	if facts.UserErr != nil || !sameSID(facts.User, selfSID()) {
		t.Fatalf("server user = %q (%v), want %q", facts.User, facts.UserErr, selfSID())
	}
	if pid := DaemonServerPID(conn); pid != os.Getpid() {
		t.Fatalf("DaemonServerPID = %d, want %d", pid, os.Getpid())
	}
}

// A refused connection is closed before anything is sent on it.
func TestDialDaemonRefusesAForeignServer(t *testing.T) {
	home := t.TempDir()
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	conns := acceptAll(t, ln)
	gatherPipeFacts = func(net.Conn) pipeFacts {
		return pipeFacts{PID: 4242, Owner: "S-1-5-21-1111-2222-3333-1002"}
	}
	accountNameOf = func(sid string) string {
		if sid == "S-1-5-21-1111-2222-3333-1002" {
			return `CONTOSO\eve`
		}
		return ""
	}
	t.Cleanup(func() { gatherPipeFacts = pipeServerFacts; accountNameOf = sidAccountName })

	conn, err := DialDaemon(home, 5*time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialDaemon accepted a foreign server")
	}
	if !errors.Is(err, ErrForeignDaemon) || !strings.Contains(err.Error(), `owner CONTOSO\eve`) {
		t.Fatalf("err = %v, want a ForeignDaemonError naming the owner", err)
	}
	select {
	case server := <-conns:
		_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := server.Read(make([]byte, 16))
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("the server read %d bytes (%v), want EOF", n, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw the connection")
	}
}

// A pipe whose DACL leaves this account out cannot be opened: that is
// unverified, not "not running", for dial and for listen alike.
func TestDaemonPipeThisAccountCannotOpen(t *testing.T) {
	home := t.TempDir()
	ln, err := winio.ListenPipe(PipeName(home), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;S-1-5-21-0-0-0-1001)"})
	if err != nil {
		t.Fatal(err)
	}
	acceptAll(t, ln)
	_, err = DialDaemon(home, 2*time.Second)
	var unverified *UnverifiedDaemonError
	if !errors.As(err, &unverified) || unverified.Reason != "this account cannot open the pipe" {
		t.Fatalf("DialDaemon err = %v, want unverified: this account cannot open the pipe", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatal("the refusal looks like a missing daemon")
	}
	start := time.Now()
	if l2, _, err := ListenDaemon(home); !errors.Is(err, ErrUnverifiedDaemon) {
		if err == nil {
			_ = l2.Close()
		}
		t.Fatalf("ListenDaemon err = %v, want ErrUnverifiedDaemon", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("ListenDaemon took %v to refuse", elapsed)
	}
}

func TestListenDaemonFindsItsOwnRunningDaemon(t *testing.T) {
	home := t.TempDir()
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	acceptAll(t, ln)
	start := time.Now()
	if l2, _, err := ListenDaemon(home); !errors.Is(err, ErrDaemonAlreadyRunning) {
		if err == nil {
			_ = l2.Close()
		}
		t.Fatalf("second ListenDaemon err = %v, want ErrDaemonAlreadyRunning", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %v", elapsed)
	}
}

func TestListenDaemonRetriesACollision(t *testing.T) {
	home := t.TempDir()
	calls := 0
	listenPipe = func(path string, c *winio.PipeConfig) (net.Listener, error) {
		calls++
		if calls <= 3 {
			return nil, &os.PathError{Op: "open", Path: path, Err: windows.ERROR_ALREADY_EXISTS}
		}
		return winio.ListenPipe(path, c)
	}
	t.Cleanup(func() { listenPipe = winio.ListenPipe })
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatalf("ListenDaemon after a short collision: %v", err)
	}
	_ = ln.Close()
	if calls != 4 {
		t.Fatalf("listen called %d times, want 4", calls)
	}
}

func TestListenDaemonReportsAHeldName(t *testing.T) {
	home := t.TempDir()
	listenPipe = func(path string, _ *winio.PipeConfig) (net.Listener, error) {
		return nil, &os.PathError{Op: "open", Path: path, Err: windows.ERROR_PIPE_BUSY}
	}
	listenRetryFor = 300 * time.Millisecond
	t.Cleanup(func() {
		listenPipe = winio.ListenPipe
		listenRetryFor = 5 * time.Second
	})
	start := time.Now()
	_, _, err := ListenDaemon(home)
	if !errors.Is(err, ErrPipeNameHeld) {
		t.Fatalf("err = %v, want ErrPipeNameHeld", err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("gave up after %v, want after the retry window", elapsed)
	}
}

// A pipe with no free instance for the whole timeout is reported as busy.
func TestDialDaemonReportsABusyPipe(t *testing.T) {
	home := t.TempDir()
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Nothing accepts, so no instance waits for a client.
	_, err = DialDaemon(home, 300*time.Millisecond)
	if !errors.Is(err, ErrPipeBusy) {
		t.Fatalf("err = %v, want ErrPipeBusy", err)
	}
}

func TestDialDaemonMissingPipeIsNotExist(t *testing.T) {
	_, err := DialDaemon(t.TempDir(), 300*time.Millisecond)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want os.ErrNotExist for a daemon that is not running", err)
	}
}
