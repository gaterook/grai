package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

func TestProbeRequiresMatchingInstance(t *testing.T) {
	home := testHome(t)
	d := launchTestDaemon(t, home, RunConfig{}).daemon(t)
	m := d.meta
	m.PID++ // Another PID namespace is fine.
	if err := writeMetaAtomic(platform.DaemonMetaPath(home), m); err != nil {
		t.Fatal(err)
	}
	got, ok, err := probeDaemon(t.Context(), home)
	if err != nil || !ok || got != d.meta {
		t.Fatalf("matching live instance: %+v %v %v", got, ok, err)
	}
	m.Instance = "replacement"
	if err := writeMetaAtomic(platform.DaemonMetaPath(home), m); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := probeDaemon(t.Context(), home); ok || !errors.Is(err, errMetaMismatch) {
		t.Fatalf("accepted different instance: %v %v", ok, err)
	}
}

func TestWaitUntilStoppedChecksLockNotStaleMeta(t *testing.T) {
	home := testHome(t)
	m := Meta{PID: os.Getpid(), Instance: "abcdefabcdef"}
	l, err := platform.AcquireEngineLock(t.Context(), home, platform.EngineLockOptions{Role: "daemon", Instance: m.Instance})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := writeMetaAtomic(platform.DaemonMetaPath(home), m); err != nil {
		t.Fatal(err)
	}
	if err := waitUntilStopped(t.Context(), home, m, 0, processControl{}); err == nil {
		t.Fatal("declared stopped with engine lock held")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := waitUntilStopped(t.Context(), home, m, 0, processControl{}); err != nil {
		t.Fatal("stale metadata blocked restart:", err)
	}
}

func TestWaitUntilStoppedLegacyDaemon(t *testing.T) {
	home := testHome(t)
	cmd, release := startLockHelper(t, home, "legacy")
	m := Meta{PID: cmd.Process.Pid}
	if err := writeMetaAtomic(platform.DaemonMetaPath(home), m); err != nil {
		t.Fatal(err)
	}
	if err := waitUntilStopped(t.Context(), home, m, 0, processControl{}); err == nil {
		t.Fatal("a failed dial is not proof of exit")
	}
	release()
	if err := waitUntilStopped(t.Context(), home, m, time.Second, processControl{}); err != nil {
		t.Fatal(err)
	}
}

func TestLockHelper(t *testing.T) {
	mode := os.Getenv("GRAI_TEST_LOCK_HELPER")
	if mode == "" {
		t.Skip("child only")
	}
	home := os.Getenv("GRAI_HOME")
	if home == "" || filepath.Base(home) == ".grai" {
		t.Fatal("missing temporary home")
	}
	if mode != "legacy" {
		lock, err := platform.AcquireEngineLock(t.Context(), home, platform.EngineLockOptions{Role: "daemon", Instance: "deadcafe"})
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func startLockHelper(t *testing.T, home, mode string) (*exec.Cmd, func()) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLockHelper$")
	cmd.Env = append(os.Environ(), "GRAI_HOME="+home, "GRAI_TEST_LOCK_HELPER="+mode)
	r, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	release := func() {
		if cmd.ProcessState == nil {
			_ = w.Close()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(release)
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("child not ready: %q %v", line, err)
	}
	return cmd, release
}

func TestStopTerminatesUnreachableDaemon(t *testing.T) {
	for _, mode := range []string{"stop", "restart", "uninstall"} {
		t.Run(mode, func(t *testing.T) {
			home := testHome(t)
			cmd, _ := startLockHelper(t, home, "locked")
			pid := cmd.Process.Pid
			allowed := false
			sent := false
			ctrl := processControl{
				verify: func(id int) bool { return id == pid && allowed },
				signal: func(p *os.Process, s os.Signal) error {
					if !allowed || p.Pid != cmd.Process.Pid {
						t.Fatal("refused to signal an unverified process")
					}
					if runtime.GOOS != "windows" && s == os.Kill {
						t.Fatal("escalated before graceful stop")
					}
					sent = true
					return cmd.Process.Signal(s)
				},
			}
			try := func() error {
				if mode == "restart" {
					return waitUntilStopped(t.Context(), home, Meta{PID: pid, Instance: "deadcafe"}, 0, ctrl)
				}
				_, err := stop(t.Context(), home, mode == "uninstall", ctrl)
				return err
			}
			if err := try(); err == nil || !strings.Contains(err.Error(), "cannot identify") || sent || platform.ProcessExited(pid) {
				t.Fatalf("did not refuse: %v", err)
			}
			allowed = true
			if err := try(); err != nil || !sent {
				t.Fatalf("stop failed: %v", err)
			}
			if _, held, err := platform.EngineLockHolder(home); err != nil || held {
				t.Fatalf("lock still held: %v", err)
			}
		})
	}
}

func TestContextBoundsStartLock(t *testing.T) {
	home := testHome(t)
	lock, err := platform.AcquireStartLock(home)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	errs := make(chan error, 1)
	go func() { _, err := EnsureDaemon(ctx, home, filepath.Join(home, "nonexistent")); errs <- err }()
	select {
	case err := <-errs:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected timeout: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("start lock outlived the context")
	}
}

func TestBoundedStartLog(t *testing.T) {
	home := testHome(t)
	f, err := newStartLog(home)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := platform.CheckOwnerOnly(f.Name(), false); err != nil {
		t.Fatal(err)
	}
	w := StartLogWriter(home, f)
	if w == nil {
		t.Fatal("missing start log writer")
	}
	const text = "untrusted content"
	_, _ = io.WriteString(w, strings.Repeat("x", startLogLimit-len(text)-1)+"\n"+text)
	_, _ = io.WriteString(w, "EXCESS")
	if fi, err := f.Stat(); err != nil || fi.Size() != startLogLimit {
		t.Fatalf("log limit lost: %+v %v", fi, err)
	}
	fail := startError(f)
	bridge := bridgeError(fail)
	if fail.LastLine != text || strings.Contains(bridge.Error(), text) || !strings.Contains(bridge.Error(), f.Name()) || errors.As(bridge, &fail) {
		t.Fatalf("startup message separation: %v %v", fail, bridge)
	}
	_ = f.Close()
	again, err := newStartLog(home)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if fi, err := again.Stat(); err != nil || fi.Size() != 0 {
		t.Fatalf("stale log: %+v %v", fi, err)
	}
}

func TestStartDetectsEarlyExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	home := testHome(t)
	exe := filepath.Join(home, "fixture")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho 'from the log' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := EnsureDaemon(ctx, home, exe)
	var failure *StartError
	if !errors.As(err, &failure) || failure.LastLine != "from the log" {
		t.Fatalf("early exit: %v", err)
	}
	if err := ProxyMCPStdio(ctx, home, exe, "test", "default", strings.NewReader(""), io.Discard); err == nil || strings.Contains(err.Error(), "from the log") || !strings.Contains(err.Error(), "daemon-start.log") {
		t.Fatalf("bridge: %v", err)
	}
}

func TestEndpointRefusal(t *testing.T) {
	home := testHome(t)
	for _, e := range []error{&platform.ForeignDaemonError{Owner: "private-name"}, &platform.UnverifiedDaemonError{Reason: "private-name"}, platform.ErrPipeBusy} {
		err := endpointError(home, e)
		if !ConnectionRefused(err) || strings.Contains(bridgeError(err).Error(), "private-name") {
			t.Fatalf("lost or leaked endpoint refusal: %v", err)
		}
	}
}
