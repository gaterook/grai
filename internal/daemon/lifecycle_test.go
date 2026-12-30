package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
)

type testRun struct {
	ready chan *Daemon
	done  chan struct{}
	err   error
}

func launchTestDaemon(t *testing.T, home string, cfg RunConfig) *testRun {
	t.Helper()
	run := &testRun{ready: make(chan *Daemon, 1), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	cfg.HomeDir = home
	cfg.DisableSandbox = true
	cfg.DisableBackgroundUpdateCheck = true
	cfg.testReady = func(d *Daemon) { run.ready <- d }
	go func() {
		run.err = Run(ctx, cfg)
		close(run.done)
	}()
	t.Cleanup(func() {
		cancel()
		run.wait(t)
	})
	return run
}

func (r *testRun) wait(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
		if r.err != nil {
			t.Error(r.err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func (r *testRun) daemon(t *testing.T) *Daemon {
	t.Helper()
	select {
	case d := <-r.ready:
		return d
	case <-r.done:
		t.Fatalf("daemon exited early: %v", r.err)
	case <-time.After(6 * time.Second):
		t.Fatal("daemon did not start")
	}
	return nil
}

func testHome(t *testing.T) string {
	t.Helper()
	home := shortTempDir(t)
	t.Setenv("GRAI_HOME", home)
	t.Setenv("GRAI_KEYSTORE", "file")
	return home
}

func requireLive(t *testing.T, d *Daemon) {
	t.Helper()
	m, err := ReadMeta(d.homeDir)
	if err != nil || m.Instance != d.meta.Instance || len(m.Instance) != 32 {
		t.Fatalf("wrong metadata: %+v %v", m, err)
	}
	var status struct {
		Running  bool
		Instance string
	}
	if err := CallCLIIfRunning(t.Context(), d.homeDir, "status", nil, &status); err != nil || !status.Running || status.Instance != m.Instance {
		t.Fatalf("wrong status: %+v %v", status, err)
	}
}

func TestRestartNeverRemovesSuccessorFiles(t *testing.T) {
	home := testHome(t)
	paused, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	a := launchTestDaemon(t, home, RunConfig{testHookBeforeEngineClose: func() {
		close(paused)
		<-release
	}})
	old := a.daemon(t)
	requireLive(t, old)
	idle, err := platform.DialDaemon(home, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	var reply Meta
	if err := CallCLIIfRunning(t.Context(), home, "drain_restart", nil, &reply); err != nil || reply.Instance != old.meta.Instance {
		t.Fatalf("drain: %+v %v", reply, err)
	}
	select {
	case <-paused:
	case <-time.After(6 * time.Second):
		t.Fatal("daemon did not drain")
	}
	busy := make(chan platform.LockHolder, 1)
	b := launchTestDaemon(t, home, RunConfig{OnHomeBusy: func(h platform.LockHolder) { busy <- h }})
	select {
	case h := <-busy:
		if h.Instance != old.meta.Instance || h.Role != "daemon" {
			t.Fatalf("wrong holder: %+v", h)
		}
	case <-b.ready:
		t.Fatal("successor did not wait for engine close")
	case <-b.done:
		t.Fatalf("successor exited: %v", b.err)
	case <-time.After(5 * time.Second):
		t.Fatal("successor did not reach lock")
	}
	for _, path := range []string{platform.DaemonMetaPath(home), platform.SocketPath(home)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived drain: %v", path, err)
		}
	}
	resume()
	next := b.daemon(t)
	a.wait(t)
	if next.meta.Instance == old.meta.Instance {
		t.Fatal("same instance after restart")
	}
	requireLive(t, next)
}

func TestCleanupKeepsForeignFiles(t *testing.T) {
	home := testHome(t)
	r := launchTestDaemon(t, home, RunConfig{})
	d := r.daemon(t)
	path := platform.DaemonMetaPath(home)
	for _, m := range []Meta{{PID: d.meta.PID, Instance: "replacement"}, {PID: 1, Instance: d.meta.Instance}} {
		if err := writeMetaAtomic(path, m); err != nil {
			t.Fatal(err)
		}
		d.removeMetaIfOwned()
		if got, err := ReadMeta(home); err != nil || got != m {
			t.Fatalf("removed foreign metadata: %+v %v", got, err)
		}
	}
	if runtime.GOOS != "windows" {
		path := platform.SocketPath(home)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		other, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		d.initiateShutdown()
		r.wait(t)
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("removed foreign socket", err)
		}
	}
}

func TestRepairListenerAndMeta(t *testing.T) {
	home := testHome(t)
	r := launchTestDaemon(t, home, RunConfig{})
	d := r.daemon(t)
	if runtime.GOOS != "windows" {
		if err := os.Remove(platform.SocketPath(home)); err != nil {
			t.Fatal(err)
		}
	}
	path := platform.DaemonMetaPath(home)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.repair(t.Context())
	requireLive(t, d)
	if err := writeMetaAtomic(path, Meta{PID: d.meta.PID, Instance: "other"}); err != nil {
		t.Fatal(err)
	}
	d.repair(t.Context())
	requireLive(t, d)
	d.initiateShutdown()
	r.wait(t)
	if err := d.repairLocked(t.Context()); err != nil {
		t.Fatal("repair after shutdown:", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("metadata survived shutdown: %v", err)
	}
}

func TestRepairStopsOnMovedLock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot rename an open lock on Windows")
	}
	home := testHome(t)
	r := launchTestDaemon(t, home, RunConfig{})
	d := r.daemon(t)
	path := platform.EngineLockPath(home)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	d.repair(t.Context())
	select {
	case <-r.done:
	case <-time.After(6 * time.Second):
		t.Fatal("daemon did not stop")
	}
	// It ends with an error, so nobody takes it for a stop on purpose.
	if !errors.Is(r.err, platform.ErrEngineLockMoved) {
		t.Fatalf("ended with %v", r.err)
	}
	r.err = nil
}

func TestWatchdogBoundsShutdown(t *testing.T) {
	home := testHome(t)
	fired := make(chan int, 1)
	paused, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	r := launchTestDaemon(t, home, RunConfig{
		testWatchdogLimit:         100 * time.Millisecond,
		testWatchdogExit:          func(status int) { fired <- status },
		testHookBeforeEngineClose: func() { close(paused); <-release },
	})
	r.daemon(t).initiateShutdown()
	select {
	case <-paused:
	case <-time.After(3 * time.Second):
		t.Fatal("did not start closing the engine")
	}
	select {
	case code := <-fired:
		if code == 0 {
			t.Fatal("reported successful shutdown")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watchdog did not fire")
	}
}
