package gpp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/localpath"
)

// fakeWorkerName names the copy of this test binary that runs as a native
// worker. The core starts workers with a minimal environment, so the copy
// knows its role by its name, and each call's configuration says what to do.
const fakeWorkerName = "grai-fake-worker"

var fakeWorker struct {
	once sync.Once
	dir  string
	path string
	err  error
}

func TestMain(m *testing.M) {
	if strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "java" {
		serveFakeJava()
		syscall.Exit(0)
	}
	if strings.HasPrefix(filepath.Base(os.Args[0]), fakeWorkerName) {
		if len(os.Args) > 1 && os.Args[1] == "sleep" {
			time.Sleep(6 * time.Second)
			os.Exit(0)
		}
		if len(os.Args) > 1 && os.Args[1] == "-version" {
			// The copy stands in for java too.
			fmt.Fprintln(os.Stderr, `openjdk version "25" 2025-09-16`)
			os.Exit(0)
		}
		serveFakeWorker()
		// End at once, as a worker does. Under the race detector os.Exit(0)
		// first waits a second (atexit_sleep_ms), as long as release gives
		// a host before it kills it.
		syscall.Exit(0)
	}
	code := m.Run()
	if fakeWorker.dir != "" {
		// The orphan test can leave the executable in use briefly on Windows.
		// Wait only after the assertions about the host's drain time.
		deadline := time.Now().Add(7 * time.Second)
		for os.RemoveAll(fakeWorker.dir) != nil && runtime.GOOS == "windows" && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
	}
	os.Exit(code)
}

// fakeWorkerBinary copies this test binary under fakeWorkerName.
func fakeWorkerBinary(t *testing.T) string {
	t.Helper()
	fakeWorker.once.Do(func() {
		self, err := os.Executable()
		if err != nil {
			fakeWorker.err = err
			return
		}
		dir, err := os.MkdirTemp("", "grai-gpp-worker-")
		if err != nil {
			fakeWorker.err = err
			return
		}
		fakeWorker.dir = dir
		name := fakeWorkerName
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		fakeWorker.path = filepath.Join(dir, name)
		fakeWorker.err = copyExecutable(self, fakeWorker.path)
	})
	if fakeWorker.err != nil {
		t.Fatal(fakeWorker.err)
	}
	return fakeWorker.path
}

func copyExecutable(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// fakeDumpEnd is the last line of the "oom" mode's goroutine dump.
const fakeDumpEnd = "end of the goroutine dump"

// fakeDetails is what the fake worker answers a test in the "ok" mode. Env
// holds the variables of its environment that name the user's home.
type fakeDetails struct {
	PID       int               `json:"pid"`
	Cap       string            `json:"cap"`
	HardLimit string            `json:"hardLimit"`
	ReadWrite []string          `json:"readWrite"`
	Files     []string          `json:"files"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
}

// fakeHomeEnv are the variables fakeDetails.Env reports when they are set.
var fakeHomeEnv = []string{EnvWorkerUserHome, localpath.ProtectedPathsEnv, "HOME", "USERPROFILE"}

// serveFakeWorker speaks GPP/1 as a native worker. A test's configuration
// {"mode": ...} picks what the call does: "ok" answers with fakeDetails,
// "secret" reads the secret "password" with the call's token, "panic" crashes
// as a driver goroutine that panics, "oom" ends as the Go runtime does when it
// runs out of memory, "cap" ends as a worker at its memory cap, "cap-silent"
// exits with the cap's exit code alone, "jvm-oom" ends as the JVM does when
// its heap is full, "stuck" stops answering and ignores the end of its
// input, and "orphan" starts a process that keeps standard output and error
// open and then exits.
func serveFakeWorker() {
	var stuck atomic.Bool
	var loaded atomic.Pointer[LoadParams]
	var peer *JsonRpcPeer
	handler := funcHandler{req: func(ctx context.Context, method string, raw json.RawMessage) (any, error) {
		switch method {
		case MethodHostHello:
			return HelloResult{Protocol: ProtocolVersion, Host: HelloHost{Version: "test", ConnectorAPI: ConnectorAPIVersion}, PID: int64(os.Getpid())}, nil
		case MethodPluginLoad:
			var p LoadParams
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			loaded.Store(&p)
			return LoadedResult{Generation: p.Generation, Type: "fake", ConnectorAPI: ConnectorAPIVersion}, nil
		case MethodHostShutdown:
			if stuck.Load() {
				time.Sleep(time.Hour)
			}
			return struct{}{}, nil
		case MethodConnectorTest:
		default:
			return nil, &RPCError{Code: ErrCodeMethodNotFound, Message: "unknown method"}
		}
		var p TestParams
		var cfg struct{ Mode string }
		if json.Unmarshal(raw, &p) != nil || json.Unmarshal(p.Connection.Config, &cfg) != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "bad params"}
		}
		switch cfg.Mode {
		case "ok":
			var rw, files []string
			if l := loaded.Load(); l != nil {
				rw, files = l.Sandbox.ReadWrite, l.Sandbox.ReadWriteFiles
			}
			env := map[string]string{}
			for _, k := range fakeHomeEnv {
				if v, ok := os.LookupEnv(k); ok {
					env[k] = v
				}
			}
			details, _ := json.Marshal(fakeDetails{PID: os.Getpid(), Cap: os.Getenv(EnvWorkerMemoryCap), HardLimit: os.Getenv(EnvWorkerHardMemoryLimit), ReadWrite: rw, Files: files, Args: os.Args[1:], Env: env})
			return TestResult{OK: true, Details: details}, nil
		case "secret":
			raw, err := peer.Call(ctx, MethodSecretsGet, SecretFieldParams{CallToken: p.CallToken, Field: "password"})
			if err != nil {
				return TestResult{Error: &TestError{Message: err.Error()}}, nil
			}
			var v SecretResult
			_ = json.Unmarshal(raw, &v)
			return TestResult{OK: true, Identity: v.Value}, nil
		case "panic":
			go func() { panic("fake driver crash") }()
		case "oom":
			var dump bytes.Buffer
			dump.WriteString("runtime: out of memory: cannot allocate 4294967296-byte block (8388608 in use)\nfatal error: out of memory\n\n")
			for i := 1; dump.Len() < 600<<10; i++ {
				fmt.Fprintf(&dump, "goroutine %d [running]:\nexample.com/driver.(*conn).readColumns(0x%x)\n\t/src/driver/packets.go:%d +0x1f4\n\n", i, 0xc000100000+i, 100+i)
			}
			dump.WriteString(fakeDumpEnd + "\n")
			_, _ = os.Stderr.Write(dump.Bytes())
			os.Exit(2)
		case "cap":
			_, _ = os.Stderr.WriteString(WorkerMemoryCapLine + " the worker held more than 512 MiB and stopped.\n")
			os.Exit(WorkerMemoryCapExitCode)
		case "cap-silent":
			os.Exit(WorkerMemoryCapExitCode)
		case "jvm-oom":
			_, _ = os.Stderr.WriteString("Terminating due to java.lang.OutOfMemoryError: Java heap space\n")
			os.Exit(3)
		case "stuck":
			stuck.Store(true)
		case "orphan":
			cmd := exec.Command(os.Args[0], "sleep")
			// Keep the inherited pipes open without locking the test's
			// temporary plugin-data directory on Windows.
			cmd.Dir = filepath.Dir(os.Args[0])
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			os.Exit(3)
		}
		time.Sleep(time.Hour)
		return nil, nil
	}}
	peer = NewPeer(os.Stdin, os.Stdout, handler, PeerOptions{HostIDs: true})
	<-peer.Start().Closed()
	if stuck.Load() {
		time.Sleep(time.Hour)
	}
}

func newFakeManager(t *testing.T, cfg HostManagerConfig) (*HostManager, HostSpec) {
	t.Helper()
	bin := fakeWorkerBinary(t)
	home := t.TempDir()
	cfg.GraiHome = home
	cfg.DisableSandbox = true
	m := NewHostManager(cfg, nil)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		m.ShutdownAll(ctx)
	})
	return m, HostSpec{ID: "go-fake", Native: true, JarPath: bin, DataDir: filepath.Join(home, "plugin-data", "go-fake")}
}

func fakeTest(ctx context.Context, h *HostProcess, mode string) (TestResult, error) {
	return h.Test(ctx, TestParams{
		Generation: h.Spec.Generation(),
		CallToken:  "ct_test",
		Connection: ConnectionConfig{Type: "fake", Config: json.RawMessage(`{"mode":"` + mode + `"}`)},
	})
}

func fakeOK(t *testing.T, h *HostProcess) fakeDetails {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := fakeTest(ctx, h, "ok")
	var d fakeDetails
	if err != nil || !res.OK || json.Unmarshal(res.Details, &d) != nil {
		t.Fatalf("test call: %+v %v", res, err)
	}
	return d
}

func startDisposable(t *testing.T, m *HostManager, spec HostSpec, byModel bool) (*HostProcess, func() HostExit) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h, release, err := m.StartDisposable(ctx, spec, byModel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { release() })
	return h, release
}

// processGone reports whether the host's process has ended and was reaped.
func processGone(t *testing.T, h *HostProcess) HostExit {
	t.Helper()
	exit, ok := h.WaitExit(10 * time.Second)
	if !ok {
		t.Fatalf("host %d still runs", h.Instance)
	}
	if h.cmd.ProcessState == nil {
		t.Fatalf("host %d was not reaped", h.Instance)
	}
	return exit
}

// TestDisposableHostsAreNeverShared starts a module's shared host and two
// disposable hosts: three processes, of which only the shared one is listed,
// reused and writable where the shared callers asked.
func TestDisposableHostsAreNeverShared(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	shared := spec
	shared.ReadWriteFiles = []string{filepath.Join(t.TempDir(), "saved.db")}
	sh, err := m.GetOrStart(ctx, shared)
	if err != nil {
		t.Fatal(err)
	}
	draft := spec
	draft.ReadWritePaths = []string{t.TempDir()}
	draft.ReadWriteFiles = []string{filepath.Join(t.TempDir(), "draft.db")}
	draft.CommittedFiles = func(context.Context) ([]string, error) {
		t.Fatal("read committed grants for a draft")
		return nil, nil
	}
	d1, release1 := startDisposable(t, m, draft, false)
	d2, _ := startDisposable(t, m, spec, true)

	pids := map[int]bool{}
	for _, h := range []*HostProcess{sh, d1, d2} {
		pids[fakeOK(t, h).PID] = true
	}
	if len(pids) != 3 || sh.Instance == d1.Instance || d1.Instance == d2.Instance {
		t.Fatalf("hosts share a process: pids %v", pids)
	}
	if got := m.RunningHostIDs(); len(got) != 1 || got[0] != spec.ID {
		t.Fatalf("running hosts %v", got)
	}
	again, err := m.GetOrStart(ctx, shared)
	if err != nil || again != sh {
		t.Fatalf("GetOrStart did not reuse the shared host: %v", err)
	}
	sameSet := func(got []string, want ...string) bool {
		return strings.Join(unionPaths(got, nil), "\n") == strings.Join(unionPaths(want, nil), "\n") && len(got) == len(want)
	}
	if info := fakeOK(t, d1); !sameSet(info.ReadWrite, spec.DataDir) || len(info.Files) != 0 {
		t.Fatalf("the draft's host may write %v, %v", info.ReadWrite, info.Files)
	}
	if rw := fakeOK(t, d2).ReadWrite; !sameSet(rw, spec.DataDir) {
		t.Fatalf("a disposable host may write %v", rw)
	}
	if info := fakeOK(t, sh); !sameSet(info.ReadWrite, spec.DataDir) || !sameSet(info.Files, shared.ReadWriteFiles[0]) {
		t.Fatalf("the shared host may write %v, %v", info.ReadWrite, info.Files)
	}

	exit := release1()
	if gone := processGone(t, d1); exit != gone || exit.Code != 0 || exit.OutOfMemory {
		t.Fatalf("released host ended with %+v, release said %+v", gone, exit)
	}
	if !sh.Alive() || !d2.Alive() {
		t.Fatal("releasing one disposable host stopped another host")
	}
	fakeOK(t, sh)
}

// TestDisposableCrashLeavesSharedHostServing crashes disposable hosts as a
// panicking driver and as a worker at its memory cap. The shared host keeps
// serving with the same process.
func TestDisposableCrashLeavesSharedHostServing(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	spec.MemoryCapMB = DisposableMemoryCapMB
	sh, err := m.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	pid := fakeOK(t, sh).PID

	d, release := startDisposable(t, m, spec, true)
	var capErr *MemoryCapError
	if _, err := fakeTest(ctx, d, "panic"); !errors.Is(err, ErrPeerClosed) || errors.As(err, &capErr) {
		t.Fatalf("a crashed host answered %v", err)
	}
	if exit := release(); exit.Code != 2 || exit.OutOfMemory || exit.Killed {
		t.Fatalf("a panic ended with %+v", exit)
	}

	d, release = startDisposable(t, m, spec, false)
	_, err = fakeTest(ctx, d, "cap")
	if !errors.As(err, &capErr) || capErr.CapMB != DisposableMemoryCapMB || !capErr.Disposable || !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("a host at its memory cap answered %v", err)
	}
	if want := "The connector used more than 512 MiB of memory and was stopped. The server probably sent an oversized or malformed answer."; err.Error() != want {
		t.Fatalf("message %q", err.Error())
	}
	if exit := release(); exit.Code != WorkerMemoryCapExitCode || !exit.OutOfMemory || exit.MemoryCapMB != DisposableMemoryCapMB {
		t.Fatalf("a host at its memory cap ended with %+v", exit)
	}

	if got := fakeOK(t, sh).PID; got != pid || !sh.Alive() {
		t.Fatalf("the shared host changed from %d to %d", pid, got)
	}
	if again, err := m.GetOrStart(ctx, spec); err != nil || again != sh {
		t.Fatalf("the shared host was replaced: %v", err)
	}
}

// TestSharedHostAtMemoryCapReadsAsRestarted ends a shared host as a worker
// at its cap: the call fails with the fixed message and the next call starts
// a new shared host.
func TestSharedHostAtMemoryCapReadsAsRestarted(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	spec.MemoryCapMB = SharedMemoryCapMB
	sh, err := m.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fakeTest(ctx, sh, "cap")
	if want := "The connector used more than 4 GiB of memory and was restarted. The server probably sent an oversized or malformed answer."; err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
	processGone(t, sh)
	next, err := m.GetOrStart(ctx, spec)
	if err != nil || next == sh {
		t.Fatalf("no new shared host: %v", err)
	}
	fakeOK(t, next)
}

// TestDisposableOutOfMemoryFoundAfterLongGoroutineDump ends a host as the Go
// runtime does when it runs out of memory: the fatal line comes first and
// hundreds of KiB of stacks follow, with the same exit code as a panic. The
// log of standard error is slow at the end of the dump, after the process
// ended: the answer waits for the end of standard error.
func TestDisposableOutOfMemoryFoundAfterLongGoroutineDump(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{OnStderrLine: func(_, line string) {
		if line == fakeDumpEnd {
			time.Sleep(300 * time.Millisecond)
		}
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	d, release := startDisposable(t, m, spec, false)
	_, err := fakeTest(ctx, d, "oom")
	var capErr *MemoryCapError
	if !errors.As(err, &capErr) || capErr.CapMB != 0 {
		t.Fatalf("got %v", err)
	}
	if want := "The connector ran out of memory and was stopped. The server probably sent an oversized or malformed answer."; err.Error() != want {
		t.Fatalf("message %q", err.Error())
	}
	if exit := release(); exit.Code != 2 || !exit.OutOfMemory {
		t.Fatalf("ended with %+v", exit)
	}
}

func TestPumpStderrFindsOutOfMemoryLines(t *testing.T) {
	var dump strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&dump, "goroutine %d [select]:\n\t/src/x.go:%d +0x10\n", i, i)
	}
	for _, tc := range []struct {
		stderr string
		want   bool
	}{
		{"fatal error: out of memory\n\n" + dump.String(), true},
		{"runtime: out of memory: cannot allocate 1048576-byte block (3 in use)\nfatal error: out of memory\n", true},
		{"fatal error: runtime: out of memory\r\n" + dump.String(), true},
		{"fatal error: runtime: cannot allocate memory\n\n" + dump.String(), true},
		{"runtime: VirtualAlloc of 1048576 bytes failed with errno=1455\n", true},
		{"Terminating due to java.lang.OutOfMemoryError: Java heap space\n", true},
		{"  " + WorkerMemoryCapLine + " the worker held more than 64 MiB and stopped.", true},
		{"fatal error: out of memory" + strings.Repeat("x", 2*maxStderrLine) + "\n", true},
		{"panic: fake driver crash\n\n" + dump.String(), false},
		{"server said: fatal error: out of memory\n", false},
		{strings.Repeat("y", maxStderrLine) + "fatal error: out of memory\n", false},
		{"fatal error: concurrent map writes\n" + dump.String(), false},
		{"", false},
	} {
		if got := pumpStderr("host", strings.NewReader(tc.stderr), nil); got != tc.want {
			t.Errorf("%.60q: got %v", tc.stderr, got)
		}
	}
}

// TestDisposableSlots fills the slots for disposable hosts: a model's calls
// hold at most two of the four, a caller waits for a slot until its context
// ends, and a freed slot goes to a waiting caller.
func TestDisposableSlots(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	busy := func(byModel bool) error {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, release, err := m.StartDisposable(ctx, spec, byModel)
		if err == nil {
			release()
		}
		return err
	}
	_, releaseModel := startDisposable(t, m, spec, true)
	startDisposable(t, m, spec, true)
	if err := busy(true); !errors.Is(err, ErrDisposableBusy) {
		t.Fatalf("a third model call got %v", err)
	}
	startDisposable(t, m, spec, false)
	_, releasePerson := startDisposable(t, m, spec, false)
	if err := busy(false); !errors.Is(err, ErrDisposableBusy) {
		t.Fatalf("a fifth call got %v", err)
	}

	type started struct {
		release func() HostExit
		err     error
	}
	waiting := make(chan started, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, release, err := m.StartDisposable(ctx, spec, true)
		waiting <- started{release, err}
	}()
	select {
	case s := <-waiting:
		t.Fatalf("a model call started while the model held two slots: %v", s.err)
	case <-time.After(300 * time.Millisecond):
	}
	releasePerson()
	select {
	case s := <-waiting:
		t.Fatalf("a model call took a person's slot: %v", s.err)
	case <-time.After(300 * time.Millisecond):
	}
	releaseModel()
	s := <-waiting
	if s.err != nil {
		t.Fatal(s.err)
	}
	s.release()
}

// TestDisposableHostsStopWithShutdownAll: ShutdownAll leaves no disposable
// process behind and refuses new ones.
func TestDisposableHostsStopWithShutdownAll(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	d, release := startDisposable(t, m, spec, false)
	stuck, releaseStuck := startDisposable(t, m, spec, true)
	go func() { _, _ = fakeTest(context.Background(), stuck, "stuck") }()
	time.Sleep(200 * time.Millisecond)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	m.ShutdownAll(ctx)
	if exit := processGone(t, d); exit.Killed {
		t.Fatalf("an idle host was killed: %+v", exit)
	}
	if exit := processGone(t, stuck); !exit.Killed {
		t.Fatalf("a stuck host ended with %+v", exit)
	}
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("shutdown took %v", elapsed)
	}
	release()
	releaseStuck()
	if _, _, err := m.StartDisposable(t.Context(), spec, false); err == nil {
		t.Fatal("a stopped manager started a disposable host")
	}
}

// TestDisposableStartedDuringShutdownAllIsStopped stops a disposable host
// whose start overlapped ShutdownAll instead of leaving it running.
func TestDisposableStartedDuringShutdownAllIsStopped(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	spec.Prepare = func(ctx context.Context, _ *HostSpec) error {
		m.ShutdownAll(ctx)
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, _, err := m.StartDisposable(ctx, spec, true); !errors.Is(err, errManagerStopped) {
		t.Fatalf("got %v", err)
	}
	m.mu.Lock()
	running := len(m.disposables)
	m.mu.Unlock()
	if running != 0 || len(m.disposableSlots) != 0 || len(m.modelSlots) != 0 {
		t.Fatalf("%d disposable hosts and %d+%d slots held after shutdown", running, len(m.disposableSlots), len(m.modelSlots))
	}
}

// TestDisposableCapExitCodeAloneReadsAsMemoryCap ends a worker with the
// memory cap's exit code but no line on standard error.
func TestDisposableCapExitCodeAloneReadsAsMemoryCap(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	spec.MemoryCapMB = DisposableMemoryCapMB
	d, release := startDisposable(t, m, spec, false)
	_, err := fakeTest(ctx, d, "cap-silent")
	var capErr *MemoryCapError
	if !errors.As(err, &capErr) || capErr.CapMB != DisposableMemoryCapMB {
		t.Fatalf("got %v", err)
	}
	if exit := release(); exit.Code != WorkerMemoryCapExitCode || !exit.OutOfMemory {
		t.Fatalf("ended with %+v", exit)
	}
}

// TestJVMHostHeapFollowsMemoryCap starts JVM hosts through a stand-in for
// java: the heap is lowered to the cap, the cap variable is left out, the
// JVM's own messages go to standard error, and its out-of-memory line reads
// as the heap's cap.
func TestJVMHostHeapFollowsMemoryCap(t *testing.T) {
	bin := fakeWorkerBinary(t)
	home := t.TempDir()
	hostJar := filepath.Join(home, "plugin-host.jar")
	moduleJar := filepath.Join(home, "module.jar")
	for _, f := range []string{hostJar, moduleJar} {
		if err := os.WriteFile(f, []byte("jar"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := NewHostManager(HostManagerConfig{GraiHome: home, DisableSandbox: true, JavaPath: bin, PluginHostJar: hostJar}, nil)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		m.ShutdownAll(ctx)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct{ heap, cap, want int }{
		{0, 0, 256},
		{0, DisposableMemoryCapMB, 256},
		{1024, DisposableMemoryCapMB, 512},
		{1024, SharedMemoryCapMB, 1024},
		{256, 32, 64},
	} {
		spec := HostSpec{ID: "jvm-fake", JarPath: moduleJar, MaxHeapMB: tc.heap, MemoryCapMB: tc.cap}
		h, release := startDisposable(t, m, spec, false)
		if path, major := m.LastJava(); path != bin || major != 25 {
			t.Fatalf("LastJava = %q, %d after JavaPath launch", path, major)
		}
		d := fakeOK(t, h)
		args := strings.Join(d.Args, " ")
		if !strings.Contains(args, fmt.Sprintf(" -Xmx%dm ", tc.want)) || !strings.Contains(args, " -XX:+DisplayVMOutputToStderr ") || d.Cap != "" {
			t.Fatalf("heap %d, cap %d: java %s, cap variable %q", tc.heap, tc.cap, args, d.Cap)
		}
		_, err := fakeTest(ctx, h, "jvm-oom")
		var capErr *MemoryCapError
		if !errors.As(err, &capErr) || capErr.CapMB != tc.want {
			t.Fatalf("heap %d, cap %d: %v", tc.heap, tc.cap, err)
		}
		if exit := release(); exit.Code != 3 || !exit.OutOfMemory || exit.MemoryCapMB != tc.want {
			t.Fatalf("heap %d, cap %d: ended with %+v", tc.heap, tc.cap, exit)
		}
	}
}

// TestDisposableReleaseWaitsForExit releases a stuck host while ShutdownAll
// is still stopping it: release returns once the process ended, with how it
// ended.
func TestDisposableReleaseWaitsForExit(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	stuck, release := startDisposable(t, m, spec, false)
	go func() { _, _ = fakeTest(context.Background(), stuck, "stuck") }()
	time.Sleep(200 * time.Millisecond)
	shutdown := make(chan struct{})
	go func() {
		defer close(shutdown)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		m.ShutdownAll(ctx)
	}()
	time.Sleep(200 * time.Millisecond)
	exit := release()
	if _, ended := stuck.Exit(); !ended || !exit.Killed {
		t.Fatalf("release returned %+v before the process ended", exit)
	}
	<-shutdown
}

// TestDisposableLifetimeEndsStuckHost kills a disposable host that stops
// answering and outlives its lifetime.
func TestDisposableLifetimeEndsStuckHost(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{DisposableLifetime: 500 * time.Millisecond})
	d, release := startDisposable(t, m, spec, false)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	_, err := fakeTest(ctx, d, "stuck")
	if !errors.Is(err, ErrPeerClosed) || time.Since(start) > 10*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	exit := processGone(t, d)
	if !exit.Expired || !exit.Killed {
		t.Fatalf("ended with %+v", exit)
	}
	if got := release(); got != exit {
		t.Fatalf("release said %+v", got)
	}
}

// TestDisposableLifetimeFreesSlotsOfUnreleasedHost starts a disposable host
// whose caller never releases it, as a caller that panicked: once the
// lifetime ended the process, its slots serve the next caller.
func TestDisposableLifetimeFreesSlotsOfUnreleasedHost(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{MaxDisposable: 1, DisposableLifetime: 300 * time.Millisecond})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	abandoned, _, err := m.StartDisposable(ctx, spec, true)
	if err != nil {
		t.Fatal(err)
	}
	wait, cancelWait := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWait()
	next, release, err := m.StartDisposable(wait, spec, true)
	if err != nil {
		t.Fatalf("the slots of a host nobody released stayed taken: %v", err)
	}
	defer release()
	if exit := processGone(t, abandoned); !exit.Expired {
		t.Fatalf("the abandoned host ended with %+v", exit)
	}
	m.mu.Lock()
	_, listed := m.disposables[abandoned]
	m.mu.Unlock()
	if listed {
		t.Fatal("the abandoned host is still registered")
	}
	fakeOK(t, next)
}

// TestDisposableFailedStartFreesSlots starts a disposable host whose binary
// fails its hash check: the slots it took serve the next caller.
func TestDisposableFailedStartFreesSlots(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{MaxDisposable: 1})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bad := spec
	bad.SHA256 = strings.Repeat("0", 64)
	if _, _, err := m.StartDisposable(ctx, bad, true); err == nil || errors.Is(err, ErrDisposableBusy) {
		t.Fatalf("a worker that fails its hash check: %v", err)
	}
	wait, cancelWait := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWait()
	h, release, err := m.StartDisposable(wait, spec, true)
	if err != nil {
		t.Fatalf("the slots of a failed start stayed taken: %v", err)
	}
	defer release()
	fakeOK(t, h)
}

// TestDisposableTokenRefusedBySharedHost opens a call token for a
// disposable host: the shared host of the same module cannot use it.
func TestDisposableTokenRefusedBySharedHost(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sh, err := m.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := startDisposable(t, m, spec, false)
	permit, err := m.Registry().Open(d.Instance, spec.Generation(), "draft", "call", []string{"password"},
		&mockSecretProvider{secrets: map[string]string{"password": "draft-secret"}}, nil, &recordingTaint{}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer permit.Close()
	call := func(h *HostProcess) TestResult {
		res, err := h.Test(ctx, TestParams{Generation: spec.Generation(), CallToken: permit.Token(),
			Connection: ConnectionConfig{Type: "fake", Config: json.RawMessage(`{"mode":"secret"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := call(sh); res.OK || res.Error == nil || !strings.Contains(res.Error.Message, "This token isn't this host's.") {
		t.Fatalf("the shared host read the draft's secret: %+v", res)
	}
	if res := call(d); !res.OK || res.Identity != "draft-secret" {
		t.Fatalf("the disposable host could not read its secret: %+v", res)
	}
}

// TestDisposableMemoryCapReachesOnlyCappedWorkers checks the environment of
// native workers: the cap variable is there only when the spec has a cap, and
// the hard limit of the operating system only for a capped disposable worker,
// at twice its cap and 512 MiB. A shared worker gets none: the C code of a
// saved connection may need more memory than its cap.
func TestDisposableMemoryCapReachesOnlyCappedWorkers(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sh, err := m.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := fakeOK(t, sh); got.Cap != "" || got.HardLimit != "" {
		t.Fatalf("an uncapped worker got cap %q and hard limit %q", got.Cap, got.HardLimit)
	}
	d, _ := startDisposable(t, m, spec, false)
	if got := fakeOK(t, d); got.Cap != "" || got.HardLimit != "" {
		t.Fatalf("an uncapped disposable worker got cap %q and hard limit %q", got.Cap, got.HardLimit)
	}
	spec.MemoryCapMB = DisposableMemoryCapMB
	d, _ = startDisposable(t, m, spec, false)
	if got := fakeOK(t, d); got.Cap != "512" || got.HardLimit != "1536" {
		t.Fatalf("a disposable worker got cap %q and hard limit %q", got.Cap, got.HardLimit)
	}
	spec.ID = "go-fake-capped"
	spec.MemoryCapMB = SharedMemoryCapMB
	sh, err = m.GetOrStart(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := fakeOK(t, sh); got.Cap != "4096" || got.HardLimit != "" {
		t.Fatalf("a shared worker got cap %q and hard limit %q", got.Cap, got.HardLimit)
	}
}

// TestDisposableCountsAsStartedForIdleTimeout checks Started: a module whose
// disposable host ran counts as started for as long as a shared host would
// have lived.
func TestDisposableCountsAsStartedForIdleTimeout(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{IdleTimeout: 2 * time.Second})
	if m.Started(spec.ID) {
		t.Fatal("started before anything ran")
	}
	_, release := startDisposable(t, m, spec, false)
	if !m.Started(spec.ID) {
		t.Fatal("not started while a disposable host runs")
	}
	release()
	if !m.Started(spec.ID) || m.Started("go-other") {
		t.Fatal("the module's draft test was forgotten at once")
	}
	time.Sleep(2500 * time.Millisecond)
	if m.Started(spec.ID) {
		t.Fatal("still started after the idle timeout")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := m.GetOrStart(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if !m.Started(spec.ID) {
		t.Fatal("not started while the shared host runs")
	}
}

// TestDisposableExitDoesNotWaitForProcessesItStarted ends a host that left a
// process holding its standard output and error: the core records the end
// and fails the call within its drain time.
func TestDisposableExitDoesNotWaitForProcessesItStarted(t *testing.T) {
	m, spec := newFakeManager(t, HostManagerConfig{})
	d, release := startDisposable(t, m, spec, false)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	_, err := fakeTest(ctx, d, "orphan")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	if exit := release(); exit.Code != 3 || exit.OutOfMemory {
		t.Fatalf("ended with %+v", exit)
	}
}
