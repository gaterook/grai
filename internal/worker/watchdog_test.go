package worker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// TestMain lets a test start this binary as a worker that allocates memory
// under a memory cap.
func TestMain(m *testing.M) {
	if mode := os.Getenv("GRAI_TEST_WATCHDOG"); mode != "" {
		runWatchdogChild(mode)
		return
	}
	os.Exit(m.Run())
}

// hardLimitChildren are the modes of runWatchdogChild that the tests of one
// operating system's hard memory limit add.
var hardLimitChildren = map[string]func(){}

// runWatchdogChild applies the cap from the environment as a worker does and
// then holds memory: "limit" prints the soft limit, "over" keeps allocating
// 16 MiB steps up to 256 MiB, "under" holds 32 MiB for a while, "released"
// maps 100 MiB, gives it back to the operating system and then holds 120 MiB
// elsewhere, so that the runtime maps more than it holds, "heap" keeps
// allocating 16 MiB steps up to 1 GiB at once, and "block" allocates 512 MiB
// in one piece. The last two print "done" if they get all of it.
func runWatchdogChild(mode string) {
	limit := LimitMemory()
	if run := hardLimitChildren[mode]; run != nil {
		run()
		os.Exit(0)
	}
	var held [][]byte
	switch mode {
	case "heap":
		for range 64 {
			step := make([]byte, 16<<20)
			for i := 0; i < len(step); i += 4096 {
				step[i] = 1
			}
			held = append(held, step)
		}
		_, _ = os.Stdout.WriteString("done")
	case "block":
		block := make([]byte, 512<<20)
		for i := 0; i < len(block); i += 4096 {
			block[i] = 1
		}
		held = append(held, block)
		_, _ = os.Stdout.WriteString("done")
	case "limit":
		_, _ = os.Stdout.WriteString(strconv.FormatInt(limit, 10))
	case "over":
		for range 16 {
			step := make([]byte, 16<<20)
			for i := 0; i < len(step); i += 4096 {
				step[i] = 1
			}
			held = append(held, step)
			time.Sleep(20 * time.Millisecond)
		}
	case "under":
		step := make([]byte, 32<<20)
		for i := 0; i < len(step); i += 4096 {
			step[i] = 1
		}
		held = append(held, step)
		time.Sleep(300 * time.Millisecond)
	case "released":
		touch := func(b []byte) []byte {
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			return b
		}
		first := touch(make([]byte, 100<<20))
		// A small block after the first keeps the next one from growing
		// into the first one's pages.
		held = append(held, touch(make([]byte, 1<<20)))
		_ = len(first)
		first = nil
		debug.FreeOSMemory()
		held = append(held, touch(make([]byte, 120<<20)))
		time.Sleep(300 * time.Millisecond)
	}
	_ = len(held)
	os.Exit(0)
}

// runWatchdog runs this binary as a worker in the given mode, with the cap
// capMB (none when empty) and the extra environment entries env.
func runWatchdog(t *testing.T, mode, capMB string, env ...string) (stdout, stderr string, code int) {
	t.Helper()
	timeout := 30 * time.Second
	if runtime.GOOS == "windows" && (mode == "block" || mode == "heap") {
		// A crashing x64 worker can take longer to exit under emulation.
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOMEMLIMIT=") && !strings.HasPrefix(kv, gpp.EnvWorkerMemoryCap+"=") && !strings.HasPrefix(kv, gpp.EnvWorkerHardMemoryLimit+"=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.Env = append(cmd.Env, "GRAI_TEST_WATCHDOG="+mode)
	if capMB != "" {
		cmd.Env = append(cmd.Env, gpp.EnvWorkerMemoryCap+"="+capMB)
	}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("worker %s timed out: %v, stderr starts %.300q", mode, ctx.Err(), errOut.String())
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errOut.String(), code
}

// TestWorkerMemoryCapOnlyWhereSet checks the soft limit a worker sets: today's
// limit without a cap, and three quarters of the cap when that is lower.
func TestWorkerMemoryCapOnlyWhereSet(t *testing.T) {
	for _, tc := range []struct {
		capMB string
		want  int64
	}{
		{"", MemoryLimit},
		{"not a number", MemoryLimit},
		{"0", MemoryLimit},
		{"512", 384 << 20},
		{"4096", MemoryLimit},
	} {
		stdout, stderr, code := runWatchdog(t, "limit", tc.capMB)
		if code != 0 || stdout != strconv.FormatInt(tc.want, 10) {
			t.Fatalf("cap %q: exit %d, soft limit %q, want %d; stderr %q", tc.capMB, code, stdout, tc.want, stderr)
		}
	}
	saved := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(saved) })
	t.Setenv("GOMEMLIMIT", "")
	t.Setenv(gpp.EnvWorkerMemoryCap, "")
	if got := LimitMemory(); got != MemoryLimit {
		t.Fatalf("without a cap the soft limit is %d, want %d", got, MemoryLimit)
	}
}

// TestWatchdogStopsWorkerOverItsCap runs a worker under a 64 MiB cap that
// keeps allocating: the watchdog stops it with its exit code and one line.
func TestWatchdogStopsWorkerOverItsCap(t *testing.T) {
	_, stderr, code := runWatchdog(t, "over", "64")
	if code != gpp.WorkerMemoryCapExitCode {
		t.Fatalf("exit code %d, want %d; stderr %q", code, gpp.WorkerMemoryCapExitCode, stderr)
	}
	want := gpp.WorkerMemoryCapLine + " the worker held more than 64 MiB and stopped.\n"
	if stderr != want {
		t.Fatalf("stderr %q, want %q", stderr, want)
	}
}

// TestWatchdogLetsWorkerUnderItsCapFinish runs a worker that holds 32 MiB
// under a 128 MiB cap: it ends on its own.
func TestWatchdogLetsWorkerUnderItsCapFinish(t *testing.T) {
	_, stderr, code := runWatchdog(t, "under", "128")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	// Memory the runtime gave back to the operating system is not held.
	if _, stderr, code := runWatchdog(t, "released", "192"); code != 0 || stderr != "" {
		t.Fatalf("after giving memory back: exit code %d, stderr %q", code, stderr)
	}
	// Without a cap the same worker holding far more is not stopped.
	if _, stderr, code := runWatchdog(t, "over", ""); code != 0 || stderr != "" {
		t.Fatalf("without a cap: exit code %d, stderr %q", code, stderr)
	}
}

// hardLimit is the environment entry that asks a worker for a hard memory
// limit of mib MiB above what it holds at start.
func hardLimit(mib int) string {
	return gpp.EnvWorkerHardMemoryLimit + "=" + strconv.Itoa(mib)
}

// TestWorkerMemoryCapHardLimitLetsSmallWorkerFinish runs workers with a cap
// and a hard limit, as the core starts a disposable worker, on every system:
// one that holds little ends on its own and writes nothing, and the watchdog
// still stops one that keeps allocating, with its own line, before the hard
// limit does.
func TestWorkerMemoryCapHardLimitLetsSmallWorkerFinish(t *testing.T) {
	if _, stderr, code := runWatchdog(t, "under", "128", hardLimit(768)); code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	_, stderr, code := runWatchdog(t, "over", "64", hardLimit(640))
	want := gpp.WorkerMemoryCapLine + " the worker held more than 64 MiB and stopped.\n"
	if code != gpp.WorkerMemoryCapExitCode || stderr != want {
		t.Fatalf("exit code %d, stderr %q, want %d and %q", code, stderr, gpp.WorkerMemoryCapExitCode, want)
	}
}

// outOfMemoryLines start the lines with which the Go runtime ends a process
// that the operating system refused memory, as the core recognizes them.
var outOfMemoryLines = []string{
	"fatal error: runtime: out of memory",
	"fatal error: runtime: cannot allocate memory",
	"fatal error: out of memory",
	"runtime: out of memory: cannot allocate",
	"runtime: VirtualAlloc of",
}

// hasOutOfMemoryLine reports whether a line of stderr starts with one of
// outOfMemoryLines.
func hasOutOfMemoryLine(stderr string) bool {
	for line := range strings.SplitSeq(stderr, "\n") {
		for _, start := range outOfMemoryLines {
			if strings.HasPrefix(strings.TrimLeft(line, " \t"), start) {
				return true
			}
		}
	}
	return false
}

// checkHeapStoppedByHardLimit runs workers with a hard limit of 128 MiB and
// no cap. One allocation larger than the limit ends the worker with the Go
// runtime's out-of-memory message, which the core reads as such. Run this
// probe on one P so parallel collector workers cannot race the allocator
// for the last pages. Exhausting memory in the collector itself can crash
// or hang the test child before the allocator reports the refusal.
func checkHeapStoppedByHardLimit(t *testing.T) {
	t.Helper()
	if raceDetector {
		t.Skip("the race detector allocates its own memory beside the heap and may end the process its own way first")
	}
	stdout, stderr, code := runWatchdog(t, "block", "", hardLimit(128), "GOMAXPROCS=1")
	if code != 2 || stdout != "" || !hasOutOfMemoryLine(stderr) {
		t.Fatalf("one large allocation: exit code %d, stdout %q, stderr starts %.300q", code, stdout, stderr)
	}
	stdout, stderr, code = runWatchdog(t, "heap", "", hardLimit(128), "GOGC=off", "GOMAXPROCS=1")
	if code == 0 || stdout != "" {
		t.Fatalf("a heap growing in steps: exit code %d, stdout %q, stderr starts %.300q", code, stdout, stderr)
	}
}
