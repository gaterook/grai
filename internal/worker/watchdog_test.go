package worker

import (
	"errors"
	"os"
	"os/exec"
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

// runWatchdogChild applies the cap from the environment as a worker does and
// then holds memory: "limit" prints the soft limit, "over" keeps allocating
// 16 MiB steps up to 256 MiB, "under" holds 32 MiB for a while, and
// "released" maps 100 MiB, gives it back to the operating system and then
// holds 120 MiB elsewhere, so that the runtime maps more than it holds.
func runWatchdogChild(mode string) {
	limit := LimitMemory()
	var held [][]byte
	switch mode {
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

func runWatchdog(t *testing.T, mode, capMB string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOMEMLIMIT=") && !strings.HasPrefix(kv, gpp.EnvWorkerMemoryCap+"=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GRAI_TEST_WATCHDOG="+mode)
	if capMB != "" {
		cmd.Env = append(cmd.Env, gpp.EnvWorkerMemoryCap+"="+capMB)
	}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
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
