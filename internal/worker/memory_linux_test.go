//go:build linux

package worker

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func init() {
	// A worker run with GRAI_TEST_PREMAP_MB first maps that many MiB without
	// touching them, as the race detector's shadow memory is mapped before a
	// worker starts.
	if mib, err := strconv.Atoi(os.Getenv("GRAI_TEST_PREMAP_MB")); err == nil && mib > 0 {
		if _, err := syscall.Mmap(-1, 0, mib<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON); err != nil {
			panic(err)
		}
	}
	// "rlimit" prints RLIMIT_DATA and VmData once the worker set its limits.
	hardLimitChildren["rlimit"] = func() {
		var lim syscall.Rlimit
		_ = syscall.Getrlimit(syscall.RLIMIT_DATA, &lim)
		status, _ := os.ReadFile("/proc/self/status")
		used, err := vmData(status)
		fmt.Printf("%d %d %d %v", lim.Cur, lim.Max, used, err)
	}
	// "mmap" maps private writable memory outside the Go runtime, as C code
	// does, in 16 MiB steps up to 1 GiB without touching it, and prints how
	// many MiB it got and the error that stopped it.
	hardLimitChildren["mmap"] = func() {
		mapped := 0
		var err error
		for mapped < 1<<30 {
			if _, err = syscall.Mmap(-1, 0, 16<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON); err != nil {
				break
			}
			mapped += 16 << 20
		}
		fmt.Printf("%d %v", mapped>>20, err)
	}
}

// TestWorkerMemoryCapVMData reads VmData from the text of /proc/self/status.
func TestWorkerMemoryCapVMData(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   uint64
		ok     bool
	}{
		{"Name:\tworker\nVmPeak:\t   10240 kB\nVmData:\t    2048 kB\nVmStk:\t     132 kB\n", 2048 << 10, true},
		{"VmData:\t15032385536 kB\n", 15032385536 << 10, true},
		{"VmData:\t12 MB\n", 0, false},
		{"VmData:\n", 0, false},
		{"VmData:\t-1 kB\n", 0, false},
		{"VmDataX:\t1 kB\n", 0, false},
		{"VmData:\t1180591620717411303424 kB\n", 0, false},
		{"Name:\tworker\n", 0, false},
	} {
		got, err := vmData([]byte(tc.status))
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: got %d, %v", tc.status, got, err)
		}
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	if used, err := vmData(status); err != nil || used == 0 {
		t.Fatalf("this process: VmData %d, %v", used, err)
	}
}

// readRlimit runs a worker with the extra environment entries env and returns
// its RLIMIT_DATA and VmData once it set its limits.
func readRlimit(t *testing.T, env ...string) (cur, max, used uint64) {
	t.Helper()
	stdout, stderr, code := runWatchdog(t, "rlimit", "", env...)
	var errText string
	if _, err := fmt.Sscanf(stdout, "%d %d %d %s", &cur, &max, &used, &errText); err != nil || code != 0 || stderr != "" || errText != "<nil>" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	return cur, max, used
}

// TestWorkerMemoryCapHardLimitIsSet checks RLIMIT_DATA in a worker: with the
// variable, the soft and the hard limit are what the worker held plus the
// extra; without it, or with a value it cannot read, the worker keeps the
// limit it inherited.
func TestWorkerMemoryCapHardLimitIsSet(t *testing.T) {
	var parent syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &parent); err != nil {
		t.Fatal(err)
	}
	if parent.Max < 64<<30 {
		t.Skipf("RLIMIT_DATA is already limited to %d bytes here", parent.Max)
	}
	cur, max, used := readRlimit(t, hardLimit(256))
	if cur != max || cur < used || cur-used > 256<<20 || cur-used < 192<<20 {
		t.Fatalf("with 256 MiB: RLIMIT_DATA %d/%d, VmData %d", cur, max, used)
	}
	// The limit counts from what the worker held when it set it.
	cur, max, used = readRlimit(t, hardLimit(256), "GRAI_TEST_PREMAP_MB=320")
	if used < 320<<20 || cur != max || cur < used || cur-used > 256<<20 || cur-used < 192<<20 {
		t.Fatalf("with 256 MiB after mapping 320 MiB: RLIMIT_DATA %d/%d, VmData %d", cur, max, used)
	}
	for _, env := range [][]string{nil, {hardLimit(0)}, {gpp.EnvWorkerHardMemoryLimit + "=-5"}, {gpp.EnvWorkerHardMemoryLimit + "=many"}} {
		if cur, max, _ := readRlimit(t, env...); cur != parent.Cur || max != parent.Max {
			t.Fatalf("%q: RLIMIT_DATA %d/%d, want the inherited %d/%d", env, cur, max, parent.Cur, parent.Max)
		}
	}
}

// mapOutsideGo runs a worker with the extra environment entries env that maps
// memory outside the Go runtime and returns how many MiB it got and the error
// that stopped it.
func mapOutsideGo(t *testing.T, env ...string) (mib int, errText string) {
	t.Helper()
	stdout, stderr, code := runWatchdog(t, "mmap", "", env...)
	first, rest, _ := strings.Cut(stdout, " ")
	mib, err := strconv.Atoi(first)
	if err != nil || code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	return mib, rest
}

// TestWorkerMemoryCapHardLimitStopsMappings maps memory outside the Go
// runtime, as C code such as go-duckdb does, which the watchdog cannot see:
// the hard limit refuses it near the limit, and without the variable nothing
// does.
func TestWorkerMemoryCapHardLimitStopsMappings(t *testing.T) {
	var parent syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &parent); err != nil {
		t.Fatal(err)
	}
	if parent.Max < 64<<30 {
		t.Skipf("RLIMIT_DATA is already limited to %d bytes here", parent.Max)
	}
	if mib, errText := mapOutsideGo(t); mib != 1024 || errText != "<nil>" {
		t.Fatalf("without a hard limit: mapped %d MiB, error %s", mib, errText)
	}
	mib, errText := mapOutsideGo(t, hardLimit(256))
	if mib < 192 || mib > 256 || errText != syscall.ENOMEM.Error() {
		t.Fatalf("with a hard limit of 256 MiB: mapped %d MiB, error %s", mib, errText)
	}
}

// TestWorkerMemoryCapHardLimitStopsHeap lets the Go heap grow past the hard
// limit: the runtime ends the worker with a line the core reads as out of
// memory.
func TestWorkerMemoryCapHardLimitStopsHeap(t *testing.T) {
	checkHeapStoppedByHardLimit(t)
}
