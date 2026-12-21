//go:build windows

package worker

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	// "job" prints the limit flags and the per-process memory limit of the
	// job the worker is in, once it set its limits.
	hardLimitChildren["job"] = func() {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		err := windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
		fmt.Printf("%d %d %v", info.BasicLimitInformation.LimitFlags, info.ProcessMemoryLimit, err)
	}
	// "commit" commits memory outside the Go runtime, as C code does, in
	// 16 MiB steps up to 1 GiB, and prints how many MiB it got and whether an
	// error stopped it.
	hardLimitChildren["commit"] = func() {
		committed := 0
		var err error
		for committed < 1<<30 {
			if _, err = windows.VirtualAlloc(0, 16<<20, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE); err != nil {
				break
			}
			committed += 16 << 20
		}
		fmt.Printf("%d %t", committed>>20, err != nil)
	}
}

// TestWorkerMemoryCapHardLimitIsSet checks the job a worker with the
// variable joined: it limits each process's memory to what the worker held
// plus the extra.
func TestWorkerMemoryCapHardLimitIsSet(t *testing.T) {
	stdout, stderr, code := runWatchdog(t, "job", "", hardLimit(256))
	var flags, limit uint64
	var errText string
	if _, err := fmt.Sscanf(stdout, "%d %d %s", &flags, &limit, &errText); err != nil || code != 0 || stderr != "" || errText != "<nil>" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if flags&windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY == 0 || limit < 256<<20 || limit > 320<<20 {
		t.Fatalf("job limit flags %#x, process memory limit %d", flags, limit)
	}
}

// commitOutsideGo runs a worker with the extra environment entries env that
// commits memory outside the Go runtime and returns how many MiB it got and
// whether an error stopped it.
func commitOutsideGo(t *testing.T, env ...string) (mib int, stopped string) {
	t.Helper()
	stdout, stderr, code := runWatchdog(t, "commit", "", env...)
	first, rest, _ := strings.Cut(stdout, " ")
	mib, err := strconv.Atoi(first)
	if err != nil || code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	return mib, rest
}

// TestWorkerMemoryCapHardLimitStopsCommits commits memory outside the Go
// runtime, as C code does, which the watchdog cannot see: the job refuses it
// near the limit, and without the variable nothing does.
func TestWorkerMemoryCapHardLimitStopsCommits(t *testing.T) {
	if mib, stopped := commitOutsideGo(t); mib != 1024 || stopped != "false" {
		t.Fatalf("without a hard limit: committed %d MiB, stopped %s", mib, stopped)
	}
	mib, stopped := commitOutsideGo(t, hardLimit(256))
	if mib < 128 || mib > 256 || stopped != "true" {
		t.Fatalf("with a hard limit of 256 MiB: committed %d MiB, stopped %s", mib, stopped)
	}
}

// TestWorkerMemoryCapHardLimitStopsHeap lets the Go heap grow past the hard
// limit: the runtime ends the worker with a line the core reads as out of
// memory.
func TestWorkerMemoryCapHardLimitStopsHeap(t *testing.T) {
	checkHeapStoppedByHardLimit(t)
}
