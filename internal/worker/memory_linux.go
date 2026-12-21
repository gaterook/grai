//go:build linux

package worker

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"syscall"
)

// setHardMemoryLimit lets the process hold at most extra bytes more data than
// it holds now, with RLIMIT_DATA. Linux counts there every private writable
// mapping: the heap the Go runtime maps, the stacks of threads, and what C
// code allocates, whether or not it was touched. Address space the runtime
// only reserves is not counted. Above the limit mmap and brk fail, and the Go
// runtime usually stops with "fatal error: runtime: out of memory" or
// "fatal error: runtime: cannot allocate memory"; a heap that grows in small
// steps may instead crash the garbage collector, which in Go 1.27 does not
// check one of its own allocations.
//
// The limit starts from what the process holds now, because a process may
// begin with large mappings: the race detector's shadow memory counts as
// data. The hard limit is lowered too, so the process cannot raise it again.
func setHardMemoryLimit(extra uint64) error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	used, err := vmData(status)
	if err != nil {
		return err
	}
	var current syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &current); err != nil {
		return err
	}
	limit := used + extra
	if limit < used {
		return errors.New("the limit is out of range")
	}
	limit = min(limit, current.Max)
	return syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit})
}

// vmData returns VmData, the memory RLIMIT_DATA counts, in bytes, from the
// text of /proc/self/status.
func vmData(status []byte) (uint64, error) {
	for line := range bytes.SplitSeq(status, []byte("\n")) {
		rest, ok := bytes.CutPrefix(line, []byte("VmData:"))
		if !ok {
			continue
		}
		fields := bytes.Fields(rest)
		if len(fields) != 2 || string(fields[1]) != "kB" {
			break
		}
		kb, err := strconv.ParseUint(string(fields[0]), 10, 64)
		if err != nil || kb > 1<<50 {
			break
		}
		return kb << 10, nil
	}
	return 0, errors.New("/proc/self/status has no VmData line")
}
