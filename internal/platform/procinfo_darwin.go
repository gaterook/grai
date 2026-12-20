//go:build darwin

package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// darwinZombie is SZOMB from <sys/proc.h>, which x/sys does not export.
const darwinZombie = 5

// darwinProcess returns the kernel's state and effective user of pid, or
// ErrNoProcess when there is no such process.
func darwinProcess(pid int) (state int8, uid uint32, err error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		// The kernel answers an unknown PID with an empty record (EIO here).
		if errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
			return 0, 0, ErrNoProcess
		}
		return 0, 0, fmt.Errorf("platform: inspect process %d: %w", pid, err)
	}
	if int(info.Proc.P_pid) != pid {
		return 0, 0, ErrNoProcess
	}
	return info.Proc.P_stat, info.Eproc.Ucred.Uid, nil
}

func processCommand(pid int) (string, []string, bool, error) {
	state, uid, err := darwinProcess(pid)
	if err != nil {
		return "", nil, false, err
	}
	if state == darwinZombie {
		return "", nil, false, ErrNoProcess
	}
	if int(uid) != os.Geteuid() {
		return "", nil, false, nil
	}
	// KERN_PROCARGS2 holds argc, the executable path, NUL padding, argv and
	// then the environment. Only argc strings are read, and the buffer is
	// cleared afterwards because of the environment.
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	defer clear(raw)
	if err != nil {
		if processExited(pid) {
			return "", nil, false, ErrNoProcess
		}
		return "", nil, true, fmt.Errorf("platform: read the command of process %d: %w", pid, err)
	}
	exe, args, ok := parseProcArgs2(raw)
	if !ok {
		return "", nil, true, fmt.Errorf("platform: unreadable command of process %d", pid)
	}
	return exe, args, true, nil
}

// parseProcArgs2 reads the executable path and the argc arguments from a
// KERN_PROCARGS2 buffer and nothing after them.
func parseProcArgs2(raw []byte) (string, []string, bool) {
	if len(raw) < 4 {
		return "", nil, false
	}
	argc := int(binary.NativeEndian.Uint32(raw))
	if argc < 1 || argc > len(raw) {
		return "", nil, false
	}
	exe, rest, found := bytes.Cut(raw[4:], []byte{0})
	if !found || len(exe) == 0 {
		return "", nil, false
	}
	rest = bytes.TrimLeft(rest, "\x00")
	args := make([]string, 0, argc)
	for i := 0; i < argc; i++ {
		arg, next, found := bytes.Cut(rest, []byte{0})
		if !found {
			return "", nil, false
		}
		args = append(args, string(arg))
		rest = next
	}
	return string(exe), args, true
}

func processExited(pid int) bool {
	state, _, err := darwinProcess(pid)
	if errors.Is(err, ErrNoProcess) {
		return true
	}
	return err == nil && state == darwinZombie
}
