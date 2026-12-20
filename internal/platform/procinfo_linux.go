//go:build linux

package platform

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// linuxProcState returns the state letter from /proc/<pid>/stat, or
// ErrNoProcess when there is no such process.
func linuxProcState(pid int) (byte, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return 0, ErrNoProcess
		}
		return 0, fmt.Errorf("platform: inspect process %d: %w", pid, err)
	}
	state, ok := parseProcStatState(raw)
	if !ok {
		return 0, fmt.Errorf("platform: unreadable state of process %d", pid)
	}
	return state, nil
}

// parseProcStatState returns the state letter of a /proc/<pid>/stat line:
// "pid (comm) S ...". comm may hold spaces and parentheses, so the state is
// the field after the last ')'.
func parseProcStatState(raw []byte) (byte, bool) {
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 || end+2 >= len(raw) || raw[end+1] != ' ' {
		return 0, false
	}
	return raw[end+2], true
}

func linuxExitedState(state byte) bool { return state == 'Z' || state == 'X' || state == 'x' }

func processCommand(pid int) (string, []string, bool, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	state, err := linuxProcState(pid)
	if err != nil {
		return "", nil, false, err
	}
	if linuxExitedState(state) {
		return "", nil, false, ErrNoProcess
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", nil, false, ErrNoProcess
		}
		return "", nil, false, fmt.Errorf("platform: inspect process %d: %w", pid, err)
	}
	if int(st.Uid) != os.Geteuid() {
		return "", nil, false, nil
	}
	exe, err := os.Readlink(dir + "/exe")
	if err != nil {
		if processExited(pid) {
			return "", nil, false, ErrNoProcess
		}
		return "", nil, true, fmt.Errorf("platform: read the executable of process %d: %w", pid, err)
	}
	raw, err := os.ReadFile(dir + "/cmdline")
	if err != nil {
		if processExited(pid) {
			return "", nil, false, ErrNoProcess
		}
		return "", nil, true, fmt.Errorf("platform: read the command of process %d: %w", pid, err)
	}
	// An update may have replaced the binary on disk since the process started.
	return strings.TrimSuffix(exe, " (deleted)"), splitCmdline(raw), true, nil
}

// splitCmdline splits /proc/<pid>/cmdline into its NUL-terminated arguments.
func splitCmdline(raw []byte) []string {
	raw = bytes.TrimSuffix(raw, []byte{0})
	if len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	args := make([]string, len(parts))
	for i, p := range parts {
		args[i] = string(p)
	}
	return args
}

func processExited(pid int) bool {
	state, err := linuxProcState(pid)
	if errors.Is(err, ErrNoProcess) {
		return true
	}
	return err == nil && linuxExitedState(state)
}
