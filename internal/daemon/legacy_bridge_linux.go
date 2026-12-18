package daemon

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func legacyPeerPID(fd int) int {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(cred.Uid) != os.Geteuid() {
		return 0
	}
	return int(cred.Pid)
}

func isBridgeProcess(pid int) bool {
	dir := "/proc/" + strconv.Itoa(pid)
	var st unix.Stat_t
	if unix.Stat(dir, &st) != nil || int(st.Uid) != os.Geteuid() {
		return false
	}
	exe, err := os.Readlink(dir + "/exe")
	if err != nil {
		return false
	}
	// The on-disk binary may have been atomically replaced by an update.
	args, err := os.ReadFile(dir + "/cmdline")
	return err == nil && isBridgeCommand(strings.TrimSuffix(exe, " (deleted)"), args)
}
