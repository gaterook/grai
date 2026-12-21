package daemon

import (
	"os"

	"golang.org/x/sys/unix"
)

func legacyPeerPID(fd int) int {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(cred.Uid) != os.Geteuid() {
		return 0
	}
	return int(cred.Pid)
}
