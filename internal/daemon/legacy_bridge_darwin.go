package daemon

import (
	"bytes"
	"encoding/binary"
	"os"

	"golang.org/x/sys/unix"
)

func legacyPeerPID(fd int) int {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil || int(cred.Uid) != os.Geteuid() {
		return 0
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0
	}
	return pid
}

func isBridgeProcess(pid int) bool {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(info.Eproc.Ucred.Uid) != os.Geteuid() || unix.ByteSliceToString(info.Proc.P_comm[:]) != "grai" {
		return false
	}
	// KERN_PROCARGS2 starts with argc, executable path, NUL padding and
	// argv. Discard the entire buffer afterwards as it also contains env.
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	defer clear(raw)
	if err != nil || len(raw) < 4 || binary.NativeEndian.Uint32(raw) < 2 {
		return false
	}
	exe, args, ok := bytes.Cut(raw[4:], []byte{0})
	return ok && isBridgeCommand(string(exe), bytes.TrimLeft(args, "\x00"))
}
