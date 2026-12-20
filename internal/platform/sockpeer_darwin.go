//go:build darwin

package platform

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// SocketPeer returns the process at the other end of a Unix socket connection
// from LOCAL_PEERCRED (user) and LOCAL_PEERPID (process).
func SocketPeer(conn net.Conn) (PeerCred, error) {
	raw, err := rawConnOf(conn)
	if err != nil {
		return PeerCred{UID: -1}, err
	}
	var cred *unix.Xucred
	var pid int
	var credErr, pidErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return PeerCred{UID: -1}, fmt.Errorf("platform: peer credentials: %w", err)
	}
	if credErr != nil {
		return PeerCred{UID: -1}, fmt.Errorf("platform: peer credentials: %w", credErr)
	}
	if pidErr != nil {
		pid = 0
	}
	return peerFromKernel(cred.Uid, int64(pid)), nil
}
