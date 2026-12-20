//go:build linux

package platform

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// SocketPeer returns the process at the other end of a Unix socket connection
// from SO_PEERCRED: the credentials the peer had when it connected or listened.
func SocketPeer(conn net.Conn) (PeerCred, error) {
	raw, err := rawConnOf(conn)
	if err != nil {
		return PeerCred{UID: -1}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCred{UID: -1}, fmt.Errorf("platform: peer credentials: %w", err)
	}
	if credErr != nil {
		return PeerCred{UID: -1}, fmt.Errorf("platform: peer credentials: %w", credErr)
	}
	return peerFromKernel(cred.Uid, int64(cred.Pid)), nil
}
