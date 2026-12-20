package platform

import (
	"errors"
	"net"
	"syscall"
)

// ErrPeerUnsupported is returned by SocketPeer for a connection or a system
// where the kernel does not report the peer process.
var ErrPeerUnsupported = errors.New("platform: peer credentials are not available for this connection")

// PeerCred is the process at the other end of a local connection as the kernel
// reports it. It is for diagnostics only: GRAI identifies its own daemon by the
// daemon's instance id, never by these numbers. UID is -1 and PID is 0 when
// unknown.
type PeerCred struct {
	UID int
	PID int
}

// peerFromKernel turns the kernel's numbers into a PeerCred. UID 0 and the
// overflow IDs 65534, 4294967294 and 4294967295 are what a peer in another
// user namespace or container shows, so they count as unknown; a PID of 0 or
// less is unknown as well (a peer in another PID namespace).
func peerFromKernel(uid uint32, pid int64) PeerCred {
	out := PeerCred{UID: -1}
	switch uid {
	case 0, 65534, 4294967294, 4294967295:
	default:
		out.UID = int(uid)
	}
	if pid > 0 && pid <= 1<<31-1 {
		out.PID = int(pid)
	}
	return out
}

// DaemonServerPID returns the PID of the process serving the daemon endpoint
// that conn is connected to, or 0 when the system does not say. Like PeerCred
// it is for diagnostics, such as naming the process in a message.
func DaemonServerPID(conn net.Conn) int {
	return daemonServerPID(conn)
}

// rawConnOf returns the raw descriptor access of a Unix socket connection.
func rawConnOf(conn net.Conn) (syscall.RawConn, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, ErrPeerUnsupported
	}
	return uc.SyscallConn()
}
