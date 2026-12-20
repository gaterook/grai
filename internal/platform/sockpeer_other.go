//go:build !linux && !darwin

package platform

import "net"

// SocketPeer is not available on this system.
func SocketPeer(net.Conn) (PeerCred, error) {
	return PeerCred{UID: -1}, ErrPeerUnsupported
}
