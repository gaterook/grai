//go:build !linux && !darwin

package platform

import "net"

func loopbackPeerUID(*net.TCPAddr, *net.TCPAddr) (uint32, bool, error) {
	return 0, false, ErrLoopbackPeerUnsupported
}
