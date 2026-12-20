//go:build darwin

package platform

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// loopbackPeerUID searches the kernel's TCP socket list. An unprivileged
// process sees every user's sockets there with their owners.
func loopbackPeerUID(server, client *net.TCPAddr) (uint32, bool, error) {
	raw, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return 0, false, fmt.Errorf("platform: read the TCP socket list: %w", err)
	}
	return findInPcblist(raw, server, client)
}
