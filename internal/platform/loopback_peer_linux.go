//go:build linux

package platform

import (
	"net"
	"os"
)

// loopbackPeerUID searches /proc/net/tcp (IPv4 clients) and /proc/net/tcp6
// (IPv6 clients, and IPv4 clients on dual-stack sockets).
func loopbackPeerUID(server, client *net.TCPAddr) (uint32, bool, error) {
	tables := []string{"/proc/net/tcp6"}
	if client.IP.To4() != nil {
		tables = []string{"/proc/net/tcp", "/proc/net/tcp6"}
	}
	for _, table := range tables {
		f, err := os.Open(table)
		if err != nil {
			if os.IsNotExist(err) && table == "/proc/net/tcp6" {
				continue // IPv6 is disabled
			}
			return 0, false, err
		}
		uid, found, err := findInProcNet(f, server, client)
		_ = f.Close()
		if err != nil || found {
			return uid, found, err
		}
	}
	return 0, false, nil
}
