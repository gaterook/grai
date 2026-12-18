//go:build !darwin && !linux && !windows

package daemon

import "net"

// Unsupported platforms cannot verify the identity of a legacy peer.
func stopLegacyBridge(net.Conn) bool { return false }
