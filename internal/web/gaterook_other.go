//go:build !darwin || !cgo

package web

import (
	"context"
	"net"
)

// GateRookConsoleVersion is zero when the OS cannot authenticate a desktop.
const GateRookConsoleVersion = 0

func inspectGateRook(net.Conn) gateRookPeer               { return gateRookPeer{} }
func promptGateRook(context.Context, string, bool) string { return "" }
