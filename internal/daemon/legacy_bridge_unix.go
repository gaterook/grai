//go:build darwin || linux

package daemon

import (
	"bytes"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Old stdio bridges respawn the daemon on EOF. Only the kernel-identified
// peer of this live MCP socket may receive a graceful termination request.
func stopLegacyBridge(conn net.Conn) bool {
	return withLegacyBridge(conn, func(p *os.Process) bool { return p.Signal(unix.SIGTERM) == nil })
}

func withLegacyBridge(conn net.Conn, action func(*os.Process) bool) bool {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	var result bool
	err = raw.Control(func(fd uintptr) {
		pid := legacyPeerPID(int(fd))
		if pid <= 1 || pid == os.Getpid() {
			return
		}
		// On Linux FindProcess takes a pidfd when available. Recheck the
		// socket after inspecting argv to reject disconnected/recycled peers.
		p, err := os.FindProcess(pid)
		if err != nil {
			return
		}
		defer p.Release()
		if !isBridgeProcess(pid) {
			return
		}
		if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); err == nil && n == 0 {
			result = action(p)
		}
	})
	return err == nil && result
}

func isBridgeCommand(exe string, args []byte) bool {
	argv0, rest, ok := bytes.Cut(args, []byte{0})
	return ok && filepath.Base(exe) == "grai" && filepath.Base(string(argv0)) == "grai" &&
		bytes.HasPrefix(rest, []byte("mcp\x00"))
}
