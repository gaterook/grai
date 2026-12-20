//go:build linux

package platform

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// As root the test runs the client as another user: SocketPeer reports that
// user, not this process's.
func TestSocketPeerReportsAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to start a process as another user")
	}
	dir, err := os.MkdirTemp("/tmp", "grai-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatal(err)
	}
	client := startHelperWith(t, "dial-unix", false, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 4242, Gid: 4242}}
	}, path)
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := SocketPeer(conn)
	if err != nil {
		t.Fatal(err)
	}
	if peer.UID != 4242 || peer.PID != client.cmd.Process.Pid {
		t.Fatalf("peer = %+v, want UID 4242 PID %d", peer, client.cmd.Process.Pid)
	}
}
