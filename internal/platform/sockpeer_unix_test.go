//go:build linux || darwin

package platform

import (
	"os"
	"testing"
)

// The daemon side sees the connecting client's process and user.
func TestSocketPeerReportsTheClientProcess(t *testing.T) {
	home := shortTempDir(t)
	ln, _, err := ListenDaemon(home)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client := startHelper(t, "dial-daemon", false, home)
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := SocketPeer(conn)
	if err != nil {
		t.Fatalf("SocketPeer: %v", err)
	}
	wantUID := os.Geteuid()
	if wantUID == 0 || wantUID == 65534 {
		wantUID = -1
	}
	if peer.PID != client.cmd.Process.Pid || peer.UID != wantUID {
		t.Fatalf("peer = %+v, want PID %d UID %d (this process is %d)", peer, client.cmd.Process.Pid, wantUID, os.Getpid())
	}
}
