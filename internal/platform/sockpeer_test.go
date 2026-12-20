package platform

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestPeerFromKernel(t *testing.T) {
	for _, tc := range []struct {
		uid  uint32
		pid  int64
		want PeerCred
	}{
		{501, 1234, PeerCred{UID: 501, PID: 1234}},
		{1000, 1, PeerCred{UID: 1000, PID: 1}},
		{0, 1234, PeerCred{UID: -1, PID: 1234}},
		{65534, 1234, PeerCred{UID: -1, PID: 1234}},
		{4294967294, 1234, PeerCred{UID: -1, PID: 1234}},
		{4294967295, 1234, PeerCred{UID: -1, PID: 1234}},
		{501, 0, PeerCred{UID: 501, PID: 0}},
		{501, -7, PeerCred{UID: 501, PID: 0}},
		{501, 1 << 40, PeerCred{UID: 501, PID: 0}},
	} {
		if got := peerFromKernel(tc.uid, tc.pid); got != tc.want {
			t.Errorf("peerFromKernel(%d, %d) = %+v, want %+v", tc.uid, tc.pid, got, tc.want)
		}
	}
}

func TestSocketPeerRefusesOtherConnections(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if peer, err := SocketPeer(a); !errors.Is(err, ErrPeerUnsupported) || peer.UID != -1 || peer.PID != 0 {
		t.Fatalf("net.Pipe: peer=%+v err=%v, want unsupported", peer, err)
	}
	if pid := DaemonServerPID(a); pid != 0 {
		t.Fatalf("DaemonServerPID(net.Pipe) = %d", pid)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	tcp, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if _, err := SocketPeer(tcp); !errors.Is(err, ErrPeerUnsupported) {
		t.Fatalf("TCP: err = %v, want unsupported", err)
	}
	if pid := DaemonServerPID(tcp); pid != 0 {
		t.Fatalf("DaemonServerPID(TCP) = %d", pid)
	}
}

// DaemonServerPID names the process that serves the daemon endpoint: another
// process, never this one.
func TestDaemonServerPIDNamesTheServingProcess(t *testing.T) {
	home := shortTempDir(t)
	server := startHelper(t, "serve-daemon", true, home)
	conn, err := DialDaemon(home, 10*time.Second)
	if err != nil {
		t.Fatalf("DialDaemon: %v", err)
	}
	defer conn.Close()
	if got, want := DaemonServerPID(conn), server.cmd.Process.Pid; got != want {
		t.Fatalf("DaemonServerPID = %d, want the server's PID %d (this process is %d)", got, want, os.Getpid())
	}
}
