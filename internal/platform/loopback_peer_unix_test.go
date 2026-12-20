//go:build linux || darwin

package platform

import (
	"net"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// acceptOne listens on 127.0.0.1 and returns the listener's address and a
// channel that receives the first accepted connection.
func acceptOne(t *testing.T) (*net.TCPAddr, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			accepted <- conn
		}
	}()
	return ln.Addr().(*net.TCPAddr), accepted
}

func receive(t *testing.T, ch <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case conn := <-ch:
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	case <-time.After(20 * time.Second):
		t.Fatal("no connection arrived")
		return nil
	}
}

func TestLoopbackPeerUIDFindsOwnSocket(t *testing.T) {
	server, accepted := acceptOne(t)
	conn, err := net.Dial("tcp", server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	serverSide := receive(t, accepted)
	client := conn.LocalAddr().(*net.TCPAddr)
	uid, found, err := LoopbackPeerUID(server, client)
	if err != nil || !found || int(uid) != os.Geteuid() {
		t.Fatalf("uid=%d found=%v err=%v, want this user's %d", uid, found, err, os.Geteuid())
	}
	if runtime.GOOS != "linux" {
		return
	}
	// The client closes first and then GRAI's side, so the client socket goes
	// to TIME_WAIT, which Linux lists as owned by root: not found.
	_ = conn.Close()
	_ = serverSide.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, found, err := LoopbackPeerUID(server, client)
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a closed client socket is still found")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Any local user may bind 127.0.0.2, so the lookup must use the exact client
// address and not only its port.
func TestLoopbackPeerUIDFrom127002(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("macOS has no 127.0.0.2 on lo0 by default")
	}
	server, accepted := acceptOne(t)
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	conn, err := d.Dial("tcp", server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	receive(t, accepted)
	client := conn.LocalAddr().(*net.TCPAddr)
	if !client.IP.Equal(net.IPv4(127, 0, 0, 2)) {
		t.Fatalf("client address %v", client)
	}
	if uid, found, err := LoopbackPeerUID(server, client); err != nil || !found || int(uid) != os.Geteuid() {
		t.Fatalf("127.0.0.2 client: uid=%d found=%v err=%v", uid, found, err)
	}
	other := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: client.Port}
	if _, found, err := LoopbackPeerUID(server, other); err != nil || found {
		t.Fatalf("127.0.0.1 with the same port: found=%v err=%v, want not found", found, err)
	}
}

// As root the test runs the client as another user, whose uid is reported.
func TestLoopbackPeerUIDOfAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to start a process as another user")
	}
	server, accepted := acceptOne(t)
	startHelperWith(t, "dial-tcp", false, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 4242, Gid: 4242}}
	}, server.String())
	conn := receive(t, accepted)
	client := conn.RemoteAddr().(*net.TCPAddr)
	uid, found, err := LoopbackPeerUID(server, client)
	if err != nil || !found || uid != 4242 {
		t.Fatalf("uid=%d found=%v err=%v, want 4242", uid, found, err)
	}
}
