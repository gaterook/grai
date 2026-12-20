package worker

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// stalledSocket is the socket to a bastion that may stop reading. Once
// stalled, a write blocks, as one does when the socket's buffers are full,
// until the socket is closed.
type stalledSocket struct {
	net.Conn
	stalled, blocked, closed chan struct{}
	block, close             sync.Once
}

func (s *stalledSocket) Write(b []byte) (int, error) {
	select {
	case <-s.stalled:
		s.block.Do(func() { close(s.blocked) })
		<-s.closed
		return 0, net.ErrClosed
	default:
		return s.Conn.Write(b)
	}
}

func (s *stalledSocket) Close() error {
	s.close.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

// bastion is an SSH server for one client. It accepts direct-tcpip channels
// and sends what arrives on them to received.
type bastion struct {
	conn     *ssh.ServerConn
	received chan []byte
}

// forwardedConn returns a channel to db.internal:5432 through a bastion,
// and the bastion and the socket to it.
func forwardedConn(t *testing.T) (net.Conn, *bastion, *stalledSocket) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	b := &bastion{received: make(chan []byte, 1)}
	ready := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			ready <- err
			return
		}
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			c.Close()
			ready <- err
			return
		}
		b.conn = conn
		ready <- nil
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func() {
				data, _ := io.ReadAll(ch)
				b.received <- data
			}()
		}
	}()
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	socket := &stalledSocket{Conn: raw, stalled: make(chan struct{}), blocked: make(chan struct{}), closed: make(chan struct{})}
	t.Cleanup(func() { socket.Close() })
	c, chans, reqs, err := ssh.NewClientConn(socket, l.Addr().String(), &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.conn.Close() })
	client := ssh.NewClient(c, chans, reqs)
	channel, err := client.Dial("tcp", "db.internal:5432")
	if err != nil {
		t.Fatal(err)
	}
	return ForwardedConn(channel, client, socket), b, socket
}

// closesWithin5s closes c, which must not wait for the stalled bastion.
func closesWithin5s(t *testing.T, c net.Conn, socket *stalledSocket) {
	t.Helper()
	select {
	case <-socket.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing wrote to the stalled socket")
	}
	done := make(chan struct{})
	go func() {
		c.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the bastion that stopped reading")
	}
}

func TestForwardedCloseDoesNotWaitForAStuckWrite(t *testing.T) {
	// A driver closes its connection while another of its goroutines is
	// blocked writing to it. Closing the channel first waited for the write.
	c, _, socket := forwardedConn(t)
	close(socket.stalled)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, 64<<10))
		written <- err
	}()
	closesWithin5s(t, c, socket)
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("the stuck write succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stuck write did not end with the connection")
	}
}

func TestForwardedCloseDoesNotWaitForTheSSHClient(t *testing.T) {
	// The bastion opens a channel, which the SSH client rejects, and stops
	// reading. The client's rejection blocks while it holds the transport's
	// write lock, which closing the channel first waited for.
	c, b, socket := forwardedConn(t)
	close(socket.stalled)
	go b.conn.OpenChannel("unwanted", nil)
	closesWithin5s(t, c, socket)
}

func TestForwardedCloseSendsWhatWasWritten(t *testing.T) {
	// A driver's goodbye, written just before Close, still reaches the
	// bastion.
	c, b, _ := forwardedConn(t)
	if _, err := c.Write([]byte("goodbye")); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-b.received:
		if string(data) != "goodbye" {
			t.Fatalf("the bastion received %q", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the bastion's channel did not end")
	}
}
