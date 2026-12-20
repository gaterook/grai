//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"
)

// channelConn presents an SSH channel to a database fake as a connection.
type channelConn struct{ ssh.Channel }

func (channelConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (channelConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (channelConn) SetDeadline(time.Time) error      { return nil }
func (channelConn) SetReadDeadline(time.Time) error  { return nil }
func (channelConn) SetWriteDeadline(time.Time) error { return nil }

// sshBastion is an SSH server that accepts the password "tunnel-secret" and
// serves each direct-tcpip channel with serve. accept, if set, runs before
// the bastion accepts such a channel, so before the client can write on it.
// It returns its port and its host key in the pinned form.
func sshBastion(t *testing.T, accept func(), serve func(*ssh.ServerConn, net.Conn)) (int, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) == "tunnel-secret" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer)
	port := loopback(t, func(c net.Conn) {
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			if nc.ChannelType() != "direct-tcpip" {
				nc.Reject(ssh.UnknownChannelType, "no")
				continue
			}
			if accept != nil {
				accept()
			}
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func() {
				defer ch.Close()
				serve(conn, channelConn{ch})
			}()
		}
	})
	return port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// stallingProxy relays connections to a port. Once stalled, it stops reading
// what the worker sends, as a bastion whose process hangs does, and keeps
// its sockets open until the test ends. It still relays what the bastion
// sends. Its receive buffer is small, so the worker's writes soon block.
type stallingProxy struct {
	stalled atomic.Bool
	ended   chan struct{}
}

func stalling(t *testing.T) *stallingProxy {
	p := &stallingProxy{ended: make(chan struct{})}
	t.Cleanup(func() { close(p.ended) })
	return p
}

// relay starts relaying to target and returns its port.
func (p *stallingProxy) relay(t *testing.T, target int) int {
	return loopback(t, func(c net.Conn) {
		c.(*net.TCPConn).SetReadBuffer(4096)
		s, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
		if err != nil {
			return
		}
		defer s.Close()
		go io.Copy(c, s)
		buf := make([]byte, 4096)
		for !p.stalled.Load() {
			n, err := c.Read(buf)
			if _, werr := s.Write(buf[:n]); err != nil || werr != nil {
				return
			}
		}
		<-p.ended
	})
}

// tunnelSecrets answers the worker's requests for the database's and the
// tunnel's passwords.
type tunnelSecrets struct{}

func (tunnelSecrets) HandleNotification(string, json.RawMessage) {}
func (tunnelSecrets) HandleRequest(_ context.Context, method string, raw json.RawMessage) (any, error) {
	var p gpp.SecretFieldParams
	if json.Unmarshal(raw, &p) != nil {
		return nil, errors.New("bad request")
	}
	switch {
	case method == gpp.MethodCallerScope:
		return object{"scope": p.CallToken}, nil
	case method == gpp.MethodSecretsMeta && p.Field == "/credentials/password":
		return gpp.SecretMetaResult{Set: true, Source: "local"}, nil
	case method == gpp.MethodSecretsGet && p.Field == "/credentials/password":
		return gpp.SecretResult{Encoding: "utf8", Value: "secret"}, nil
	case method == gpp.MethodSecretsGet && p.Field == "/sshTunnel/credentials/password":
		return gpp.SecretResult{Encoding: "utf8", Value: "tunnel-secret"}, nil
	}
	return nil, errors.New("secret denied")
}

// tunneled is a MySQL connection, with a statement timeout of 1 s, through
// the bastion on port behind proxy.
func tunneled(t *testing.T, proxy *stallingProxy, bastion int, pin string) client {
	t.Helper()
	port := proxy.relay(t, bastion)
	coreRead, workerWrite := io.Pipe()
	workerRead, coreWrite := io.Pipe()
	w := &worker{}
	w.peer = gpp.NewPeer(workerRead, workerWrite, w, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16}).Start()
	core := gpp.NewPeer(coreRead, coreWrite, tunnelSecrets{}, gpp.PeerOptions{}).Start()
	t.Cleanup(func() { core.Close(); w.peer.Close(); coreWrite.Close(); workerWrite.Close() })
	if _, err := core.Call(t.Context(), gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}}); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Call(t.Context(), gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, Instance: 1, DataDir: filepath.Join(t.TempDir(), "plugin-data", "go-sql")}); err != nil {
		t.Fatal(err)
	}
	c := client{peer: core, token: "test-token",
		conn: gpp.ConnectionConfig{ID: "tunnel", Name: "tunnel", Type: "mysql", SecretFields: []string{"/credentials/password", "/sshTunnel/credentials/password"},
			Config: js(object{
				"connection":  object{"host": "db.internal", "port": 3306, "database": "app", "sslMode": "disable"},
				"credentials": object{"user": "reader"},
				"sshTunnel":   object{"host": "127.0.0.1", "port": port, "username": "u", "hostKeys": object{"pinned": []string{pin}}, "credentials": object{"method": "password"}},
			})},
		grant: gpp.EgressGrant{Hosts: []string{"127.0.0.1", "db.internal"}, TCP: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "db.internal:3306"}, AllowPrivate: []string{"127.0.0.0/8"}},
	}
	return timeLimited(c, 1000)
}

// writingConnector is a driver that ignores the context while it writes:
// Connect writes until a write fails, then fails.
type writingConnector struct {
	dial func(context.Context, string, string) (net.Conn, error)
	addr string
}

func (w writingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := w.dial(ctx, "tcp", w.addr)
	if err != nil {
		return nil, err
	}
	chunk := make([]byte, 1<<20)
	for {
		if _, err := c.Write(chunk); err != nil {
			return nil, errors.New("the write ended")
		}
	}
}

func (writingConnector) Driver() driver.Driver { return nil }

func TestStalledBastionEndsTheCallAtItsDeadline(t *testing.T) {
	// The bastion stops reading. A write to the tunnel then blocks while it
	// holds the SSH transport's write lock, and closing the SSH channel,
	// which the driver or the force close did at the deadline, waited for
	// that lock for as long as the bastion liked: the call never answered
	// and kept its request slot.
	graces(t, 300*time.Millisecond, time.Hour)
	timedOut := func(t *testing.T, proxy *stallingProxy, err error) {
		t.Helper()
		if !proxy.stalled.Load() {
			t.Fatal("the bastion never stopped reading")
		}
		if err == nil || !strings.Contains(err.Error(), "SQL operation timed out.") {
			t.Fatalf("want the call to time out, got %v", err)
		}
	}
	t.Run("large statement", func(t *testing.T) {
		proxy := stalling(t)
		port, pin := sshBastion(t, nil, func(_ *ssh.ServerConn, c net.Conn) {
			fake := &changeFake{onVersion: func() { proxy.stalled.Store(true) }}
			fake.serve(c)
		})
		big := "SELECT '" + strings.Repeat("a", 1<<20-16) + "'"
		_, err := tunneled(t, proxy, port, pin).within10s(t, "sql_query", big)
		timedOut(t, proxy, err)
	})
	t.Run("rejected channels", func(t *testing.T) {
		// The bastion opens channels that the SSH client rejects, with
		// messages that repeat their 16 KiB names, while the worker waits
		// for the answer to its first query.
		proxy := stalling(t)
		var opened atomic.Int64
		port, pin := sshBastion(t, nil, func(conn *ssh.ServerConn, c net.Conn) {
			fake := &changeFake{silent: true, onVersion: func() {
				proxy.stalled.Store(true)
				name := strings.Repeat("x", 16<<10)
				for range 400 {
					opened.Add(1)
					go conn.OpenChannel(name, nil)
				}
			}}
			fake.serve(c)
		})
		_, err := tunneled(t, proxy, port, pin).within10s(t, "sql_query", "SELECT 1")
		timedOut(t, proxy, err)
		if opened.Load() != 400 {
			t.Fatalf("the bastion opened %d channels", opened.Load())
		}
	})
	t.Run("driver ignores the context", func(t *testing.T) {
		// Only the force close ends this call. The bastion stops reading
		// before it accepts the channel, so none of the driver's writes can
		// pass first and let it fail before the deadline, and the driver
		// keeps writing, however much the sockets buffer, until a write
		// fails.
		saved := mysqlConnector
		t.Cleanup(func() { mysqlConnector = saved })
		mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
			return writingConnector{dial: cfg.DialFunc, addr: cfg.Addr}, nil
		}
		proxy := stalling(t)
		port, pin := sshBastion(t, func() { proxy.stalled.Store(true) }, func(_ *ssh.ServerConn, c net.Conn) {
			io.Copy(io.Discard, c)
		})
		_, err := tunneled(t, proxy, port, pin).within10s(t, "sql_query", "SELECT 1")
		timedOut(t, proxy, err)
	})
}
