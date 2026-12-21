//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
)

func mysqlAutoCertificate(t *testing.T, host string) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return server, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Observe the MySQL transport inside the SSH tunnel. Even a server offering
// TLS accepts an unencrypted login, so a silent downgrade is visible here.
type mysqlAutoServer struct {
	config                                 *tls.Config
	denyLogin                              bool
	channels                               atomic.Int32
	sslRequest, encryptedLogin, plainLogin atomic.Bool
}

func (s *mysqlAutoServer) serve(_ *ssh.ServerConn, conn net.Conn) {
	s.channels.Add(1)
	w := &mysqlWire{c: conn}
	const clientSSL = 0x0800
	caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
	if s.config != nil {
		caps |= clientSSL
	}
	greeting := append([]byte{10}, "8.0.36\x00"...)
	greeting = append(greeting, 1, 0, 0, 0)
	greeting = append(greeting, "abcdefgh"...)
	greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(greeting, "ijklmnopqrst\x00caching_sha2_password\x00"...)
	if w.packet(greeting) != nil {
		return
	}
	first, err := w.read()
	if err != nil {
		return
	}
	if len(first) == 32 && binary.LittleEndian.Uint32(first)&clientSSL != 0 {
		s.sslRequest.Store(true)
		if s.config == nil {
			return
		}
		secure := tls.Server(conn, s.config)
		if secure.Handshake() != nil {
			return
		}
		w.c = secure
		if login, err := w.read(); err != nil || len(login) <= 32 {
			return
		}
		s.encryptedLogin.Store(true)
	} else {
		s.plainLogin.Store(true)
	}
	if s.denyLogin {
		w.packet(append([]byte{0xff, 0x15, 0x04, '#', '2', '8', '0', '0', '0'}, "access denied"...)) // 1045
		return
	}
	w.packet([]byte{1, 3}) // caching_sha2_password fast authentication succeeded
	w.packet(mysqlOK)
	for {
		cmd, err := w.read()
		if err != nil || len(cmd) == 0 || cmd[0] != 0x03 { // COM_QUERY
			return
		}
		stmt := string(cmd[1:])
		switch {
		case strings.HasPrefix(stmt, "START TRANSACTION"), stmt == "ROLLBACK":
			w.packet(mysqlOK)
		case stmt == "SELECT VERSION(), CURRENT_USER()":
			mysqlText([]mysqlField{{name: []byte("VERSION()"), typ: 0xfd}, {name: []byte("CURRENT_USER()"), typ: 0xfd}},
				[]byte("8.0.36"), []byte("reader@localhost")).write(w, false)
		case strings.HasPrefix(stmt, "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA"):
			mysqlText([]mysqlField{{name: []byte("SCHEMA_NAME"), typ: 0xfd}}, []byte("inventory_demo")).write(w, false)
		default:
			return
		}
	}
}

func TestMySQLDirectRemoteTLS(t *testing.T) {
	cert, _ := mysqlAutoCertificate(t, "self-signed.example")
	_, otherCA := mysqlAutoCertificate(t, "unrelated.example")
	for _, tc := range []struct {
		name               string
		env                gpp.Env
		server             *tls.Config
		ca, mode, wantCode string
	}{
		{"dev self signed", gpp.EnvDev, cert, "", "auto", ""},
		{"dev missing TLS", gpp.EnvDev, nil, "", "auto", "MYSQL_NO_TLS"},
		{"dev custom CA", gpp.EnvDev, cert, otherCA, "auto", "MYSQL_CERTIFICATE"},
		{"dev strict", gpp.EnvDev, cert, "", "verify-full", "MYSQL_CERTIFICATE"},
		{"stage", gpp.EnvStage, cert, "", "auto", "MYSQL_CERTIFICATE"},
		{"prod", gpp.EnvProd, cert, "", "auto", "MYSQL_CERTIFICATE"},
		{"legacy", gpp.EnvDev, cert, "", "", "MYSQL_CERTIFICATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, err := newQuery(gpp.ConnectionConfig{Type: "mysql", Env: tc.env, Config: js(object{
				"connection": object{"database": "app", "host": "db.example", "sslMode": tc.mode},
			})}, "")
			if err != nil {
				t.Fatal(err)
			}
			q.probing = true
			q.cfg.Connection.CACertificate = tc.ca
			enc, err := q.tlsConfig()
			if err != nil {
				t.Fatal(err)
			}
			s := &mysqlAutoServer{config: tc.server}
			port := loopback(t, func(c net.Conn) { s.serve(nil, c) })
			// Exercise the remote policy while keeping all traffic on the test machine.
			db, err := q.connect("192.0.2.10", 3306, "reader", "test", 0, enc, func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = q.probe(ctx, db, true, &gpp.TestResult{})
			if tc.wantCode == "" {
				if err != nil || !s.encryptedLogin.Load() {
					t.Fatalf("expected TLS login, got %v", err)
				}
			} else if err == nil || probeTestError(err).Code != tc.wantCode {
				t.Fatalf("want %s, got %v", tc.wantCode, err)
			}
			if s.plainLogin.Load() || s.channels.Load() != 1 {
				t.Error("unexpected plaintext login or retry")
			}
		})
	}
}

func TestMySQLRemoteOffDiagnosticRequiresNetworkGrant(t *testing.T) {
	q := query{kind: "mysql", probing: true}
	q.cfg.Connection.Host = "192.0.2.10"
	q.cfg.Connection.SSLMode = "disable"
	grant := gpp.EgressGrant{Hosts: []string{"192.0.2.10"}, TCP: []string{"192.0.2.10:3306"}}
	if _, _, err := q.target(t.Context(), grant); err == nil || probeTestError(err).Code != "MYSQL_REMOTE_TLS" {
		t.Fatalf("expected remote TLS diagnostic, got %v", err)
	}
	if _, _, err := q.target(t.Context(), gpp.EgressGrant{}); err != errDestination {
		t.Fatalf("expected grant refusal, got %v", err)
	}
}

func TestMySQLAutoOverSSH(t *testing.T) {
	selfSigned, trusted := mysqlAutoCertificate(t, "localhost")
	other, otherCA := mysqlAutoCertificate(t, "other.example")
	refuseTLS := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("refused handshake")
	}}
	on, off := true, false
	for _, tc := range []struct {
		name, mode string
		retrieval  *bool
		server     *tls.Config
		ca         string
		denyLogin  bool
		beforeDial bool
		wantCode   string
	}{
		{name: "self signed", mode: "auto", server: selfSigned},
		{name: "self signed with retrieval disabled", mode: "auto", server: selfSigned, retrieval: &off},
		{name: "TLS unavailable default retrieval", mode: "auto"},
		{name: "TLS unavailable retrieval enabled", mode: "auto", retrieval: &on},
		{name: "TLS unavailable retrieval disabled", mode: "auto", retrieval: &off, wantCode: "MYSQL_NO_TLS"},
		{name: "explicit disable and opt out", mode: "disable", retrieval: &off, beforeDial: true, wantCode: "MYSQL_KEY_RETRIEVAL"},
		{name: "explicit require", mode: "require", wantCode: "MYSQL_NO_TLS"},
		{name: "verify CA", mode: "verify-ca", server: selfSigned, wantCode: "MYSQL_CERTIFICATE"},
		{name: "verify full", mode: "verify-full", server: selfSigned, wantCode: "MYSQL_CERTIFICATE"},
		{name: "verify hostname", mode: "verify-full", server: other, ca: otherCA, wantCode: "MYSQL_CERTIFICATE"},
		{name: "trusted CA", mode: "auto", server: selfSigned, ca: trusted},
		{name: "wrong CA", mode: "auto", server: selfSigned, ca: otherCA, wantCode: "MYSQL_CERTIFICATE"},
		{name: "malformed CA", mode: "auto", ca: "invalid", beforeDial: true, wantCode: "SQL_TEST_FAILED"},
		{name: "CA requires TLS", mode: "auto", ca: trusted, wantCode: "MYSQL_NO_TLS"},
		{name: "handshake refused", mode: "auto", server: refuseTLS, wantCode: "MYSQL_CONNECT"},
		{name: "login refused", mode: "auto", server: selfSigned, denyLogin: true, wantCode: "MYSQL_ACCESS_DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &mysqlAutoServer{config: tc.server, denyLogin: tc.denyLogin}
			port, pin := sshBastion(t, nil, s.serve)
			c := tunneled(t, stalling(t), port, pin)
			c.grant.Hosts = append(c.grant.Hosts, "localhost")
			c.grant.TCP = append(c.grant.TCP, "localhost:3306")
			var cfg options
			if err := json.Unmarshal(c.conn.Config, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.Connection.Host = "localhost"
			cfg.Connection.SSLMode = tc.mode
			cfg.Connection.CACertificate = tc.ca
			cfg.Advanced.AllowPublicKeyRetrieval = tc.retrieval
			c.conn.Config = js(cfg)
			raw, err := c.peer.Call(t.Context(), gpp.MethodConnectorDiscoverDatabases, gpp.TestParams{
				Connection: c.conn, CallToken: c.token, Generation: generation, Egress: c.grant, TimeoutMs: 5000,
			})
			var result gpp.TestResult
			if err != nil || json.Unmarshal(raw, &result) != nil {
				t.Fatalf("discovery: %v", err)
			}
			if tc.wantCode == "" {
				if !result.OK || !strings.Contains(string(result.Details), `"inventory_demo"`) {
					t.Errorf("expected database list, got %s", raw)
				}
			} else if result.OK || result.Error == nil || result.Error.Code != tc.wantCode {
				t.Errorf("expected %s, got %s", tc.wantCode, raw)
			}
			wantChannels := int32(1)
			if tc.beforeDial {
				wantChannels = 0
			}
			if got := s.channels.Load(); got != wantChannels {
				t.Errorf("opened %d SSH channels, want %d", got, wantChannels)
			}
			wantTLS := tc.server != nil
			wantLogin := tc.wantCode == "" || tc.denyLogin
			if s.sslRequest.Load() != wantTLS || s.encryptedLogin.Load() != (wantTLS && wantLogin) || s.plainLogin.Load() != (!wantTLS && wantLogin) {
				t.Errorf("unexpected wire activity: TLS requested=%t, encrypted login=%t, plaintext login=%t",
					s.sslRequest.Load(), s.encryptedLogin.Load(), s.plainLogin.Load())
			}
		})
	}
}
