//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"
)

func TestMySQLDiscoveryOverSSH(t *testing.T) {
	const list = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys') ORDER BY SCHEMA_NAME LIMIT 1001"
	var denyList atomic.Bool
	server := mysqlPluginServer("caching_sha2_password", map[string]func(*mysqlWire){
		list: func(w *mysqlWire) {
			if denyList.Load() {
				w.packet(append([]byte{0xff, 0x76, 0x04, '#', '4', '2', '0', '0', '0'}, "private-server-message"...))
				return
			}
			mysqlText([]mysqlField{{name: []byte("SCHEMA_NAME"), typ: 0xfd}}, []byte("app")).write(w, false)
		},
		"ROLLBACK": func(w *mysqlWire) { w.packet(mysqlOK) },
	})
	port, pin := sshBastion(t, nil, func(_ *ssh.ServerConn, c net.Conn) { server(c) })
	c := tunneled(t, stalling(t), port, pin)
	c.grant.TCP = append(c.grant.TCP, "127.0.0.1:3306")
	var cfg map[string]any
	if err := json.Unmarshal(c.conn.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	conn := cfg["connection"].(map[string]any)
	conn["host"] = "127.0.0.1"
	tunnel := cfg["sshTunnel"].(map[string]any)
	discover := func(mode string, allow bool) gpp.TestResult {
		t.Helper()
		conn["sslMode"] = mode
		cfg["advanced"] = object{"allowPublicKeyRetrieval": allow}
		c.conn.Config = js(cfg)
		raw, err := c.peer.Call(t.Context(), gpp.MethodConnectorDiscoverDatabases, gpp.TestParams{Connection: c.conn, CallToken: c.token, Generation: generation, Egress: c.grant, TimeoutMs: 5000})
		var res gpp.TestResult
		if err != nil || json.Unmarshal(raw, &res) != nil {
			t.Fatalf("discover: %v", err)
		}
		return res
	}
	if r := discover("disable", false); r.OK || r.Error == nil || r.Error.Message != errKeyRetrieval.Error() {
		t.Errorf("unexpected opt-out result: %+v", r.Error)
	}
	if r := discover("require", true); r.OK || r.Error == nil || r.Error.Code != "MYSQL_NO_TLS" {
		t.Errorf("expected TLS diagnostic: %+v", r.Error)
	}
	if r := discover("auto", true); !r.OK || !strings.Contains(string(r.Details), `"app"`) {
		t.Errorf("expected Auto discovery without server TLS: %+v", r.Error)
	}
	if r := discover("disable", true); !r.OK || !strings.Contains(string(r.Details), `"app"`) {
		t.Errorf("expected discovery with TLS off: %+v", r.Error)
	}
	denyList.Store(true)
	if r := discover("disable", true); r.OK || r.Error == nil || r.Error.Code != "MYSQL_DISCOVERY" || strings.Contains(string(js(r)), "private-server-message") {
		t.Errorf("expected sanitized schema discovery error: %+v", r.Error)
	}
	if r := c.probeWithin(t, 2000); r.OK || r.Error == nil || r.Error.Code != "MYSQL_METADATA" {
		t.Errorf("expected metadata error after successful login: %+v", r.Error)
	}
	tunnel["hostKeys"] = object{"pinned": []string{"invalid"}}
	if r := discover("disable", true); r.OK || r.Error == nil || r.Error.Code != "SSH_HOST_KEY" || r.NeedsConfirmation != nil {
		t.Errorf("unexpected result for a changed host key: %+v", r.Error)
	}
	delete(tunnel, "hostKeys")
	if r := discover("disable", true); r.OK || r.NeedsConfirmation == nil || r.NeedsConfirmation.Kind != "host-key" {
		t.Errorf("expected SSH key confirmation: %+v", r.Error)
	}
}

func TestMySQLProbeDoesNotExposeDriverErrors(t *testing.T) {
	q := query{kind: "mysql", probing: true}
	const sensitive = "account@private.example PASSWORD never-log-this"
	noPassword := q
	noPassword.passwordMissing = true
	missing := probeTestError(noPassword.mysqlConnectError(&mysql.MySQLError{Number: 1045, Message: sensitive}))
	if missing.Code != "MYSQL_PASSWORD_MISSING" || missing.Message == "" || strings.Contains(string(js(missing)), sensitive) {
		t.Fatalf("unexpected passwordless login diagnostic: %+v", missing)
	}
	for _, tc := range []struct {
		err  error
		code string
	}{
		{&mysql.MySQLError{Number: 1045, Message: sensitive}, "MYSQL_ACCESS_DENIED"},
		{&mysql.MySQLError{Number: 1044, Message: sensitive}, "MYSQL_DATABASE_DENIED"},
		{&mysql.MySQLError{Number: 1049, Message: sensitive}, "MYSQL_UNKNOWN_DATABASE"},
		{&mysql.MySQLError{Number: 1130, Message: sensitive}, "MYSQL_HOST_DENIED"},
		{&mysql.MySQLError{Number: 3159, Message: sensitive}, "MYSQL_TLS_REQUIRED"},
		{&tls.CertificateVerificationError{Err: errors.New(sensitive)}, "MYSQL_CERTIFICATE"},
		{mysql.ErrUnknownPlugin, "MYSQL_AUTH_PLUGIN"},
		{errors.New(sensitive), "MYSQL_CONNECT"},
		{q.probeFailure(errors.New(sensitive), "SSH_HANDSHAKE"), "SSH_HANDSHAKE"},
		{q.probeFailure(errDestination, "SSH_FORWARD"), "SSH_FORWARD"},
	} {
		got := probeTestError(q.mysqlConnectError(tc.err))
		if got.Code != tc.code || got.Message == "" || got.Message != gpp.SQLProbeMessage(tc.code) || strings.Contains(string(js(got)), sensitive) {
			t.Errorf("want %s without server data, got %+v", tc.code, got)
		}
	}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, errTooLarge, errLongSetting, errDriverFailed} {
		got := probeTestError(q.mysqlConnectError(err))
		if got.Message != publicError(err) {
			t.Errorf("overrode %v with %v", err, got)
		}
	}
}
