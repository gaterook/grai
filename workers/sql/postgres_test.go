//go:build !sqlserver && !oracle

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"golang.org/x/crypto/ssh"
	"net"
	"testing"
)

func TestPostgresPolicy(t *testing.T) {
	c := gpp.ConnectionConfig{Type: "postgres", Name: "app", Config: js(object{"connection": object{"host": "localhost", "databases": []string{"red", "green"}}, "advanced": object{"schemaAllowlist": []string{"app"}, "defaultSchema": "app"}})}
	section := js(object{"allowlist": []string{"app.notes"}, "deniedFunctions": []string{"blocked"}, "denyDdl": true})
	for _, stmt := range []string{
		"SELECT * FROM notes JOIN app.forbidden f USING(id)",
		"WITH x AS (DELETE FROM notes RETURNING id) SELECT * FROM x",
		"SELECT pg_catalog.pg_read_file('/x')",
		"SELECT 1; SELECT 2",
		"SELECT BLOCKED(1)",
		"SELECT id FROM notes FOR UPDATE",
		"SELECT * FROM (SELECT * FROM blocked) AS s",
		"SELECT id INTO new_notes FROM notes",
		"SELECT * FROM pg_catalog.pg_class",
	} {
		if _, err := plan(c, "sql_query", js(object{"sql": stmt, "database": "red"}), section); err == nil {
			t.Errorf("accepted %s", stmt)
		}
	}
	for _, stmt := range []string{"DROP TABLE notes", "DELETE FROM forbidden", "SET role root", "COPY notes TO STDOUT", "COMMIT", "INSERT INTO notes SELECT * FROM blocked"} {
		if _, err := plan(c, "sql_execute", js(object{"sql": stmt, "database": "green"}), section); err == nil {
			t.Errorf("accepted %s", stmt)
		}
	}
	for _, stmt := range []string{"SELECT sum(id) FROM notes", "SELECT count(*) FROM app.notes WHERE body=$$;x$$", "SELECT 42"} {
		q, err := plan(c, "sql_query", js(object{"sql": stmt, "database": "green"}), section)
		if err != nil || q.mutation || q.database != "green" {
			t.Errorf("unexpected verdict %s %v", stmt, err)
		}
	}
	for _, db := range []string{"", "unselected"} {
		if _, err := plan(c, "sql_query", js(object{"sql": "SELECT 1", "database": db}), section); err == nil {
			t.Fatal("database selection")
		}
	}
	q, err := plan(c, "sql_query", js(object{"sql": "SELECT app.unknown_fn()", "database": "green"}), section)
	if err != nil || !q.mutation {
		t.Fatal("unknown function skipped approval")
	}
}

func TestTunnelPinning(t *testing.T) {
	newKey := func() ssh.PublicKey {
		key, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	key := newKey()
	tunnel := tunnelOptions{Host: "127.0.0.1", Port: 22}
	addr := "127.0.0.1:22"
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	var confirm *hostConfirmation
	if err := tunnel.verify(addr, remote, key); !errors.As(err, &confirm) {
		t.Fatal("missing first-use confirmation")
	}
	var patch options
	if json.Unmarshal(confirm.data.ConfigPatch, &patch) != nil || patch.SSHTunnel.verify(addr, remote, key) != nil {
		t.Fatal("pin not accepted")
	}
	if err := patch.SSHTunnel.verify(addr, remote, newKey()); !errors.Is(err, errDestination) {
		t.Fatal("key changed without rejection")
	}
}

func TestSQLDockerTunnelConfig(t *testing.T) {
	cfg := gpp.ConnectionConfig{Type: "postgres", Config: js(object{
		"connection": object{"host": "db", "database": "app"},
		"sshTunnel": object{"host": "bastion", "username": "fixture", "legacyAlgorithms": true,
			"docker": object{"mode": "api", "network": "shop_db", "apiAddress": "127.0.0.1:2375"}},
	})}
	q, e := newQuery(cfg, "")
	if e != nil {
		t.Fatal(e)
	}
	tunnel := q.cfg.SSHTunnel
	if !tunnel.LegacyAlgorithms || tunnel.Docker.APIAddress != "127.0.0.1:2375" || tunnel.Docker.Network != "shop_db" || tunnel.Docker.Mode != "api" {
		t.Fatal("Docker tunnel settings discarded")
	}
	if _, err := tunnel.Docker.Resolve(t.Context(), nil, "db", gpp.EgressGrant{}); err == nil {
		t.Fatal("ungranted service resolved")
	}
}
