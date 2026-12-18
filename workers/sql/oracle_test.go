//go:build oracle

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

func oracleConfig(port int) gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "oracle", Type: "oracle", Name: "oracle", Config: js(object{"connection": object{"host": "127.0.0.1", "database": "FREEPDB1", "sslMode": "disable", "port": port}, "credentials": object{"user": "APPUSER"}})}
}

func TestOracleSafety(t *testing.T) {
	for _, s := range []string{"SELECT COUNT(*) FROM notes", "SELECT 1 FROM DUAL", "SELECT body FROM notes WHERE id=3", "SELECT MAX(id) FROM notes", "SELECT body FROM notes_view"} {
		if _, err := plan(oracleConfig(1521), "sql_query", js(object{"sql": s}), nil); err != nil {
			t.Errorf("rejected %s: %v", s, err)
		}
	}
	for _, s := range []string{"CREATE TABLE notes(id NUMBER PRIMARY KEY, body VARCHAR2(40))", "INSERT INTO notes VALUES(1,'hello')", "UPDATE notes SET body='ok' WHERE id=1", "CREATE VIEW notes_view AS SELECT * FROM notes"} {
		if _, err := plan(oracleConfig(1521), "sql_execute", js(object{"sql": s}), nil); err != nil {
			t.Errorf("rejected %s: %v", s, err)
		}
	}
	for _, s := range []string{"BEGIN NULL; END;", "SELECT app.custom() FROM DUAL", "SELECT * FROM a@db", "SELECT a.NEXTVAL FROM DUAL", "SELECT UTL_HTTP.REQUEST('x') FROM DUAL", "SELECT * FROM notes FOR UPDATE", "SELECT 1 FROM DUAL; SELECT 2 FROM DUAL", "SELECT DBMS_RANDOM.VALUE FROM DUAL", "SELECT * FROM notes WHERE id IN (SELECT id FROM private_table)"} {
		if _, err := plan(oracleConfig(1521), "sql_query", js(object{"sql": s}), js(object{"allowlist": []string{"APPUSER.NOTES", "APPUSER.DUAL"}})); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestOracleContainer(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_DOCKER") != "1" {
		t.Skip("set GRAI_SQL_TEST_DOCKER=1 for Oracle Free")
	}
	const image = "ghcr.io/gvenzl/oracle-free@sha256:6d61d267a3b978c24c5ac1790e62e927416a0aec446bd86e4b3a1527562757bd"
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	nonce := make([]byte, 12)
	rand.Read(nonce)
	secret := "Ora" + hex.EncodeToString(nonce)
	name := "grai-oracle-" + secret[3:13]
	out, err := exec.CommandContext(ctx, "docker", "run", "--pull=never", "-d", "--rm", "--name", name, "-p", "127.0.0.1::1521", "-e", "ORACLE_RANDOM_PASSWORD=yes", "-e", "APP_USER=APPUSER", "-e", "APP_USER_PASSWORD="+secret, image).CombinedOutput()
	if err != nil {
		t.Fatalf("Oracle start %v %s", err, out)
	}
	defer func() {
		if err := exec.Command("docker", "rm", "-f", "-v", name).Run(); err != nil {
			t.Errorf("Oracle cleanup: %v", err)
		}
	}()
	addr, err := exec.CommandContext(ctx, "docker", "port", name, "1521/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := strings.TrimSpace(string(addr))
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("unexpected Oracle endpoint")
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	for {
		if err := exec.CommandContext(ctx, "docker", "exec", name, "healthcheck.sh").Run(); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Second)
	}
	grant := gpp.EgressGrant{Hosts: []string{host}, TCP: []string{endpoint}, AllowPrivate: []string{"127.0.0.0/8"}}
	conn := oracleConfig(n)
	c := enterpriseClient(t, conn, grant, secret)
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Generation: generation, Connection: conn, CallToken: c.token, Egress: grant})
	var status gpp.TestResult
	if err != nil || json.Unmarshal(raw, &status) != nil || !status.OK {
		t.Fatalf("probe: %s %v", raw, err)
	}
	c.check(t, "sql_execute", object{"sql": "CREATE TABLE notes(id NUMBER PRIMARY KEY, body VARCHAR2(40))"}, "committed")
	c.check(t, "sql_execute", object{"sql": "INSERT INTO notes VALUES(1,'hello')"}, "committed")
	// Oracle can reject a read-only snapshot in the same clock tick as DDL.
	time.Sleep(2 * time.Second)
	c.check(t, "sql_query", object{"sql": "SELECT body FROM notes WHERE id=1"}, "hello")
	c.check(t, "sql_execute", object{"sql": "CREATE VIEW notes_view AS SELECT * FROM notes"}, "committed")
	c.check(t, "sql_list_schemas", object{"pattern": "not%"}, "NOTES")
	c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "BODY", "indexHealth")
	grantCounter := exec.CommandContext(ctx, "docker", "exec", "-i", name, "sqlplus", "-s", "/ as sysdba")
	grantCounter.Stdin = strings.NewReader("WHENEVER SQLERROR EXIT FAILURE\nALTER SESSION SET CONTAINER=FREEPDB1;\nGRANT SELECT ON SYS.DBA_INDEX_USAGE TO APPUSER;\nEXIT;\n")
	if output, e := grantCounter.CombinedOutput(); e != nil {
		t.Fatalf("statistics fixture grant %v: %s", e, output)
	}
	c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "recorded_accesses", "indexUsage")
	c.check(t, "sql_list_objects", object{}, "NOTES_VIEW")
	c.check(t, "sql_describe_object", object{"object": "notes_view"}, "NOTES_VIEW", "CREATE")
	c.check(t, "sql_explain", object{"sql": "SELECT * FROM notes"}, "PLAN_TABLE", "NOTES")
	c.checkCancellation(t, "SELECT COUNT(*) FROM (SELECT LEVEL AS id FROM DUAL CONNECT BY LEVEL <= 100000) x CROSS JOIN (SELECT LEVEL AS id FROM DUAL CONNECT BY LEVEL <= 100000) y")
}
