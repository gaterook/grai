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
	// Values that go-ora returns in types of its own. SYS fills the table, as
	// the worker lets no statement call BFILENAME.
	values := exec.CommandContext(ctx, "docker", "exec", "-i", name, "sqlplus", "-s", "/ as sysdba")
	values.Stdin = strings.NewReader("WHENEVER SQLERROR EXIT FAILURE\nALTER SESSION SET CONTAINER=FREEPDB1;\nCREATE DIRECTORY GRAI_FILES AS '/tmp';\n" +
		"CREATE TABLE APPUSER.typed(id NUMBER PRIMARY KEY, bf BINARY_FLOAT, v VECTOR(2, FLOAT32), f BFILE);\n" +
		"INSERT INTO APPUSER.typed VALUES(1, 0.1, '[1.5,-2]', BFILENAME('GRAI_FILES', 'o''brien.txt'));\n" +
		"INSERT INTO APPUSER.typed VALUES(2, BINARY_FLOAT_INFINITY, NULL, NULL);\nCOMMIT;\nEXIT;\n")
	if output, e := values.CombinedOutput(); e != nil {
		t.Fatalf("value fixture %v: %s", e, output)
	}
	// Embeddings of 1024 and 3072 INT8 numbers and of 1536 FLOAT32 and
	// FLOAT64 ones, whose lists, as the worker writes them, take about 3,500,
	// 10,500, 15,000 and 15,000 characters.
	embeddings := exec.CommandContext(ctx, "docker", "exec", "-i", name, "sqlplus", "-s", "/ as sysdba")
	embeddings.Stdin = strings.NewReader("WHENEVER SQLERROR EXIT FAILURE\nALTER SESSION SET CONTAINER=FREEPDB1;\n" +
		"CREATE TABLE APPUSER.embeddings(id NUMBER PRIMARY KEY, v1024 VECTOR(1024, INT8), v3072 VECTOR(3072, INT8), f1536 VECTOR(1536, FLOAT32), d1536 VECTOR(1536, FLOAT64));\n" +
		"DECLARE s CLOB; l CLOB; f CLOB; n NUMBER;\nBEGIN\n FOR r IN 1..3 LOOP\n  s := '['; l := '['; f := '[';\n  FOR i IN 1..3072 LOOP\n   n := MOD(i * 7 + r, 201);\n" +
		"   l := l || CASE WHEN i > 1 THEN ',' END || TO_CHAR(n - 100);\n" +
		"   IF i <= 1024 THEN s := s || CASE WHEN i > 1 THEN ',' END || TO_CHAR(n - 100); END IF;\n" +
		"   IF i <= 1536 THEN f := f || CASE WHEN i > 1 THEN ',' END || TO_CHAR(n / 97, 'FM0.9999999'); END IF;\n  END LOOP;\n" +
		"  INSERT INTO APPUSER.embeddings VALUES (r, TO_VECTOR(s || ']', 1024, INT8), TO_VECTOR(l || ']', 3072, INT8), TO_VECTOR(f || ']', 1536, FLOAT32), TO_VECTOR(f || ']', 1536, FLOAT64));\n" +
		" END LOOP;\nEND;\n/\nCOMMIT;\nEXIT;\n")
	if output, e := embeddings.CombinedOutput(); e != nil {
		t.Fatalf("embedding fixture %v: %s", e, output)
	}
	// Oracle can reject a read-only snapshot in the same clock tick as DDL.
	time.Sleep(2 * time.Second)
	c.check(t, "sql_query", object{"sql": "SELECT body FROM notes WHERE id=1"}, "hello")
	c.check(t, "sql_query", object{"sql": "SELECT bf, v, f, CURSOR(SELECT body FROM notes) AS c FROM typed ORDER BY id"},
		`[[0.1,"[1.5,-2]","BFILENAME('GRAI_FILES', 'o''brien.txt')","[cursor: rows not shown]"],["Infinity",null,null,"[cursor: rows not shown]"]]`)
	// Under the core's limits for dev and for prod connections, a vector
	// whose text is longer than a cell may be reads as the count of its
	// numbers, and every row shows; 1024 INT8 numbers read as their list.
	var embedded []any
	for r := 1; r <= 3; r++ {
		numbers := make([]string, 1024)
		for i := range numbers {
			numbers[i] = strconv.Itoa((7*(i+1)+r)%201 - 100)
		}
		embedded = append(embedded, []any{strconv.Itoa(r), "[" + strings.Join(numbers, ",") + "]", "[vector: 3072 numbers]", "[vector: 1536 numbers]", "[vector: 1536 numbers]"})
	}
	for _, limits := range []gpp.Limits{{MaxRows: 1000, MaxResponseBytes: 512 << 10, MaxCellChars: 8192}, {MaxRows: 100, MaxResponseBytes: 256 << 10, MaxCellChars: 8192}} {
		res, err := c.callLimited(ctx, "sql_query", object{"sql": "SELECT id, v1024, v3072, f1536, d1536 FROM embeddings ORDER BY id"}, limits)
		if err != nil || res.Table == nil || res.Truncated || string(js(res.Table.Rows)) != string(js(embedded)) {
			t.Fatalf("%+v: the embeddings read as %.600s %v", limits, js(res), err)
		}
	}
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
