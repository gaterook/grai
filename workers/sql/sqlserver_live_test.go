//go:build sqlserver

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// TestSQLServerContainer uses a disposable local SQL Server whose administrator
// has already accepted the server license. Keep the random database isolated.
func TestSQLServerContainer(t *testing.T) {
	port, err := strconv.Atoi(os.Getenv("GRAI_SQLSERVER_TEST_PORT"))
	secret := os.Getenv("GRAI_SQLSERVER_TEST_PASSWORD")
	if err != nil || port < 1 || port > 65535 || secret == "" {
		t.Skip("set GRAI_SQLSERVER_TEST_PORT and GRAI_SQLSERVER_TEST_PASSWORD for a disposable local SQL Server")
	}
	endpoint := "127.0.0.1:" + strconv.Itoa(port)
	uri := url.URL{Scheme: "sqlserver", Host: endpoint, User: url.UserPassword("sa", secret), RawQuery: "database=master&encrypt=true&TrustServerCertificate=true"}
	db, err := sql.Open("sqlserver", uri.String())
	if err != nil {
		t.Fatal("open administrative session")
	}
	defer db.Close()
	var random [10]byte
	rand.Read(random[:])
	name := "grai_test_" + hex.EncodeToString(random[:])
	if _, err = db.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.Exec("DROP DATABASE " + name); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	grant := gpp.EgressGrant{TCP: []string{endpoint}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	for _, mode := range []string{"require", "disable"} {
		cfg := serverConfig()
		cfg.Config = js(object{"connection": object{"host": "127.0.0.1", "port": port, "database": name, "sslMode": mode}, "credentials": object{"user": "sa"}})
		c := enterpriseClient(t, cfg, grant, secret)
		raw, err := c.peer.Call(t.Context(), gpp.MethodConnectorTest, gpp.TestParams{Generation: generation, Connection: cfg, CallToken: c.token, Egress: grant, TimeoutMs: (15 * time.Second).Milliseconds()})
		var probe gpp.TestResult
		if err != nil || json.Unmarshal(raw, &probe) != nil || !probe.OK {
			t.Fatalf("probe: %s %v", raw, err)
		}
		if mode == "disable" {
			c.check(t, "sql_query", object{"sql": "SELECT 42 AS id"}, "42")
			continue
		}
		c.check(t, "sql_execute", object{"sql": "CREATE TABLE dbo.notes(id INT PRIMARY KEY, body NVARCHAR(40) NOT NULL)"}, "committed")
		c.check(t, "sql_execute", object{"sql": "INSERT INTO dbo.notes VALUES(1, N'hello')"}, "committed")
		c.check(t, "sql_query", object{"sql": "SELECT body FROM dbo.notes WHERE id=1"}, "hello")
		c.check(t, "sql_execute", object{"sql": "CREATE VIEW dbo.all_notes AS SELECT id, body FROM dbo.notes"}, "committed")
		c.check(t, "sql_execute", object{"sql": "INSERT INTO dbo.notes VALUES(2, N'second'); UPDATE dbo.notes SET body=N'changed' WHERE id=2"}, "committed")
		c.check(t, "sql_query", object{"sql": "SELECT body FROM dbo.all_notes WHERE id=2"}, "changed")
		c.check(t, "sql_list_schemas", object{}, "notes")
		c.check(t, "sql_describe_table", object{"table": "dbo.notes", "indexHealth": true}, "body", "primaryKey", "indexHealth", "missingIndexSuggestions", "seeks_scans_lookups", "observedReads")
		c.check(t, "sql_list_objects", object{}, "all_notes")
		c.check(t, "sql_describe_object", object{"object": "dbo.all_notes", "kind": "view"}, "all_notes", "CREATE")
		for _, analyze := range []bool{false, true} {
			c.check(t, "sql_explain", object{"sql": "SELECT id FROM dbo.notes", "analyze": analyze}, "notes")
		}
		c.checkCancellation(t, "SELECT COUNT_BIG(*) FROM sys.objects a CROSS JOIN sys.objects b CROSS JOIN sys.objects c CROSS JOIN sys.objects d")
	}
}
