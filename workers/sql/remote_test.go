//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"

	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// GRAI_SQL_TEST_DOCKER=1 go test -run TestRemoteDatabases
// Uses local images only, with disposable volumes and a new loopback port.
func TestRemoteDatabases(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_DOCKER") != "1" {
		t.Skip("set GRAI_SQL_TEST_DOCKER=1 to run local database integration tests")
	}
	for _, image := range []string{"postgres:16.13", "mysql:8.4.10", "mariadb:11.4.5"} {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			nonce := make([]byte, 16)
			rand.Read(nonce)
			secret := hex.EncodeToString(nonce)
			kind, port := "mysql", "3306"
			name := "grai-sql-probe-" + secret[:8]
			env := []string{"-e", "MYSQL_USER=reader", "-e", "MYSQL_PASSWORD=" + secret, "-e", "MYSQL_DATABASE=app", "-e", "MYSQL_RANDOM_ROOT_PASSWORD=yes"}
			seed := []string{"exec", "-e", "MYSQL_PWD=" + secret, name, "mysql", "-ureader", "app", "-e"}
			var temporaryAdmin string
			if strings.HasPrefix(image, "mysql:") {
				temporaryAdmin = rand.Text()
				env[len(env)-1] = "MYSQL_ROOT_PASSWORD=" + temporaryAdmin
			}
			if strings.HasPrefix(image, "postgres") {
				kind, port = "postgres", "5432"
				env = []string{"-e", "POSTGRES_USER=reader", "-e", "POSTGRES_PASSWORD=" + secret, "-e", "POSTGRES_DB=app"}
				seed = []string{"exec", "-e", "PGPASSWORD=" + secret, name, "psql", "-h", "127.0.0.1", "-U", "reader", "-d", "app", "-c"}
			} else if strings.HasPrefix(image, "mariadb") {
				seed[4] = "mariadb"
			}
			start := append([]string{"run", "--pull=never", "--rm", "-d", "--name", name, "-p", "127.0.0.1::" + port}, env...)
			if out, err := exec.CommandContext(ctx, "docker", append(start, image)...).CombinedOutput(); err != nil {
				t.Fatalf("docker run: %v %s", err, out)
			}
			defer func() {
				if err := exec.Command("docker", "rm", "-f", "-v", name).Run(); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}()
			addr, err := exec.CommandContext(ctx, "docker", "port", name, port+"/tcp").Output()
			if err != nil {
				t.Fatal(err)
			}
			endpoint := strings.TrimSpace(string(addr))
			host, port, err := net.SplitHostPort(endpoint)
			if err != nil || host != "127.0.0.1" {
				t.Fatal(endpoint, err)
			}
			n, err := strconv.Atoi(port)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "mysql" {
				seed = append(seed[:len(seed)-1], "-h", "127.0.0.1", "-e")
			}
			seed = append(seed, "CREATE TABLE notes (id INTEGER PRIMARY KEY, body VARCHAR(32)); INSERT INTO notes VALUES(1,'hello');")
			for {
				if out, err := exec.CommandContext(ctx, "docker", seed...).CombinedOutput(); err == nil {
					break
				} else if ctx.Err() != nil {
					t.Fatalf("database initialization: %v %s", err, out)
				}
				time.Sleep(time.Second)
			}
			peer := rpc(t, t.TempDir(), testSecrets(secret))
			conn := gpp.ConnectionConfig{ID: "test-remote", Name: "sample", Type: kind, SecretFields: []string{"/credentials/password"}, Config: json.RawMessage(fmt.Sprintf(`{"connection":{"host":"127.0.0.1","port":%d,"database":"app","sslMode":"disable"},"credentials":{"user":"reader"}}`, n))}
			grant := gpp.EgressGrant{Hosts: []string{host}, TCP: []string{endpoint}, AllowPrivate: []string{"127.0.0.0/8"}}
			res, err := peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Connection: conn, CallToken: "test-token", Generation: generation, Egress: grant})
			var test gpp.TestResult
			if err != nil || json.Unmarshal(res, &test) != nil || !test.OK {
				t.Fatalf("test failed: %v %s", err, res)
			}
			res, err = peer.Call(ctx, gpp.MethodConnectorDiscoverDatabases, gpp.TestParams{Connection: conn, CallToken: "test-token", Generation: generation, Egress: grant})
			if err != nil || !strings.Contains(string(res), "app") {
				t.Fatalf("discovery: %s, %v", res, err)
			}
			if kind == "postgres" {
				c := client{peer: peer, token: "test-token", grant: grant, conn: conn}
				c.check(t, "sql_list_schemas", object{"pattern": "not%"}, "notes")
				c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "notes_pkey", "indexHealth", "index_scans", "observedReads", "heapTupleEstimate")
				c.check(t, "sql_query", object{"sql": "SELECT body AS alias FROM notes WHERE id=1"}, "hello", "sourceColumn", "notes")
				c.check(t, "sql_explain", object{"sql": "SELECT * FROM notes", "analyze": true}, "Seq Scan", "actualTimeMs")
				c.check(t, "sql_execute", object{"sql": "UPDATE notes SET body='new' WHERE id=1 RETURNING id,body"}, "new", "committed")
				c.check(t, "sql_execute", object{"sql": "CREATE VIEW notes_view AS SELECT * FROM notes"}, "committed")
				c.check(t, "sql_list_objects", object{}, "notes_view")
				c.check(t, "sql_describe_object", object{"object": "notes_view"}, "notes_view", "SELECT")
				c.check(t, "sql_query", object{"sql": "SELECT n.body FROM notes n JOIN notes_view v USING(id)"}, "new")
				if _, err := c.call(ctx, "never", "sql_execute", object{"sql": "DELETE FROM notes"}, false); err == nil {
					t.Fatal("unapproved mutation")
				}
				c.checkCancellation(t, "SELECT pg_sleep(15)")
				return
			}
			c := client{peer: peer, token: "test-token", grant: grant, conn: conn}
			c.check(t, "sql_list_schemas", object{"pattern": "not%"}, "notes")
			c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "PRIMARY", "indexHealth")
			c.check(t, "sql_query", object{"sql": "SELECT body AS alias FROM notes WHERE id=1"}, "hello", "sourceColumn", "notes")
			if temporaryAdmin != "" {
				// Check the optional counters both before and after granting
				// access to only the two relevant monitoring views.
				stmt := "GRANT SELECT ON performance_schema.setup_instruments TO 'reader'@'%'; GRANT SELECT ON performance_schema.table_io_waits_summary_by_index_usage TO 'reader'@'%';"
				if err := exec.CommandContext(ctx, "docker", "exec", "-e", "MYSQL_PWD="+temporaryAdmin, name, "mysql", "-uroot", "-e", stmt).Run(); err != nil {
					t.Fatal("test grants", err)
				}
				c.check(t, "sql_describe_table", object{"table": "notes", "indexHealth": true}, "recorded_fetches", "observedReads")
			}
			c.check(t, "sql_explain", object{"sql": "SELECT * FROM notes"}, "notes", "fullScans")
			c.check(t, "sql_explain", object{"sql": "SELECT * FROM notes", "analyze": true}, "notes", "analyzed")
			c.check(t, "sql_execute", object{"sql": "UPDATE notes SET body='new' WHERE id=1"}, "committed")
			c.check(t, "sql_execute", object{"sql": "CREATE VIEW notes_view AS SELECT * FROM notes"}, "committed")
			c.check(t, "sql_list_objects", object{}, "notes_view")
			c.check(t, "sql_describe_object", object{"object": "notes_view"}, "notes_view", "notes")
			c.check(t, "sql_query", object{"sql": "SELECT n.body FROM notes n JOIN notes_view v USING(id)"}, "new")
			c.check(t, "sql_execute", object{"sql": "INSERT INTO notes VALUES(2,'both'); UPDATE notes SET body='yes' WHERE id=1"}, "committed")
			c.check(t, "sql_query", object{"sql": "SELECT * FROM notes"}, "both", "yes")
			c.checkCancellation(t, "SELECT sleep(15)")
		})
	}
}
