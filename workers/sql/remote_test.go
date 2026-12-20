//go:build !sqlserver && !oracle

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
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
				c.check(t, "sql_query", object{"sql": "SELECT CAST(0.1 AS real) AS r, CAST('-Infinity' AS double precision) AS d"}, `[[0.1,"-Infinity"]]`)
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
			c.check(t, "sql_query", object{"sql": "SELECT CAST(0.1 AS FLOAT) AS f"}, `[[0.1]]`)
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

// GRAI_SQL_TEST_DOCKER=1 go test -run TestRemoteDatabasesCockroachBatch
// CockroachDB, by default since version 25.1, commits the open transaction
// before each schema change. GRAI runs an approved batch as CockroachDB has
// it, so the batch must apply what a client that runs it itself applies,
// and a failure must say whether CockroachDB may have committed part of it.
func TestRemoteDatabasesCockroachBatch(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_DOCKER") != "1" {
		t.Skip("set GRAI_SQL_TEST_DOCKER=1 to run local database integration tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	nonce := make([]byte, 4)
	rand.Read(nonce)
	name := "grai-sql-probe-" + hex.EncodeToString(nonce)
	start := []string{"run", "--pull=never", "--rm", "-d", "--name", name, "-p", "127.0.0.1::26257", "cockroachdb/cockroach:v26.3.5", "start-single-node", "--insecure", "--cache=256MiB", "--max-sql-memory=256MiB"}
	if out, err := exec.CommandContext(ctx, "docker", start...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	defer func() {
		if err := exec.Command("docker", "rm", "-f", "-v", name).Run(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	addr, err := exec.CommandContext(ctx, "docker", "port", name, "26257/tcp").Output()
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
	cli := func(user, statements string) ([]byte, error) {
		return exec.CommandContext(ctx, "docker", "exec", name, "cockroach", "sql", "--insecure", "-u", user, "-d", "defaultdb", "-e", statements).CombinedOutput()
	}
	for {
		if out, err := cli("root", "CREATE USER reader; CREATE DATABASE app; GRANT ALL ON DATABASE app TO reader"); err == nil {
			break
		} else if ctx.Err() != nil {
			t.Fatalf("database initialization: %v %s", err, out)
		}
		time.Sleep(time.Second)
	}
	root, err := sql.Open("pgx", "host=127.0.0.1 port="+port+" user=root dbname=app sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	reader, err := sql.Open("pgx", "host=127.0.0.1 port="+port+" user=reader dbname=app sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	// A client that runs a batch itself, on a connection of its own, as
	// the worker opens one for each call: a role default reaches only a new
	// session.
	direct, err := sql.Open("pgx", "host=127.0.0.1 port="+port+" user=reader dbname=app sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	direct.SetMaxIdleConns(0)
	directly := func(statements []string) error {
		conn, err := direct.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	}
	setting := func() string {
		t.Helper()
		var value string
		if err := direct.QueryRowContext(ctx, "SHOW autocommit_before_ddl").Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	c := hostile(inProcess(t), "postgres", n, "disable")

	// Each batch runs twice, on tables of its own: once as a client runs it
	// itself, once through the worker. "$" in its statements stands for
	// the tables' prefix. Each check answers one value, which must be the
	// same both times. want is the call's error, if it must fail; result,
	// if set, is the result of a batch that commits.
	type batch struct {
		name               string
		setup, run, checks []string
		want, result       string
	}
	const (
		unlocked = "CREATE TABLE $t (id INT PRIMARY KEY, v INT) WITH (schema_locked = false)"
		locked   = "CREATE TABLE $t (id INT PRIMARY KEY, v INT)"
		first    = "INSERT INTO $t VALUES (1, 1)"
		second   = "INSERT INTO $t VALUES (2, 2)"
		hasRow2  = "SELECT count(*) FROM $t WHERE id = 2"
	)
	partial, failed, unknown := errPartialBatch.Error(), failedMessage, errCommitUnknown.Error()
	column := func(table, column string) string {
		return "SELECT count(*) FROM [SHOW COLUMNS FROM $" + table + "] WHERE column_name = '" + column + "'"
	}
	index := func(table, index string) string {
		return "SELECT count(*) FROM [SHOW INDEXES FROM $" + table + "] WHERE index_name = '$" + index + "'"
	}
	table := func(table string) string {
		return "SELECT count(*) FROM [SHOW TABLES] WHERE table_name = '$" + table + "'"
	}
	named := func(table string, statements ...string) []string {
		out := make([]string, len(statements))
		for i, statement := range statements {
			out[i] = strings.ReplaceAll(statement, "$t", "$"+table)
		}
		return out
	}
	plan := []string{"SELECT COALESCE((SELECT plan FROM $t WHERE id = 1), 'missing')", "SELECT COALESCE((SELECT column_default FROM [SHOW COLUMNS FROM $t] WHERE column_name = 'plan'), 'none')"}
	legacy := []string{"ALTER TABLE $t ADD COLUMN plan STRING NOT NULL DEFAULT 'legacy'", "ALTER TABLE $t ALTER COLUMN plan SET DEFAULT 'free'"}
	// Django's AddField of a NOT NULL column.
	addField := []string{"ALTER TABLE $t ADD COLUMN c INT DEFAULT 0 NOT NULL", "ALTER TABLE $t ALTER COLUMN c DROP DEFAULT"}
	returning := func(statement string) []string {
		return []string{"ALTER TABLE $t ADD COLUMN c INT DEFAULT 7", statement, "UPDATE $t SET c = 1 WHERE id = 5"}
	}
	sc := []string{column("t", "c"), "SELECT count(*) FROM $t WHERE id = 5 AND c = 1"}
	cases := []batch{
		// A batch that commits applies what the client applies. A column
		// that a schema change adds is filled with the default the column
		// has as that schema change runs, as CockroachDB runs each on its
		// own.
		{name: "B1 add a column, then change its default", setup: []string{unlocked, first}, run: legacy, checks: plan},
		{name: "B2 the same, nullable", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN plan STRING DEFAULT 'legacy'", "ALTER TABLE $t ALTER COLUMN plan SET DEFAULT 'free'"}, checks: plan},
		{name: "B3 add a column, then drop its default", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN plan STRING DEFAULT 'legacy'", "ALTER TABLE $t ALTER COLUMN plan DROP DEFAULT"}, checks: plan},
		{name: "B4 insert, then B1", setup: []string{unlocked, first}, run: append([]string{second}, legacy...), checks: append([]string{"SELECT plan FROM $t WHERE id = 2"}, plan...)},
		{name: "B5 B1 on a schema-locked table", setup: []string{locked, first}, run: legacy, checks: plan},
		{name: "R7 AddField", setup: []string{unlocked, first}, run: addField, checks: []string{column("t", "c"), "SELECT count(*) FROM [SHOW COLUMNS FROM $t] WHERE column_name = 'c' AND column_default IS NULL"}},
		{name: "R7c add a column, then change its default", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN c INT DEFAULT 0 NOT NULL", "ALTER TABLE $t ALTER COLUMN c SET DEFAULT 1"}, checks: []string{"SELECT count(*) FROM $t WHERE c = 0"}},
		{name: "R7d two AddFields", setup: []string{unlocked, first}, run: append(addField[:2:2], "ALTER TABLE $t ADD COLUMN d BOOL DEFAULT false NOT NULL", "ALTER TABLE $t ALTER COLUMN d DROP DEFAULT"), checks: []string{column("t", "c"), column("t", "d")}},
		{name: "R7m insert, then AddField", setup: []string{unlocked, first}, run: append([]string{second}, addField...), checks: []string{hasRow2, column("t", "c")}},
		{name: "R11 add a column, fill it, make it NOT NULL", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN c INT", "UPDATE $t SET c = v", "ALTER TABLE $t ALTER COLUMN c SET NOT NULL"}, checks: []string{"SELECT count(*) FROM $t WHERE c = v", "SELECT count(*) FROM [SHOW COLUMNS FROM $t] WHERE column_name = 'c' AND NOT is_nullable"}},
		{name: "R23 truncate two tables", setup: append(named("a", unlocked, first), named("b", unlocked, first)...), run: []string{"TRUNCATE $a", "TRUNCATE $b"}, checks: []string{"SELECT count(*) FROM $a", "SELECT count(*) FROM $b"}},
		{name: "R30 add a unique column, then insert", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN c INT UNIQUE", "INSERT INTO $t (id, v, c) VALUES (2, 2, 2)"}, checks: []string{"SELECT count(*) FROM $t WHERE c = 2"}},
		{name: "SC1 add a column, insert returning it, index a schema-locked table", setup: append(named("u", unlocked, first), named("l", locked, first)...), run: []string{"ALTER TABLE $u ADD COLUMN c INT DEFAULT 7", "INSERT INTO $u (id, v) VALUES (5, 5) RETURNING *", "CREATE INDEX $l_v ON $l (v)"}, checks: []string{"SELECT count(*) FROM $u WHERE id = 5 AND c = 7", index("l", "l_v")}},
		{name: "SC2 add a column, insert returning it, update it", setup: []string{unlocked, first}, run: returning("INSERT INTO $t (id, v) VALUES (5, 5) RETURNING *"), checks: sc},
		{name: "SC3 add a column, update returning it, change a type", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t ADD COLUMN c INT DEFAULT 7", "UPDATE $t SET v = v + 1 RETURNING *", "ALTER TABLE $t ALTER COLUMN v TYPE STRING"}, checks: []string{column("t", "c"), "SELECT count(*) FROM $t WHERE v = '2'"}},
		{name: "SC4 SC2 without RETURNING", setup: []string{unlocked, first}, run: returning("INSERT INTO $t (id, v) VALUES (5, 5)"), checks: sc},
		{name: "SC5 SC2 returning the key", setup: []string{unlocked, first}, run: returning("INSERT INTO $t (id, v) VALUES (5, 5) RETURNING id"), checks: sc},
		{name: "G17 drop a column and add it again", setup: []string{unlocked, first}, run: []string{"ALTER TABLE $t DROP COLUMN v", "ALTER TABLE $t ADD COLUMN v STRING"}, checks: []string{"SELECT count(*) FROM [SHOW COLUMNS FROM $t] WHERE column_name = 'v' AND data_type = 'STRING'"}},
		{name: "G18 drop a constraint and add it again", setup: []string{unlocked, first, "ALTER TABLE $t ADD CONSTRAINT $k CHECK (v > 0)"}, run: []string{"ALTER TABLE $t DROP CONSTRAINT $k", "ALTER TABLE $t ADD CONSTRAINT $k CHECK (v >= 0)"}, checks: []string{"SELECT count(*) FROM [SHOW CONSTRAINTS FROM $t] WHERE constraint_name = '$k' AND details LIKE '%>= 0%'"}},
		{name: "insert, index", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $t_v ON $t (v)"}, checks: []string{hasRow2, index("t", "t_v")}},
		{name: "insert, index a schema-locked table", setup: []string{locked, first}, run: []string{second, "CREATE INDEX $t_v ON $t (v)"}, checks: []string{hasRow2, index("t", "t_v")}},
		{name: "add a column to a schema-locked table, set it", setup: []string{locked, first}, run: []string{"ALTER TABLE $t ADD COLUMN c INT", "UPDATE $t SET c = 5"}, checks: []string{"SELECT count(*) FROM $t WHERE c = 5"}},
		{name: "insert, add a column to a schema-locked table", setup: []string{locked, first}, run: []string{second, "ALTER TABLE $t ADD COLUMN note STRING"}, checks: []string{hasRow2, column("t", "note")}},
		{name: "copy a table, truncate it", setup: append([]string{"CREATE TABLE $t (id INT PRIMARY KEY)"}, named("s", "CREATE TABLE $t (id INT PRIMARY KEY)", "INSERT INTO $t VALUES (1), (2)")...), run: []string{"INSERT INTO $t SELECT id FROM $s", "TRUNCATE $s"}, checks: []string{"SELECT count(*) FROM $t", "SELECT count(*) FROM $s"}},
		{name: "delete, drop an index", setup: []string{locked, "CREATE INDEX $t_v ON $t (v)", "INSERT INTO $t VALUES (1, 1), (2, 2)"}, run: []string{"DELETE FROM $t WHERE id = 2", "DROP INDEX $t_v"}, checks: []string{"SELECT count(*) FROM $t", index("t", "t_v")}},
		{name: "create a table, insert into it", run: []string{"CREATE TABLE $t (id INT PRIMARY KEY)", "INSERT INTO $t VALUES (1)"}, checks: []string{"SELECT count(*) FROM $t"}},
		{name: "insert, copy the table", setup: []string{"CREATE TABLE $t (id INT PRIMARY KEY)", "INSERT INTO $t VALUES (1)"}, run: []string{"INSERT INTO $t VALUES (2)", "CREATE TABLE $copy AS SELECT id FROM $t"}, checks: []string{"SELECT count(*) FROM $copy"}},
		{name: "update, drop another table", setup: []string{locked, first, "CREATE TABLE $old (id INT PRIMARY KEY)"}, run: []string{"UPDATE $t SET v = 9 WHERE id = 1", "DROP TABLE $old"}, checks: []string{"SELECT v FROM $t WHERE id = 1", table("old")}},
		// The result is the one an approved batch has always had.
		{name: "result", setup: []string{unlocked, first}, run: []string{"INSERT INTO $t VALUES (2, 2), (3, 3) RETURNING id", "UPDATE $t SET v = v + 1", "CREATE INDEX $t_v ON $t (v)", "DELETE FROM $t WHERE id = 3"}, checks: []string{"SELECT sum(v) FROM $t", index("t", "t_v")},
			result: `{"committed":true,"rowsAffected":6,"statements":[{"returning":[{"id":2},{"id":3}],"rowsAffected":2,"type":"INSERT"},{"rowsAffected":3,"type":"UPDATE"},{"rowsAffected":0,"type":"CREATE"},{"rowsAffected":1,"type":"DELETE"}]}`},
		{name: "result of schema changes only", setup: []string{unlocked, first}, run: []string{"CREATE INDEX $t_v ON $t (v)", "ALTER TABLE $t ADD COLUMN c INT", "TRUNCATE $t"}, checks: []string{"SELECT count(*) FROM $t", column("t", "c")},
			result: `{"committed":true,"rowsAffected":0,"statements":[{"rowsAffected":0,"type":"CREATE"},{"rowsAffected":0,"type":"ALTER"},{"rowsAffected":0,"type":"TRUNCATE"}]}`},
		// Once a schema change that is not the batch's first statement was
		// sent, or one completed, a failure says that CockroachDB may have
		// committed part of the batch: it committed the statements before
		// the schema change, and runs every statement after it on its own.
		{name: "F4 update, add a column, update a misspelt column", setup: []string{unlocked, first}, run: []string{"UPDATE $t SET v = 9", "ALTER TABLE $t ADD COLUMN c INT", "UPDATE $t SET cc = 1"}, checks: []string{"SELECT v FROM $t WHERE id = 1", column("t", "c")}, want: partial},
		{name: "F9 insert, then a GIN index on a number", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $i ON $t USING gin (v)"}, checks: []string{hasRow2}, want: partial},
		// CockroachDB reports a syntax error in a storage parameter's
		// expression only once it has committed the statements before it.
		{name: "insert, then a syntax error", setup: []string{unlocked, first}, run: []string{second, "ALTER TABLE $t SET (ttl_expiration_expression = 'not valid sql (((')"}, checks: []string{hasRow2}, want: partial},
		{name: "insert, then an index on a missing column", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $x ON $t (no_such_column)"}, checks: []string{hasRow2}, want: partial},
		{name: "update, then add a column twice", setup: []string{unlocked, first}, run: []string{"UPDATE $t SET v = 7 WHERE id = 1", "ALTER TABLE $t ADD COLUMN v INT"}, checks: []string{"SELECT v FROM $t WHERE id = 1"}, want: partial},
		{name: "truncate, then an index on a missing column", setup: []string{unlocked, first, second}, run: []string{"TRUNCATE $t", "CREATE INDEX $x ON $t (no_such_column)"}, checks: []string{"SELECT count(*) FROM $t"}, want: partial},
		{name: "drop a table, then an index on a missing column", setup: append([]string{locked}, named("old", "CREATE TABLE $t (id INT PRIMARY KEY)", "INSERT INTO $t VALUES (1)")...), run: []string{"DROP TABLE $old", "CREATE INDEX $x ON $t (no_such_column)"}, checks: []string{table("old")}, want: partial},
		{name: "index, then a duplicate key", setup: []string{unlocked, first}, run: []string{"CREATE INDEX $t_v ON $t (v)", first}, checks: []string{index("t", "t_v")}, want: partial},
		{name: "index, insert, then a BRIN index", setup: []string{unlocked, first}, run: []string{"CREATE INDEX $t_v ON $t (v)", second, "CREATE INDEX $i ON $t USING brin (v)"}, checks: []string{hasRow2, index("t", "t_v")}, want: partial},
		// Before that, the batch fails as before, with none of it applied.
		// So it does when CockroachDB refuses a schema change before it
		// commits, as it refuses one it cannot parse, such as an index or a
		// constraint of a kind it lacks: the transaction has then failed.
		{name: "F1 insert, then a BRIN index", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $i ON $t USING brin (v)"}, checks: []string{hasRow2}, want: failed},
		{name: "F2 insert, then an inheriting table", setup: []string{unlocked, first}, run: []string{second, "CREATE TABLE $child (x INT) INHERITS ($t)"}, checks: []string{hasRow2}, want: failed},
		{name: "F3 insert, then a statistics target", setup: []string{unlocked, first}, run: []string{second, "ALTER TABLE $t ALTER COLUMN v SET STATISTICS 100"}, checks: []string{hasRow2}, want: failed},
		{name: "F10 insert, then an exclusion constraint", setup: []string{unlocked, first}, run: []string{second, "ALTER TABLE $t ADD CONSTRAINT $x EXCLUDE USING gist (v WITH =)"}, checks: []string{hasRow2}, want: failed},
		{name: "F12 insert, then a hash index", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $i ON $t USING hash (v)"}, checks: []string{hasRow2}, want: failed},
		{name: "a duplicate key, then an index", setup: []string{unlocked, first}, run: []string{second, first, "CREATE INDEX $t_v ON $t (v)"}, checks: []string{hasRow2, index("t", "t_v")}, want: failed},
		{name: "an index on a missing column, then an insert", setup: []string{unlocked, first}, run: []string{"CREATE INDEX $x ON $t (no_such_column)", second}, checks: []string{hasRow2}, want: failed},
	}
	// With autocommit_before_ddl off, as a role default may set it, the
	// batch is one transaction, as on PostgreSQL: a failure applies none of
	// it, and a schema change that fails once the transaction committed
	// leaves the outcome unknown.
	off := []batch{
		{name: "D1 insert, index a schema-locked table", setup: []string{locked, first}, run: []string{second, "CREATE INDEX $t_v ON $t (v)"}, checks: []string{hasRow2, index("t", "t_v")}, want: failed},
		{name: "F4 update, add a column, update a misspelt column", setup: []string{unlocked, first}, run: []string{"UPDATE $t SET v = 9", "ALTER TABLE $t ADD COLUMN c INT", "UPDATE $t SET cc = 1"}, checks: []string{"SELECT v FROM $t WHERE id = 1", column("t", "c")}, want: failed},
		{name: "insert, then an index on a missing column", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $x ON $t (no_such_column)"}, checks: []string{hasRow2}, want: failed},
		{name: "R7 AddField", setup: []string{unlocked, first}, run: addField, checks: []string{column("t", "c")}, want: unknown},
		{name: "insert, then a unique index the rows break", setup: []string{unlocked, first}, run: []string{"INSERT INTO $t VALUES (4, 1)", "CREATE UNIQUE INDEX $t_u ON $t (v)"}, checks: []string{"SELECT count(*) FROM $t WHERE id = 4", index("t", "t_u")}, want: unknown},
		{name: "B1 add a column, then change its default", setup: []string{unlocked, first}, run: legacy, checks: plan},
		{name: "insert, index", setup: []string{unlocked, first}, run: []string{second, "CREATE INDEX $t_v ON $t (v)"}, checks: []string{hasRow2, index("t", "t_v")}},
	}
	runs := 0
	play := func(t *testing.T, tc batch) {
		runs++
		names := func(prefix string, statements []string) []string {
			out := make([]string, len(statements))
			for i, statement := range statements {
				out[i] = strings.ReplaceAll(statement, "$", prefix)
			}
			return out
		}
		state := func(prefix string) []string {
			var out []string
			for _, check := range names(prefix, tc.checks) {
				var value any
				if err := reader.QueryRowContext(ctx, check).Scan(&value); err != nil {
					value = "error"
				}
				out = append(out, fmt.Sprint(value))
			}
			return out
		}
		setup := func(prefix string) {
			for _, statement := range names(prefix, tc.setup) {
				if _, err := reader.ExecContext(ctx, statement); err != nil {
					t.Fatalf("%s: %v", statement, err)
				}
			}
		}
		self, worker := fmt.Sprintf("p%d_", runs), fmt.Sprintf("w%d_", runs)
		setup(self)
		if err := directly(names(self, tc.run)); (err == nil) != (tc.want == "") {
			t.Fatalf("CockroachDB no longer runs the batch as this case has it: %v", err)
		}
		setup(worker)
		res, err := c.call(ctx, "cockroach", "sql_execute", object{"sql": strings.Join(names(worker, tc.run), "; ")}, true)
		if tc.want == "" {
			var shape struct {
				Committed  bool
				Statements []json.RawMessage
			}
			if err != nil || json.Unmarshal(res.StructuredContent, &shape) != nil || !shape.Committed || len(shape.Statements) != len(tc.run) {
				t.Fatalf("want the batch committed, got %v %s", err, res.StructuredContent)
			}
			if tc.result != "" && string(res.StructuredContent) != tc.result {
				t.Fatalf("the result is %s, want %s", res.StructuredContent, tc.result)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want the call to fail with %q, got %v", tc.want, err)
		}
		if got, want := state(worker), state(self); !slices.Equal(got, want) {
			t.Fatalf("the batch left %v, a client that runs it itself %v", got, want)
		}
	}
	if got := setting(); got != "on" {
		t.Fatalf("autocommit_before_ddl is %q, want CockroachDB's default", got)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { play(t, tc) })
	}
	if _, err := root.ExecContext(ctx, "ALTER ROLE reader SET autocommit_before_ddl = off"); err != nil {
		t.Fatal(err)
	}
	if got := setting(); got != "off" {
		t.Fatalf("autocommit_before_ddl is %q, want the role's default", got)
	}
	for _, tc := range off {
		t.Run("setting off/"+tc.name, func(t *testing.T) { play(t, tc) })
	}
}
