//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/stdlib"
)

// useDriver makes the worker open its MySQL connections with copies of d
// until the test ends.
func useDriver(t *testing.T, d *panicky) {
	t.Helper()
	saved := mysqlConnector
	t.Cleanup(func() { mysqlConnector = saved })
	mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
		c := *d
		c.dial, c.addr = cfg.DialFunc, cfg.Addr
		return &c, nil
	}
}

// probeWithin runs a connection test, which must answer within 3 s.
func (c client) probeWithin(t *testing.T, timeoutMs int64) gpp.TestResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Connection: c.conn, CallToken: c.token, Generation: generation, Egress: c.grant, TimeoutMs: timeoutMs})
	var res gpp.TestResult
	if err != nil || json.Unmarshal(raw, &res) != nil {
		t.Fatalf("connection test: %v %.500s", err, raw)
	}
	return res
}

// warm classifies sql once, so that the worker has prepared its parser, which
// takes seconds the first time under the race detector.
func (c client) warm(t *testing.T, sql string) {
	t.Helper()
	call := gpp.ToolCall{CallID: "warm", Tool: "sql_query", Arguments: js(object{"sql": sql})}
	if _, err := c.peer.Call(t.Context(), gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: c.conn, Call: call, Policy: gpp.PolicyView{Section: js(c.policy)}}); err != nil {
		t.Fatal(err)
	}
}

// queryWithin runs sql_query, which must answer within 3 s once the worker
// has prepared its parser.
func (c client) queryWithin(t *testing.T, sql string) (gpp.ToolResult, error) {
	t.Helper()
	c.warm(t, sql)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, err := c.call(ctx, "query", "sql_query", object{"sql": sql}, false)
	if ctx.Err() != nil {
		t.Fatalf("the tool call did not answer within 3 s: %v", err)
	}
	return res, err
}

// timeLimited sets the connection's statement timeout.
func timeLimited(c client, ms int) client {
	var cfg map[string]any
	json.Unmarshal(c.conn.Config, &cfg)
	cfg["advanced"] = object{"statementTimeoutMs": ms}
	c.conn.Config = js(cfg)
	return c
}

func TestDriverPanicLeavesWorkerUsable(t *testing.T) {
	// A driver that panicked inside a transaction left database/sql's lock
	// held: the call never answered and kept one of the worker's 16 request
	// slots. Sixteen connection tests of a draft, which need no approval,
	// wedged the worker for every MySQL, PostgreSQL and SQLite connection.
	logs := captureLog(t)
	core := inProcess(t)
	for _, method := range []string{"connect", "begin", "query", "next", "rollback", "close"} {
		t.Run(method, func(t *testing.T) {
			server := socketServer(t)
			fake := &panicky{method: method, stuck: make(chan struct{})}
			t.Cleanup(func() { close(fake.stuck) })
			useDriver(t, fake)
			c := hostile(core, "mysql", server.port, "disable")
			// A panic in the cleanup after the answer keeps the answer.
			cleanup := method == "rollback" || method == "close"
			before := strings.Count(logs.String(), "the database driver panicked")
			for range 16 {
				res := c.probeWithin(t, 15000)
				if res.OK != cleanup || !cleanup && (res.Error == nil || res.Error.Message != errDriverFailed.Error()) {
					t.Fatalf("connection test: %s", js(res))
				}
				server.waitClosed(t)
				_, err := c.queryWithin(t, "SELECT 1")
				if (err == nil) != cleanup || !cleanup && !strings.Contains(err.Error(), errDriverFailed.Error()) {
					t.Fatalf("tool call: %v", err)
				}
				server.waitClosed(t)
			}
			if n := strings.Count(logs.String(), "the database driver panicked") - before; n != 32 {
				t.Fatalf("logged %d panics of 32", n)
			}
		})
	}
	// Every slot is free: the calls after them run.
	short := pgFake{statuses: standardStatuses(), answer: identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader"))}
	for range 17 {
		if res := hostile(core, "postgres", loopback(t, short.serve), "disable").probeWithin(t, 15000); !res.OK {
			t.Fatalf("want the test to pass, got %s", js(res))
		}
	}
}

func TestMySQLResultsAreNotReadThroughScanColumn(t *testing.T) {
	// go-sql-driver's ScanColumn parses a number before it looks at the
	// destination, and database/sql formats its error at once (see
	// TestMySQLNumberThatFailsToParseCostsLittle). The worker's MySQL
	// connections never reach it, nor NextRow.
	logs := captureLog(t)
	core := inProcess(t)
	for _, method := range []string{"nextrow", "scancolumn"} {
		server := socketServer(t)
		fake := &panicky{method: method, stuck: make(chan struct{})}
		t.Cleanup(func() { close(fake.stuck) })
		useDriver(t, fake)
		c := hostile(core, "mysql", server.port, "disable")
		if res := c.probeWithin(t, 15000); !res.OK {
			t.Fatalf("%s: connection test: %s", method, js(res))
		}
		if res, err := c.queryWithin(t, "SELECT 1"); err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
			t.Fatalf("%s: tool call: %v %s", method, err, js(res))
		}
	}
	if n := strings.Count(logs.String(), "the database driver panicked"); n != 0 {
		t.Fatalf("logged %d panics", n)
	}
}

// pgxPanicking is pgx's connector whose results panic in ColumnTypeScanType,
// as a driver does on a column type it cannot decode. closed receives a
// value when a connection's Close has run.
type pgxPanicking struct {
	driver.Connector
	closed chan struct{}
}

func (p pgxPanicking) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := p.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &pgxPanickingConn{Conn: c.(*stdlib.Conn), closed: p.closed}, nil
}

type pgxPanickingConn struct {
	*stdlib.Conn
	closed chan struct{}
}

func (c *pgxPanickingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return pgxPanickingRows{rows.(*stdlib.Rows)}, nil
}

func (c *pgxPanickingConn) Close() error {
	defer func() { c.closed <- struct{}{} }()
	return c.Conn.Close()
}

type pgxPanickingRows struct{ *stdlib.Rows }

func (pgxPanickingRows) ColumnTypeScanType(int) reflect.Type { panic("invalid column type") }

func TestPgxPanicSendsNoCancelRequest(t *testing.T) {
	// After a panic the guard closes the connection's sockets. It then read
	// the open result on, and pgx took the failed read for a lost
	// connection: it dialed the server again to cancel the query, and a
	// server that held that connection open kept about 58 KiB and two
	// goroutines for 15 s after each panic.
	captureLog(t)
	cancels := make(chan *pgproto3.CancelRequest, 16)
	fake := dataFake(standardStatuses(), binaryRows(200, 16))
	fake.cancels = cancels
	cfg, err := pgx.ParseConfig("host=127.0.0.1 user=grai dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Port, cfg.DialFunc = uint16(loopback(t, fake.serve)), trackedDial
	closed := make(chan struct{}, 16)
	db := sql.OpenDB(guard(pgxPanicking{stdlib.GetConnector(*cfg, boundedTypes), closed}, scansColumns))
	defer db.Close()
	for range 3 {
		rows, err := db.QueryContext(t.Context(), "SELECT id, data FROM t")
		if err != nil {
			t.Fatal(err)
		}
		rows.ColumnTypes()
		if rows.Next() || !errors.Is(rows.Err(), errDriverFailed) {
			t.Fatalf("want the driver failure reported, got %v", rows.Err())
		}
		rows.Close()
		select {
		case <-closed:
		case <-time.After(10 * time.Second):
			t.Fatal("pgx's connection was not closed")
		}
	}
	// pgx sends a cancel request from a goroutine of its own.
	waitFor(t, func() bool { return !strings.Contains(goroutines(), "pgconn.(*PgConn).asyncClose") })
	if n := len(cancels); n != 0 {
		t.Fatalf("pgx sent %d cancel requests", n)
	}
}

func TestStuckDriverCallEndsAfterGrace(t *testing.T) {
	// A driver that ignores the context kept its call, and the call's
	// request slot, for as long as the server kept the connection open. The
	// broken connection it then reported is the timeout that caused it.
	saved := lingerGrace
	t.Cleanup(func() { lingerGrace = saved })
	lingerGrace = 300 * time.Millisecond
	core := inProcess(t)
	server := socketServer(t)
	fake := &panicky{method: "hang", stuck: make(chan struct{})}
	t.Cleanup(func() { close(fake.stuck) })
	useDriver(t, fake)
	c := timeLimited(hostile(core, "mysql", server.port, "disable"), 300)
	c.warm(t, "SELECT 1")
	start := time.Now()
	if _, err := c.queryWithin(t, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "SQL operation timed out.") {
		t.Fatalf("want the tool call to time out, got %v", err)
	}
	if took := time.Since(start); took < 600*time.Millisecond {
		t.Fatalf("the connection closed %s after the call started, before its timeout and grace", took)
	}
	server.waitClosed(t)
	if res := c.probeWithin(t, 300); res.OK || res.Error == nil || res.Error.Message != "SQL operation timed out." {
		t.Fatalf("want the connection test to time out, got %s", js(res))
	}
	server.waitClosed(t)
}

func TestTimedOutCallsLeaveDatabasesWorking(t *testing.T) {
	core := inProcess(t)
	t.Run("postgres", func(t *testing.T) {
		// pgx cancels the statement of a call that timed out over a new
		// connection, dialed after the call ended, then waits up to 15 s for
		// the server to hang up. This server never does: the worker closes
		// the connection after the grace, shortened here.
		saved := lingerGrace
		t.Cleanup(func() { lingerGrace = saved })
		lingerGrace = 300 * time.Millisecond
		cancels := make(chan *pgproto3.CancelRequest, 4)
		ended := make(chan struct{}, 8)
		server := pgFake{statuses: standardStatuses(), answer: identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader")), cancels: cancels}
		port := loopback(t, func(c net.Conn) {
			server.serve(c)
			ended <- struct{}{}
		})
		c := timeLimited(hostile(core, "postgres", port, "disable"), 500)
		if _, err := c.queryWithin(t, "SELECT pg_sleep(10)"); err == nil || !strings.Contains(err.Error(), "SQL operation timed out.") {
			t.Fatalf("want the tool call to time out, got %v", err)
		}
		select {
		case cancel := <-cancels:
			if cancel.ProcessID != 1 || !bytes.Equal(cancel.SecretKey, []byte{0, 0, 0, 1}) {
				t.Fatalf("the cancel request names process %d with key %x", cancel.ProcessID, cancel.SecretKey)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the server got no cancel request")
		}
		for range 2 {
			select {
			case <-ended:
			case <-time.After(3 * time.Second):
				t.Fatal("a connection of the call that timed out stayed open")
			}
		}
		if res := c.probeWithin(t, 15000); !res.OK || res.ServerVersion != "PostgreSQL 16.4" {
			t.Fatalf("want the next connection test to pass, got %s", js(res))
		}
	})
	t.Run("mysql", func(t *testing.T) {
		c := timeLimited(hostile(core, "mysql", loopback(t, mysqlFake([]byte("8.0.36"), []byte("reader@%"))), "disable"), 500)
		if _, err := c.queryWithin(t, "SELECT SLEEP(10)"); err == nil || !strings.Contains(err.Error(), "SQL operation timed out.") {
			t.Fatalf("want the tool call to time out, got %v", err)
		}
		res, err := c.queryWithin(t, "SELECT 1")
		if err != nil || !strings.Contains(string(js(res)), `"1"`) {
			t.Fatalf("want the next tool call to answer, got %v %s", err, js(res))
		}
		// A statement the server refuses in time is not reported as a
		// timeout or a cancellation.
		if _, err := c.queryWithin(t, "SELECT 2"); err == nil || !strings.Contains(err.Error(), failedMessage) {
			t.Fatalf("want the refused statement reported as a failure, got %v", err)
		}
	})
}

func TestLongCallKeepsItsConnection(t *testing.T) {
	// pgx ends the context it dials with once it has connected. The grace
	// runs from the end of the call, so a connection test that waits for a
	// slow server keeps its connection.
	saved := lingerGrace
	t.Cleanup(func() { lingerGrace = saved })
	lingerGrace = 200 * time.Millisecond
	identity := identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader"))
	server := pgFake{statuses: standardStatuses(), answer: func(sql string) pgAnswer {
		a := identity(sql)
		if rows := a.rows; rows != nil && strings.HasPrefix(sql, "SELECT version()") {
			a.rows = func(c net.Conn, formats []int16) (int, error) {
				time.Sleep(time.Second)
				return rows(c, formats)
			}
		}
		return a
	}}
	c := hostile(inProcess(t), "postgres", loopback(t, server.serve), "disable")
	if res := c.probeWithin(t, 15000); !res.OK || res.ServerVersion != "PostgreSQL 16.4" {
		t.Fatalf("want the slow connection test to pass, got %s", js(res))
	}
}

func TestIndexHealthReachesTheDriverThroughTheGuard(t *testing.T) {
	// Index health tells CockroachDB from PostgreSQL by a setting that only
	// pgx's own connection reports.
	core := inProcess(t)
	answer := func(sql string) pgAnswer {
		a := pgAnswer{params: []uint32{25, 25}, fields: []pgproto3.FieldDescription{text("json_build_object")}}
		if strings.Contains(sql, "'estimatedRows'") {
			a.rows = rows(pgRow([]byte(`{"schema":"public","name":"notes","kind":"table","estimatedRows":1,"comment":null}`)))
		}
		return a
	}
	cockroach := pgproto3.ParameterStatus{Name: "crdb_version", Value: "CockroachDB CCL v24.1.0"}
	for metric, statuses := range map[string][]pgproto3.ParameterStatus{`"checkedIndexStatus":true`: standardStatuses(), `"usageMetric":"recorded_index_reads"`: standardStatuses(cockroach)} {
		server := pgFake{statuses: statuses, answer: answer}
		c := hostile(core, "postgres", loopback(t, server.serve), "disable")
		res, err := c.call(t.Context(), "describe", "sql_describe_table", object{"table": "notes", "indexHealth": true}, false)
		if err != nil || !strings.Contains(string(js(res)), metric) {
			t.Fatalf("want index health with %s, got %v %s", metric, err, js(res))
		}
	}
}

func TestNativeDriversRunBehindTheGuard(t *testing.T) {
	// Only pgx decodes its values within the limits of pg_values.go.
	for kind, options := range map[string]guardOption{"mysql": 0, "postgres": scansColumns} {
		t.Run(kind, func(t *testing.T) {
			dialsBehindGuard(t, options, func(dial dialFunc) (*sql.DB, error) {
				return query{kind: kind, database: "app"}.connect("127.0.0.1", 5432, "reader", "secret", time.Second, nil, dial)
			})
		})
	}
	t.Run("sqlite", func(t *testing.T) {
		var q query
		q.kind, q.cfg.Connection.File = "sqlite", filepath.Join(t.TempDir(), "empty.db")
		if err := os.WriteFile(q.cfg.Connection.File, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := q.sqlite(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.Raw(func(c any) error {
			if _, ok := c.(interface{ base() *guardedConn }); !ok {
				return fmt.Errorf("the SQLite connection is %T, not the guard", c)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// prefixed writes prefix before the first bytes written to the connection.
type prefixed struct {
	net.Conn
	prefix []byte
}

func (p *prefixed) Write(b []byte) (int, error) {
	if p.prefix == nil {
		return p.Conn.Write(b)
	}
	prefix := p.prefix
	p.prefix = nil
	n, err := p.Conn.Write(append(prefix, b...))
	return max(n-len(prefix), 0), err
}

// negotiation is a protocol negotiation that lists options as unrecognized.
func negotiation(options ...string) []byte {
	body := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 0), uint32(len(options)))
	for _, o := range options {
		body = append(append(body, o...), 0)
	}
	return message('v', body)
}

func TestPostgresRefusesAuthenticationAndNegotiationLists(t *testing.T) {
	// pgx decodes the SASL mechanisms of an authentication request and the
	// options of a protocol negotiation into a list that takes 16 bytes for
	// each byte of the message. One reply took 128 MiB in a connection test,
	// which runs before anyone approves the server, and more than 1 GiB in a
	// call. Each reply below is 1 MiB, or only announces 60 MiB.
	core := inProcess(t)
	names := make([]byte, 1<<20)
	for name, reply := range map[string][]byte{
		"sasl":        message('R', append(binary.BigEndian.AppendUint32(nil, 10), names...)),
		"negotiation": message('v', append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 0), 1e6), names...)),
		"announced":   binary.BigEndian.AppendUint32([]byte{'R'}, 4+60<<20),
	} {
		t.Run(name, func(t *testing.T) {
			port := loopback(t, func(c net.Conn) {
				if _, err := pgproto3.NewBackend(c, c).ReceiveStartupMessage(); err != nil {
					return
				}
				c.Write(reply)
				c.Read(make([]byte, 1))
			})
			var res gpp.TestResult
			var took time.Duration
			grown := allocated(func() { res, took = hostile(core, "postgres", port, "disable").probe(t) })
			if res.OK || res.Error == nil || res.Error.Message != errServerLimit.Error() {
				t.Fatalf("want the reply refused as outside the protocol's limits, got %s", js(res))
			}
			if grown > 4<<20 || took > 3*time.Second {
				t.Fatalf("refusing the reply allocated %d KiB and took %s", grown>>10, took)
			}
		})
	}
	// A server that negotiates protocol options before it authenticates
	// still connects, with a negotiation of a few options or of exactly
	// 64 KiB.
	server := pgFake{statuses: standardStatuses(), answer: identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader"))}
	for _, reply := range [][]byte{negotiation("_pq_.a", "_pq_.b"), negotiation(strings.Repeat("o", 64<<10-9))} {
		port := loopback(t, func(c net.Conn) { server.serve(&prefixed{Conn: c, prefix: reply}) })
		if res, _ := hostile(core, "postgres", port, "disable").probe(t); !res.OK || res.ServerVersion != "PostgreSQL 16.4" {
			t.Fatalf("want the test to pass after a negotiation of %d bytes, got %s", len(reply), js(res))
		}
	}
}

func TestRefusalNamesServerLimits(t *testing.T) {
	if got := refusal(t.Context(), fmt.Errorf("failed to receive message: %w", errListMessage), nil); got != errServerLimit {
		t.Fatalf("want the protocol limit named, got %v", got)
	}
	for _, err := range []error{errServerLimit, errDriverFailed} {
		if got := publicError(fmt.Errorf("read: %w", err)); got != err.Error() {
			t.Errorf("publicError(%v) = %q", err, got)
		}
	}
}

// printingConnector prints, as go-ora prints each query's ID, and refuses
// the connection.
type printingConnector struct{}

func (printingConnector) Connect(context.Context) (driver.Conn, error) {
	fmt.Println("query ID: 1")
	return nil, errors.New("refused")
}

func (printingConnector) Driver() driver.Driver { return nil }

// TestPrintsStayOffTheFrames runs main in a child process whose MySQL driver
// prints during a call. The core drops a line of the frame stream that is not
// a frame, and a print in the middle of a frame breaks the frame.
func TestPrintsStayOffTheFrames(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_PRINTS") == "1" {
		mysqlConnector = func(*mysql.Config) (driver.Connector, error) { return printingConnector{}, nil }
		main()
		os.Exit(0)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPrintsStayOffTheFrames$")
	cmd.Env = append(os.Environ(), "GRAI_SQL_TEST_PRINTS=1")
	stderr := &logBuffer{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var stray atomic.Int32
	peer := gpp.NewPeer(stdout, stdin, testSecrets("secret"), gpp.PeerOptions{OnStrayLine: func(string) { stray.Add(1) }}).Start()
	if _, err := peer.Call(ctx, gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}}); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Call(ctx, gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, Instance: 1, DataDir: filepath.Join(t.TempDir(), "plugin-data", "go-sql")}); err != nil {
		t.Fatal(err)
	}
	if res, _ := hostile(peer, "mysql", 3306, "disable").probe(t); res.OK {
		t.Fatalf("want the refused connection reported, got %s", js(res))
	}
	peer.Close()
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v: %s", err, stderr)
	}
	if stray.Load() != 0 {
		t.Fatal("the driver's print reached the frame stream")
	}
	if !strings.Contains(stderr.String(), "query ID: 1") {
		t.Fatalf("the driver's print is not on standard error: %q", stderr)
	}
}
