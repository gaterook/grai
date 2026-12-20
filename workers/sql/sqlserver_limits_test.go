//go:build sqlserver

package main

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
)

// sqlServerPlan runs sqlServerExplain against a mocked plan.
func sqlServerPlan(t *testing.T, plan string) (gpp.ToolResult, error) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectExec("SET SHOWPLAN_XML ON").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("SELECT id FROM notes").WillReturnRows(sqlmock.NewRows([]string{"Microsoft SQL Server 2005 XML Showplan"}).AddRow(plan))
	mock.ExpectExec("SET SHOWPLAN_XML OFF").WillReturnResult(sqlmock.NewResult(0, 0))
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	return query{kind: "sqlserver", tool: "sql_explain", statement: "SELECT id FROM notes"}.sqlServerExplain(t.Context(), tx)
}

func TestSQLServerExplainKeepsAThousandOperators(t *testing.T) {
	res, err := sqlServerPlan(t, `<ShowPlanXML>`+strings.Repeat(`<RelOp PhysicalOp="Table Scan"></RelOp>`, 1500)+`</ShowPlanXML>`)
	var out struct {
		Truncated bool
		Summary   struct{ Operators []object }
	}
	if err != nil || json.Unmarshal(res.StructuredContent, &out) != nil || len(out.Summary.Operators) != 1000 || !out.Truncated {
		t.Fatalf("want 1000 operators and truncated, got %d operators, truncated %v, error %v", len(out.Summary.Operators), out.Truncated, err)
	}
}

func TestSQLServerExplainRefusesOversizedPlan(t *testing.T) {
	// The plan text is part of the result, which cannot hold this one. It is
	// refused before it is split, parsed and encoded.
	plan := `<ShowPlanXML>` + strings.Repeat(`<RelOp PhysicalOp="Table Scan"></RelOp>`+"\n", gpp.MaxFrameBytes/2/40) + `</ShowPlanXML>`
	var err error
	grown := allocated(func() { _, err = sqlServerPlan(t, plan) })
	if err != errObject {
		t.Fatalf("want errObject, got %v", err)
	}
	if grown > uint64(len(plan))/2 {
		t.Fatalf("refusing a plan of %d MiB allocated %d MiB", len(plan)>>20, grown>>20)
	}
}

func TestSQLServerProbeBoundsWhatItKeeps(t *testing.T) {
	probe := func(t *testing.T, version string, databases *sqlmock.Rows) (gpp.TestResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(regexp.QuoteMeta("SELECT @@VERSION, SUSER_SNAME()")).WillReturnRows(sqlmock.NewRows([]string{"version", "login"}).AddRow(version, "reader"))
		mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM sys.tables")).WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
		if databases != nil {
			mock.ExpectQuery(regexp.QuoteMeta("SELECT TOP (1001) name")).WillReturnRows(databases)
		}
		var res gpp.TestResult
		err = query{kind: "sqlserver"}.probe(t.Context(), db, databases != nil, &res)
		return res, err
	}
	if res, err := probe(t, strings.Repeat("v", maxIdentity), nil); err != nil || len(res.ServerVersion) != maxIdentity {
		t.Fatalf("want a version of %d bytes kept, got %v", maxIdentity, err)
	}
	if res, err := probe(t, strings.Repeat("v", maxIdentity+1), nil); err != errLongSetting || res.ServerVersion != "" {
		t.Fatalf("want a version over %d bytes refused and not kept, got %v", maxIdentity, err)
	}
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	name, long := strings.Repeat("d", maxName), strings.Repeat("d", maxName+1)
	for _, tc := range []struct {
		rows     *sqlmock.Rows
		complete bool
	}{
		// A server may ignore TOP and send names no connection selects.
		{names("name", maxDatabases, name, long), false},
		{names("name", maxDatabases-1, name), true},
	} {
		res, err := probe(t, "Microsoft SQL Server 2022", tc.rows)
		if err != nil || json.Unmarshal(res.Details, &details) != nil {
			t.Fatalf("discovery failed: %v", err)
		}
		if len(details.Databases) != maxDatabases || details.DiscoveryComplete != tc.complete || slices.Contains(details.Databases, long) || !slices.Contains(details.Databases, name) {
			t.Fatalf("kept %d names, complete %v; want %d without the long name, complete %v", len(details.Databases), details.DiscoveryComplete, maxDatabases, tc.complete)
		}
	}
}

// wireDriver serves one statement: rows of 64 KiB, each read from conn as a
// real driver reads them, then the showplan result set of STATISTICS XML.
type wireDriver struct {
	conn net.Conn
	rows int
}

var registerWire sync.Once
var wire = &wireDriver{}

func (d *wireDriver) Open(string) (driver.Conn, error) { return wireConn{d}, nil }

type wireConn struct{ d *wireDriver }

func (c wireConn) Prepare(string) (driver.Stmt, error) { return wireStmt{c.d}, nil }
func (c wireConn) Close() error                        { return nil }
func (c wireConn) Begin() (driver.Tx, error)           { return wireTx{}, nil }

type wireTx struct{}

func (wireTx) Commit() error   { return nil }
func (wireTx) Rollback() error { return nil }

type wireStmt struct{ d *wireDriver }

func (s wireStmt) Close() error                               { return nil }
func (s wireStmt) NumInput() int                              { return -1 }
func (s wireStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (s wireStmt) Query([]driver.Value) (driver.Rows, error) {
	return &wireRows{conn: s.d.conn, left: s.d.rows, row: make([]byte, 64<<10)}, nil
}

type wireRows struct {
	conn       net.Conn
	left       int
	row        []byte
	plan, sent bool
}

func (r *wireRows) Columns() []string {
	if r.plan {
		return []string{"Microsoft SQL Server 2005 XML Showplan"}
	}
	return []string{"id"}
}
func (r *wireRows) Close() error { return nil }
func (r *wireRows) Next(dest []driver.Value) error {
	if r.plan {
		if r.sent {
			return io.EOF
		}
		r.sent = true
		dest[0] = `<ShowPlanXML><RelOp PhysicalOp="Table Scan"></RelOp></ShowPlanXML>`
		return nil
	}
	if r.left == 0 {
		return io.EOF
	}
	r.left--
	if _, err := io.ReadFull(r.conn, r.row); err != nil {
		return err
	}
	dest[0] = int64(r.left)
	return nil
}
func (r *wireRows) HasNextResultSet() bool { return !r.plan }
func (r *wireRows) NextResultSet() error {
	if r.plan {
		return io.EOF
	}
	r.plan = true
	return nil
}

func TestSQLServerExplainAnalyzeReadsEachRowWithinBudget(t *testing.T) {
	// With STATISTICS XML the server sends the statement's own rows before
	// the plan. Together they pass one read budget; each row fits it.
	budget := shared.NewReadBudget(maxServerRead)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := server.Write(chunk); err != nil {
				return
			}
		}
	}()
	registerWire.Do(func() { sql.Register("sqlserver-rows-then-plan", wire) })
	wire.conn, wire.rows = budget.Conn(client), maxServerRead/(64<<10)+64
	db, err := sql.Open("sqlserver-rows-then-plan", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := query{kind: "sqlserver", tool: "sql_explain", statement: "SELECT id FROM t", args: arguments{Analyze: true}, budget: budget}
	res, err := q.sqlServerExplain(t.Context(), tx)
	if err != nil || budget.Exceeded() || !strings.Contains(string(res.StructuredContent), "Table Scan") {
		t.Fatalf("want the plan after %d MiB of rows, got %.300s %v", wire.rows>>4, res.StructuredContent, err)
	}
}

func TestSQLServerProbeChecksAnswersItself(t *testing.T) {
	// The probe scans values as they came. database/sql would quote a value
	// it fails to convert, and the column name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	probe := func(t *testing.T, canWrite any, databases *sqlmock.Rows) (gpp.TestResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(regexp.QuoteMeta("SELECT @@VERSION, SUSER_SNAME()")).WillReturnRows(sqlmock.NewRows([]string{"version", "login"}).AddRow("Microsoft SQL Server 2022", "reader"))
		mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM sys.tables")).WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(canWrite))
		if databases != nil {
			mock.ExpectQuery(regexp.QuoteMeta("SELECT TOP (1001) name")).WillReturnRows(databases)
		}
		var res gpp.TestResult
		err = query{kind: "sqlserver"}.probe(t.Context(), db, databases != nil, &res)
		return res, err
	}
	if res, err := probe(t, int64(2), nil); err != nil || res.Permissions == nil || res.Permissions.Level != "READ_WRITE" {
		t.Fatalf("want READ_WRITE, got %s %v", js(res), err)
	}
	for _, canWrite := range []any{nil, long} {
		var err error
		grown := allocated(func() { _, err = probe(t, canWrite, nil) })
		if err != errAnswer || grown > 1<<20 {
			t.Fatalf("want errAnswer, got %v after allocating %d MiB", err, grown>>20)
		}
	}
	// A name that is not text is left out, as a name past the limit is.
	res, err := probe(t, int64(0), sqlmock.NewRows([]string{"name"}).AddRow("app").AddRow(nil))
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	if err != nil || json.Unmarshal(res.Details, &details) != nil || !slices.Equal(details.Databases, []string{"app"}) || details.DiscoveryComplete {
		t.Fatalf("want app listed and discovery incomplete, got %s %v", res.Details, err)
	}
}

func TestSQLServerSessionCheckReadsTheSchemaItself(t *testing.T) {
	// Every SQL Server tool call, a read-only listing too, first reads the
	// session's schema. database/sql would quote the column name of a value
	// it cannot convert into its error, at about 30 times its size.
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1433"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	c := enterpriseClient(t, serverConfig(), grant, "test")
	next := databaseFixture(t, &sqlServerOpen)
	long := strings.Repeat("\x01", 8<<20)
	for name, schema := range map[string]driver.Value{
		"NULL under a long name":          nil,
		"schema that is no text":          int64(1),
		"schema longer than any server's": strings.Repeat("s", maxIdentity+1),
	} {
		t.Run(name, func(t *testing.T) {
			mock := next()
			mock.ExpectExec("SET QUOTED_IDENTIFIER ON").WillReturnResult(sqlmock.NewResult(0, 0))
			mock.ExpectQuery("SELECT SCHEMA_NAME").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(schema))
			mock.ExpectRollback()
			var err error
			grown := allocated(func() { _, err = c.call(t.Context(), "list", "sql_list_schemas", object{}, false) })
			if err == nil || !strings.HasSuffix(err.Error(), errConfig.Error()) {
				t.Fatalf("want %q, got %v", errConfig, err)
			}
			if grown > 16<<20 {
				t.Fatalf("refusing the schema allocated %d MiB", grown>>20)
			}
		})
	}
}

func TestSQLServerExplainKeepsOnlyTextAsThePlan(t *testing.T) {
	// A single column whose name holds "showplan" is read as the plan, and
	// scanned as it came: database/sql would quote that name into its error
	// for a value it cannot convert.
	long := "showplan" + strings.Repeat("\x01", 8<<20)
	explain := func(t *testing.T, sets ...*sqlmock.Rows) (gpp.ToolResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectExec("SET STATISTICS XML ON").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery("SELECT id FROM notes").WillReturnRows(sets...)
		mock.ExpectExec("SET STATISTICS XML OFF").WillReturnResult(sqlmock.NewResult(0, 0))
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		q := query{kind: "sqlserver", tool: "sql_explain", statement: "SELECT id FROM notes"}
		q.args.Analyze = true
		return q.sqlServerExplain(t.Context(), tx)
	}
	// With STATISTICS XML the statement's own rows come first and may hold
	// anything. The plan after them is kept.
	plan := `<ShowPlanXML><RelOp PhysicalOp="Table Scan"></RelOp></ShowPlanXML>`
	for _, own := range []driver.Value{nil, int64(1)} {
		var res gpp.ToolResult
		var err error
		grown := allocated(func() {
			res, err = explain(t, sqlmock.NewRows([]string{long}).AddRow(own), sqlmock.NewRows([]string{"Microsoft SQL Server 2005 XML Showplan"}).AddRow(plan))
		})
		if err != nil || !strings.Contains(string(res.StructuredContent), "Table Scan") {
			t.Fatalf("want the plan after a row of %v, got %s %v", own, res.StructuredContent, err)
		}
		if grown > 16<<20 {
			t.Fatalf("reading the plan allocated %d MiB", grown>>20)
		}
	}
	// No text, no plan.
	var err error
	grown := allocated(func() { _, err = explain(t, sqlmock.NewRows([]string{long}).AddRow(nil)) })
	if err != errObject {
		t.Fatalf("want errObject, got %v", err)
	}
	if grown > 16<<20 {
		t.Fatalf("finding no plan allocated %d MiB", grown>>20)
	}
	// The name is read once for its result set, in any letter case, and never
	// copied: rows cost the server a few bytes each.
	upper := sqlmock.NewRows([]string{"SHOWPLAN" + strings.Repeat("A", 1<<20)})
	for range 64 {
		upper.AddRow(int64(1))
	}
	var res gpp.ToolResult
	grown = allocated(func() {
		res, err = explain(t, upper, sqlmock.NewRows([]string{"Microsoft SQL Server 2005 XML Showplan"}).AddRow(plan))
	})
	if err != nil || !strings.Contains(string(res.StructuredContent), "Table Scan") {
		t.Fatalf("want the plan after rows under a long name, got %s %v", res.StructuredContent, err)
	}
	if grown > 16<<20 {
		t.Fatalf("reading 64 rows under a long name allocated %d MiB", grown>>20)
	}
}

func TestContainsFoldFindsWhatLoweringFinds(t *testing.T) {
	for _, name := range []string{
		"Microsoft SQL Server 2005 XML Showplan", "SHOWPLAN_XML", "plan:ShowPlan", "showplan", "xshowplanx",
		"showpla", "show plan", "", "plan", "\u017fhowplan", "sHOWPLAN\u212a", "\xffshowplan", "\u0130showplan",
	} {
		want := strings.Contains(strings.ToLower(name), "showplan")
		if got := containsFold(name, "showplan"); got != want {
			t.Errorf("%q: want %v, got %v", name, want, got)
		}
	}
}

func TestSQLServerBatchCheckNeedsOnlyARow(t *testing.T) {
	// The check before an approved batch holds when the server returns a
	// row, whatever its value: database/sql would quote the column name of a
	// value it cannot convert into its error.
	long := strings.Repeat("\x01", 8<<20)
	batch := func(t *testing.T, found *sqlmock.Rows) error {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectQuery(regexp.QuoteMeta(`SELECT TOP (1) 1 FROM "dbo"."notes"`)).WillReturnRows(sqlmock.NewRows([]string{"1"}))
		mock.ExpectQuery("SELECT 1 FROM sys.tables").WillReturnRows(found)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		q := query{kind: "sqlserver", tables: map[tableName]bool{{"dbo", "notes"}: true}}
		grown := allocated(func() { err = q.sqlServerBatch(t.Context(), tx) })
		if grown > 16<<20 {
			t.Fatalf("checking the batch allocated %d MiB", grown>>20)
		}
		return err
	}
	for _, value := range []driver.Value{int64(1), nil} {
		if err := batch(t, sqlmock.NewRows([]string{long}).AddRow(value)); err != nil {
			t.Fatalf("want a row of %v to pass the check, got %v", value, err)
		}
	}
	if err := batch(t, sqlmock.NewRows([]string{long})); err != errBatch {
		t.Fatalf("want no row refused, got %v", err)
	}
}
