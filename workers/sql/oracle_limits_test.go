//go:build oracle

package main

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
)

// oraclePlan runs oracleExplain against a plan of operators rows and text.
func oraclePlan(t *testing.T, operators int, text ...string) (gpp.ToolResult, error) {
	t.Helper()
	plan := sqlmock.NewRows(strings.Fields("depth operation options object rows cost"))
	for range operators {
		plan.AddRow(1, "TABLE ACCESS", "FULL", "NOTES", 1.0, 1.0)
	}
	lines := sqlmock.NewRows([]string{"line"})
	for _, line := range text {
		lines.AddRow(line)
	}
	return oracleRows(t, plan, lines)
}

// oracleRows runs oracleExplain against the given rows of PLAN_TABLE$ and
// lines of DBMS_XPLAN.
func oracleRows(t *testing.T, plan, lines *sqlmock.Rows) (gpp.ToolResult, error) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectExec("EXPLAIN PLAN").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("SELECT DEPTH,OPERATION").WithArgs(sqlmock.AnyArg()).WillReturnRows(plan)
	mock.ExpectQuery("SELECT PLAN_TABLE_OUTPUT").WithArgs(sqlmock.AnyArg()).WillReturnRows(lines)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	return query{kind: "oracle", tool: "sql_explain", statement: "SELECT id FROM notes"}.oracleExplain(t.Context(), tx)
}

func TestOracleExplainKeepsAThousandOperators(t *testing.T) {
	res, err := oraclePlan(t, 1500, "TABLE ACCESS FULL NOTES")
	var out struct {
		Truncated bool
		Summary   struct{ Operators []object }
	}
	if err != nil || json.Unmarshal(res.StructuredContent, &out) != nil || len(out.Summary.Operators) != 1000 || !out.Truncated {
		t.Fatalf("want 1000 operators and truncated, got %d operators, truncated %v, error %v", len(out.Summary.Operators), out.Truncated, err)
	}
}

func TestOracleExplainRefusesOversizedPlanText(t *testing.T) {
	// The plan text is part of the result, which cannot hold this one. It is
	// refused as it arrives rather than kept and encoded.
	line := strings.Repeat("-", 1<<20)
	var err error
	grown := allocated(func() { _, err = oraclePlan(t, 1, line, line, line, line, line) })
	if err != errObject {
		t.Fatalf("want errObject, got %v", err)
	}
	if grown > 1<<20 {
		t.Fatalf("refusing 5 MiB of plan text allocated %d MiB", grown>>20)
	}
}

func TestOracleExplainMeasuresOperatorsAsJSON(t *testing.T) {
	// PLAN_TABLE holds at most 255 bytes in each of an operator's texts. The
	// worker keeps up to 1024, and counts what it keeps as JSON, where a
	// control byte takes six bytes, so the result's limit refuses a plan as
	// it arrives rather than once it is encoded.
	columns := strings.Fields("depth operation options object rows cost")
	longest := strings.Repeat("A", maxIdentity)
	res, err := oracleRows(t, sqlmock.NewRows(columns).AddRow("1", longest, longest, longest, "1", "3"), sqlmock.NewRows([]string{"line"}))
	var out struct{ Summary struct{ Operators []object } }
	if err != nil || json.Unmarshal(res.StructuredContent, &out) != nil || len(out.Summary.Operators) != 1 || out.Summary.Operators[0]["operator"] != longest+" "+longest || out.Summary.Operators[0]["object"] != longest {
		t.Fatalf("want an operator of %d-byte texts kept, got %.200s %v", maxIdentity, res.StructuredContent, err)
	}
	// Control bytes take six bytes each as JSON. A thousand operators of them
	// make about 12 MiB of operator texts, or 6 MiB of object names.
	control := strings.Repeat("\x01", maxIdentity)
	for name, operator := range map[string][]driver.Value{
		"operator texts": {"1", control, control, "NOTES", "1", "3"},
		"object names":   {"1", "INDEX", "RANGE SCAN", control, "1", "3"},
	} {
		plan := sqlmock.NewRows(columns)
		for range 1000 {
			plan.AddRow(operator...)
		}
		lines := sqlmock.NewRows([]string{"line"})
		grown := allocated(func() { _, err = oracleRows(t, plan, lines) })
		if err != errObject {
			t.Fatalf("%s: want errObject, got %v", name, err)
		}
		if grown > 8<<20 {
			t.Fatalf("%s: refusing the plan allocated %d MiB", name, grown>>20)
		}
	}
	// Each line also takes two quotes and a comma. Lines of 61 bytes are 4 MiB
	// with them, and lines of control bytes six times their length.
	short, long := sqlmock.NewRows([]string{"line"}), sqlmock.NewRows([]string{"line"})
	for range gpp.MaxFrameBytes/2/64 + 1 {
		short.AddRow(strings.Repeat("-", 61))
	}
	for range 1000 {
		long.AddRow(control)
	}
	for name, lines := range map[string]*sqlmock.Rows{"short lines": short, "lines of control bytes": long} {
		plan := sqlmock.NewRows(columns).AddRow("0", "SELECT STATEMENT", nil, nil, "1", "3")
		grown := allocated(func() { _, err = oracleRows(t, plan, lines) })
		if err != errObject {
			t.Fatalf("%s: want errObject, got %v", name, err)
		}
		if grown > 8<<20 {
			t.Fatalf("%s: refusing the plan allocated %d MiB", name, grown>>20)
		}
	}
}

func TestOracleProbeBoundsIdentity(t *testing.T) {
	probe := func(t *testing.T, version string) (gpp.TestResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery("SELECT NVL").WillReturnRows(sqlmock.NewRows([]string{"version", "login"}).AddRow(version, "APPUSER"))
		mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
		var res gpp.TestResult
		err = query{kind: "oracle", database: "FREEPDB1"}.probe(t.Context(), db, false, &res)
		return res, err
	}
	if res, err := probe(t, strings.Repeat("v", maxIdentity)); err != nil || len(res.ServerVersion) != maxIdentity {
		t.Fatalf("want a version of %d bytes kept, got %v", maxIdentity, err)
	}
	if res, err := probe(t, strings.Repeat("v", maxIdentity+1)); err != errLongSetting || res.ServerVersion != "" {
		t.Fatalf("want a version over %d bytes refused and not kept, got %v", maxIdentity, err)
	}
}

func TestOracleProbeChecksAnswersItself(t *testing.T) {
	// go-ora sends numbers as text. The probe scans values as they came:
	// database/sql would quote a value it fails to convert, and the column
	// name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	probe := func(t *testing.T, version, canWrite any) (gpp.TestResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery("SELECT NVL").WillReturnRows(sqlmock.NewRows([]string{long, "login"}).AddRow(version, "APPUSER"))
		mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(canWrite))
		var res gpp.TestResult
		err = query{kind: "oracle", database: "FREEPDB1"}.probe(t.Context(), db, false, &res)
		return res, err
	}
	for canWrite, level := range map[string]string{"1": "READ_WRITE", "0": "READ_ONLY"} {
		if res, err := probe(t, "23.0", canWrite); err != nil || res.Permissions == nil || res.Permissions.Level != level {
			t.Fatalf("want %s for %s, got %s %v", level, canWrite, js(res), err)
		}
	}
	for _, answer := range [][2]any{{nil, "0"}, {"23.0", long}, {"23.0", "1.5"}} {
		var err error
		grown := allocated(func() { _, err = probe(t, answer[0], answer[1]) })
		if err != errAnswer || grown > 1<<20 {
			t.Fatalf("want errAnswer, got %v after allocating %d MiB", err, grown>>20)
		}
	}
}

func TestOracleSessionCheckReadsTheLoginItself(t *testing.T) {
	// Every Oracle tool call, a read-only listing too, first reads the
	// session's login. database/sql would quote the column name of a value
	// it cannot convert into its error, at about 30 times its size.
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1521"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	c := enterpriseClient(t, oracleConfig(1521), grant, "test")
	next := databaseFixture(t, &oracleOpen)
	long := strings.Repeat("\x01", 8<<20)
	for name, tc := range map[string]struct {
		login   driver.Value
		message string
	}{
		"NULL under a long name":       {nil, publicError(errAnswer)},
		"login that is no text":        {int64(1), publicError(errAnswer)},
		"login longer than any server": {strings.Repeat("A", maxIdentity+1), errLongSetting.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			mock := next()
			mock.ExpectExec("SET TRANSACTION READ ONLY").WillReturnResult(sqlmock.NewResult(0, 0))
			mock.ExpectQuery("SELECT SYS_CONTEXT").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(tc.login))
			mock.ExpectRollback()
			var err error
			grown := allocated(func() { _, err = c.call(t.Context(), "list", "sql_list_schemas", object{}, false) })
			if err == nil || !strings.HasSuffix(err.Error(), tc.message) {
				t.Fatalf("want %q, got %v", tc.message, err)
			}
			if grown > 16<<20 {
				t.Fatalf("refusing the login allocated %d MiB", grown>>20)
			}
		})
	}
}

func TestOracleExplainChecksAnswersItself(t *testing.T) {
	// sql_explain of a read runs unapproved. go-ora sends NUMBER as its
	// decimal text, and the plan is scanned as it came: database/sql would
	// quote a value it cannot convert, and the column name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	// The longest column name the plan's queries accept.
	name := strings.Repeat("\x01", maxColumnName)
	explain := func(t *testing.T, operator []driver.Value, line driver.Value) (gpp.ToolResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectExec("EXPLAIN PLAN").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery("SELECT DEPTH,OPERATION").WithArgs(sqlmock.AnyArg()).WillReturnRows(sqlmock.NewRows([]string{name, name, name, name, name, name}).AddRow(operator...))
		mock.ExpectQuery("SELECT PLAN_TABLE_OUTPUT").WithArgs(sqlmock.AnyArg()).WillReturnRows(sqlmock.NewRows([]string{name}).AddRow(line))
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return query{kind: "oracle", tool: "sql_explain", statement: "SELECT id FROM notes"}.oracleExplain(t.Context(), tx)
	}
	read := func(t *testing.T, res gpp.ToolResult) (plan []string, operator object) {
		t.Helper()
		var out struct {
			Plan    []string
			Summary struct{ Operators []object }
		}
		if json.Unmarshal(res.StructuredContent, &out) != nil || len(out.Summary.Operators) != 1 {
			t.Fatalf("want one operator, got %s", res.StructuredContent)
		}
		return out.Plan, out.Summary.Operators[0]
	}
	// The longest text go-ora writes for a NUMBER: 40 digits after the
	// smallest exponent.
	smallest := "-0." + strings.Repeat("0", 129) + strings.Repeat("9", 40)
	res, err := explain(t, []driver.Value{"1", "INDEX", "UNIQUE SCAN", "NOTES_PK", "12", smallest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, op := read(t, res)
	if op["depth"] != 1.0 || op["operator"] != "INDEX UNIQUE SCAN" || op["index"] != "NOTES_PK" || op["estimatedRows"] != 12.0 || op["estimatedCost"].(float64) >= 0 || len(plan) != 1 || plan[0] != "" {
		t.Fatalf("want the operator read as go-ora sends it and NULL as an empty line, got %v %q", op, plan)
	}
	res, err = explain(t, []driver.Value{"0", "SELECT STATEMENT", nil, nil, nil, nil}, "Plan hash value: 1")
	if err != nil {
		t.Fatal(err)
	}
	plan, op = read(t, res)
	if op["depth"] != 0.0 || op["operator"] != "SELECT STATEMENT" || op["estimatedRows"] != nil || op["object"] != nil || len(plan) != 1 || plan[0] != "Plan hash value: 1" {
		t.Fatalf("want NULL values left out, got %v %q", op, plan)
	}
	valid := []driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", "1", "3"}
	for name, tc := range map[string]struct {
		operator []driver.Value
		line     driver.Value
	}{
		"depth that is no count":    {[]driver.Value{"1.5", "TABLE ACCESS", "FULL", "NOTES", "1", "3"}, "x"},
		"depth longer than any":     {[]driver.Value{long, "TABLE ACCESS", "FULL", "NOTES", "1", "3"}, "x"},
		"operation that is no text": {[]driver.Value{"1", int64(1), "FULL", "NOTES", "1", "3"}, "x"},
		"options that are no text":  {[]driver.Value{"1", "TABLE ACCESS", int64(1), "NOTES", "1", "3"}, "x"},
		"operation longer than any": {[]driver.Value{"1", strings.Repeat("A", maxIdentity+1), "FULL", "NOTES", "1", "3"}, "x"},
		"options longer than any":   {[]driver.Value{"1", "TABLE ACCESS", long, "NOTES", "1", "3"}, "x"},
		"object longer than any":    {[]driver.Value{"1", "TABLE ACCESS", "FULL", long, "1", "3"}, "x"},
		"cost that is infinite":     {[]driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", "1", "Infinity"}, "x"},
		"cost that is NaN":          {[]driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", "1", "NaN"}, "x"},
		"rows that are infinite":    {[]driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", math.Inf(1), "3"}, "x"},
		"object that is no text":    {[]driver.Value{"1", "TABLE ACCESS", "FULL", int64(1), "1", "3"}, "x"},
		"rows that are no number":   {[]driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", "many", "3"}, "x"},
		"cost longer than any":      {[]driver.Value{"1", "TABLE ACCESS", "FULL", "NOTES", "1", "1" + strings.Repeat("0", 256)}, "x"},
		"line that is no text":      {valid, int64(1)},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			grown := allocated(func() { _, err = explain(t, tc.operator, tc.line) })
			if err != errAnswer {
				t.Fatalf("want errAnswer, got %v", err)
			}
			if grown > 1<<20 {
				t.Fatalf("refusing the plan allocated %d MiB", grown>>20)
			}
		})
	}
}

func TestOracleCatalogChecksAnswersItself(t *testing.T) {
	// The definition of an object and the defaults of a table's columns are
	// scanned as they came, under column names the server chose.
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1521"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	c := enterpriseClient(t, oracleConfig(1521), grant, "test")
	next := databaseFixture(t, &oracleOpen)
	long := strings.Repeat("\x01", 8<<20)
	// The longest column name the worker's own scans accept.
	longest := strings.Repeat("\x01", maxColumnName)
	begin := func() sqlmock.Sqlmock {
		mock := next()
		mock.ExpectExec("SET TRANSACTION READ ONLY").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery("SELECT SYS_CONTEXT").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("APPUSER"))
		mock.ExpectExec("ALTER SESSION SET CURRENT_SCHEMA").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec("ALTER SESSION SET TIME_ZONE").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec("ALTER SESSION SET DDL_LOCK_TIMEOUT").WillReturnResult(sqlmock.NewResult(0, 0))
		return mock
	}
	// A definition the database does not give is noted, as before.
	for _, ddl := range []*sqlmock.Rows{
		sqlmock.NewRows([]string{long}).AddRow(nil),
		sqlmock.NewRows([]string{long}).AddRow(int64(1)),
		sqlmock.NewRows([]string{"ddl"}).AddRow("CREATE VIEW NOTES_VIEW AS SELECT id FROM notes").CloseError(errors.New("ORA-31603: object not found")),
	} {
		mock := begin()
		mock.ExpectQuery(regexp.QuoteMeta(oraObjects()["view"])).WillReturnRows(sqlmock.NewRows([]string{"json"}).AddRow(string(js(object{"name": "NOTES_VIEW", "schema": "APPUSER"}))))
		mock.ExpectQuery("SELECT DBMS_METADATA.GET_DDL").WithArgs("VIEW", "NOTES_VIEW", "APPUSER").WillReturnRows(ddl)
		mock.ExpectRollback()
		var res gpp.ToolResult
		var err error
		grown := allocated(func() {
			res, err = c.call(t.Context(), "describe", "sql_describe_object", object{"object": "notes_view", "kind": "view"}, false)
		})
		if err != nil || !strings.Contains(string(res.StructuredContent), "did not expose this object's definition") {
			t.Fatalf("want the definition noted as missing, got %s %v", res.StructuredContent, err)
		}
		if grown > 16<<20 {
			t.Fatalf("reading a missing definition allocated %d MiB", grown>>20)
		}
	}
	// A default under a column name that is no text is no answer.
	describe := func(t *testing.T, name, value driver.Value) (gpp.ToolResult, error) {
		t.Helper()
		mock := begin()
		for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks"} {
			rows := sqlmock.NewRows([]string{"detail"})
			switch key {
			case "table":
				rows.AddRow(string(js(object{"name": "NOTES", "schema": "APPUSER", "kind": "table"})))
			case "columns", "primaryKey":
				rows.AddRow(string(js(object{"name": "ID"})))
			}
			mock.ExpectQuery(regexp.QuoteMeta(oraTables[key])).WithArgs("APPUSER", "NOTES").WillReturnRows(rows)
		}
		mock.ExpectQuery("SELECT COLUMN_NAME, DATA_DEFAULT").WithArgs("APPUSER", "NOTES").WillReturnRows(sqlmock.NewRows([]string{longest, longest}).AddRow(name, value))
		mock.ExpectRollback()
		var res gpp.ToolResult
		var err error
		grown := allocated(func() {
			res, err = c.call(t.Context(), "describe", "sql_describe_table", object{"table": "notes"}, false)
		})
		if grown > 16<<20 {
			t.Fatalf("reading the defaults allocated %d MiB", grown>>20)
		}
		return res, err
	}
	if res, err := describe(t, "ID", "0"); err != nil || !strings.Contains(string(res.StructuredContent), `"default":"0"`) {
		t.Fatalf("want the default read, got %s %v", res.StructuredContent, err)
	}
	for _, row := range [][2]driver.Value{{nil, "0"}, {"ID", int64(0)}} {
		if _, err := describe(t, row[0], row[1]); err == nil || !strings.HasSuffix(err.Error(), publicError(errAnswer)) {
			t.Fatalf("want the defaults refused, got %v", err)
		}
	}
}
