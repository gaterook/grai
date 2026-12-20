package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// typedColumn is what a column of typedRows reports for each column type
// method that database/sql reads.
type typedColumn struct {
	name, typeName   string
	scanType         reflect.Type
	length           int64
	hasLength        bool
	nullable         bool
	hasNullable      bool
	precision, scale int64
	hasPrecision     bool
}

// typedSets are the result sets typedRows returns, each column with values of
// its own for every column type method.
var typedSets = []struct {
	columns []typedColumn
	rows    [][]driver.Value
}{
	{
		columns: []typedColumn{
			{name: "id", typeName: "BIGINT", scanType: reflect.TypeFor[int64](), nullable: false, hasNullable: true},
			{name: "price", typeName: "DECIMAL", scanType: reflect.TypeFor[string](), nullable: true, hasNullable: true, precision: 10, scale: 2, hasPrecision: true},
		},
		rows: [][]driver.Value{{int64(1), "9.99"}, {int64(2), "0.50"}},
	},
	{
		columns: []typedColumn{
			{name: "body", typeName: "BLOB", scanType: reflect.TypeFor[[]byte](), length: 65535, hasLength: true},
			{name: "label", typeName: "VARCHAR", scanType: reflect.TypeFor[sql.NullString](), length: 40, hasLength: true, nullable: true, hasNullable: true},
			{name: "plan", typeName: "XML", scanType: reflect.TypeFor[any]()},
		},
		rows: [][]driver.Value{{[]byte("hello"), "first", "<plan/>"}},
	},
}

// typedConnector is a driver whose queries return typedSets. scanning makes
// its rows scan columns themselves, as database/sql prefers since Go 1.27.
type typedConnector struct{ scanning bool }

func (c typedConnector) Connect(context.Context) (driver.Conn, error) { return typedConn(c), nil }
func (typedConnector) Driver() driver.Driver                          { return nil }

type typedConn typedConnector

func (typedConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (typedConn) Close() error                        { return nil }
func (typedConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (c typedConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	r := &typedRows{}
	if c.scanning {
		return &typedScanRows{r}, nil
	}
	return r, nil
}

type typedRows struct{ set, row int }

func (r *typedRows) column(i int) typedColumn { return typedSets[r.set].columns[i] }

func (r *typedRows) Columns() []string {
	var names []string
	for _, c := range typedSets[r.set].columns {
		names = append(names, c.name)
	}
	return names
}

func (r *typedRows) Close() error { return nil }

func (r *typedRows) Next(dest []driver.Value) error {
	if err := r.NextRow(); err != nil {
		return err
	}
	copy(dest, typedSets[r.set].rows[r.row-1])
	return nil
}

func (r *typedRows) NextRow() error {
	if r.row == len(typedSets[r.set].rows) {
		return io.EOF
	}
	r.row++
	return nil
}

func (r *typedRows) HasNextResultSet() bool { return r.set+1 < len(typedSets) }

func (r *typedRows) NextResultSet() error {
	if !r.HasNextResultSet() {
		return io.EOF
	}
	r.set, r.row = r.set+1, 0
	return nil
}

func (r *typedRows) ColumnTypeScanType(i int) reflect.Type   { return r.column(i).scanType }
func (r *typedRows) ColumnTypeDatabaseTypeName(i int) string { return r.column(i).typeName }
func (r *typedRows) ColumnTypeLength(i int) (int64, bool) {
	return r.column(i).length, r.column(i).hasLength
}
func (r *typedRows) ColumnTypeNullable(i int) (bool, bool) {
	return r.column(i).nullable, r.column(i).hasNullable
}
func (r *typedRows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	c := r.column(i)
	return c.precision, c.scale, c.hasPrecision
}

type typedScanRows struct{ *typedRows }

func (r *typedScanRows) ScanColumn(ctx driver.ScanContext, i int, dest any) error {
	return sql.ConvertAssign(ctx, dest, typedSets[r.set].rows[r.row-1][i])
}

func TestGuardPassesColumnTypesAndResultSetsOn(t *testing.T) {
	// GRAI reads each result column's type name, which also decides that
	// MySQL BLOB values are shown by size, and the SQL Server plan of an
	// analyzed statement comes in a later result set.
	for _, tc := range []struct {
		name     string
		scanning bool
		options  []guardOption
	}{
		{"rows", false, nil},
		{"rows that scan, read through Next", true, nil},
		{"rows that scan, read through ScanColumn", true, []guardOption{scansColumns}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := sql.OpenDB(guard(typedConnector{scanning: tc.scanning}, tc.options...))
			defer db.Close()
			rows, err := db.QueryContext(t.Context(), "SELECT")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for set, want := range typedSets {
				if set > 0 && !rows.NextResultSet() {
					t.Fatalf("result set %d is missing: %v", set+1, rows.Err())
				}
				types, err := rows.ColumnTypes()
				if err != nil || len(types) != len(want.columns) {
					t.Fatalf("result set %d: %d column types, %v", set+1, len(types), err)
				}
				for i, c := range want.columns {
					got := types[i]
					length, hasLength := got.Length()
					nullable, hasNullable := got.Nullable()
					precision, scale, hasPrecision := got.DecimalSize()
					if got.Name() != c.name || got.DatabaseTypeName() != c.typeName || got.ScanType() != c.scanType ||
						length != c.length || hasLength != c.hasLength || nullable != c.nullable || hasNullable != c.hasNullable ||
						precision != c.precision || scale != c.scale || hasPrecision != c.hasPrecision {
						t.Errorf("result set %d column %s: %s %v length %d %v nullable %v %v decimal %d,%d %v",
							set+1, got.Name(), got.DatabaseTypeName(), got.ScanType(), length, hasLength, nullable, hasNullable, precision, scale, hasPrecision)
					}
				}
				var read [][]string
				for rows.Next() {
					values := make([]any, len(want.columns))
					targets := make([]any, len(values))
					for i := range values {
						targets[i] = &values[i]
					}
					if err := rows.Scan(targets...); err != nil {
						t.Fatal(err)
					}
					var row []string
					for _, v := range values {
						row = append(row, fmt.Sprintf("%v", v))
					}
					read = append(read, row)
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
				if got, want := fmt.Sprint(read), fmt.Sprint(rowsText(want.rows)); got != want {
					t.Errorf("result set %d has rows %s, want %s", set+1, got, want)
				}
			}
			if rows.NextResultSet() {
				t.Error("a result set after the last one")
			}
		})
	}
}

func rowsText(rows [][]driver.Value) [][]string {
	var out [][]string
	for _, r := range rows {
		var row []string
		for _, v := range r {
			row = append(row, fmt.Sprintf("%v", v))
		}
		out = append(out, row)
	}
	return out
}

// scanTypePanicky is a driver whose rows panic in ColumnTypeScanType, as
// go-mssqldb does for an INTN column of a size it does not know.
type scanTypePanicky struct{ closes *atomic.Int32 }

func (p scanTypePanicky) Connect(context.Context) (driver.Conn, error) { return scanTypeConn(p), nil }
func (scanTypePanicky) Driver() driver.Driver                          { return nil }

type scanTypeConn scanTypePanicky

func (scanTypeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c scanTypeConn) Close() error                      { c.closes.Add(1); return nil }
func (scanTypeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (scanTypeConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return scanTypeRows{}, nil
}

type scanTypeRows struct{}

func (scanTypeRows) Columns() []string              { return []string{"n"} }
func (scanTypeRows) Close() error                   { return nil }
func (scanTypeRows) Next(dest []driver.Value) error { dest[0] = int64(2); return nil }
func (scanTypeRows) ColumnTypeScanType(int) reflect.Type {
	panic("invalid size of INTNTYPE")
}

func TestPanicWithoutAnErrorResultIsReportedByTheNextCall(t *testing.T) {
	// A method without an error result answers its fallback after a panic.
	// The connection's next call then reports the driver failure, and
	// database/sql discards the connection.
	logs := captureLog(t)
	closes := &atomic.Int32{}
	db := sql.OpenDB(guard(scanTypePanicky{closes: closes}))
	defer db.Close()
	rows, err := db.QueryContext(t.Context(), "SELECT 2")
	if err != nil {
		t.Fatal(err)
	}
	types, err := rows.ColumnTypes()
	if err != nil || len(types) != 1 || types[0].ScanType() != reflect.TypeFor[any]() {
		t.Fatalf("want the fallback scan type, got %v %v", types, err)
	}
	if rows.Next() {
		t.Fatal("read a row from a connection whose driver panicked")
	}
	err = rows.Err()
	if !errors.Is(err, errDriverFailed) || !errors.Is(err, driver.ErrBadConn) || err.Error() != errDriverFailed.Error() {
		t.Fatalf("want the driver failure reported, got %v", err)
	}
	rows.Close()
	within(t, 3*time.Second, func() {
		for closes.Load() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	})
	if n := db.Stats().OpenConnections; n != 0 {
		t.Fatalf("database/sql kept %d connections", n)
	}
	if n := strings.Count(logs.String(), "the database driver panicked (string)"); n != 1 {
		t.Fatalf("logged %d panics, want 1", n)
	}
}

func TestOnlyLaterCallsReadAsBadConnections(t *testing.T) {
	// database/sql runs a call again on another connection when the call
	// answers driver.ErrBadConn. The call that panicked, and the
	// connection's own functions that withDriver runs, must not.
	captureLog(t)
	s := &connState{}
	if err := s.protect(func() error { panic(panicValue) }); err != errDriverFailed || errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("the panic was reported as %v", err)
	}
	if err := s.call(func() error { t.Error("called a driver that panicked"); return nil }); err != errBrokenConn {
		t.Fatalf("a later call answered %v", err)
	}
	server := socketServer(t)
	fake := &panicky{method: "query", dial: trackedDial, addr: server.addr, stuck: make(chan struct{})}
	t.Cleanup(func() { close(fake.stuck) })
	db := sql.OpenDB(guard(fake))
	defer db.Close()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.QueryContext(t.Context(), "SELECT 1"); err != errDriverFailed {
		t.Fatalf("the query that panicked answered %v", err)
	}
	if err := withDriver(conn, func(any) error { return nil }); err != errDriverFailed || errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("withDriver on a failed connection answered %v", err)
	}
}

// stuckWriter blocks every write until release is closed, as a pipe that
// nobody reads does. entered receives a value when the first write starts.
type stuckWriter struct {
	entered chan struct{}
	release chan struct{}
	logBuffer
}

func newStuckWriter() *stuckWriter {
	return &stuckWriter{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (w *stuckWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	return w.logBuffer.Write(p)
}

// stuckLog makes the log a stuckWriter until the test ends.
func stuckLog(t *testing.T) *stuckWriter {
	t.Helper()
	w := newStuckWriter()
	workerLog.flush()
	log.SetOutput(w)
	t.Cleanup(func() {
		w.unblock()
		workerLog.flush()
		log.SetOutput(os.Stderr)
	})
	return w
}

func (w *stuckWriter) unblock() {
	select {
	case <-w.release:
	default:
		close(w.release)
	}
}

func TestWorkerLogNeverWaits(t *testing.T) {
	// While nobody reads the log, entries wait in a queue of their own, and
	// once it is full they are dropped and counted.
	q := &logQueue{writes: make(chan func(), maxQueuedLogs)}
	w := stuckLog(t)
	q.print("entry 0")
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the first entry was never written")
	}
	const entries = 100
	within(t, 3*time.Second, func() {
		for i := 1; i < entries; i++ {
			q.printf("entry %d", i)
		}
	})
	if n := q.dropped.Load(); n != entries-1-maxQueuedLogs {
		t.Fatalf("dropped %d entries, want %d", n, entries-1-maxQueuedLogs)
	}
	w.unblock()
	q.flush()
	var want []string
	for i := range maxQueuedLogs + 1 {
		want = append(want, fmt.Sprintf("entry %d", i))
		if i == 0 {
			want = append(want, fmt.Sprintf("sql: %d log entries were dropped while the log was full", entries-1-maxQueuedLogs))
		}
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSuffix(w.logBuffer.String(), "\n"), "\n") {
		// Each line starts with the log's date and time.
		if fields := strings.SplitN(line, " ", 3); len(fields) == 3 {
			line = fields[2]
		}
		got = append(got, line)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("wrote %d lines:\n%s", len(got), strings.Join(got, "\n"))
	}
}
