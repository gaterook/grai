//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// columnTypeDriver stands in for the MySQL driver. It answers the worker's
// version query, and the rows of any other statement panic in
// ColumnTypeScanType, as go-mssqldb's do for an INTN column of a size it does
// not know.
type columnTypeDriver struct {
	dial func(ctx context.Context, network, address string) (net.Conn, error)
	addr string
}

func (d *columnTypeDriver) Connect(ctx context.Context) (driver.Conn, error) {
	socket, err := d.dial(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	return &columnTypeConn{socket: socket}, nil
}

func (d *columnTypeDriver) Driver() driver.Driver { return nil }

type columnTypeConn struct{ socket net.Conn }

func (c *columnTypeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("statements are not supported")
}
func (c *columnTypeConn) Close() error              { return c.socket.Close() }
func (c *columnTypeConn) Begin() (driver.Tx, error) { return columnTypeTx{}, nil }

func (c *columnTypeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return columnTypeTx{}, nil
}

func (c *columnTypeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.HasPrefix(query, "SELECT VERSION()") {
		return &columnTypeRows{names: []string{"version", "login"}, values: []driver.Value{"8.0.36", "reader"}}, nil
	}
	return &columnTypeRows{names: []string{"n"}, values: []driver.Value{int64(2)}, panics: true}, nil
}

type columnTypeTx struct{}

func (columnTypeTx) Commit() error   { return nil }
func (columnTypeTx) Rollback() error { return nil }

type columnTypeRows struct {
	names  []string
	values []driver.Value
	done   bool
	panics bool
}

func (r *columnTypeRows) Columns() []string { return r.names }
func (r *columnTypeRows) Close() error      { return nil }

func (r *columnTypeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.values)
	return nil
}

func (r *columnTypeRows) ColumnTypeScanType(int) reflect.Type {
	if r.panics {
		panic("invalid size of INTNTYPE")
	}
	return reflect.TypeFor[any]()
}

func (r *columnTypeRows) ColumnTypeDatabaseTypeName(int) string { return "INT" }

func TestDriverPanicWithoutAnErrorResultReachesTheModel(t *testing.T) {
	// A panic in ColumnTypeScanType, which cannot return an error, reached
	// the model as the generic failure that tells it to check its
	// connection, permissions and query.
	logs := captureLog(t)
	core := inProcess(t)
	saved := mysqlConnector
	t.Cleanup(func() { mysqlConnector = saved })
	mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
		return &columnTypeDriver{dial: cfg.DialFunc, addr: cfg.Addr}, nil
	}
	server := socketServer(t)
	c := hostile(core, "mysql", server.port, "disable")
	for range 3 {
		if _, err := c.queryWithin(t, "SELECT 2"); err == nil || !strings.HasSuffix(err.Error(), ": "+errDriverFailed.Error()) {
			t.Fatalf("want the driver failure reported, got %v", err)
		}
		server.waitClosed(t)
	}
	if n := strings.Count(logs.String(), "the database driver panicked (string)"); n != 3 {
		t.Fatalf("logged %d panics, want 3", n)
	}
}

// mysqlWire reads and writes the MySQL packets of one connection.
type mysqlWire struct {
	c   net.Conn
	seq byte
}

func (w *mysqlWire) packet(payload []byte) error {
	if _, err := w.c.Write([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), w.seq}); err != nil {
		return err
	}
	w.seq++
	_, err := w.c.Write(payload)
	return err
}

func (w *mysqlWire) read() ([]byte, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(w.c, h); err != nil {
		return nil, err
	}
	w.seq = h[3] + 1
	b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	_, err := io.ReadFull(w.c, b)
	return b, err
}

var (
	mysqlOK  = []byte{0, 0, 0, 2, 0, 0, 0}
	mysqlEOF = []byte{0xfe, 0, 0, 2, 0}
)

// mysqlColumn is a column definition: catalog, schema, table, original
// table, name and original name, then charset, length, type and flags.
func mysqlColumn(name string, typ, charset byte) []byte {
	b := []byte{}
	for _, s := range []string{"def", "", "", "", name, name} {
		b = append(append(b, lenenc(len(s))...), s...)
	}
	return append(b, 0x0c, charset, 0, 0xff, 0xff, 0xff, 0xff, typ, 0x90, 0, 0, 0, 0)
}

// mysqlPluginServer is a MySQL server whose greeting names the authentication
// plugin plugin. It starts transactions, answers the worker's version query,
// answers a statement of answers with what its function writes, and refuses
// every other statement.
func mysqlPluginServer(plugin string, answers map[string]func(*mysqlWire)) func(net.Conn) {
	version, login := []byte("8.0.36"), []byte("reader@%")
	row := append(lenenc(len(version)), version...)
	row = append(append(row, lenenc(len(login))...), login...)
	return func(c net.Conn) {
		w := &mysqlWire{c: c}
		// No CLIENT_DEPRECATE_EOF: results end with EOF packets.
		caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
		greeting := append([]byte{10}, "8.0.36\x00"...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, "abcdefgh"...)
		greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(append(append(greeting, "ijklmnopqrst\x00"...), plugin...), 0)
		if w.packet(greeting) != nil {
			return
		}
		if _, err := w.read(); err != nil {
			return
		}
		w.packet(mysqlOK)
		for {
			cmd, err := w.read()
			if err != nil || len(cmd) == 0 {
				return
			}
			statement := string(cmd[1:])
			answer, found := answers[statement]
			switch {
			case cmd[0] != 3:
				w.packet(mysqlOK)
			case strings.HasPrefix(statement, "START TRANSACTION"):
				w.packet(mysqlOK)
			case strings.HasPrefix(statement, "SELECT VERSION()"):
				w.packet([]byte{2})
				w.packet(mysqlColumn("VERSION()", 0xfd, 33))
				w.packet(mysqlColumn("CURRENT_USER()", 0xfd, 33))
				w.packet(mysqlEOF)
				w.packet(row)
				w.packet(mysqlEOF)
			case found:
				answer(w)
			default:
				w.packet(append([]byte{0xff, 0x28, 0x04, '#', '4', '2', '0', '0', '0'}, "refused"...))
			}
		}
	}
}

// mysqlTyped answers "SELECT 3" with a BLOB column of binary collation and a
// VARCHAR column, both holding valid UTF-8.
var mysqlTyped = map[string]func(*mysqlWire){"SELECT 3": func(w *mysqlWire) {
	w.packet([]byte{2})
	w.packet(mysqlColumn("b", 0xfc, 63))
	w.packet(mysqlColumn("s", 0xfd, 33))
	w.packet(mysqlEOF)
	w.packet(append(append([]byte{5}, "hello"...), append([]byte{5}, "world"...)...))
	w.packet(mysqlEOF)
}}

// mysqlPanics answers "SELECT 2" with a column definition whose table name
// announces a length of 2^64-1, which go-sql-driver/mysql turns into -1 and
// slices with, a panic in the caller's goroutine. It then reads until the
// client hangs up.
var mysqlPanics = map[string]func(*mysqlWire){"SELECT 2": func(w *mysqlWire) {
	w.packet([]byte{1})
	w.packet([]byte{3, 'd', 'e', 'f', 0, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	io.Copy(io.Discard, w.c)
}}

func TestColumnTypesReachResultsThroughTheGuard(t *testing.T) {
	// The real drivers' column type names reach the result, and with them
	// the rule that shows MySQL BLOB values by size even when they are
	// valid UTF-8.
	core := inProcess(t)
	res, err := hostile(core, "mysql", loopback(t, mysqlPluginServer("mysql_native_password", mysqlTyped)), "disable").queryWithin(t, "SELECT 3")
	if err != nil || res.Table == nil || len(res.Table.Columns) != 2 || len(res.Table.Rows) != 1 {
		t.Fatalf("mysql: %v %s", err, js(res))
	}
	if res.Table.Columns[0].Type != "BLOB" || res.Table.Columns[1].Type != "VARCHAR" || string(js(res.Table.Rows)) != `[["[binary: 5 bytes]","world"]]` {
		t.Errorf("mysql: %s %s", js(res.Table.Columns), js(res.Table.Rows))
	}
	pg := hostile(core, "postgres", loopback(t, dataFake(standardStatuses(), rows(pgRow([]byte("a"), []byte("\\x00ff")))).serve), "disable")
	res, err = pg.call(t.Context(), "q", "sql_query", object{"sql": "SELECT id, data FROM t"}, false)
	if err != nil || res.Table == nil || len(res.Table.Columns) != 2 {
		t.Fatalf("postgres: %v %s", err, js(res))
	}
	if res.Table.Columns[0].Type != "TEXT" || res.Table.Columns[1].Type != "BYTEA" {
		t.Errorf("postgres: %s", js(res.Table.Columns))
	}
}
