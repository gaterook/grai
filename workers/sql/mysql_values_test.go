//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
)

// mysqlField is the definition of a column of a MySQL result.
type mysqlField struct {
	name     []byte
	typ      byte
	flags    uint16
	charset  byte
	decimals byte
}

func (f mysqlField) definition() []byte {
	b := []byte{}
	for _, s := range [][]byte{[]byte("def"), nil, nil, nil, f.name, nil} {
		b = append(append(b, lenenc(len(s))...), s...)
	}
	charset := f.charset
	if charset == 0 {
		charset = 33
	}
	return append(b, 0x0c, charset, 0, 0xff, 0xff, 0xff, 0xff, f.typ, byte(f.flags), byte(f.flags>>8), f.decimals, 0, 0)
}

// mysqlRow is a result of one row. Each value is given as the text protocol
// sends it, nil for NULL, and as the binary protocol sends it after the
// row's NULL bitmap.
type mysqlRow struct {
	fields []mysqlField
	text   [][]byte
	binary [][]byte
}

func (r mysqlRow) write(w *mysqlWire, binaryProtocol bool) {
	w.packet(lenenc(len(r.fields)))
	for _, f := range r.fields {
		w.packet(f.definition())
	}
	w.packet(mysqlEOF)
	row := []byte{}
	if binaryProtocol {
		// The NULL bitmap's first two bits are reserved.
		nulls := make([]byte, (len(r.fields)+7+2)/8)
		for i, v := range r.text {
			if v == nil {
				nulls[(i+2)/8] |= 1 << ((i + 2) % 8)
			}
		}
		row = append(append(row, 0), nulls...)
		for i, v := range r.binary {
			if r.text[i] != nil {
				row = append(row, v...)
			}
		}
	} else {
		for _, v := range r.text {
			if v == nil {
				row = append(row, 0xfb)
			} else {
				row = append(append(row, lenenc(len(v))...), v...)
			}
		}
	}
	w.packet(row)
	w.packet(mysqlEOF)
}

// mysqlTypedServer is a MySQL server that starts and ends transactions and
// answers each statement of answers with its row, in the text protocol when
// the statement comes without values and in the binary protocol when it is
// prepared. It refuses every other statement.
func mysqlTypedServer(answers map[string]mysqlRow) func(net.Conn) {
	refused := append([]byte{0xff, 0x28, 0x04, '#', '4', '2', '0', '0', '0'}, "refused"...)
	return func(c net.Conn) {
		w := &mysqlWire{c: c}
		// No CLIENT_DEPRECATE_EOF: results end with EOF packets.
		caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
		greeting := append([]byte{10}, "8.0.36\x00"...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, "abcdefgh"...)
		greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
		if w.packet(greeting) != nil {
			return
		}
		if _, err := w.read(); err != nil {
			return
		}
		w.packet(mysqlOK)
		prepared := map[uint32]mysqlRow{}
		for {
			cmd, err := w.read()
			if err != nil || len(cmd) == 0 {
				return
			}
			statement := string(cmd[1:])
			answer, found := answers[statement]
			switch cmd[0] {
			case 0x03: // COM_QUERY
				switch {
				case strings.HasPrefix(statement, "START TRANSACTION") || statement == "ROLLBACK" || statement == "COMMIT":
					w.packet(mysqlOK)
				case found:
					answer.write(w, false)
				default:
					w.packet(refused)
				}
			case 0x16: // COM_STMT_PREPARE
				if !found {
					w.packet(refused)
					continue
				}
				id := uint32(len(prepared) + 1)
				prepared[id] = answer
				params := strings.Count(statement, "?")
				ok := binary.LittleEndian.AppendUint32([]byte{0}, id)
				ok = binary.LittleEndian.AppendUint16(ok, uint16(len(answer.fields)))
				ok = binary.LittleEndian.AppendUint16(ok, uint16(params))
				w.packet(append(ok, 0, 0, 0))
				if params > 0 {
					for range params {
						w.packet(mysqlField{name: []byte("?"), typ: 0xfd}.definition())
					}
					w.packet(mysqlEOF)
				}
				for _, f := range answer.fields {
					w.packet(f.definition())
				}
				w.packet(mysqlEOF)
			case 0x17: // COM_STMT_EXECUTE
				prepared[binary.LittleEndian.Uint32(cmd[1:5])].write(w, true)
			case 0x19: // COM_STMT_CLOSE has no answer.
			case 0x01: // COM_QUIT
				return
			default:
				w.packet(mysqlOK)
			}
		}
	}
}

// mysqlText is a row of one value per field in the text protocol.
func mysqlText(fields []mysqlField, values ...[]byte) mysqlRow {
	return mysqlRow{fields: fields, text: values, binary: make([][]byte, len(values))}
}

func TestMySQLNumberThatFailsToParseCostsLittle(t *testing.T) {
	// go-sql-driver parses a value the server types as an integer or a
	// float, in an answer to a statement without values, before it looks at
	// where the value goes. database/sql read results through the driver's
	// ScanColumn and at once wrapped its failure in an error that quoted the
	// column name and the driver's error, which quotes the value: about 36
	// times their size. The session check before each MySQL call, the
	// connection test of a draft and sql_query reached it without anyone's
	// approval.
	core := inProcess(t)
	big := bytes.Repeat([]byte{0x01}, 4<<20)
	version := mysqlField{name: []byte("VERSION()"), typ: 0xfd}
	mode := mysqlField{name: []byte("@@SESSION.sql_mode"), typ: 0xfd}
	login := mysqlField{name: []byte("CURRENT_USER()"), typ: 0xfd}
	session := map[string]mysqlRow{"SELECT VERSION(),@@SESSION.sql_mode": mysqlText([]mysqlField{version, mode}, []byte("8.0.36"), []byte("STRICT_TRANS_TABLES"))}
	typed := func(f mysqlField, typ byte) mysqlField { f.typ = typ; return f }
	for _, tc := range []struct {
		name    string
		tool    string
		answers map[string]mysqlRow
		size    int
	}{
		{"session check, LONG mode", "sql_list_schemas", map[string]mysqlRow{"SELECT VERSION(),@@SESSION.sql_mode": mysqlText([]mysqlField{version, typed(mode, 0x03)}, []byte("8.0.36"), big)}, len(big)},
		{"session check, BIGINT mode", "sql_list_schemas", map[string]mysqlRow{"SELECT VERSION(),@@SESSION.sql_mode": mysqlText([]mysqlField{version, typed(mode, 0x08)}, []byte("8.0.36"), big)}, len(big)},
		{"session check, DOUBLE mode", "sql_list_schemas", map[string]mysqlRow{"SELECT VERSION(),@@SESSION.sql_mode": mysqlText([]mysqlField{version, typed(mode, 0x05)}, []byte("8.0.36"), big)}, len(big)},
		{"session check, LONG mode under a long name", "sql_list_schemas", map[string]mysqlRow{"SELECT VERSION(),@@SESSION.sql_mode": mysqlText([]mysqlField{version, {name: big, typ: 0x03}}, []byte("8.0.36"), []byte("x"))}, len(big)},
		{"connection test, LONG version", "", map[string]mysqlRow{"SELECT VERSION(), CURRENT_USER()": mysqlText([]mysqlField{typed(version, 0x03), login}, big, []byte("reader@%"))}, len(big)},
		{"connection test, FLOAT version", "", map[string]mysqlRow{"SELECT VERSION(), CURRENT_USER()": mysqlText([]mysqlField{typed(version, 0x04), login}, big, []byte("reader@%"))}, len(big)},
		{"query, LONG value", "sql_query", map[string]mysqlRow{"SELECT a FROM t": mysqlText([]mysqlField{{name: []byte("a"), typ: 0x03}}, big)}, len(big)},
		{"query, unsigned BIGINT value", "sql_query", map[string]mysqlRow{"SELECT a FROM t": mysqlText([]mysqlField{{name: []byte("a"), typ: 0x08, flags: 0x20}}, big)}, len(big)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := map[string]mysqlRow{}
			for k, v := range session {
				answers[k] = v
			}
			for k, v := range tc.answers {
				answers[k] = v
			}
			c := hostile(core, "mysql", loopback(t, mysqlTypedServer(answers)), "disable")
			var message string
			grown := allocated(func() {
				switch tc.tool {
				case "":
					if res, _ := c.probe(t); res.Error != nil {
						message = res.Error.Message
					}
				default:
					args := object{}
					if tc.tool == "sql_query" {
						args["sql"] = "SELECT a FROM t"
					}
					if _, err := c.call(t.Context(), "call", tc.tool, args, false); err != nil {
						message = err.Error()
					}
				}
			})
			want := failedMessage
			if tc.tool == "" {
				want = gpp.SQLProbeMessage("MYSQL_IDENTITY")
			}
			if !strings.HasSuffix(message, want) || strings.Contains(message, "\x01") || strings.Contains(message, "Scan error") {
				t.Fatalf("want a fixed diagnostic without server data, got %.200q", message)
			}
			if grown > 8*uint64(tc.size) {
				t.Fatalf("a value of %d MiB that fails to parse allocated %d MiB", tc.size>>20, grown>>20)
			}
		})
	}
}

// mysqlTypes are values of each column type the worker reads, as a server
// sends them in each protocol, and what database/sql stores in an any.
var mysqlTypes = []struct {
	field        mysqlField
	text, binary []byte
	want         any
}{
	{mysqlField{name: []byte("tinyint"), typ: 0x01}, []byte("-7"), []byte{0xf9}, int64(-7)},
	{mysqlField{name: []byte("tinyint unsigned"), typ: 0x01, flags: 0x20}, []byte("250"), []byte{250}, int64(250)},
	{mysqlField{name: []byte("int"), typ: 0x03}, []byte("-2147483648"), []byte{0, 0, 0, 0x80}, int64(math.MinInt32)},
	{mysqlField{name: []byte("bigint"), typ: 0x08}, []byte("-9223372036854775808"), []byte{0, 0, 0, 0, 0, 0, 0, 0x80}, int64(math.MinInt64)},
	{mysqlField{name: []byte("bigint unsigned"), typ: 0x08, flags: 0x20}, []byte("42"), []byte{42, 0, 0, 0, 0, 0, 0, 0}, int64(42)},
	{mysqlField{name: []byte("bigint unsigned above int64"), typ: 0x08, flags: 0x20}, []byte("18446744073709551615"), bytes.Repeat([]byte{0xff}, 8), []byte("18446744073709551615")},
	{mysqlField{name: []byte("float"), typ: 0x04}, []byte("0.1"), binary.LittleEndian.AppendUint32(nil, math.Float32bits(0.1)), float32(0.1)},
	{mysqlField{name: []byte("double"), typ: 0x05}, []byte("0.1"), binary.LittleEndian.AppendUint64(nil, math.Float64bits(0.1)), 0.1},
	{mysqlField{name: []byte("decimal"), typ: 0xf6, decimals: 3}, []byte("-12345.678"), append([]byte{10}, "-12345.678"...), []byte("-12345.678")},
	{mysqlField{name: []byte("date"), typ: 0x0a, flags: 0x80, charset: 63}, []byte("2024-02-29"), []byte{4, 0xe8, 0x07, 2, 29}, []byte("2024-02-29")},
	{mysqlField{name: []byte("datetime"), typ: 0x0c, flags: 0x80, charset: 63}, []byte("2024-02-29 13:14:15"), []byte{7, 0xe8, 0x07, 2, 29, 13, 14, 15}, []byte("2024-02-29 13:14:15")},
	{mysqlField{name: []byte("datetime(6)"), typ: 0x0c, flags: 0x80, charset: 63, decimals: 6}, []byte("2024-02-29 13:14:15.123456"), []byte{11, 0xe8, 0x07, 2, 29, 13, 14, 15, 0x40, 0xe2, 0x01, 0}, []byte("2024-02-29 13:14:15.123456")},
	{mysqlField{name: []byte("time"), typ: 0x0b, flags: 0x80, charset: 63}, []byte("-838:59:59"), []byte{8, 1, 34, 0, 0, 0, 22, 59, 59}, []byte("-838:59:59")},
	{mysqlField{name: []byte("time(6)"), typ: 0x0b, flags: 0x80, charset: 63, decimals: 6}, []byte("12:34:56.000001"), []byte{12, 0, 0, 0, 0, 0, 12, 34, 56, 1, 0, 0, 0}, []byte("12:34:56.000001")},
	{mysqlField{name: []byte("year"), typ: 0x0d, flags: 0x60}, []byte("2024"), []byte{0xe8, 0x07}, int64(2024)},
	{mysqlField{name: []byte("bit"), typ: 0x10, flags: 0xa0, charset: 63}, []byte{1, 2}, []byte{2, 1, 2}, []byte{1, 2}},
	{mysqlField{name: []byte("json"), typ: 0xf5, flags: 0x90, charset: 63}, []byte(`{"a": 1}`), append([]byte{8}, `{"a": 1}`...), []byte(`{"a": 1}`)},
	{mysqlField{name: []byte("blob"), typ: 0xfc, flags: 0x90, charset: 63}, []byte{0, 0xff, 0x10}, []byte{3, 0, 0xff, 0x10}, []byte{0, 0xff, 0x10}},
	{mysqlField{name: []byte("varchar"), typ: 0xfd}, []byte("héllo"), append([]byte{6}, "héllo"...), []byte("héllo")},
	{mysqlField{name: []byte("empty varchar"), typ: 0xfd}, []byte{}, []byte{0}, []byte{}},
	{mysqlField{name: []byte("null int"), typ: 0x03}, nil, nil, nil},
	{mysqlField{name: []byte("null varchar"), typ: 0xfd}, nil, nil, nil},
}

// mysqlDatabases opens the worker's MySQL connection to the server on port,
// and a second one with the same driver configuration that database/sql
// reads through the driver's ScanColumn.
func mysqlDatabases(t *testing.T, port int) (worker, scanning *sql.DB) {
	t.Helper()
	var connector driver.Connector
	saved := mysqlConnector
	t.Cleanup(func() { mysqlConnector = saved })
	mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
		c, err := mysql.NewConnector(cfg)
		connector = c
		return c, err
	}
	worker, err := query{kind: "mysql"}.connect("127.0.0.1", port, "reader", "", 5*time.Second, nil, dialFunc(trackedDial))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { worker.Close() })
	scanning = sql.OpenDB(connector)
	t.Cleanup(func() { scanning.Close() })
	return worker, scanning
}

func TestMySQLValuesAreReadAsTheDriverDecodesThem(t *testing.T) {
	// The guard has database/sql read go-sql-driver's results through Next
	// instead of the driver's ScanColumn. Both decode each value the same
	// way, in an answer to a statement without values (the text protocol)
	// and with them (the binary protocol), into each kind of destination
	// the worker scans into.
	row := mysqlRow{}
	for _, v := range mysqlTypes {
		row.fields = append(row.fields, v.field)
		row.text = append(row.text, v.text)
		row.binary = append(row.binary, v.binary)
	}
	worker, scanning := mysqlDatabases(t, loopback(t, mysqlTypedServer(map[string]mysqlRow{"SELECT * FROM typed": row, "SELECT * FROM typed WHERE ?": row})))
	read := func(db *sql.DB, args []any, dest func() any) []any {
		t.Helper()
		statement := "SELECT * FROM typed"
		if len(args) > 0 {
			statement += " WHERE ?"
		}
		rows, err := db.QueryContext(t.Context(), statement, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if !rows.Next() {
			t.Fatalf("no row: %v", rows.Err())
		}
		dests := make([]any, len(mysqlTypes))
		for i := range dests {
			dests[i] = dest()
		}
		if err := rows.Scan(dests...); err != nil {
			t.Fatal(err)
		}
		values := make([]any, len(dests))
		for i, d := range dests {
			values[i] = reflect.ValueOf(d).Elem().Interface()
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		return values
	}
	for _, protocol := range []struct {
		name string
		args []any
	}{{"text", nil}, {"binary", []any{1}}} {
		for _, dest := range []struct {
			name string
			new  func() any
		}{
			{"any", func() any { return new(any) }},
			{"bytes", func() any { return new([]byte) }},
			{"string", func() any { return new(sql.NullString) }},
		} {
			got, want := read(worker, protocol.args, dest.new), read(scanning, protocol.args, dest.new)
			for i, v := range mysqlTypes {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Errorf("%s protocol, %s into %s: read %#v, the driver's ScanColumn %#v", protocol.name, v.field.name, dest.name, got[i], want[i])
				}
				if dest.name == "any" && !reflect.DeepEqual(got[i], v.want) {
					t.Errorf("%s protocol, %s: read %#v, want %#v", protocol.name, v.field.name, got[i], v.want)
				}
			}
		}
	}
}

func TestMySQLParseErrorComesAsTheDriverMadeIt(t *testing.T) {
	// Read through ScanColumn, database/sql wraps a failure in an error that
	// quotes the column's name, before the worker can look at it. Read
	// through Next, the error is the driver's own.
	name := []byte("n" + strings.Repeat("\x01", 100))
	answer := mysqlText([]mysqlField{{name: name, typ: 0x03}}, []byte("x"))
	worker, scanning := mysqlDatabases(t, loopback(t, mysqlTypedServer(map[string]mysqlRow{"SELECT n FROM t": answer})))
	var v any
	err := scanning.QueryRowContext(t.Context(), "SELECT n FROM t").Scan(&v)
	if err == nil || !strings.Contains(err.Error(), "Scan error on column index 0") {
		t.Fatalf("the driver's ScanColumn did not fail as database/sql reports it: %v", err)
	}
	err = worker.QueryRowContext(t.Context(), "SELECT n FROM t").Scan(&v)
	var parse *strconv.NumError
	if !errors.As(err, &parse) || strings.Contains(err.Error(), "Scan error") || strings.Contains(err.Error(), "\x01") {
		t.Fatalf("want the driver's own error, got %q", err)
	}
}

func TestMySQLFloatValuesReadAsTheShortestDecimal(t *testing.T) {
	// go-sql-driver returns a FLOAT column as float32 in both protocols, and
	// every query that returned one failed. A value reads as the shortest
	// decimal that is the same 32-bit number, so 0.1 does not read as
	// 0.10000000149011612.
	row := mysqlRow{}
	columns := []string{}
	for i, v := range []float32{0.1, math.MaxFloat32, -1.5, 16777216} {
		name := "f" + strconv.Itoa(i)
		columns = append(columns, name)
		row.fields = append(row.fields, mysqlField{name: []byte(name), typ: 0x04})
		row.text = append(row.text, strconv.AppendFloat(nil, float64(v), 'g', -1, 32))
		row.binary = append(row.binary, binary.LittleEndian.AppendUint32(nil, math.Float32bits(v)))
	}
	row.fields = append(row.fields, mysqlField{name: []byte("null"), typ: 0x04})
	row.text = append(row.text, nil)
	row.binary = append(row.binary, nil)
	columns = append(columns, "null")
	const want = `[[0.1,3.4028235e+38,-1.5,16777216,null]]`
	statement := "SELECT " + strings.Join(columns, ", ") + " FROM t"
	version := mysqlField{name: []byte("VERSION()"), typ: 0xfd}
	mode := mysqlField{name: []byte("@@SESSION.sql_mode"), typ: 0xfd}
	answers := map[string]mysqlRow{
		"SELECT VERSION(),@@SESSION.sql_mode":       mysqlText([]mysqlField{version, mode}, []byte("11.4.5-MariaDB"), []byte("STRICT_TRANS_TABLES")),
		statement:                                   row,
		statement + " WHERE ?":                      row,
		"INSERT INTO t VALUES (1, 0.1) RETURNING f": mysqlText([]mysqlField{{name: []byte("f"), typ: 0x04}}, []byte("0.1")),
	}
	port := loopback(t, mysqlTypedServer(answers))
	c := hostile(inProcess(t), "mysql", port, "disable")

	// The text protocol: the worker sends a query without values.
	res, err := c.call(t.Context(), "text", "sql_query", object{"sql": statement}, false)
	if err != nil || res.Table == nil || string(js(res.Table.Rows)) != want {
		t.Fatalf("text protocol: want %s, got %s %v", want, js(res.Table), err)
	}

	// The binary protocol, which the driver uses for a statement with
	// values. No tool sends values, so run reads it directly.
	worker, _ := mysqlDatabases(t, port)
	tx, err := worker.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	res, err = query{kind: "mysql", tool: "sql_query", statement: statement + " WHERE ?", values: []any{1}, limit: 10}.run(t.Context(), tx, gpp.Limits{MaxRows: 10, MaxResponseBytes: 1 << 20, MaxCellChars: 512})
	if err != nil || res.Table == nil || string(js(res.Table.Rows)) != want {
		t.Fatalf("binary protocol: want %s, got %s %v", want, js(res.Table), err)
	}

	// MariaDB returns the RETURNING rows of an approved change through the
	// same reading.
	res, err = c.call(t.Context(), "returning", "sql_execute", object{"sql": "INSERT INTO t VALUES (1, 0.1) RETURNING f"}, true)
	if err != nil || !strings.Contains(string(res.StructuredContent), `"returning":[{"f":0.1}]`) || !strings.Contains(string(res.StructuredContent), `"committed":true`) {
		t.Fatalf("RETURNING: %s %v", res.StructuredContent, err)
	}
}
