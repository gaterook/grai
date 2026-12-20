//go:build oracle

package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/gaterook/grai/internal/gpp"
	goora "github.com/sijms/go-ora/v2"
)

// rowDriver is a database that answers the worker's session query with
// APPUSER and any other query with rows rows, or one, of the values that row
// holds at the time, each column of the given type, as a driver hands values
// to database/sql. go-sqlmock would convert the values first. Other
// statements succeed.
type rowDriver struct {
	types []string
	row   *[]driver.Value
	rows  int
}

func (d rowDriver) Connect(context.Context) (driver.Conn, error) { return rowConn{d}, nil }
func (d rowDriver) Driver() driver.Driver                        { return d }
func (d rowDriver) Open(string) (driver.Conn, error)             { return rowConn{d}, nil }

type rowConn struct{ d rowDriver }

func (c rowConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not prepared") }
func (c rowConn) Close() error                        { return nil }
func (c rowConn) Begin() (driver.Tx, error)           { return c, nil }
func (c rowConn) Commit() error                       { return nil }
func (c rowConn) Rollback() error                     { return nil }
func (c rowConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.ResultNoRows, nil
}
func (c rowConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "SYS_CONTEXT") {
		return &sameRows{columns: []string{"USER"}, types: []string{"NCHAR"}, row: []driver.Value{"APPUSER"}, left: 1}, nil
	}
	columns := []string{}
	for i := range *c.d.row {
		columns = append(columns, "C"+strconv.Itoa(i))
	}
	return &sameRows{columns: columns, types: c.d.types, row: *c.d.row, left: max(1, c.d.rows)}, nil
}

// sameRows is left more rows, each of the values of row.
type sameRows struct {
	columns, types []string
	row            []driver.Value
	left           int
}

func (r *sameRows) Columns() []string                       { return r.columns }
func (r *sameRows) Close() error                            { return nil }
func (r *sameRows) ColumnTypeDatabaseTypeName(i int) string { return r.types[i] }
func (r *sameRows) Next(dest []driver.Value) error {
	if r.left == 0 {
		return io.EOF
	}
	r.left--
	copy(dest, r.row)
	return nil
}

// oracleValues is a client whose queries read, behind the guard as go-ora's
// are read, one row of the values that row holds at the time.
func oracleValues(t *testing.T, types []string, row *[]driver.Value) client {
	t.Helper()
	before := oracleOpen
	t.Cleanup(func() { oracleOpen = before })
	oracleOpen = func(driver.Connector) *sql.DB { return sql.OpenDB(guard(rowDriver{types: types, row: row})) }
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1521"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	return enterpriseClient(t, oracleConfig(1521), grant, "test")
}

// bfile is a BFILE locator as go-ora decodes it from the server's answer.
// go-ora sets its directory and file name from the locator and exports no
// way to set them without a connection.
func bfile(dir, file string) goora.BFile {
	f := goora.BFile{Valid: true}
	v := reflect.ValueOf(&f).Elem()
	for name, value := range map[string]string{"dirName": dir, "fileName": file} {
		field := v.FieldByName(name)
		reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().SetString(value)
	}
	return f
}

func TestOracleValuesReadAsOracleHoldsThem(t *testing.T) {
	// go-ora returns BINARY_FLOAT as float32, a BFILE as a locator, a VECTOR
	// as its numbers and a CURSOR expression as its open result. A query
	// that returned any of them failed, as did one that returned an infinity
	// or NaN, which BINARY_FLOAT and BINARY_DOUBLE hold.
	cells := []struct {
		typ   string
		value driver.Value
		want  any
	}{
		{"IBFloat", float32(0.1), 0.1},
		{"IBFloat", float32(math.Inf(1)), "Infinity"},
		{"IBFloat", float32(math.NaN()), "NaN"},
		{"IBDouble", math.Inf(-1), "-Infinity"},
		{"IBDouble", float64(float32(0.1)), 0.10000000149011612},
		// TNSType(127) is the name go-ora gives a VECTOR column.
		{"TNSType(127)", []float32{1.1, -2.5}, "[1.1,-2.5]"},
		{"TNSType(127)", []float64{1.1, 2.2e-308}, "[1.1,2.2e-308]"},
		{"TNSType(127)", []float32{}, "[]"},
		// An INT8 vector comes as bytes; other bytes keep their reading.
		{"TNSType(127)", []byte{1, 0xfe, 0x7f}, "[1,-2,127]"},
		{"RAW", []byte("abc"), "abc"},
		{"OCIFileLocator", bfile("GRAI_FILES", "o'brien.txt"), "BFILENAME('GRAI_FILES', 'o''brien.txt')"},
		{"OCIFileLocator", goora.BFile{}, nil},
		{"REFCURSOR", new(goora.DataSet), "[cursor: rows not shown]"},
	}
	types := []string{}
	row := []driver.Value{}
	for _, cell := range cells {
		types = append(types, cell.typ)
		row = append(row, cell.value)
	}
	res, err := oracleValues(t, types, &row).call(t.Context(), "values", "sql_query", object{"sql": "SELECT a FROM t"}, false)
	if err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
		t.Fatalf("want one row, got %s %v", js(res), err)
	}
	got, _ := res.Table.Rows[0].([]any)
	if len(got) != len(cells) {
		t.Fatalf("want %d cells, got %s", len(cells), js(got))
	}
	for i, cell := range cells {
		if got[i] != cell.want {
			t.Errorf("%s %#v: want %v, got %s", cell.typ, cell.value, cell.want, js(got[i]))
		}
	}
}

func TestOracleVectorTextStopsAtTheCellLimit(t *testing.T) {
	// A VECTOR holds up to 65535 numbers, and the text of an embedding is
	// longer than a cell may be. Cutting the result there hid the row and
	// every row after it: such a vector reads as the count of its numbers,
	// and only as many of them are formatted as the cell limit takes.
	row := []driver.Value{[]float32{-1.2345678}}
	c := oracleValues(t, []string{"TNSType(127)"}, &row)
	read := func() (res gpp.ToolResult, err error, grown uint64) {
		grown = allocated(func() { res, err = c.call(t.Context(), "vector", "sql_query", object{"sql": "SELECT a FROM t"}, false) })
		return res, err, grown
	}
	if res, err, _ := read(); err != nil || string(js(res.Table.Rows)) != `[["[-1.2345678]"]]` {
		t.Fatalf("a short vector: %s %v", js(res.Table), err)
	}
	_, _, short := read()
	f32, f64, i8 := make([]float32, 65535), make([]float64, 65535), make([]byte, 65535)
	for i := range 65535 {
		f32[i], f64[i], i8[i] = -1.2345678, -1.2345678901234567, 0x80
	}
	// Their whole texts take 721 KB, 1.3 MB and 327 KB.
	for _, long := range []driver.Value{f32, f64, i8} {
		row[0] = long
		res, err, grown := read()
		if err != nil || res.Table == nil || string(js(res.Table.Rows)) != `[["[vector: 65535 numbers]"]]` || res.Truncated {
			t.Fatalf("%T: want the count of the vector's numbers, got %s %v", long, js(res), err)
		}
		if grown > short+256<<10 {
			t.Fatalf("%T: a query of a short vector allocated %d KiB, of a long one %d KiB", long, short>>10, grown>>10)
		}
	}
	formatted := 0
	text := vectorText(len(f32), 512, 1<<20, func(b []byte, i int) []byte {
		formatted++
		return strconv.AppendFloat(b, float64(f32[i]), 'g', -1, 32)
	})
	if formatted > 512/len("-1.2345678,")+1 || text != "[vector: 65535 numbers]" {
		t.Fatalf("formatted %d numbers for a cell of 512 characters and read %q", formatted, text)
	}
}

func TestOracleVectorCellsCostWhatTheyShow(t *testing.T) {
	// A table of embeddings may hold thousands of vectors longer than the
	// core's cell limit of 8192 characters. Each such cell wrote its text,
	// in a growing buffer, as far as the limit and then read as its count:
	// about 34 KB for each cell. A vector that reads as its count now costs
	// a few small objects, and the text of one that fits is written once,
	// into a buffer of its length, which the allocator may round up.
	i8, f32, f64 := bytes.Repeat([]byte{0x80}, 1640), make([]float32, 560), make([]float64, 400)
	for i := range f32 {
		f32[i] = -1.2345678e-38
	}
	for i := range f64 {
		f64[i] = -1.2345678901234567e-300
	}
	list := func(number string, n int) string { return "[" + strings.Repeat(number+",", n-1) + number + "]" }
	// The texts of these vectors take 8,201, 8,401 and 10,001 characters,
	// those of their first 1500, 480 and 300 numbers 7,501, 7,201 and 7,501.
	for _, k := range []struct {
		value driver.Value
		want  string
	}{
		{i8, "[vector: 1640 numbers]"},
		{f32, "[vector: 560 numbers]"},
		{f64, "[vector: 400 numbers]"},
		{i8[:1500], list("-128", 1500)},
		{f32[:480], list(strconv.FormatFloat(float64(f32[0]), 'g', -1, 32), 480)},
		{f64[:300], list(strconv.FormatFloat(f64[0], 'g', -1, 64), 300)},
	} {
		var cell any
		grown := allocated(func() {
			for range 100 {
				cell, _ = query{}.driverCell(oracleVector, k.value, 8192, 1<<20)
			}
		}) / 100
		if cell != k.want {
			t.Fatalf("%T of %d characters read as %.60q", k.value, len(k.want), cell)
		}
		if grown > uint64(len(k.want))*3/2+256 {
			t.Fatalf("%T read as %d characters and allocated %d bytes for each cell", k.value, len(k.want), grown)
		}
	}
}

func TestOracleVectorTablesCostAboutTheirBytes(t *testing.T) {
	// Through the guard and run(), with the core's limits for development, a
	// table of vectors longer than a cell allocated 10 to 22 bytes for each
	// byte the driver handed over, as their texts were written and thrown
	// away. It now costs at most about what a binary column of those bytes
	// costs.
	dev := gpp.Limits{MaxRows: 1000, MaxResponseBytes: 512 << 10, MaxCellChars: 8192}
	f32, f64 := make([]float32, 560), make([]float64, 400)
	for i := range f32 {
		f32[i] = -1.2345678e-38
	}
	for i := range f64 {
		f64[i] = -1.2345678901234567e-300
	}
	for _, k := range []struct {
		value driver.Value
		size  int
	}{{bytes.Repeat([]byte{0x80}, 1640), 1640}, {f32, 4 * 560}, {f64, 8 * 400}} {
		row := slices.Repeat([]driver.Value{k.value}, 8)
		db := sql.OpenDB(guard(rowDriver{types: slices.Repeat([]string{oracleVector}, 8), row: &row, rows: 250}))
		var res gpp.ToolResult
		var err error
		grown := allocated(func() {
			tx, e := db.BeginTx(t.Context(), nil)
			if err = e; e != nil {
				return
			}
			defer tx.Rollback()
			res, err = query{kind: "oracle", tool: "sql_query", statement: "SELECT a FROM t", limit: 1000}.run(t.Context(), tx, dev)
		})
		db.Close()
		if err != nil || res.Table == nil || len(res.Table.Rows) != 250 || res.Truncated {
			t.Fatalf("%T: want 250 rows of counts, got %.200s %v", k.value, js(res), err)
		}
		if handed := uint64(8 * 250 * k.size); grown > 2*handed {
			t.Fatalf("%T: the driver handed over %d KiB and the call allocated %d KiB", k.value, handed>>10, grown>>10)
		}
	}
}

func FuzzOracleVectorText(f *testing.F) {
	// The text of a vector is measured and then written: the two must agree,
	// for any numbers and limits, on where the text ends.
	f.Add([]byte{1, 0xfe, 0x7f}, 10, int64(0))
	f.Add([]byte{1, 0xfe, 0x7f}, 11, int64(0))
	f.Add(bytes.Repeat([]byte{0x80}, 2000), 8192, int64(100))
	f.Add(bytes.Repeat([]byte{1}, 255), 0, int64(511))
	f.Add([]byte{}, 0, int64(-5))
	f.Fuzz(func(t *testing.T, v []byte, maxChars int, left int64) {
		if maxChars > 1<<16 || left > 1<<20 {
			t.Skip()
		}
		numbers := make([]string, len(v))
		for i, b := range v {
			numbers[i] = strconv.Itoa(int(int8(b)))
		}
		want := "[" + strings.Join(numbers, ",") + "]"
		cell, _ := query{}.driverCell(oracleVector, v, maxChars, left)
		got, _ := cell.(string)
		switch {
		case maxChars > 0 && len(want) > maxChars:
			want = "[vector: " + strconv.Itoa(len(v)) + " numbers]"
		case maxChars <= 0 && int64(len(want)) > left:
			// The size check cuts a text longer than the room left, so the
			// text is written only until it is.
			if int64(len(got)) <= left || int64(len(got)) > max(left, 0)+6 || !strings.HasPrefix(want, strings.TrimSuffix(got, "]")) {
				t.Fatalf("a text of %d characters with %d left read as %d characters: %.60q", len(want), left, len(got), got)
			}
			return
		}
		if got != want {
			t.Fatalf("a text of %d characters with a cell limit of %d read as %.60q", len(want), maxChars, got)
		}
	})
}

func TestOracleVectorTextFillsTheCellExactly(t *testing.T) {
	// The tests' calls allow 512 characters in a cell. 255 numbers whose
	// digits take 256 characters, with 254 commas and two brackets, take
	// exactly 512; one digit more does not fit.
	fits := make([]byte, 255)
	for i := range fits {
		fits[i] = 1
	}
	fits[0] = 10
	over := append([]byte(nil), fits...)
	over[1] = 10
	row := []driver.Value{fits}
	c := oracleValues(t, []string{"TNSType(127)"}, &row)
	res, err := c.call(t.Context(), "vector", "sql_query", object{"sql": "SELECT a FROM t"}, false)
	if err != nil || res.Table == nil || len(res.Table.Rows) != 1 || res.Truncated {
		t.Fatalf("a vector that fills the cell: %s %v", js(res), err)
	}
	if got, _ := res.Table.Rows[0].([]any)[0].(string); len(got) != 512 || !strings.HasPrefix(got, "[10,1,1,") || !strings.HasSuffix(got, ",1,1]") {
		t.Fatalf("a vector that fills the cell read as %d characters: %.40q", len(got), got)
	}
	row[0] = over
	res, err = c.call(t.Context(), "vector", "sql_query", object{"sql": "SELECT a FROM t"}, false)
	if err != nil || res.Table == nil || string(js(res.Table.Rows)) != `[["[vector: 255 numbers]"]]` || res.Truncated {
		t.Fatalf("a vector one character longer than the cell: %s %v", js(res), err)
	}
}

func TestOracleVectorTextStopsAtTheResponseLimit(t *testing.T) {
	// A vector whose text fits the cell limit but not what the response may
	// still take cuts the result there, as any other cell does, and so does
	// any vector's text when there is no cell limit. One longer than the cell
	// limit reads as its count even when the response has less room left
	// than the cell limit.
	row := []driver.Value{[]float32{1.5, -2}}
	read := func(limits gpp.Limits) (res gpp.ToolResult, err error, grown uint64) {
		db := sql.OpenDB(guard(rowDriver{types: []string{"TNSType(127)"}, row: &row}))
		defer db.Close()
		grown = allocated(func() {
			tx, e := db.BeginTx(t.Context(), nil)
			if e != nil {
				err = e
				return
			}
			defer tx.Rollback()
			res, err = query{kind: "oracle", tool: "sql_query", statement: "SELECT a FROM t", limit: 10}.run(t.Context(), tx, limits)
		})
		return res, err, grown
	}
	noCellLimit := gpp.Limits{MaxRows: 10, MaxResponseBytes: 4096}
	cellLimit := gpp.Limits{MaxRows: 10, MaxResponseBytes: 4096, MaxCellChars: 8192}
	for _, limits := range []gpp.Limits{noCellLimit, cellLimit} {
		if res, err, _ := read(limits); err != nil || string(js(res.Table.Rows)) != `[["[1.5,-2]"]]` {
			t.Fatalf("%+v: a short vector: %s %v", limits, js(res.Table), err)
		}
	}
	_, _, short := read(noCellLimit)
	long := make([]float32, 65535)
	for i := range long {
		long[i] = -1.2345678
	}
	// The text of 500 numbers takes 5,501 characters: more than the response
	// may still take, fewer than the cell limit allows.
	middle := long[:500]
	for _, k := range []struct {
		limits gpp.Limits
		vector []float32
	}{{noCellLimit, long}, {noCellLimit, middle}, {cellLimit, middle}} {
		row[0] = k.vector
		res, err, grown := read(k.limits)
		if err != nil || len(res.Table.Rows) != 0 || res.TruncatedReason != "size_limit" {
			t.Fatalf("%+v, %d numbers: want the result cut at the vector, got %s %v", k.limits, len(k.vector), js(res), err)
		}
		if grown > short+256<<10 {
			t.Fatalf("%+v, %d numbers: a query of a short vector allocated %d KiB, this one %d KiB", k.limits, len(k.vector), short>>10, grown>>10)
		}
	}
	row[0] = long
	res, err, grown := read(cellLimit)
	if err != nil || string(js(res.Table.Rows)) != `[["[vector: 65535 numbers]"]]` || res.Truncated {
		t.Fatalf("want the count of the vector's numbers, got %s %v", js(res), err)
	}
	if grown > short+256<<10 {
		t.Fatalf("a query of a short vector allocated %d KiB, of a long one %d KiB", short>>10, grown>>10)
	}
}

// callLimited runs a tool that only reads, with the given limits in place
// of those that call gives every tool.
func (c client) callLimited(ctx context.Context, tool string, args object, limits gpp.Limits) (gpp.ToolResult, error) {
	var out gpp.ToolResult
	call := gpp.ToolCall{CallID: "limited", Tool: tool, Arguments: js(args)}
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: c.conn, Call: call, Policy: gpp.PolicyView{Section: js(c.policy)}})
	var cls gpp.Classification
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &cls) != nil || cls.Kind != gpp.ClassificationRead {
		return out, errors.New("not classified as a read: " + string(raw))
	}
	raw, err = c.peer.Call(ctx, gpp.MethodConnectorExecute, gpp.ExecuteParams{Generation: generation, Connection: c.conn, CallToken: c.token, CallID: "limited", Tool: tool, Arguments: call.Arguments, Egress: c.grant, Limits: limits})
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}
