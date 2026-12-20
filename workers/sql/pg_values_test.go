//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

// portalFake is a PostgreSQL server that describes the statements target
// picks as returning nothing. pgx then asks for the portal's description, and
// the fake describes it with fields of its own, types and formats included,
// and sends row, which is built before the call. pgx decodes the row as the
// fake described it, whatever it asked for. Other statements return nothing.
type portalFake struct {
	target func(sql string) bool
	params []uint32 // the parameter types of target's statements
	fields []pgproto3.FieldDescription
	row    []byte
}

func (f portalFake) serve(c net.Conn) {
	be := pgproto3.NewBackend(c, c)
	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for _, status := range standardStatuses() {
		be.Send(&status)
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	statements := map[string]string{}
	portal, status := "", byte('I')
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Query:
			tag := strings.ToUpper(strings.Fields(m.String)[0])
			status = 'T'
			if tag == "ROLLBACK" || tag == "COMMIT" {
				status = 'I'
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if be.Flush() != nil {
				return
			}
		case *pgproto3.Parse:
			statements[m.Name] = m.Query
			be.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			switch {
			case m.ObjectType == 'S':
				var params []uint32
				if f.target(statements[m.Name]) {
					params = f.params
				}
				be.Send(&pgproto3.ParameterDescription{ParameterOIDs: params})
				be.Send(&pgproto3.NoData{})
			case f.target(statements[portal]):
				be.Send(&pgproto3.RowDescription{Fields: f.fields})
			default:
				be.Send(&pgproto3.NoData{})
			}
		case *pgproto3.Bind:
			portal = m.PreparedStatement
			be.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			if be.Flush() != nil {
				return
			}
			n := 0
			if f.target(statements[portal]) {
				if _, err := c.Write(f.row); err != nil {
					return
				}
				n = 1
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: fmt.Appendf(nil, "SELECT %d", n)})
		case *pgproto3.Sync:
			be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if be.Flush() != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		}
	}
}

// typed describes a column of the given type, sent in the given format.
func typed(name string, oid uint32, format int16) pgproto3.FieldDescription {
	return pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: oid, DataTypeSize: -1, TypeModifier: -1, Format: format}
}

// listingFake answers the listing of schemas with one table whose estimate
// column is described by estimate and holds value.
func listingFake(estimate pgproto3.FieldDescription, value []byte) portalFake {
	return portalFake{
		target: func(sql string) bool { return strings.Contains(sql, "obj_description(c.oid,'pg_class')") },
		params: []uint32{25, 25},
		fields: []pgproto3.FieldDescription{text("nspname"), text("relname"), text("kind"), estimate, text("comment")},
		row:    pgRow([]byte("public"), []byte("notes"), []byte("table"), value, nil),
	}
}

// queryFake answers "SELECT a FROM t" with one column a, described by field,
// holding value.
func queryFake(field pgproto3.FieldDescription, value []byte) portalFake {
	return portalFake{target: func(sql string) bool { return strings.Contains(sql, "FROM t") }, fields: []pgproto3.FieldDescription{field}, row: pgRow(value)}
}

// warmQuery runs one query, so that measured queries do not include the
// start of the statement parser, which the first PostgreSQL statement of a
// process pays.
func warmQuery(t *testing.T, c client) {
	t.Helper()
	if _, err := c.call(t.Context(), "warm", "sql_query", object{"sql": "SELECT a FROM t"}, false); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresTypedValuesAreRefusedBeforePgxParsesThem(t *testing.T) {
	// pgx's database/sql adapter decodes a value by the type and format the
	// server gives its column, before the worker's scans into any. strconv
	// quoted an 8 MiB value of control bytes into its error, and database/sql
	// formatted that error again: about 300 MiB for a listing or a query,
	// which run unapproved, and for a draft's connection test.
	core := inProcess(t)
	long := bytes.Repeat([]byte{0x01}, 8<<20)
	want := errTypedValue.Error()
	warmQuery(t, hostile(core, "postgres", loopback(t, queryFake(typed("a", pgtype.Int8OID, 0), []byte("7")).serve), "disable"))

	c := hostile(core, "postgres", loopback(t, listingFake(typed("reltuples", pgtype.Int8OID, 0), long).serve), "disable")
	var err error
	grown := allocated(func() { _, err = c.call(t.Context(), "list", "sql_list_schemas", object{}, false) })
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("listing: want %q, got %v", want, err)
	}
	if grown > 64<<20 {
		t.Fatalf("refusing the listing's estimate allocated %d MiB", grown>>20)
	}

	for name, field := range map[string]pgproto3.FieldDescription{
		"int8 as text":        typed("a", pgtype.Int8OID, 0),
		"int2 as text":        typed("a", pgtype.Int2OID, 0),
		"int4 as text":        typed("a", pgtype.Int4OID, 0),
		"oid as text":         typed("a", pgtype.OIDOID, 0),
		"float4 as text":      typed("a", pgtype.Float4OID, 0),
		"float8 as text":      typed("a", pgtype.Float8OID, 0),
		"bool as text":        typed("a", pgtype.BoolOID, 0),
		"date as text":        typed("a", pgtype.DateOID, 0),
		"timestamp as text":   typed("a", pgtype.TimestampOID, 0),
		"timestamptz as text": typed("a", pgtype.TimestamptzOID, 0),
		"int8 in binary":      typed("a", pgtype.Int8OID, 1),
		"macaddr in binary":   typed("a", pgtype.MacaddrOID, 1),
	} {
		t.Run(name, func(t *testing.T) {
			c := hostile(core, "postgres", loopback(t, queryFake(field, long).serve), "disable")
			var err error
			grown := allocated(func() { _, err = c.call(t.Context(), "q", "sql_query", object{"sql": "SELECT a FROM t"}, false) })
			if err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Fatalf("want %q, got %v", want, err)
			}
			if grown > 64<<20 {
				t.Fatalf("refusing the value allocated %d MiB", grown>>20)
			}
		})
	}

	// A numeric value in binary is a header and base-10000 digits. This one
	// is 10 bytes: one digit, weight 32767 and 16383 decimal places. pgx
	// made a number of 147,000 digits of it, which took 50 MiB and about a
	// fifth of a second each time.
	header := binary.BigEndian.AppendUint16(nil, 1)
	header = binary.BigEndian.AppendUint16(header, 32767)
	header = binary.BigEndian.AppendUint16(header, 0)
	header = binary.BigEndian.AppendUint16(header, 16383)
	header = binary.BigEndian.AppendUint16(header, 1)
	c = hostile(core, "postgres", loopback(t, queryFake(typed("a", pgtype.NumericOID, 1), header).serve), "disable")
	grown = allocated(func() { _, err = c.call(t.Context(), "q", "sql_query", object{"sql": "SELECT a FROM t"}, false) })
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("binary numeric: want %q, got %v", want, err)
	}
	if grown > 16<<20 {
		t.Fatalf("refusing a binary numeric allocated %d MiB", grown>>20)
	}

	// The connection test of a draft reads at most 8 MiB.
	version := portalFake{
		target: func(sql string) bool { return strings.HasPrefix(sql, "SELECT version(), current_user") },
		fields: []pgproto3.FieldDescription{typed("version", pgtype.Int8OID, 0), text("current_user")},
		row:    pgRow(long[:7<<20], []byte("reader")),
	}
	var res gpp.TestResult
	grown = allocated(func() { res, _ = hostile(core, "postgres", loopback(t, version.serve), "disable").probe(t) })
	if res.OK || res.Error == nil || res.Error.Message != want {
		t.Fatalf("connection test: want %q, got %.300s", want, js(res))
	}
	if grown > 64<<20 {
		t.Fatalf("refusing the version allocated %d MiB", grown>>20)
	}
}

// legitValues are values a real server sends for each type, in text and in
// binary, and what the worker returns for them.
var legitValues = []struct {
	oid          uint32
	text, binary []byte
	want         any
}{
	{pgtype.Int2OID, []byte("-7"), binary.BigEndian.AppendUint16(nil, uint16(0xffff-6)), -7.0},
	{pgtype.Int4OID, []byte("123456"), binary.BigEndian.AppendUint32(nil, 123456), 123456.0},
	// The core reads cells as JSON numbers, so a larger integer comes as text.
	{pgtype.Int8OID, []byte("9007199254740993"), binary.BigEndian.AppendUint64(nil, 9007199254740993), "9007199254740993"},
	{pgtype.OIDOID, []byte("16384"), binary.BigEndian.AppendUint32(nil, 16384), 16384.0},
	{pgtype.Float4OID, []byte("1.5"), binary.BigEndian.AppendUint32(nil, math.Float32bits(1.5)), 1.5},
	{pgtype.Float8OID, []byte("-2.25"), binary.BigEndian.AppendUint64(nil, math.Float64bits(-2.25)), -2.25},
	{pgtype.BoolOID, []byte("t"), []byte{1}, true},
	{pgtype.DateOID, []byte("2026-12-19"), binary.BigEndian.AppendUint32(nil, 9849), "2026-12-19T00:00:00Z"},
	{pgtype.TimestampOID, []byte("2026-12-19 08:30:00.123456"), binary.BigEndian.AppendUint64(nil, 850984200123456), "2026-12-19T08:30:00.123456Z"},
	{pgtype.TimestamptzOID, []byte("2026-12-19 08:30:00.123456+00"), binary.BigEndian.AppendUint64(nil, 850984200123456), "2026-12-19T08:30:00.123456Z"},
	// The adapter asks for these as text.
	{pgtype.NumericOID, []byte("12345.678"), nil, "12345.678"},
	{pgtype.MacaddrOID, []byte("08:00:2b:01:02:03"), nil, "08:00:2b:01:02:03"},
}

// sameValue compares a returned cell with want, a timestamp as an instant.
func sameValue(got, want any) bool {
	if s, ok := want.(string); ok && strings.HasSuffix(s, "Z") {
		g, okGot := got.(string)
		w, errWant := time.Parse(time.RFC3339Nano, s)
		at, errGot := time.Parse(time.RFC3339Nano, g)
		return okGot && errWant == nil && errGot == nil && at.Equal(w)
	}
	return got == want
}

func TestPostgresTypedValuesArriveUnchanged(t *testing.T) {
	// The bounds only refuse what no real value takes: the values of each
	// bounded type arrive as before, in the format the adapter asks for, and
	// as text from a server that answers a statement's description with
	// nothing and describes its portal.
	core := inProcess(t)
	if time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 9849).Format(time.DateOnly) != "2026-12-19" {
		t.Fatal("the binary date of the fixture is not 2026-12-19")
	}
	if time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Add(850984200123456*time.Microsecond).Format(time.RFC3339Nano) != "2026-12-19T08:30:00.123456Z" {
		t.Fatal("the binary timestamp of the fixture is not 2026-12-19 08:30:00.123456")
	}
	fields := []pgproto3.FieldDescription{}
	for i, v := range legitValues {
		fields = append(fields, typed(fmt.Sprintf("c%d", i), v.oid, 0))
	}
	check := func(t *testing.T, how string, serve func(net.Conn)) {
		t.Helper()
		res, err := hostile(core, "postgres", loopback(t, serve), "disable").call(t.Context(), how, "sql_query", object{"sql": "SELECT a FROM t"}, false)
		if err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
			t.Fatalf("%s: want one row, got %s %v", how, js(res), err)
		}
		row, _ := res.Table.Rows[0].([]any)
		if len(row) != len(legitValues) {
			t.Fatalf("%s: want %d cells, got %v", how, len(legitValues), row)
		}
		for i, v := range legitValues {
			if !sameValue(row[i], v.want) {
				t.Errorf("%s: type %d: want %v, got %#v", how, v.oid, v.want, row[i])
			}
		}
	}
	// The server honours the formats pgx asks for: binary for the types the
	// adapter decodes itself, text for the others.
	asked := pgFake{statuses: standardStatuses(), answer: func(sql string) pgAnswer {
		if !strings.Contains(sql, "FROM t") {
			return pgAnswer{}
		}
		return pgAnswer{fields: fields, rows: func(c net.Conn, formats []int16) (int, error) {
			cells := [][]byte{}
			for i, v := range legitValues {
				if format(formats, i) == 1 {
					if v.binary == nil {
						return 0, fmt.Errorf("pgx asked for type %d in binary", v.oid)
					}
					cells = append(cells, v.binary)
				} else {
					cells = append(cells, v.text)
				}
			}
			return rows(pgRow(cells...))(c, formats)
		}}
	}}
	check(t, "formats pgx asks for", asked.serve)
	text := [][]byte{}
	for _, v := range legitValues {
		text = append(text, v.text)
	}
	check(t, "text", portalFake{target: func(sql string) bool { return strings.Contains(sql, "FROM t") }, fields: fields, row: pgRow(text...)}.serve)
}

func TestBoundedTypesCheckLengthBeforeTheCodec(t *testing.T) {
	types := pgtype.NewMap()
	boundTypes(types)
	over := bytes.Repeat([]byte("1"), maxTypedValue+1)
	// The targets pgx's database/sql adapter scans each type into.
	for _, tc := range []struct {
		oid    uint32
		format int16
		target func() any
		legit  []byte
	}{
		{pgtype.BoolOID, 0, func() any { return new(bool) }, []byte("t")},
		{pgtype.Int2OID, 0, func() any { return new(int16) }, []byte("-7")},
		{pgtype.Int4OID, 0, func() any { return new(int32) }, []byte("123456")},
		{pgtype.Int8OID, 0, func() any { return new(int64) }, []byte("12")},
		{pgtype.Int8OID, 1, func() any { return new(int64) }, binary.BigEndian.AppendUint64(nil, 12)},
		{pgtype.OIDOID, 0, func() any { return new(pgtype.Uint32) }, []byte("16384")},
		{pgtype.XIDOID, 0, func() any { return new(pgtype.Uint32) }, []byte("731")},
		{pgtype.CIDOID, 0, func() any { return new(pgtype.Uint32) }, []byte("2")},
		{pgtype.Float4OID, 0, func() any { return new(float32) }, []byte("1.5")},
		{pgtype.Float8OID, 0, func() any { return new(float64) }, []byte("-2.25")},
		{pgtype.DateOID, 0, func() any { return new(pgtype.Date) }, []byte("2026-12-19")},
		{pgtype.TimestampOID, 0, func() any { return new(pgtype.Timestamp) }, []byte("2026-12-19 08:30:00.123456")},
		{pgtype.TimestamptzOID, 0, func() any { return new(pgtype.Timestamptz) }, []byte("2026-12-19 08:30:00.123456+00")},
		{pgtype.MacaddrOID, 1, func() any { return new(string) }, []byte{8, 0, 0x2b, 1, 2, 3}},
		{pgtype.Macaddr8OID, 1, func() any { return new(string) }, []byte{8, 0, 0x2b, 1, 2, 3, 4, 5}},
	} {
		if err := types.Scan(tc.oid, tc.format, tc.legit, tc.target()); err != nil {
			t.Errorf("type %d, format %d: want %q read, got %v", tc.oid, tc.format, tc.legit, err)
		}
		if err := types.Scan(tc.oid, tc.format, over, tc.target()); !errors.Is(err, errTypedValue) {
			t.Errorf("type %d, format %d: want a value of %d bytes refused, got %v", tc.oid, tc.format, len(over), err)
		}
	}
	// A value of the bound's length still reaches the codec, which refuses
	// these digits as out of range in its own words.
	if err := types.Scan(pgtype.Int8OID, 0, over[:maxTypedValue], new(int64)); err == nil || errors.Is(err, errTypedValue) {
		t.Fatalf("want %d digits read by the codec, got %v", maxTypedValue, err)
	}
	// The codec's decoders check the length too, and the type keeps its name.
	typ, ok := types.TypeForOID(pgtype.Int8OID)
	if !ok || typ.Name != "int8" {
		t.Fatalf("want int8 registered under its name, got %v", typ)
	}
	if value, err := typ.Codec.DecodeValue(types, pgtype.Int8OID, 0, []byte("12")); err != nil || value != int64(12) {
		t.Fatalf("want 12 decoded, got %v %v", value, err)
	}
	if value, err := typ.Codec.DecodeDatabaseSQLValue(types, pgtype.Int8OID, 0, []byte("12")); err != nil || value != int64(12) {
		t.Fatalf("want 12 decoded for database/sql, got %v %v", value, err)
	}
	if _, err := typ.Codec.DecodeValue(types, pgtype.Int8OID, 0, over); !errors.Is(err, errTypedValue) {
		t.Fatalf("want a long value refused by DecodeValue, got %v", err)
	}
	if _, err := typ.Codec.DecodeDatabaseSQLValue(types, pgtype.Int8OID, 0, over); !errors.Is(err, errTypedValue) {
		t.Fatalf("want a long value refused by DecodeDatabaseSQLValue, got %v", err)
	}
	// A numeric value as text keeps all its digits. In binary, even a real one
	// is refused: the worker never asks for it.
	digits := strings.Repeat("9", 2*maxTypedValue) + ".5"
	var n pgtype.Numeric
	if err := types.Scan(pgtype.NumericOID, 0, []byte(digits), &n); err != nil || !n.Valid {
		t.Fatalf("want %d digits of numeric text read, got %v", len(digits), err)
	}
	oneAndAHalf := []byte{0, 2, 0, 0, 0, 0, 0, 1, 0, 1, 0x13, 0x88}
	if err := types.Scan(pgtype.NumericOID, 1, oneAndAHalf, &n); !errors.Is(err, errTypedValue) {
		t.Fatalf("want binary numeric refused, got %v", err)
	}
	// Parameters are encoded as before.
	encoded, err := types.Encode(pgtype.Int8OID, pgtype.BinaryFormatCode, int64(5), nil)
	if err != nil || !bytes.Equal(encoded, binary.BigEndian.AppendUint64(nil, 5)) {
		t.Fatalf("want 5 encoded in binary, got %x %v", encoded, err)
	}
}

func TestPostgresColumnNamesAreMeasuredBeforeScanning(t *testing.T) {
	// database/sql quotes the name of a column into the error of a value it
	// fails to scan, and pgx's adapter can fail a short value of the type a
	// server gives it. An estimate of "x" under an 8 MiB name allocated 255
	// MiB.
	core := inProcess(t)
	estimate := func(name []byte) pgproto3.FieldDescription {
		field := typed("reltuples", pgtype.Int8OID, 0)
		field.Name = name
		return field
	}
	list := func(t *testing.T, name, value []byte) (gpp.ToolResult, uint64, error) {
		t.Helper()
		c := hostile(core, "postgres", loopback(t, listingFake(estimate(name), value).serve), "disable")
		var res gpp.ToolResult
		var err error
		grown := allocated(func() { res, err = c.call(t.Context(), "list", "sql_list_schemas", object{}, false) })
		return res, grown, err
	}
	longest := bytes.Repeat([]byte{0x01}, maxColumnName)
	if res, _, err := list(t, longest, []byte("12")); err != nil || !strings.Contains(string(res.StructuredContent), `"notes"`) {
		t.Fatalf("want the table listed under a name of %d bytes, got %s %v", maxColumnName, res.StructuredContent, err)
	}
	if _, grown, err := list(t, longest, []byte("x")); err == nil || !strings.HasSuffix(err.Error(), publicError(errAnswer)) || grown > 16<<20 {
		t.Fatalf("want an estimate that is no number refused, got %v after %d MiB", err, grown>>20)
	}
	for _, name := range [][]byte{bytes.Repeat([]byte{0x01}, maxColumnName+1), bytes.Repeat([]byte{0x01}, 8<<20)} {
		_, grown, err := list(t, name, []byte("x"))
		if err == nil || !strings.HasSuffix(err.Error(), publicError(errAnswer)) {
			t.Fatalf("name of %d bytes: want the answer refused, got %v", len(name), err)
		}
		if grown > 64<<20 {
			t.Fatalf("name of %d bytes: refusing the answer allocated %d MiB", len(name), grown>>20)
		}
	}
	// The connection test measures the names of its single rows too.
	version := portalFake{
		target: func(sql string) bool { return strings.HasPrefix(sql, "SELECT version(), current_user") },
		fields: []pgproto3.FieldDescription{estimate(bytes.Repeat([]byte{0x01}, 7<<20)), text("current_user")},
		row:    pgRow([]byte("x"), []byte("reader")),
	}
	var res gpp.TestResult
	grown := allocated(func() { res, _ = hostile(core, "postgres", loopback(t, version.serve), "disable").probe(t) })
	if res.OK || res.Error == nil || res.Error.Message != publicError(errAnswer) {
		t.Fatalf("connection test: want the answer refused, got %.300s", js(res))
	}
	if grown > 64<<20 {
		t.Fatalf("connection test: refusing the answer allocated %d MiB", grown>>20)
	}
	// sql_query keeps the names of a statement's columns, up to a quarter of
	// the largest reply as JSON. It counts them as JSON, where a control byte
	// takes six bytes, before encoding them or scanning a row.
	warmQuery(t, hostile(core, "postgres", loopback(t, queryFake(typed("a", pgtype.Int8OID, 0), []byte("7")).serve), "disable"))
	field := typed("a", pgtype.Int8OID, 0)
	field.Name = bytes.Repeat([]byte{0x01}, 2<<20-64)
	var err error
	c := hostile(core, "postgres", loopback(t, queryFake(field, []byte("x")).serve), "disable")
	grown = allocated(func() { _, err = c.call(t.Context(), "q", "sql_query", object{"sql": "SELECT a FROM t"}, false) })
	if err == nil || !strings.HasSuffix(err.Error(), errObject.Error()) {
		t.Fatalf("query: want %q, got %v", errObject, err)
	}
	if grown > 16<<20 {
		t.Fatalf("query: refusing the names allocated %d MiB", grown>>20)
	}
}

func TestPostgresFloatValuesKeepTheirPrecision(t *testing.T) {
	// pgx returns a real (FLOAT4) as float64, which writes 0.1 as
	// 0.10000000149011612. JSON has no infinity or NaN, and a query that
	// returned one failed with a message about choosing an object.
	float4 := func(f float32) []byte { return binary.BigEndian.AppendUint32(nil, math.Float32bits(f)) }
	float8 := func(f float64) []byte { return binary.BigEndian.AppendUint64(nil, math.Float64bits(f)) }
	cells := []struct {
		oid          uint32
		text, binary []byte
		want         any
	}{
		{pgtype.Float4OID, []byte("0.1"), float4(0.1), 0.1},
		{pgtype.Float4OID, []byte("3.4028235e+38"), float4(math.MaxFloat32), 3.4028235e+38},
		{pgtype.Float4OID, []byte("Infinity"), float4(float32(math.Inf(1))), "Infinity"},
		{pgtype.Float4OID, []byte("-Infinity"), float4(float32(math.Inf(-1))), "-Infinity"},
		{pgtype.Float4OID, []byte("NaN"), float4(float32(math.NaN())), "NaN"},
		{pgtype.Float8OID, []byte("0.1"), float8(0.1), 0.1},
		// A double precision value that a real could also hold keeps its
		// digits.
		{pgtype.Float8OID, []byte("0.10000000149011612"), float8(float64(float32(0.1))), 0.10000000149011612},
		{pgtype.Float8OID, []byte("Infinity"), float8(math.Inf(1)), "Infinity"},
		{pgtype.Float8OID, []byte("-Infinity"), float8(math.Inf(-1)), "-Infinity"},
		{pgtype.Float8OID, []byte("NaN"), float8(math.NaN()), "NaN"},
	}
	fields := []pgproto3.FieldDescription{}
	text := [][]byte{}
	for i, cell := range cells {
		fields = append(fields, typed(fmt.Sprintf("c%d", i), cell.oid, 0))
		text = append(text, cell.text)
	}
	core := inProcess(t)
	check := func(how string, serve func(net.Conn)) {
		t.Helper()
		res, err := hostile(core, "postgres", loopback(t, serve), "disable").call(t.Context(), how, "sql_query", object{"sql": "SELECT a FROM t"}, false)
		if err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
			t.Fatalf("%s: want one row, got %s %v", how, js(res), err)
		}
		row, _ := res.Table.Rows[0].([]any)
		if len(row) != len(cells) {
			t.Fatalf("%s: want %d cells, got %s", how, len(cells), js(row))
		}
		for i, cell := range cells {
			if row[i] != cell.want {
				t.Errorf("%s: type %d %s: want %v, got %s", how, cell.oid, cell.text, cell.want, js(row[i]))
			}
		}
	}
	// pgx asks for these types in binary.
	asked := pgFake{statuses: standardStatuses(), answer: func(sql string) pgAnswer {
		if !strings.Contains(sql, "FROM t") {
			return pgAnswer{}
		}
		return pgAnswer{fields: fields, rows: func(c net.Conn, formats []int16) (int, error) {
			values := [][]byte{}
			for i, cell := range cells {
				if format(formats, i) == 1 {
					values = append(values, cell.binary)
				} else {
					values = append(values, cell.text)
				}
			}
			return rows(pgRow(values...))(c, formats)
		}}
	}}
	check("formats pgx asks for", asked.serve)
	check("text", portalFake{target: func(sql string) bool { return strings.Contains(sql, "FROM t") }, fields: fields, row: pgRow(text...)}.serve)
}
