//go:build sqlserver

package main

import (
	"encoding/binary"
	"math"
	"testing"
)

// tdsColumn is a column of a TDS result: its name and its TYPE_INFO.
type tdsColumn struct {
	name string
	info []byte
}

// tdsResult is a result of columns and one row, each of whose values is
// written as its type writes it, length included.
func tdsResult(columns []tdsColumn, row ...[]byte) []byte {
	answer := []byte{0x81, byte(len(columns)), byte(len(columns) >> 8)}
	for _, c := range columns {
		answer = append(answer, 0, 0, 0, 0, 0x09, 0)
		answer = append(append(answer, c.info...), byte(len(c.name)))
		answer = append(answer, ucs2(c.name)...)
	}
	answer = append(answer, 0xd1)
	for _, v := range row {
		answer = append(answer, v...)
	}
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, 1, 0, 0, 0, 0, 0, 0, 0)
}

func TestSQLServerValuesReadAsSQLServerShowsThem(t *testing.T) {
	// go-mssqldb widens a REAL to float64, which wrote 0.1 as
	// 0.10000000149011612, and returns a uniqueidentifier as its 16 bytes in
	// the order SQL Server stores them, which read as "[binary: 16 bytes]"
	// or, when they were UTF-8, as text. An infinity or NaN, which REAL and
	// FLOAT hold, failed the query.
	real := func(f float32) []byte { return binary.LittleEndian.AppendUint32([]byte{4}, math.Float32bits(f)) }
	double := func(f float64) []byte { return binary.LittleEndian.AppendUint64([]byte{8}, math.Float64bits(f)) }
	stored := []byte{0xff, 0x19, 0x96, 0x6f, 0x86, 0x8b, 0x11, 0xd0, 0xb4, 0x2d, 0x00, 0xc0, 0x4f, 0xc9, 0x64, 0xff}
	text := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	cells := []struct {
		column tdsColumn
		value  []byte
		want   any
	}{
		{tdsColumn{"real", []byte{0x6d, 4}}, real(0.1), 0.1},
		{tdsColumn{"real not null", []byte{0x3b}}, binary.LittleEndian.AppendUint32(nil, math.Float32bits(0.1)), 0.1},
		{tdsColumn{"real infinity", []byte{0x6d, 4}}, real(float32(math.Inf(1))), "Infinity"},
		// A FLOAT that a REAL could also hold keeps its digits.
		{tdsColumn{"float", []byte{0x6d, 8}}, double(float64(float32(0.1))), 0.10000000149011612},
		{tdsColumn{"float NaN", []byte{0x6d, 8}}, double(math.NaN()), "NaN"},
		{tdsColumn{"uniqueidentifier", []byte{0x24, 16}}, append([]byte{16}, stored...), "6F9619FF-8B86-D011-B42D-00C04FC964FF"},
		{tdsColumn{"uniqueidentifier of UTF-8 bytes", []byte{0x24, 16}}, append([]byte{16}, text...), "04030201-0605-0807-090A-0B0C0D0E0F10"},
		{tdsColumn{"null uniqueidentifier", []byte{0x24, 16}}, []byte{0}, nil},
		// 16 bytes of another type stay binary.
		{tdsColumn{"varbinary", []byte{0xa5, 16, 0}}, append([]byte{16, 0}, stored...), "[binary: 16 bytes]"},
	}
	columns := []tdsColumn{}
	row := [][]byte{}
	for _, cell := range cells {
		columns = append(columns, cell.column)
		row = append(row, cell.value)
	}
	res, err := tdsClient(t, tdsServer(tdsResult(columns, row...))).callWithin(t, "sql_query", object{"sql": "SELECT a FROM t"})
	if err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
		t.Fatalf("want one row, got %s %v", js(res), err)
	}
	got, _ := res.Table.Rows[0].([]any)
	if len(got) != len(cells) {
		t.Fatalf("want %d cells, got %s", len(cells), js(got))
	}
	for i, cell := range cells {
		if got[i] != cell.want {
			t.Errorf("%s: want %v, got %s", cell.column.name, cell.want, js(got[i]))
		}
	}
}
