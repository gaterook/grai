package cassandra

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/worker"
)

// tail returns the end of a long type name, for a failure message.
func tail(name string) string { return name[max(0, len(name)-80):] }

// allocated returns the bytes that the process allocates while f runs.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// fewest returns the fewest bytes that f allocates in three runs: the
// goroutines of other tests may allocate while one runs.
func fewest(f func()) uint64 {
	return min(allocated(f), allocated(f), allocated(f))
}

func vectorOf(t *testing.T, sub string, dims int) gocql.TypeInfo {
	t.Helper()
	return gocql.NewNativeType(4, gocql.TypeCustom, fmt.Sprintf("org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.%s, %d)", sub, dims))
}

// texts encodes text elements of a vector, each after its length as a vint.
func texts(items ...string) []byte {
	var b []byte
	for _, s := range items {
		b = append(b, byte(len(s)))
		b = append(b, s...)
	}
	return b
}

func TestVectorCells(t *testing.T) {
	floats := vectorOf(t, "FloatType", 3)
	if _, ok := floats.(gocql.VectorType); !ok {
		t.Fatalf("%T", floats)
	}
	data := []byte{}
	for _, f := range []float32{1.5, -2, 0.25} {
		data = binary.BigEndian.AppendUint32(data, math.Float32bits(f))
	}
	if v, err := readValue(floats, data, 1000, 0); err != nil || fmt.Sprint(v) != "[1.5 -2 0.25]" {
		t.Fatal(v, err)
	}
	words := vectorOf(t, "UTF8Type", 2)
	if v, err := readValue(words, texts("ab", "日本"), 1000, 0); err != nil || fmt.Sprint(v) != "[ab 日本]" {
		t.Fatal(v, err)
	}
	// A vint of two bytes: 0x80 | high bits, then the low byte.
	long := strings.Repeat("x", 300)
	if v, err := readValue(vectorOf(t, "UTF8Type", 1), append([]byte{0x81, 0x2c}, long...), 1000, 0); err != nil || fmt.Sprint(v) != "["+long+"]" {
		t.Fatal(v, err)
	}
	nested := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.Int32Type, 2), 2)")
	ints := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 1), 2), 3), 4)
	if v, err := readValue(nested, ints, 1000, 0); err != nil || fmt.Sprint(v) != "[[1 2] [3 4]]" {
		t.Fatal(v, err)
	}
	// A vector of text vectors: each element carries its length.
	pairs := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.UTF8Type, 2), 2)")
	inner := texts("ab", "cd")
	cell := append(append([]byte{byte(len(inner))}, inner...), append([]byte{byte(len(inner))}, texts("ef", "gh")...)...)
	if v, err := readValue(pairs, cell, 1000, 0); err != nil || fmt.Sprint(v) != "[[ab cd] [ef gh]]" {
		t.Fatal(v, err)
	}
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		data []byte
	}{
		{"no dimensions", vectorOf(t, "FloatType", 0), []byte{}},
		{"negative dimensions", vectorOf(t, "FloatType", -1), data},
		{"more dimensions than the cell holds", vectorOf(t, "FloatType", math.MaxInt32), data},
		{"more text dimensions than the cell holds", vectorOf(t, "UTF8Type", math.MaxInt32), texts("ab", "cd")},
		{"short fixed cell", floats, data[:8]},
		{"long fixed cell", floats, append(data, 0)},
		{"empty fixed cell", floats, []byte{}},
		{"element past the cell", vectorOf(t, "UTF8Type", 1), []byte{5, 'a', 'b', 'c', 'd'}},
		{"cut vint", vectorOf(t, "UTF8Type", 1), []byte{0xc0, 1}},
		{"missing element", words, texts("ab")},
		{"trailing bytes", words, append(texts("ab", "cd"), 0)},
		{"nested short cell", nested, ints[:12]},
		// An element of no width is not a fixed one: the walk refuses it.
		{"nested negative dimensions", gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType, -1), 2)"), data},
	} {
		if v, err := readValue(tc.info, tc.data, 1000, 0); !errors.Is(err, badCell) {
			t.Errorf("%s: %v %v", tc.name, v, err)
		}
	}
	// An announced dimension costs nothing until its bytes are there.
	for _, info := range []gocql.TypeInfo{vectorOf(t, "FloatType", 65536), vectorOf(t, "UTF8Type", 65536), vectorOf(t, "FloatType", 1000000), vectorOf(t, "FloatType", math.MaxInt32), vectorOf(t, "UTF8Type", math.MaxInt32)} {
		if allocs := testing.AllocsPerRun(10, func() { readValue(info, data, 1000, 0) }); allocs > 2 {
			t.Errorf("%v: %v allocations", info, allocs)
		}
	}
	// Like a collection, a vector stops after 10,000 items and counts the
	// rest.
	flags := vectorOf(t, "BooleanType", 20000)
	v, err := readValue(flags, make([]byte, 20000), 1<<30, 0)
	if items, _ := v.([]any); err != nil || len(items) != 10001 || items[10000] != "…‹10000 more items›" {
		t.Fatal(len(items), err)
	}
	v, err = readValue(vectorOf(t, "BooleanType", 10001), make([]byte, 10001), 1<<30, 0)
	if items, _ := v.([]any); err != nil || len(items) != 10001 || items[10000] != "…‹1 more item›" {
		t.Fatal(len(items), err)
	}
	// And once it passes the cell limit.
	items := make([]string, 100)
	for i := range items {
		items[i] = strings.Repeat(strconv.Itoa(i%10), 100)
	}
	v, err = readValue(vectorOf(t, "UTF8Type", 100), texts(items...), 1000, 0)
	if got, _ := v.([]any); err != nil || len(got) != 11 || got[10] != "…‹90 more items›" {
		t.Fatal(len(got), err)
	}
}

// embedding returns float32 values like those of a normalized text
// embedding, and their vector cell.
func embedding(dims int) ([]float32, []byte) {
	rng := rand.New(rand.NewPCG(1, 2))
	values := make([]float32, dims)
	var data []byte
	for i := range values {
		values[i] = float32(rng.NormFloat64() / math.Sqrt(float64(dims)))
		data = binary.BigEndian.AppendUint32(data, math.Float32bits(values[i]))
	}
	return values, data
}

// shown checks that items starts with values and, unless it holds them all,
// ends with a count of the rest once the shown values reach limit characters
// of JSON. It returns how many values it shows.
func shown(t *testing.T, items []any, values []float32, limit int) int {
	t.Helper()
	n := min(len(items), len(values))
	if n < len(values) {
		n = len(items) - 1
		if want := fmt.Sprintf("…‹%d more items›", len(values)-n); n < 1 || items[n] != want {
			t.Fatalf("%d items end with %v, want %s", len(items), items[len(items)-1], want)
		}
		// The cut comes at the first value that reaches the limit.
		if used := len(raw(items[:n])) - n - 1; used < limit || used-len(raw(items[n-1])) >= limit {
			t.Fatalf("%d values take %d characters", n, used)
		}
	}
	for i := range n {
		if items[i] != values[i] {
			t.Fatalf("value %d is %v, want %v", i, items[i], values[i])
		}
	}
	return n
}

func TestFloatCells(t *testing.T) {
	float := gocql.NewNativeType(4, gocql.TypeFloat, "")
	cell := func(f float32) []byte { return binary.BigEndian.AppendUint32(nil, math.Float32bits(f)) }
	list := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.FloatType)")
	dict := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.UTF8Type,org.apache.cassandra.db.marshal.FloatType)")
	item := append([]byte{0, 0, 0, 4}, cell(0.1)...)
	// Widened to float64, 0.1 would print as 0.10000000149011612.
	for _, tc := range []struct {
		name, want string
		info       gocql.TypeInfo
		data       []byte
	}{
		{"column", "0.1", float, cell(0.1)},
		{"vector", "[0.1]", vectorOf(t, "FloatType", 1), cell(0.1)},
		{"list", "[0.1]", list, append([]byte{0, 0, 0, 1}, item...)},
		{"map", `{"k":0.1}`, dict, append([]byte{0, 0, 0, 1, 0, 0, 0, 1, 'k'}, item...)},
		{"not a number", `"NaN"`, float, cell(float32(math.NaN()))},
		{"infinity", `"Infinity"`, float, cell(float32(math.Inf(1)))},
		{"negative infinity", `"-Infinity"`, float, cell(float32(math.Inf(-1)))},
	} {
		if v, err := readValue(tc.info, tc.data, 8192, 0); err != nil || string(raw(v)) != tc.want {
			t.Errorf("%s: %s %v", tc.name, raw(v), err)
		}
	}
	// Every value reads back as the float32 it was, from a column and from
	// a vector.
	rng := rand.New(rand.NewPCG(7, 8))
	samples := []float32{0.1, 1.0 / 3, 0, float32(math.Copysign(0, -1)), math.SmallestNonzeroFloat32, math.MaxFloat32, -math.MaxFloat32, 1e-7, 16777216, 3.4e38}
	for len(samples) < 5000 {
		if f := math.Float32frombits(rng.Uint32()); !math.IsNaN(float64(f)) && !math.IsInf(float64(f), 0) {
			samples = append(samples, f)
		}
	}
	for len(samples) < 10000 {
		samples = append(samples, float32(rng.NormFloat64()/math.Sqrt(768)))
	}
	var data []byte
	for _, f := range samples {
		data = append(data, cell(f)...)
		v, err := readValue(float, cell(f), 8192, 0)
		back, perr := strconv.ParseFloat(string(raw(v)), 64)
		if err != nil || perr != nil || math.Float32bits(float32(back)) != math.Float32bits(f) {
			t.Fatalf("%v reads back as %s", f, raw(v))
		}
	}
	v, err := readValue(vectorOf(t, "FloatType", len(samples)), data, 1<<30, 0)
	var back []float64
	if err != nil || json.Unmarshal(raw(v), &back) != nil || len(back) != len(samples) {
		t.Fatal(len(back), err)
	}
	for i, f := range samples {
		if math.Float32bits(float32(back[i])) != math.Float32bits(f) {
			t.Fatalf("value %d: %v reads back as %v", i, f, back[i])
		}
	}
	// An embedding of 384 dimensions fits a cell limit of 8,192 characters
	// whole. One of 1,536 shows as much as fits and counts the rest.
	values, cells := embedding(384)
	v, _ = readValue(vectorOf(t, "FloatType", 384), cells, 8192, 0)
	if items, _ := v.([]any); len(items) != 384 || shown(t, items, values, 8192) != 384 {
		t.Fatal(len(items))
	}
	values, cells = embedding(1536)
	v, _ = readValue(vectorOf(t, "FloatType", 1536), cells, 8192, 0)
	if items, _ := v.([]any); shown(t, items, values, 8192) < 600 {
		t.Fatal(len(items))
	}
}

// TestLargeVectors reads vectors of more than 65,536 dimensions: the cell
// bounds the dimensions, not a constant.
func TestLargeVectors(t *testing.T) {
	values, data := embedding(70000)
	v, err := readValue(vectorOf(t, "FloatType", 70000), data, 8192, 0)
	if items, _ := v.([]any); err != nil || shown(t, items, values, 8192) < 600 {
		t.Fatal(err)
	}
	// An element of 70,000 floats takes 280,000 bytes.
	inner := vectorOf(t, "FloatType", 70000)
	nested := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType, 70000), 2)")
	if n := elementSize(inner); n != 280000 {
		t.Fatal(n)
	}
	v, err = readValue(nested, append(slices.Clone(data), data...), 8192, 0)
	if items, _ := v.([]any); err != nil || len(items) != 2 || items[1] != "…‹1 more item›" {
		t.Fatal(err)
	} else {
		first, _ := items[0].([]any)
		shown(t, first, values, 8192)
	}
	// A width past any cell saturates instead of overflowing.
	huge := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.LongType, 2147483647), 2147483647)")
	if n := elementSize(huge); n != maxWidth {
		t.Fatal(n)
	}
	if v, err := readValue(huge, make([]byte, 16), 8192, 0); !errors.Is(err, badCell) {
		t.Fatal(v, err)
	}
	// Through the driver, the row comes back with as much of the vector as
	// fits its cell. The guard reads vectors of up to 65,536 dimensions.
	values, data = embedding(65536)
	class := "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType, 65536)"
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.vec") {
			return false
		}
		b.result([]column{idColumn, {"embedding", append(typeBytes(0, len(class)), class...)}}, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.i(1)
			b.i(len(data))
			b.Write(data)
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	res := fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}, object{"statement": "SELECT id, embedding FROM demo.vec"})
	if len(res.Table.Rows) != 1 || res.Table.Columns[1].Type != "vector<float, 65536>" {
		t.Fatal(res.Table.Columns, len(res.Table.Rows))
	}
	embedded, _ := res.Table.Rows[0].([]any)[1].([]any)
	shown(t, embedded, values, 8192)
	// One dimension more is refused.
	class = strings.Replace(class, "65536", "65537", 1)
	if _, err := call(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}, object{"statement": "SELECT id, embedding FROM demo.vec"}); !errors.Is(err, errVector) {
		t.Fatal(err)
	}
}

// TestEmptyValues reads the empty value that Cassandra stores for most types,
// for example after blobAsInt(0x): neither null nor zero.
func TestEmptyValues(t *testing.T) {
	for _, typ := range []gocql.Type{gocql.TypeBigInt, gocql.TypeBoolean, gocql.TypeCounter, gocql.TypeDecimal, gocql.TypeDouble, gocql.TypeFloat, gocql.TypeInt, gocql.TypeTimestamp, gocql.TypeUUID, gocql.TypeVarint, gocql.TypeTimeUUID, gocql.TypeInet, gocql.TypeDate, gocql.TypeTime, gocql.TypeSmallInt, gocql.TypeTinyInt, gocql.TypeDuration} {
		info := gocql.NewNativeType(4, typ, "")
		if v, err := readValue(info, []byte{}, 8192, 0); err != nil || v != "‹empty›" {
			t.Errorf("%s: %#v %v", typeName(info, 0), v, err)
		}
		if v, err := readValue(info, nil, 8192, 0); err != nil || v != nil {
			t.Errorf("%s null: %#v %v", typeName(info, 0), v, err)
		}
	}
	for typ, want := range map[gocql.Type]string{gocql.TypeText: "", gocql.TypeAscii: "", gocql.TypeVarchar: "", gocql.TypeBlob: "0x"} {
		if v, err := readValue(gocql.NewNativeType(4, typ, ""), []byte{}, 8192, 0); err != nil || v != want {
			t.Errorf("%v: %#v %v", typ, v, err)
		}
	}
	// A row with an empty decimal no longer refuses the whole result.
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.dec") {
			return false
		}
		b.result([]column{idColumn, {"d", typeBytes(6)}, {"t", typeBytes(0xd)}}, nil, 2, func(b *frame, i int) {
			b.i(4)
			b.i(i)
			if i == 0 {
				b.i(0)
			} else {
				b.i(5)
				b.Write([]byte{0, 0, 0, 1, 15})
			}
			b.i(2)
			b.WriteString("ok")
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	res := fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}, object{"statement": "SELECT id, d, t FROM demo.dec"})
	if got := fmt.Sprint(res.Table.Rows); got != "[[0 ‹empty› ok] [1 1.5 ok]]" {
		t.Fatal(got)
	}
	// A UDT value of no bytes, which Cassandra stores, is empty too, while a
	// value written before a field was added ends early and lacks it.
	class := "org.apache.cassandra.db.marshal.UserType(demo,7074,78:org.apache.cassandra.db.marshal.Int32Type,79:org.apache.cassandra.db.marshal.Int32Type)"
	list := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType("+class+")")
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		data []byte
		want string
	}{
		{"empty", gocql.NewNativeType(4, gocql.TypeCustom, class), []byte{}, `"‹empty›"`},
		{"null", gocql.NewNativeType(4, gocql.TypeCustom, class), nil, "null"},
		{"older", gocql.NewNativeType(4, gocql.TypeCustom, class), []byte{0, 0, 0, 4, 0, 0, 0, 7}, `{"x":7,"y":null}`},
		{"empty in a list", list, []byte{0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 4, 0, 0, 0, 1}, `["‹empty›",{"x":1,"y":null}]`},
	} {
		if v, err := readValue(tc.info, tc.data, 8192, 0); err != nil || string(raw(v)) != tc.want {
			t.Errorf("UDT %s: %s %v", tc.name, raw(v), err)
		}
	}
	cqlString := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	// The UDT option of a column: its keyspace and name, then the count of its
	// fields and the name and type of each.
	udt := slices.Concat(typeBytes(0x30), cqlString("demo"), cqlString("pt"), typeBytes(2), cqlString("x"), typeBytes(9), cqlString("y"), typeBytes(9))
	server = &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.points") {
			return false
		}
		cells := [][]int{{0}, {8, 4, 7}, {-1}, {16, 4, 1, 4, 2}}
		b.result([]column{idColumn, {"p", udt}}, nil, len(cells), func(b *frame, i int) {
			b.i(4)
			b.i(i)
			for _, n := range cells[i] {
				b.i(n)
			}
		})
		return true
	}}
	w.Dial = server.dial
	res = fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}, object{"statement": "SELECT id, p FROM demo.points"})
	if got := string(raw(res.Table.Rows)); res.Table.Columns[1].Type != "demo.pt" || got != `[[0,"‹empty›"],[1,{"x":7,"y":null}],[2,null],[3,{"x":1,"y":2}]]` {
		t.Fatal(res.Table.Columns[1].Type, got)
	}
}

// TestCollectionCuts checks that a list, set or map cut after 10,000 items or
// at the cell limit counts what it leaves out, and only items that are there.
func TestCollectionCuts(t *testing.T) {
	list := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.Int32Type)")
	set := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.SetType(org.apache.cassandra.db.marshal.Int32Type)")
	dict := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.Int32Type,org.apache.cassandra.db.marshal.Int32Type)")
	blobs := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.BytesType,org.apache.cassandra.db.marshal.Int32Type)")
	// items writes a collection that announces n items and holds the first
	// present, each made of fields ints.
	items := func(n, present, fields int) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(n))
		for i := range present * fields {
			b = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(b, 4), uint32(i/fields%10))
		}
		return b
	}
	for _, tc := range []struct {
		name, last string
		info       gocql.TypeInfo
		data       []byte
		limit      int
	}{
		{"list of 20,000", "…‹10000 more items›", list, items(20000, 20000, 1), 1 << 30},
		{"set of 10,001", "…‹1 more item›", set, items(10001, 10001, 1), 1 << 30},
		{"map with a hidden null", `"‹3 more entries›"`, dict, append(items(5, 4, 2), 0, 0, 0, 4, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0xff), 3},
		{"map with blob keys", "…‹2 more items›", blobs, items(3, 3, 2), 1},
	} {
		v, err := readValue(tc.info, tc.data, tc.limit, 0)
		got := ""
		switch v := v.(type) {
		case []any:
			got = fmt.Sprint(v[len(v)-1])
		case object:
			got = string(raw(v["…"]))
		}
		if err != nil || got != tc.last {
			t.Errorf("%s: %s %v", tc.name, got, err)
		}
	}
	// At the cell limit, the count makes up the rest of the 100 items.
	v, err := readValue(list, items(100, 100, 1), 20, 0)
	if got, _ := v.([]any); err != nil || len(got) < 2 || len(got) > 50 || got[len(got)-1] != fmt.Sprintf("…‹%d more items›", 101-len(got)) {
		t.Fatal(got, err)
	}
	// A count stands for items whose bytes are there.
	for _, tc := range []struct {
		name  string
		info  gocql.TypeInfo
		data  []byte
		limit int
	}{
		{"missing items", list, items(20000, 10001, 1), 1 << 30},
		{"cut length", list, append(items(10001, 10000, 1), 0, 0, 0), 1 << 30},
		{"item past the cell", list, append(items(10001, 10000, 1), 0, 0, 0, 9, 1), 1 << 30},
		// The cut leaves out 3 entries, but only 3 of their 6 fields are there.
		{"missing value", dict, append(items(5, 3, 2), 0, 0, 0, 4, 0, 0, 0, 3), 3},
	} {
		if v, err := readValue(tc.info, tc.data, tc.limit, 0); !errors.Is(err, badCell) {
			t.Errorf("%s: %T %v", tc.name, v, err)
		}
	}
}

// TestCellLimitSpansFields reads UDTs and tuples whose fields together pass the
// cell limit. The fields share the limit, as the items of a collection do, and
// once it is spent the rest show as a count of them, which stands for fields
// whose bytes are there. Each field had the whole limit: a UDT of 4,000 text
// fields took 1,429 MiB to read from a frame of 31 MiB.
func TestCellLimitSpansFields(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	integer := gocql.NewNativeType(4, gocql.TypeInt, "")
	double := gocql.NewNativeType(4, gocql.TypeDouble, "")
	// A collection of ints from its class, whose types are then set.
	const m = "org.apache.cassandra.db.marshal."
	list := func(elem gocql.TypeInfo) gocql.TypeInfo {
		c := gocql.NewNativeType(4, gocql.TypeCustom, m+"ListType("+m+"Int32Type)").(gocql.CollectionType)
		c.Elem = elem
		return c
	}
	dict := func(key, elem gocql.TypeInfo) gocql.TypeInfo {
		c := gocql.NewNativeType(4, gocql.TypeCustom, m+"MapType("+m+"Int32Type,"+m+"Int32Type)").(gocql.CollectionType)
		c.Key, c.Elem = key, elem
		return c
	}
	udt := func(types ...gocql.TypeInfo) gocql.UDTTypeInfo {
		out := gocql.UDTTypeInfo{Keyspace: "demo", Name: "u"}
		for i, typ := range types {
			out.Elements = append(out.Elements, gocql.UDTField{Name: fmt.Sprintf("f%d", i), Type: typ})
		}
		return out
	}
	tuple := func(types ...gocql.TypeInfo) gocql.TupleTypeInfo { return gocql.TupleTypeInfo{Elems: types} }
	// UDTs and tuples of schemas, tens of fields nested a few levels, show
	// whole, as they did when each field had the whole limit: here, 6,875
	// bytes of JSON within a limit of 8,192.
	geo := udt(double, double)
	address := udt(text, text, integer, list(text), tuple(integer, text), geo, dict(text, integer), text, text, text, text, text)
	person := udt(append([]gocql.TypeInfo{text, address, list(address), tuple(text, geo)}, slices.Repeat([]gocql.TypeInfo{integer}, 30)...)...)
	home := object{"f0": "1 Main St", "f1": "Springfield", "f2": 12345, "f3": []any{"a", "b"}, "f4": []any{7, "x"}, "f5": object{"f0": 51.5, "f1": -0.125}, "f6": object{"k": 1}, "f7": strings.Repeat("d", 2000), "f8": "é", "f9": "日本", "f10": "<&>", "f11": "z"}
	ada := object{"f0": "Ada", "f1": home, "f2": []any{home, home}, "f3": []any{"home", object{"f0": 1.5, "f1": 2.5}}}
	for i := range 30 {
		ada[fmt.Sprintf("f%d", i+4)] = i
	}
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		v    any
	}{
		{"UDT of 34 fields", person, ada},
		{"tuple", tuple(text, integer, address, list(integer)), []any{"t", 1, home, []any{1, 2, 3}}},
	} {
		data, err := encode(tc.info, tc.v, 0)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		v, err := readValue(tc.info, data, 8192, 0)
		whole, _ := readValue(tc.info, data, 1<<30, 0)
		if err != nil || string(raw(v)) != string(raw(whole)) || strings.Contains(string(raw(v)), "more ") || len(raw(v)) < 2000 {
			t.Fatalf("%s: %s %v", tc.name, raw(v), err)
		}
	}
	data, _ := encode(address, home, 0)
	if v, err := readValue(address, data, 8192, 0); err != nil || string(raw(v)) != `{"f0":"1 Main St","f1":"Springfield","f10":"\u003c\u0026\u003e","f11":"z","f2":12345,"f3":["a","b"],"f4":[7,"x"],"f5":{"f0":51.5,"f1":-0.125},"f6":{"k":1},"f7":"`+strings.Repeat("d", 2000)+`","f8":"é","f9":"日本"}` {
		t.Fatalf("%s %v", raw(v), err)
	}
	// values writes each cell after its length, nil as null.
	values := func(cells ...[]byte) []byte {
		var b []byte
		for _, c := range cells {
			if c == nil {
				b = binary.BigEndian.AppendUint32(b, math.MaxUint32)
				continue
			}
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(c))), c...)
		}
		return b
	}
	w := []byte(strings.Repeat("w", 30))
	five := slices.Repeat([]gocql.TypeInfo{text}, 5)
	// A field takes its JSON and its name, 36 bytes here, and a null 8; an
	// element takes its JSON, 32 bytes. The value that spends the limit is
	// read with what is left of it, as an item of a collection is.
	for _, tc := range []struct {
		name  string
		info  gocql.TypeInfo
		data  []byte
		limit int
		want  string
	}{
		{"UDT", udt(five...), values(w, w, w, w, w), 70, `{"f0":"` + string(w) + `","f1":"` + string(w) + `","…":"‹3 more fields›"}`},
		{"tuple", tuple(five...), values(w, w, w, w, w), 70, `["` + string(w) + `","` + string(w) + `","wwwwww…‹30 bytes›","…‹2 more elements›"]`},
		{"null fields", udt(five...), values(nil, nil, nil, w, w), 40, `{"f0":null,"f1":null,"f2":null,"f3":"wwwwwwwwwwwwwwww…‹30 bytes›","…":"‹1 more field›"}`},
		// A value written before fields were added to its type ends early:
		// the fields it lacks are null, and past the limit counted.
		{"older UDT", udt(five...), values(w), 40, `{"f0":"` + string(w) + `","f1":null,"…":"‹3 more fields›"}`},
	} {
		if v, err := readValue(tc.info, tc.data, tc.limit, 0); err != nil || string(raw(v)) != tc.want {
			t.Errorf("%s: %s %v", tc.name, raw(v), err)
		}
	}
	if v, err := readValue(udt(five...), values(w), 1000, 0); err != nil || string(raw(v)) != `{"f0":"`+string(w)+`","f1":null,"f2":null,"f3":null,"f4":null}` {
		t.Errorf("older UDT within the limit: %s %v", raw(v), err)
	}
	// A count stands for fields whose bytes are there.
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		data []byte
	}{
		{"UDT field past the cell", udt(five...), append(values(w, w), 0, 0, 0, 9, 'x')},
		{"cut UDT field length", udt(five...), append(values(w, w), 0, 0)},
		{"tuple element past the cell", tuple(five...), append(values(w, w, w), 0, 0, 0, 9, 'x')},
		{"tuple that ends early", tuple(five...), values(w, w, w)},
	} {
		if v, err := readValue(tc.info, tc.data, 70, 0); !errors.Is(err, badCell) {
			t.Errorf("%s: %s %v", tc.name, raw(v), err)
		}
	}
}

// TestValuesMeasuredWithoutJSON reads a list, a UDT, a tuple and a vector of a
// thousand texts of a thousand characters, within the cell limit. Each value
// read is measured against the limit left without writing its JSON, which took
// as much again as reading the cell: 2.1 times the bytes of the cell instead
// of 1.1.
func TestValuesMeasuredWithoutJSON(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	const m = "org.apache.cassandra.db.marshal."
	list := gocql.NewNativeType(4, gocql.TypeCustom, m+"ListType("+m+"Int32Type)").(gocql.CollectionType)
	list.Elem = text
	udt, tuple := gocql.UDTTypeInfo{Keyspace: "demo", Name: "u"}, gocql.TupleTypeInfo{}
	// A vector writes the length of each text as an unsigned vint, 1,000
	// in two bytes.
	var fields, vector []byte
	for i := range 1000 {
		udt.Elements = append(udt.Elements, gocql.UDTField{Name: fmt.Sprintf("f%d", i), Type: text})
		tuple.Elems = append(tuple.Elems, text)
		fields = append(binary.BigEndian.AppendUint32(fields, 1000), strings.Repeat("x", 1000)...)
		vector = append(append(vector, 0x80|1000>>8, 1000&0xff), strings.Repeat("x", 1000)...)
	}
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		data []byte
	}{
		{"list", list, append(binary.BigEndian.AppendUint32(nil, 1000), fields...)},
		{"UDT", udt, fields},
		{"tuple", tuple, fields},
		{"vector", vectorOf(t, "UTF8Type", 1000), vector},
	} {
		var v any
		var err error
		if grown := fewest(func() { v, err = readValue(tc.info, tc.data, 1<<30, 0) }); err != nil || grown > uint64(len(tc.data))*3/2 || len(raw(v)) < 1000*1000 {
			t.Errorf("%s: %d bytes for a cell of %d, %v", tc.name, grown, len(tc.data), err)
		}
	}
}

// TestOneLargeCell reads one cell of a value with thousands of fields, each as
// large as the cell limit, through a draft's connection test, which runs
// without approval, and through a query. The fields share the limit, so the
// cell takes about the limit, and a call a few times the frame for the copies
// of the fixture and the driver: one or two in a usual run, up to five under
// the race detector, which drops pooled buffers at random. Each field had the
// whole limit, and a UDT of 1,000 fields of 8,192 control characters took 310
// MiB to read from a frame of 7.8 MiB, 40 times the frame.
func TestOneLargeCell(t *testing.T) {
	const n = 1000
	control := strings.Repeat("\x01", 8192)
	cqlString := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	udt := slices.Concat(typeBytes(0x30), cqlString("demo"), cqlString("wide"), typeBytes(n))
	for i := range n {
		udt = append(udt, cqlString(fmt.Sprintf("f%05d", i))...)
		udt = append(udt, typeBytes(0xd)...)
	}
	var fields []byte
	for range n {
		fields = append(binary.BigEndian.AppendUint32(fields, uint32(len(control))), control...)
	}
	inner := append(binary.BigEndian.AppendUint32(nil, uint32(len(fields))), fields...)
	tuple := typeBytes(0x31, 1, 0x31, n)
	for range n {
		tuple = append(tuple, typeBytes(0xd)...)
	}
	first := `"` + strings.Repeat(`\u0001`, 8192) + `"`
	for _, tc := range []struct {
		name  string
		typ   []byte
		value []byte
		want  string
	}{
		{"a UDT", udt, fields, `{"f00000":` + first + `,"…":"‹999 more fields›"}`},
		{"a tuple of one tuple", tuple, inner, `[[` + first + `,"…‹999 more elements›"]]`},
		{"a list of one UDT", append(typeBytes(0x20), udt...), append(binary.BigEndian.AppendUint32(nil, 1), inner...), `[{"f00000":` + first + `,"…":"‹999 more fields›"}]`},
	} {
		// The driver may send a query again when the machine is slow, and
		// each answer is a frame of its own.
		sent, served := len(tc.typ)+len(tc.value), atomic.Int64{}
		serve := func(match string) func(asked, *frame) bool {
			return func(r asked, b *frame) bool {
				if !strings.HasSuffix(r.q, match) {
					return false
				}
				served.Add(1)
				b.result([]column{{"cluster_name", typeBytes(0xd)}, {"release_version", typeBytes(0xd)}, {"x", tc.typ}}, nil, 1, func(b *frame, i int) {
					for _, s := range []string{"demo", "5.0.9"} {
						b.i(len(s))
						b.WriteString(s)
					}
					b.i(len(tc.value))
					b.Write(tc.value)
				})
				return true
			}
		}
		limits := gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
		secret := func(context.Context, string) (string, error) { return "demo-password", nil }
		draft := worker.Session{Dial: (&fixture{answer: serve("SELECT * FROM system.local")}).dial, Secret: secret}
		var r gpp.TestResult
		if grown := allocated(func() { r = testConnection(t.Context(), draft, gpp.TestParams{Connection: demo(), Limits: limits}) }); grown > uint64(8*sent)*uint64(served.Load()) {
			t.Errorf("%s: the connection test took %d MiB for %d frames, %.1f times each", tc.name, grown>>20, served.Load(), float64(grown)/float64(sent)/float64(served.Load()))
		}
		if !r.OK {
			t.Errorf("%s: %+v", tc.name, r.Error)
		}
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = (&fixture{answer: serve(" FROM demo.wide")}).dial
		var res gpp.ToolResult
		served.Store(0)
		if grown := allocated(func() { res = fetch(t, w, limits, object{"statement": "SELECT * FROM demo.wide"}) }); grown > uint64(8*sent)*uint64(served.Load()) {
			t.Errorf("%s: the query took %d MiB for %d frames, %.1f times each", tc.name, grown>>20, served.Load(), float64(grown)/float64(sent)/float64(served.Load()))
		}
		if got := string(raw(res.Table.Rows[0].([]any)[2])); got != tc.want || res.Truncated {
			t.Errorf("%s: %.120s, truncated %v", tc.name, got, res.Truncated)
		}
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != 1 {
			t.Errorf("%s: the core showed %d rows", tc.name, len(seen.Table.Rows))
		}
	}
}

func TestLargeNumbers(t *testing.T) {
	varint := gocql.NewNativeType(4, gocql.TypeVarint, "")
	decimal := gocql.NewNativeType(4, gocql.TypeDecimal, "")
	digits := func(n int) []byte { return append([]byte{0x7f}, bytes.Repeat([]byte{0xff}, n-1)...) }
	v, err := readValue(varint, digits(1024), 100000, 0)
	if s, _ := v.(string); err != nil || len(s) < 2400 || strings.Contains(s, "‹") {
		t.Fatalf("%.40v %v", v, err)
	}
	for _, n := range []int{1025, 64 << 10} {
		if v, err := readValue(varint, digits(n), 100000, 0); err != nil || v != fmt.Sprintf("‹varint of %d bytes›", n) {
			t.Fatalf("%d bytes: %.40v %v", n, v, err)
		}
		cell := append([]byte{0, 0, 0, 2}, digits(n)...)
		if v, err := readValue(decimal, cell, 100000, 0); err != nil || v != fmt.Sprintf("‹decimal of %d bytes›", n+4) {
			t.Fatalf("%d bytes: %.40v %v", n, v, err)
		}
	}
	if v, err := readValue(decimal, append([]byte{0, 0, 0, 2}, digits(1000)...), 100000, 0); err != nil || strings.Contains(fmt.Sprint(v), "‹") {
		t.Fatalf("%.40v %v", v, err)
	}
}

// TestTextCuts cuts text of characters of one to four bytes. A cell keeps as
// many whole characters as its limit and states its size in bytes; short keeps
// as many as asked and states how many characters there were.
func TestTextCuts(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	for _, tc := range []struct {
		cell  string
		limit int
		want  string
	}{
		{"", 3, ""},
		{"abc", 3, "abc"},
		{"abcd", 3, "abc…‹4 bytes›"},
		{"éééé", 3, "ééé…‹8 bytes›"},
		{"€€€€", 3, "€€€…‹12 bytes›"},
		{"𝄞𝄞𝄞𝄞", 3, "𝄞𝄞𝄞…‹16 bytes›"},
		{"aé€𝄞", 4, "aé€𝄞"},
		{"aé€𝄞a", 4, "aé€𝄞…‹11 bytes›"},
		{"aé€𝄞", 1, "a…‹10 bytes›"},
		{"aé€𝄞", 2, "aé…‹10 bytes›"},
		{"aé€𝄞", 3, "aé€…‹10 bytes›"},
		{"𝄞€éa", 1, "𝄞…‹10 bytes›"},
		{"𝄞€éa", 2, "𝄞€…‹10 bytes›"},
		{"𝄞€éa", 3, "𝄞€é…‹10 bytes›"},
		{"ab", 0, "…‹2 bytes›"},
		// The whole cell must be UTF-8, not only the characters shown.
		{"\xffab", 3, "‹text that isn't UTF-8›"},
		{"abcd\xff", 2, "‹text that isn't UTF-8›"},
	} {
		if v, err := readValue(text, []byte(tc.cell), tc.limit, 0); err != nil || v != tc.want {
			t.Errorf("%q at %d: %q %v", tc.cell, tc.limit, v, err)
		}
	}
	for _, typ := range []gocql.Type{gocql.TypeAscii, gocql.TypeVarchar} {
		if v, err := readValue(gocql.NewNativeType(4, typ, ""), []byte("abcd"), 3, 0); err != nil || v != "abc…‹4 bytes›" {
			t.Errorf("%v: %q %v", typ, v, err)
		}
	}
	// A limit far past the cell walks only the characters in it.
	done := make(chan any, 1)
	go func() {
		v, _ := readValue(text, []byte("aé€𝄞"), math.MaxInt, 0)
		done <- v
	}()
	select {
	case v := <-done:
		if v != "aé€𝄞" {
			t.Fatalf("%q", v)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the cut walked the limit instead of the cell")
	}
	for _, tc := range []struct {
		s    string
		n    int
		want string
	}{
		{"aé€𝄞", 4, "aé€𝄞"},
		{"aé€𝄞", 3, "aé€…‹4 characters›"},
		{"éééé", 2, "éé…‹4 characters›"},
		{"€€€€", 2, "€€…‹4 characters›"},
		{"𝄞𝄞𝄞𝄞", 2, "𝄞𝄞…‹4 characters›"},
		{"𝄞€éa", 1, "𝄞…‹4 characters›"},
		{"abc", 0, "abc"},
		// An invalid byte counts as one character, and JSON shows it as
		// U+FFFD.
		{"\xff\xfeabc", 2, "\ufffd\ufffd…‹5 characters›"},
	} {
		var got string
		if err := json.Unmarshal(raw(short(tc.s, tc.n)), &got); err != nil || got != tc.want {
			t.Errorf("%q at %d: %q %v", tc.s, tc.n, got, err)
		}
	}
}

// TestLargeTextCells cuts text that fills most of a frame, as a hostile server
// can send in answer to the connection test of a draft, which runs without
// approval. Only the characters kept are copied: converting the text to runes
// first took four bytes a character on top of a copy of it.
func TestLargeTextCells(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	for _, char := range []string{"a", "é", "€", "𝄞"} {
		cell := bytes.Repeat([]byte(char), 16<<20/len(char))
		var v any
		var err error
		if grown := allocated(func() { v, err = readValue(text, cell, 8192, 0) }); grown > 4<<20 {
			t.Fatalf("%s: the cell took %d MiB", char, grown>>20)
		}
		if want := strings.Repeat(char, 8192) + fmt.Sprintf("…‹%d bytes›", len(cell)); err != nil || v != want {
			t.Fatalf("%s: %.40q %v", char, v, err)
		}
		s, got := string(cell), ""
		if grown := allocated(func() { got = short(s, 500) }); grown > 4<<20 {
			t.Fatalf("%s: short took %d MiB", char, grown>>20)
		}
		if want := strings.Repeat(char, 500) + fmt.Sprintf("…‹%d characters›", len(cell)/len(char)); got != want {
			t.Fatalf("%s: %.40q", char, got)
		}
	}
	// Through a draft's connection test. The fixture's frame and the driver's
	// copy of it take two cells' worth; the old cut took five more.
	const size = 32 << 20
	name := strings.Repeat("c", size)
	server := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT * FROM system.local" {
			return false
		}
		// A buffer of its own, so that the share of the fixture does not
		// depend on what earlier tests left in the pool.
		b.Buffer = *bytes.NewBuffer(make([]byte, 0, size+1024))
		b.result([]column{{"cluster_name", typeBytes(0xd)}, {"release_version", typeBytes(0xd)}}, nil, 1, func(b *frame, i int) {
			b.i(size)
			b.WriteString(name)
			b.i(5)
			b.WriteString("5.0.9")
		})
		return true
	}}
	secret := func(context.Context, string) (string, error) { return "demo-password", nil }
	w := worker.Session{Dial: server.dial, Secret: secret}
	limits := gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	var r gpp.TestResult
	if grown := allocated(func() { r = testConnection(t.Context(), w, gpp.TestParams{Connection: demo(), Limits: limits}) }); grown > 4*size {
		t.Fatalf("the connection test took %d MiB", grown>>20)
	}
	if want := strings.Repeat("c", 8192) + fmt.Sprintf("…‹%d bytes›", size); !r.OK || r.ServerVersion != "Apache Cassandra 5.0.9" || r.Checks[0].Detail != want {
		t.Fatal(r.Error, r.ServerVersion)
	}
	// And the warnings of a page, 500 of the largest the protocol carries.
	// The fixture's frame, the driver's copy of it and the driver's strings
	// take three times their size; the old cut took four times more.
	warning := strings.Repeat("w", 65535)
	warnings := slices.Repeat([]string{warning}, 500)
	server = &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.warned") {
			return false
		}
		b.Buffer = *bytes.NewBuffer(make([]byte, 0, 500*65537+1024))
		b.warn(warnings...)
		b.result([]column{idColumn}, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.i(1)
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ = g.session(t)
	w.Dial = server.dial
	var res gpp.ToolResult
	if grown := allocated(func() { res = fetch(t, w, limits, object{"statement": "SELECT id FROM demo.warned"}) }); grown > 5*500*65535 {
		t.Fatalf("the page took %d MiB", grown>>20)
	}
	var facts struct{ Warnings []string }
	if err := json.Unmarshal(res.StructuredContent, &facts); err != nil || !slices.Equal(facts.Warnings, []string{strings.Repeat("w", 500) + "…‹65535 characters›"}) {
		t.Fatal(err, len(facts.Warnings))
	}
}

// TestDeepTypes names column types that a hostile server nests far deeper than
// any schema. The name stops where values stop, at depth 16: every level copied
// the names of the levels below it, 29 GB for a type 100,000 levels deep.
func TestDeepTypes(t *testing.T) {
	const m = "org.apache.cassandra.db.marshal."
	for _, tc := range []struct {
		kind string
		// open and close wrap a class around the class of the level below,
		// and start and end wrap its name around the name of that level.
		open, close, start, end string
		// last is the name of the 17th level, whose types are all at
		// depth 17.
		last string
	}{
		{"list", m + "ListType(", ")", "list<", ">", "list<…>"},
		{"set", m + "SetType(", ")", "set<", ">", "set<…>"},
		{"map key", m + "MapType(", "," + m + "Int32Type)", "map<", ", int>", "map<…, …>"},
		{"map value", m + "MapType(" + m + "Int32Type,", ")", "map<int, ", ">", "map<…, …>"},
		{"tuple", m + "TupleType(" + m + "Int32Type,", ")", "tuple<int, ", ">", "tuple<…, …>"},
		{"vector", m + "VectorType(", ", 2)", "vector<", ", 2>", "vector<…, 2>"},
	} {
		nested := func(levels int) gocql.TypeInfo {
			return gocql.NewNativeType(4, gocql.TypeCustom, strings.Repeat(tc.open, levels)+m+"Int32Type"+strings.Repeat(tc.close, levels))
		}
		if got, want := typeName(nested(16), 0), strings.Repeat(tc.start, 16)+"int"+strings.Repeat(tc.end, 16); got != want {
			t.Errorf("%s: %s", tc.kind, got)
		}
		for _, levels := range []int{17, 18, 24} {
			if got, want := typeName(nested(levels), 0), strings.Repeat(tc.start, 16)+tc.last+strings.Repeat(tc.end, 16); got != want {
				t.Errorf("%s of %d levels: %s", tc.kind, levels, got)
			}
		}
	}
	// Through the driver, a list nested 64 levels deep, as deep as the guard
	// reads.
	levels := 64
	deep := func() []byte {
		var typ []byte
		for range levels {
			typ = append(typ, 0, 0x20)
		}
		return append(typ, 0, 9)
	}
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.deep") {
			return false
		}
		b.result([]column{idColumn, {"deep", deep()}}, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.i(1)
			b.i(-1)
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	res := fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id, deep FROM demo.deep"})
	if got, want := shows(res), "[id:int@big deep:"+strings.Repeat("list<", 17)+"…"+strings.Repeat(">", 17)+"@big] [[1 <nil>]]"; got != want {
		t.Fatal(got)
	}
	// Nested 10,000 levels, the type is refused before the driver reads it;
	// its names took 310 MiB.
	levels = 10000
	var err error
	if grown := allocated(func() {
		_, err = call(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id, deep FROM demo.deep"})
	}); !errors.Is(err, errTooComplex) || grown > 16<<20 {
		t.Fatalf("%v, %d MiB", err, grown>>20)
	}
	// The driver hands each element of a tuple column to readValue as a cell
	// of its own, so the elements of a tuple column are named from the depth
	// of a column: a list nested 16 levels in one, which Cassandra accepts,
	// shows its int in the name as in the values.
	for _, levels := range []int{15, 16, 17} {
		typ, value := []byte{0, 0x31, 0, 1}, binary.BigEndian.AppendUint32(nil, 7)
		for range levels {
			typ = append(typ, 0, 0x20)
			value = append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 1), uint32(len(value))), value...)
		}
		typ = append(typ, 0, 9)
		server := &fixture{answer: func(r asked, b *frame) bool {
			if !strings.HasSuffix(r.q, " FROM demo.pairs") {
				return false
			}
			b.result([]column{idColumn, {"n", typ}}, nil, 1, func(b *frame, i int) {
				b.i(4)
				b.i(1)
				b.i(4 + len(value))
				b.i(len(value))
				b.Write(value)
			})
			return true
		}}
		w.Dial = server.dial
		res := fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id, n FROM demo.pairs"})
		inner, cell := "int", "7"
		if levels > 16 {
			inner, cell = "…", `"…"`
		}
		name := "tuple<" + strings.Repeat("list<", levels) + inner + strings.Repeat(">", levels) + ">"
		rows := "[[1,[" + strings.Repeat("[", levels) + cell + strings.Repeat("]", levels) + "]]]"
		if got := res.Table.Columns[1].Type; got != name || string(raw(res.Table.Rows)) != rows {
			t.Errorf("a tuple of a list nested %d levels: %s %s", levels, got, raw(res.Table.Rows))
		}
	}
}

// otherType is a type whose code names no type of the protocol.
type otherType struct{ gocql.TypeInfo }

func (otherType) Type() gocql.Type { return 0x7f }

// TestWideTypes names column types far wider than any schema: a tuple carries
// up to 65,535 elements and tuples nest. The name stops once it passes
// maxTypeName bytes and counts the elements it leaves out: the name of a tuple
// of 128 tuples of 65,535 ints took 836 MiB, 52 times its metadata.
func TestWideTypes(t *testing.T) {
	integer := gocql.NewNativeType(4, gocql.TypeInt, "")
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	tuple := func(n int, elem gocql.TypeInfo) gocql.TupleTypeInfo {
		return gocql.TupleTypeInfo{Elems: slices.Repeat([]gocql.TypeInfo{elem}, n)}
	}
	// Wide tuples of schemas are named whole.
	pt := gocql.UDTTypeInfo{Keyspace: "demo", Name: "point_of_interest"}
	wide := gocql.TupleTypeInfo{Elems: append(slices.Repeat([]gocql.TypeInfo{text, pt}, 30), tuple(40, integer))}
	if got, want := typeName(wide, 0), "tuple<"+strings.Repeat("text, demo.point_of_interest, ", 30)+"tuple<int"+strings.Repeat(", int", 39)+">>"; got != want {
		t.Errorf("a tuple of 61 elements: %s", got)
	}
	if got := typeName(otherType{}, 0); got != "unknown" {
		t.Errorf("an unknown type: %s", got)
	}
	// counted checks that name is a tuple of the first ints of the n it
	// holds, then a count of the rest, and returns the ints it shows.
	counted := func(name string, n int) int {
		t.Helper()
		shown := strings.Count(name, "int")
		if want := "tuple<int" + strings.Repeat(", int", shown-1) + fmt.Sprintf(", …‹%d more elements›>", n-shown); shown < 1 || shown >= n || name != want {
			t.Fatalf("%d ints: %q", n, tail(name))
		}
		return shown
	}
	var name string
	ints := tuple(65535, integer)
	if grown := allocated(func() { name = typeName(ints, 0) }); grown > 64<<10 || len(name) > maxTypeName+64 {
		t.Fatalf("a tuple of 65,535 ints took %d KiB for a name of %d bytes", grown>>10, len(name))
	}
	counted(name, 65535)
	// Within a tuple of 128 such tuples, the first shows as much, and the
	// others are counted.
	tuples := tuple(128, ints)
	if grown := allocated(func() { name = typeName(tuples, 0) }); grown > 64<<10 || len(name) > maxTypeName+64 {
		t.Fatalf("a tuple of 128 tuples took %d KiB for a name of %d bytes", grown>>10, len(name))
	}
	inner, rest, _ := strings.Cut(strings.TrimPrefix(name, "tuple<"), ">, ")
	if counted(inner+">", 65535) < 500 || rest != "…‹127 more elements›>" {
		t.Fatalf("%q", tail(name))
	}
	// A tree of tuples a million leaves wide, which the bound on depth leaves
	// 131,072 wide: past the bound, every level counts the rest.
	bushy := gocql.TypeInfo(integer)
	for range 20 {
		bushy = gocql.TupleTypeInfo{Elems: []gocql.TypeInfo{bushy, bushy}}
	}
	if grown := allocated(func() { name = typeName(bushy, 0) }); grown > 64<<10 || len(name) > maxTypeName+20*len(", …‹1 more element›>") || !strings.HasSuffix(name, ", …‹1 more element›>") {
		t.Fatalf("a tree of tuples took %d KiB for a name of %d bytes: %q", grown>>10, len(name), tail(name))
	}
	// The same tree of maps: past the bound, the value of every open map
	// shows as ….
	m := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.Int32Type,org.apache.cassandra.db.marshal.Int32Type)").(gocql.CollectionType)
	bushy = integer
	for range 20 {
		m.Key, m.Elem = bushy, bushy
		bushy = m
	}
	if grown := allocated(func() { name = typeName(bushy, 0) }); grown > 64<<10 || len(name) > maxTypeName+20*len(", …>") || !strings.HasSuffix(name, ", …>, …>") {
		t.Fatalf("a tree of maps took %d KiB for a name of %d bytes: %q", grown>>10, len(name), tail(name))
	}
	// Through the driver, a tuple of two tuples of 32,000 ints: 64,004
	// types with the id, within the 65,536 that the guard reads.
	wideType := func(outer, inner int) []byte {
		typ := typeBytes(0x31, outer)
		for range outer {
			typ = append(typ, typeBytes(0x31, inner)...)
			for range inner {
				typ = append(typ, 0, 9)
			}
		}
		return typ
	}
	typ := wideType(2, 32000)
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.wide_type") {
			return false
		}
		b.result([]column{idColumn, {"t", typ}}, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.i(1)
			b.i(-1)
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	var res gpp.ToolResult
	if grown := allocated(func() {
		res = fetch(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id, t FROM demo.wide_type"})
	}); grown > 32<<20 {
		t.Fatalf("the call took %d MiB", grown>>20)
	}
	name = res.Table.Columns[1].Type
	inner, rest, _ = strings.Cut(strings.TrimPrefix(name, "tuple<"), ">, ")
	// A null tuple column shows a null for each of its elements.
	if counted(inner+">", 32000) < 500 || rest != "…‹1 more element›>" || string(raw(res.Table.Rows)) != "[[1,[null,null]]]" {
		t.Fatalf("%q %v", tail(name), res.Table.Rows)
	}
	// With 4 MiB of type in the metadata of a result, 32 tuples of 65,535
	// ints, the guard refuses the result before the driver reads it. The
	// driver's own types took 32 MiB, and with a name 10 MiB long the call
	// took 249 MiB.
	typ = wideType(32, 65535)
	var err error
	if grown := allocated(func() {
		_, err = call(t, w, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id, t FROM demo.wide_type"})
	}); !errors.Is(err, errTooComplex) || grown > 32<<20 {
		t.Fatalf("%v, %d MiB", err, grown>>20)
	}
}

// TestQuotedTypeNames names UDT types whose keyspace and name need quotes, or
// are long. A name is quoted as CQL quotes it, and cut like the rest of a type
// once it passes maxTypeName bytes: each can be 65,535 bytes long, and 40
// columns of UDTs whose keyspace and name were 65,535 quotes, which quoting
// doubles, took 178 MiB to name, in 20 MiB of JSON.
func TestQuotedTypeNames(t *testing.T) {
	for _, tc := range []struct{ keyspace, name, want string }{
		{"demo", "point", "demo.point"},
		{"Demo", "pt", `"Demo".pt`},
		{"demo", `my"type`, `demo."my""type"`},
		{"demo", "select", `demo."select"`},
		{"demo", "selection", "demo.selection"},
		{"demo", "1pt", `demo."1pt"`},
		{"demo", "日本", `demo."日本"`},
	} {
		if got := typeName(gocql.UDTTypeInfo{Keyspace: tc.keyspace, Name: tc.name}, 0); got != tc.want {
			t.Errorf("%s.%s: %s", tc.keyspace, tc.name, got)
		}
	}
	quotes, plainName := strings.Repeat(`"`, 65535), strings.Repeat("a", 65535)
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		want string
	}{
		{"quoted keyspace", gocql.UDTTypeInfo{Keyspace: quotes, Name: quotes}, `"` + strings.Repeat(`""`, maxTypeName/2) + "…"},
		{"plain name", gocql.UDTTypeInfo{Keyspace: "demo", Name: plainName}, "demo." + plainName[:maxTypeName-len("demo.")+1] + "…"},
		{"tuple", gocql.TupleTypeInfo{Elems: []gocql.TypeInfo{gocql.UDTTypeInfo{Keyspace: "demo", Name: quotes}, gocql.NewNativeType(4, gocql.TypeInt, ""), gocql.NewNativeType(4, gocql.TypeInt, "")}}, `tuple<demo."` + strings.Repeat(`""`, (maxTypeName-len(`tuple<demo."`))/2+1) + "…, …‹2 more elements›>"},
	} {
		if got := typeName(tc.info, 0); got != tc.want {
			t.Errorf("%s: %d bytes, %q", tc.name, len(got), tail(got))
		}
	}
	quoted := gocql.UDTTypeInfo{Keyspace: quotes, Name: quotes, Elements: []gocql.UDTField{{Name: "x", Type: gocql.NewNativeType(4, gocql.TypeInt, "")}}}
	columns := slices.Repeat([]gocql.ColumnInfo{{Name: "u", TypeInfo: quoted}}, 40)
	var described []gpp.Column
	grown := fewest(func() { described = describeColumns(columns) })
	if data := raw(described); grown > 2<<20 || len(data) > 40*(2*maxTypeName+64) {
		t.Fatalf("40 columns took %d KiB, in %d KiB of JSON", grown>>10, len(data)>>10)
	}
	// A type of many short UDTs copies nothing to name each: comparing every
	// name with the reserved words as quote does took 644 KiB for a type of
	// 12 KB.
	tuple := gocql.TupleTypeInfo{Elems: slices.Repeat([]gocql.TypeInfo{gocql.UDTTypeInfo{Keyspace: "a", Name: "b"}}, 1000)}
	var name string
	if grown := fewest(func() { name = typeName(tuple, 0) }); grown > 64<<10 || len(name) > maxTypeName+64 || !strings.HasPrefix(name, "tuple<a.b, a.b") {
		t.Fatalf("a tuple of 1,000 UDTs took %d KiB for a name of %d bytes", grown>>10, len(name))
	}
}

func TestBadCells(t *testing.T) {
	list := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.Int32Type)")
	// A UDT value of no bytes is empty, but one of one to three bytes cuts
	// the length of its first field.
	udt := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.UserType(demo,7074,78:org.apache.cassandra.db.marshal.Int32Type,79:org.apache.cassandra.db.marshal.Int32Type)")
	for _, tc := range []struct {
		name string
		info gocql.TypeInfo
		data []byte
	}{
		{"short int", gocql.NewNativeType(4, gocql.TypeInt, ""), []byte{1, 2, 3}},
		{"short list", list, []byte{0, 0}},
		{"list item past the cell", list, []byte{0, 0, 0, 1, 0, 0, 0, 100, 1}},
		{"cut list item length", list, []byte{0, 0, 0, 1, 0, 0}},
		{"UDT of one byte", udt, []byte{0}},
		{"UDT of two bytes", udt, []byte{0, 1}},
		{"UDT of three bytes", udt, []byte{0, 0, 0}},
		{"UDT field past the cell", udt, []byte{0, 0, 0, 4, 0, 0, 7}},
	} {
		if v, err := readValue(tc.info, tc.data, 1000, 0); !errors.Is(err, badCell) {
			t.Errorf("%s: %v %v", tc.name, v, err)
		}
	}
}

// TestLargeFirstRows reads first rows larger than a call keeps. A call returns
// its first row however large it is: whole if it fits the budget of the call,
// as any other row, and otherwise with the columns that fit it, the next cell
// counting the cells left out. A row is measured a cell at a time and only as
// far as it may go: a first row of 4,000 text cells of control characters,
// which JSON writes in six bytes each, took 1,464 MiB.
func TestLargeFirstRows(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	columns := func(n int) []gocql.ColumnInfo {
		out := make([]gocql.ColumnInfo, n)
		for i := range out {
			out[i] = gocql.ColumnInfo{Name: fmt.Sprintf("c%d", i), TypeInfo: text}
		}
		return out
	}
	cells := func(n int, cell string) []any { return slices.Repeat([]any{cell}, n) }
	a := strings.Repeat("a", 1000)
	// 100 cells of 1,000 characters take 100,301 bytes of JSON: the 29 that
	// fit a budget of 30,000 are kept, and the 71 others counted.
	var p page
	row := cells(100, a)
	if !p.add(row, columns(100), 30000) || !p.full || len(p.rows) != 1 {
		t.Fatal(p.full, len(p.rows))
	}
	want := append(cells(29, a), "…‹71 more cells›")
	if want = append(want, cells(70, "…")...); !slices.Equal(row, want) || p.bytes != int64(len(raw(row))) || p.bytes > 30000 {
		t.Fatalf("%d bytes: %.40v", p.bytes, row[28:31])
	}
	// A cut row ends the call.
	if p.add([]any{"b"}, columns(1), 30000) || len(p.rows) != 1 {
		t.Fatal(len(p.rows))
	}
	// A first row that fits the budget stays whole, and the next row that
	// does not fit waits for a later call.
	p = page{}
	row = cells(29, a)
	if !p.add(row, columns(29), 30000) || p.full || !slices.Equal(row, cells(29, a)) || p.bytes != int64(len(raw(row))) {
		t.Fatal(p.full, p.bytes)
	}
	if p.add([]any{a}, columns(1), 30000) || !p.full || len(p.rows) != 1 {
		t.Fatal(p.full, len(p.rows))
	}
	// The size of the rows kept is their size in JSON, tuple columns
	// included, with a comma between two. GRAI reads these rows itself, so
	// a number counts as JSON writes it, not as the core spells it out.
	triple := []gocql.ColumnInfo{{Name: "id", TypeInfo: gocql.NewNativeType(4, gocql.TypeInt, "")}, {Name: "t", TypeInfo: gocql.TupleTypeInfo{Elems: []gocql.TypeInfo{text, text, gocql.NewNativeType(4, gocql.TypeDouble, "")}}}}
	p = page{}
	for i, row := range [][]any{{1, []any{"x", nil, 5e-324}}, {2, []any{nil, nil, nil}}} {
		before := p.bytes
		if !p.add(row, triple, 30000) || p.bytes-before != int64(len(raw(row))+i) {
			t.Fatal(p.bytes-before, string(raw(row)))
		}
	}
	// A first cell past the budget leaves no cell to keep.
	p = page{}
	row = cells(3, strings.Repeat("a", 70000))
	if !p.add(row, columns(3), 30000) || !slices.Equal(row, []any{"…‹3 more cells›", "…", "…"}) || p.bytes != int64(len(raw(row))) {
		t.Fatal(row[0], p.bytes)
	}
	// The measure stops once the row passes what it may take, for the first
	// row and for the next: 500 cells of 8,192 control characters take 24 MB
	// of JSON, which took 145 MiB to measure. The elements of a tuple column
	// are measured one at a time, as the driver reads them.
	control := strings.Repeat("\x01", 8192)
	pair := []gocql.ColumnInfo{{Name: "id", TypeInfo: gocql.NewNativeType(4, gocql.TypeInt, "")}, {Name: "pair", TypeInfo: gocql.TupleTypeInfo{Elems: slices.Repeat([]gocql.TypeInfo{text}, 500)}}}
	for _, tc := range []struct {
		name    string
		first   bool
		columns []gocql.ColumnInfo
		row     []any
		want    []any
	}{
		{"first row", true, columns(500), cells(500, control), append([]any{control, "…‹499 more cells›"}, cells(498, "…")...)},
		{"next row", false, columns(500), cells(500, control), nil},
		{"tuple column", true, pair, []any{1, cells(500, control)}, []any{1, "…‹1 more cell›"}},
	} {
		var p page
		if !tc.first {
			p.add([]any{"a"}, columns(1), 65536)
		}
		kept := false
		if grown := allocated(func() { kept = p.add(tc.row, tc.columns, 65536) }); grown > 4<<20 {
			t.Fatalf("%s: measured with %d MiB", tc.name, grown>>20)
		}
		if kept != tc.first || tc.first && (!slices.Equal(tc.row, tc.want) || p.bytes != int64(len(raw(tc.row)))) {
			t.Fatalf("%s: %v %.40v", tc.name, kept, tc.row[:2])
		}
	}
	// serve answers the statements that end with match with rows of an id
	// column and n columns like more, each cell holding cell.
	serve := func(match string, more column, n int, cell []byte, rows int) func(asked, *frame) bool {
		return func(r asked, b *frame) bool {
			if !strings.HasSuffix(r.q, match) {
				return false
			}
			list := []column{idColumn}
			for i := range n {
				list = append(list, column{fmt.Sprintf("%s%d", more.name, i), more.typ})
			}
			b.Buffer = *bytes.NewBuffer(make([]byte, 0, rows*n*(len(cell)+4)+n*64+1024))
			b.result(list, nil, rows, func(b *frame, i int) {
				b.i(4)
				b.i(i)
				for range n {
					b.i(len(cell))
					b.Write(cell)
				}
			})
			return true
		}
	}
	// Through a query, with the limits of a development connection. The
	// row of 200 cells of control characters takes 10 MB of JSON. The id and
	// 10 cells, with the text that the core shows for them, fit the room of a
	// first row, 512 KiB less its share for masking and the rest of the
	// answer, with a marker for every cell left out; the next call reads the
	// next row the same way.
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = (&fixture{answer: serve(" FROM demo.controls", column{"c", typeBytes(0xd)}, 200, []byte(control), 2)}).dial
	args := object{"statement": "SELECT * FROM demo.controls"}
	for i := range 2 {
		var res gpp.ToolResult
		// A call takes 10 MiB, most of it the frame and the cells; measuring
		// the whole row took 78 MiB.
		if grown := allocated(func() { res = fetch(t, w, limits, args) }); grown > 32<<20 {
			t.Fatalf("call %d took %d MiB", i, grown>>20)
		}
		want := append(append([]any{json.Number(strconv.Itoa(i))}, cells(10, control)...), "…‹190 more cells›")
		want = append(want, cells(189, "…")...)
		var rows [][]any
		decoder := json.NewDecoder(bytes.NewReader(raw(res.Table.Rows)))
		decoder.UseNumber()
		if err := decoder.Decode(&rows); err != nil || len(rows) != 1 || !slices.Equal(rows[0], want) || !res.Truncated || res.TruncatedReason != "size_limit" || (res.Table.NextCursor == "") != (i == 1) {
			t.Fatalf("call %d: %v %d rows, truncated %v", i, err, len(rows), res.Truncated)
		}
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != 1 {
			t.Fatalf("call %d: the core showed %d rows", i, len(seen.Table.Rows))
		}
		args["cursor"] = res.Table.NextCursor
	}
	// A lookup refuses a row larger than it reads, as it refuses more rows,
	// whatever the response limit: here, the system.local row of a draft's
	// connection test, which runs without approval. It took 319 MiB.
	secret := func(context.Context, string) (string, error) { return "demo-password", nil }
	draft := worker.Session{Dial: (&fixture{answer: serve("SELECT * FROM system.local", column{"c", typeBytes(0xd)}, 1000, []byte(control), 1)}).dial, Secret: secret}
	var r gpp.TestResult
	if grown := allocated(func() {
		r = testConnection(t.Context(), draft, gpp.TestParams{Connection: demo(), Limits: gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 20}})
	}); grown > 128<<20 {
		t.Fatalf("the connection test took %d MiB", grown>>20)
	}
	if r.OK || r.Error == nil || r.Error.Code != "cassandra.probe" || r.Error.Message != tooMuch.Error() {
		t.Fatal(r.Error)
	}
	// Rows of 2,500 columns. Small values stay whole, three rows in a call.
	// Cells of 20 characters, which a row shows twice, in JSON and as text
	// padded to the width of the column, fit a budget of 96,256 bytes only in
	// part: the first row is cut where a later row would stop. Either way,
	// the core shows every row that the call returns; kept whole, that row
	// would not fit the answer, and the core would leave it out.
	for _, tc := range []struct {
		name     string
		more     column
		cell     []byte
		limit    int64
		rows     int
		complete bool
	}{
		{"2,500 ints", column{"n", typeBytes(9)}, []byte{0, 0, 0, 42}, 512 << 10, 3, true},
		{"2,500 texts", column{"t", typeBytes(0xd)}, []byte(strings.Repeat("t", 20)), 128 << 10, 2, false},
	} {
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = (&fixture{answer: serve(" FROM demo.wide_rows", tc.more, 2500, tc.cell, tc.rows)}).dial
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: tc.limit}
		res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.wide_rows"})
		kept := len(res.Table.Rows)
		if tc.complete && (kept != tc.rows || res.Truncated) || !tc.complete && (kept != 1 || !res.Truncated) {
			t.Fatalf("%s: %d rows, truncated %v", tc.name, kept, res.Truncated)
		}
		for _, row := range res.Table.Rows {
			if cells := row.([]any); len(cells) != 2501 || strings.Contains(string(raw(row)), "more cells") == tc.complete {
				t.Fatalf("%s: %d cells, %.80s", tc.name, len(cells), raw(row))
			}
		}
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != kept || seen.Truncated != res.Truncated {
			t.Fatalf("%s: the core showed %d of %d rows", tc.name, len(seen.Table.Rows), kept)
		}
	}
}

// TestCutCurrentRow runs a conditional change that does not apply and whose
// current row, 2,500 cells of 20 characters, is larger than a response of 64
// KiB. The row is cut as the first row of a query is, the first cells whole
// and the next counting the rest, and the result says so in its flag and its
// text. Kept whole, the row would not fit the answer, and the core would leave
// out the whole result: the model would not see that the change did not
// apply. Within a response of 512 KiB, the row is whole.
func TestCutCurrentRow(t *testing.T) {
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	cell := strings.Repeat("t", 20)
	w.Dial = (&fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasPrefix(r.q, "UPDATE") || !strings.Contains(r.q, " demo.lwt ") {
			return false
		}
		list := []column{{"[applied]", typeBytes(4)}}
		for i := range 2500 {
			list = append(list, column{fmt.Sprintf("t%d", i), typeBytes(0xd)})
		}
		b.result(list, nil, 1, func(b *frame, i int) {
			b.i(1)
			b.WriteByte(0)
			for range 2500 {
				b.i(len(cell))
				b.WriteString(cell)
			}
		})
		return true
	}}).dial
	d := Drivers()["cassandra"]
	change := raw(object{"statement": "UPDATE demo.lwt SET v = 0x00 WHERE id = 1 IF EXISTS"})
	for _, size := range []int64{64 << 10, 512 << 10} {
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: size}
		approved, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: demo(), Call: gpp.ToolCall{Tool: execute, Arguments: change}, Limits: limits})
		if err != nil || approved.Preview == nil {
			t.Fatal(approved, err)
		}
		res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: execute, Arguments: change, Limits: limits, Approved: true, ApprovedPayload: approved.Preview.Payload})
		var outcome struct {
			Applied *bool
			Current map[string]any
		}
		if err != nil || json.Unmarshal(res.StructuredContent, &outcome) != nil || outcome.Applied == nil || *outcome.Applied || len(outcome.Current) != 2500 {
			t.Fatalf("%d KiB: %v, %d cells", size>>10, err, len(outcome.Current))
		}
		// The cells kept come first, whole; the next counts the cells left
		// out, which show as ….
		kept, counted, dots := 0, "", 0
		for i := range 2500 {
			switch v := outcome.Current[fmt.Sprintf("t%d", i)]; {
			case v == cell && counted == "":
				kept++
			case counted == "" && v == fmt.Sprintf("…‹%d more cells›", 2500-i):
				counted = v.(string)
			case counted != "" && v == "…":
				dots++
			default:
				t.Fatalf("%d KiB: cell %d is %v", size>>10, i, v)
			}
		}
		text := *res.Content[0].Text
		if size == 512<<10 {
			if kept != 2500 || res.Truncated || strings.Contains(text, "cut") {
				t.Fatalf("512 KiB: %d cells kept, truncated %v, %q", kept, res.Truncated, text)
			}
			continue
		}
		if kept < 1000 || counted == "" || kept+1+dots != 2500 || !res.Truncated || res.TruncatedReason != "size_limit" || text != "Condition did not hold for UPDATE on demo.lwt. The current row is cut to fit the size limit: select fewer of its columns to see the rest." || int64(len(res.StructuredContent)+len(text)) > size {
			t.Fatalf("64 KiB: %d cells kept, %q, %d …, truncated %v %q, %d bytes, %q", kept, counted, dots, res.Truncated, res.TruncatedReason, len(res.StructuredContent), text)
		}
		// The cells kept, each with its name as a key, and the markers of
		// the cells left out, each with its key too, fit the room of a first
		// row, and one more cell kept would not have: the braces, the
		// [applied] cell, and each cell after a comma. The room is the limit
		// less its share for masking and the rest of the answer, which names
		// the table twice.
		first := size - size/maskRoom - (restOfRecord + 2*int64(len("demo.lwt")))
		entry := func(i int, v string) int64 { return int64(len(`,"":`) + len(fmt.Sprint("t", i)) + len(raw(v))) }
		total := func(kept int) int64 {
			n := int64(len(`{}`) + len(`"[applied]":false`))
			for i := range 2500 {
				switch {
				case i < kept:
					n += entry(i, cell)
				case i == kept:
					n += entry(i, fmt.Sprintf("…‹%d more cells›", 2500-i))
				default:
					n += entry(i, "…")
				}
			}
			return n
		}
		if total(kept) > first || total(kept+1) <= first {
			t.Fatalf("64 KiB: %d cells kept, taking %d bytes of %d", kept, total(kept), first)
		}
		// The core shows the result as it is.
		if seen := delivered(t, res, limits); string(seen.StructuredContent) != string(res.StructuredContent) || *seen.Content[0].Text != text || !seen.Truncated || limit.Size(seen) > size {
			t.Fatalf("64 KiB: the core showed %d bytes: %q", len(seen.StructuredContent), *seen.Content[0].Text)
		}
	}
}

// delivered is what the model receives for a result: the result through the
// JSON of the protocol, which reads every number as a float64, and through
// the core's limiter.
func delivered(t *testing.T, res gpp.ToolResult, limits gpp.Limits) gpp.ToolResult {
	t.Helper()
	var back gpp.ToolResult
	if err := json.Unmarshal(raw(res), &back); err != nil {
		t.Fatal(err)
	}
	return limit.Limit(back, limits, 0)
}

// pages serves tables of numbered rows, paged by the offset of the next row,
// and records the page size of every request.
type pages struct {
	mu    sync.Mutex
	sizes map[string][]int
	// blob is the value of the v column of every row.
	blob []byte
	rows int
}

func typeBytes(ids ...int) []byte {
	var b []byte
	for _, id := range ids {
		b = binary.BigEndian.AppendUint16(b, uint16(id))
	}
	return b
}

type column struct {
	name string
	typ  []byte
}

var (
	idColumn   = column{"id", typeBytes(9)}
	bigColumns = []column{idColumn, {"v", typeBytes(3)}, {"pair", typeBytes(0x31, 2, 9, 0xd)}}
)

// result writes a ROWS result of columns of demo.big. state is the paging
// state of the next page, or nil on the last page.
func (b *frame) result(columns []column, state []byte, n int, row func(b *frame, i int)) {
	b.resultOf("big", columns, state, n, row)
}

// resultOf writes a ROWS result of columns of demo.table.
func (b *frame) resultOf(table string, columns []column, state []byte, n int, row func(b *frame, i int)) {
	b.i(2)
	flags := 0
	if state != nil {
		flags = 2
	}
	b.i(flags)
	b.i(len(columns))
	if state != nil {
		b.i(len(state))
		b.Write(state)
	}
	for _, c := range columns {
		b.text("demo")
		b.text(table)
		b.text(c.name)
		b.Write(c.typ)
	}
	b.i(n)
	for i := range n {
		row(b, i)
	}
}

func (g *pages) answer(r asked, b *frame) bool {
	if strings.HasPrefix(r.q, "UPDATE") && strings.Contains(r.q, " demo.big ") {
		// A conditional change whose answer holds a list cut short.
		g.mu.Lock()
		g.sizes["update"] = append(g.sizes["update"], r.size)
		g.mu.Unlock()
		b.result([]column{{"[applied]", typeBytes(4)}, {"tags", typeBytes(0x20, 9)}}, nil, 1, func(b *frame, i int) {
			b.i(1)
			b.WriteByte(1)
			b.i(8)
			b.i(1)
			b.i(100)
		})
		return true
	}
	_, table, ok := strings.Cut(r.q, "FROM demo.")
	if !ok {
		return false
	}
	table, _, _ = strings.Cut(table, " ")
	from := 0
	if len(r.state) == 4 {
		from = int(binary.BigEndian.Uint32(r.state))
	}
	g.mu.Lock()
	g.sizes[table] = append(g.sizes[table], r.size)
	g.mu.Unlock()
	next := func(n int) []byte {
		if from+n >= g.rows {
			return nil
		}
		return binary.BigEndian.AppendUint32(nil, uint32(from+n))
	}
	switch table {
	case "big":
		n := max(0, min(r.size, g.rows-from))
		b.result(bigColumns, next(n), n, func(b *frame, i int) {
			id := from + i
			b.i(4)
			b.i(id)
			b.i(len(g.blob))
			b.Write(g.blob)
			b.i(13)
			b.i(4)
			b.i(id)
			b.i(1)
			b.WriteString("x")
		})
	case "wide":
		// An id and 4,095 null columns: about 20 KB of JSON a row, and 28 KB
		// of text in a table.
		columns := []column{{"id", typeBytes(9)}}
		for i := range 4095 {
			columns = append(columns, column{fmt.Sprintf("c%d", i), typeBytes(9)})
		}
		n := max(0, min(r.size, g.rows-from))
		b.result(columns, next(n), n, func(b *frame, i int) {
			b.i(4)
			b.i(from + i)
			for range 4095 {
				b.i(-1)
			}
		})
	case "empty":
		// Every page is empty but announces another.
		b.result([]column{idColumn}, binary.BigEndian.AppendUint32(nil, uint32(from+1)), 0, nil)
	case "shift":
		// The second page describes another column.
		columns := []column{idColumn}
		if from > 0 {
			columns = append(columns, column{"extra", typeBytes(9)})
		}
		b.result(columns, next(3), 3, func(b *frame, i int) {
			for range columns {
				b.i(4)
				b.i(from + i)
			}
		})
	case "bad":
		b.result([]column{idColumn}, nil, 1, func(b *frame, i int) {
			b.i(3)
			b.WriteString("abc")
		})
	default:
		return false
	}
	return true
}

func (g *pages) asked(table string) []int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]int(nil), g.sizes[table]...)
}

// session returns a worker session on a fixture with g, and an in-memory
// cursor store. sealed lets a test read and plant cursors.
func (g *pages) session(t *testing.T) (worker.Session, map[string]json.RawMessage) {
	server := &fixture{answer: g.answer}
	var mu sync.Mutex
	sealed := map[string]json.RawMessage{}
	return worker.Session{
		Dial: server.dial,
		Secret: func(context.Context, string) (string, error) {
			return "demo-password", nil
		},
		Seal: func(_ context.Context, kind string, v json.RawMessage, _ int64) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			id := strconv.Itoa(len(sealed))
			sealed[id] = v
			return id, nil
		},
		Open: func(_ context.Context, kind, id string) (json.RawMessage, error) {
			mu.Lock()
			defer mu.Unlock()
			if v, ok := sealed[id]; ok {
				return v, nil
			}
			return nil, errors.New("unknown cursor")
		},
	}, sealed
}

func call(t *testing.T, w worker.Session, limits gpp.Limits, args object) (gpp.ToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	return Drivers()["cassandra"].Execute(ctx, w, gpp.ExecuteParams{Connection: demo(), Tool: query, Arguments: raw(args), Limits: limits})
}

// fetch runs a query that must succeed.
func fetch(t *testing.T, w worker.Session, limits gpp.Limits, args object) gpp.ToolResult {
	t.Helper()
	res, err := call(t, w, limits, args)
	if err != nil || res.Table == nil {
		t.Fatal(res, err)
	}
	return res
}

// ids returns the id column of the rows of a result.
func ids(t *testing.T, res gpp.ToolResult) []int {
	t.Helper()
	out := []int{}
	for _, row := range res.Table.Rows {
		id, err := strconv.Atoi(fmt.Sprint(row.([]any)[0]))
		if err != nil {
			t.Fatal(row)
		}
		out = append(out, id)
	}
	return out
}

func checkSizes(t *testing.T, sizes []int) {
	t.Helper()
	if len(sizes) == 0 {
		t.Fatal("no request")
	}
	for _, n := range sizes {
		if n < 1 || n > 1000 {
			t.Fatalf("asked for a page of %d rows", n)
		}
	}
}

func TestDeepCursorOverLargeRows(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, blob: bytes.Repeat([]byte{0xab}, 10<<10), rows: 20100}
	w, sealed := g.session(t)
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
	statement := "SELECT id, v, pair FROM demo.big"
	res := fetch(t, w, limits, object{"statement": statement, "limit": 10})
	if res.Table.NextCursor == "" || fmt.Sprint(ids(t, res)) != "[0 1 2 3 4 5 6 7 8 9]" {
		t.Fatal(res)
	}
	// A cursor 19,990 rows in, as earlier versions issued them: the rows
	// before it are read in pages of at most 1000 and dropped.
	var deep cursor
	if err := json.Unmarshal(sealed[strings.TrimPrefix(res.Table.NextCursor, "cs1.")], &deep); err != nil {
		t.Fatal(err)
	}
	sealed["deep"] = raw(cursor{Hash: deep.Hash, Skip: 19990})
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	res = fetch(t, w, limits, object{"statement": statement, "limit": 10, "cursor": "cs1.deep"})
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if fmt.Sprint(ids(t, res)) != "[19990 19991 19992 19993 19994 19995 19996 19997 19998 19999]" || res.Table.NextCursor == "" {
		t.Fatal(res)
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 400<<20 {
		t.Fatalf("the call allocated %d MiB", grown>>20)
	}
	res = fetch(t, w, limits, object{"statement": statement, "limit": 10, "cursor": res.Table.NextCursor})
	if fmt.Sprint(ids(t, res)) != "[20000 20001 20002 20003 20004 20005 20006 20007 20008 20009]" {
		t.Fatal(res)
	}
	if row := res.Table.Rows[0].([]any); fmt.Sprint(row[2]) != "[20000 x]" || !strings.HasSuffix(fmt.Sprint(row[1]), "…‹10240 bytes›") {
		t.Fatal(row)
	}
	checkSizes(t, g.asked("big"))
}

func TestTwentyThousandRows(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, blob: bytes.Repeat([]byte{0xcd}, 4<<10), rows: 20000}
	w, _ := g.session(t)
	statement := "SELECT id, v, pair FROM demo.big"
	// Two calls, when the limits allow 20,000 rows and 32 MiB: the rows take
	// about 16 MB of the answer, their text in the table included, and 11 MB
	// of JSON in the frame that carries the result to the core, which holds 8
	// MiB at most. The first call returns the rows that fit the frame, and
	// the second the rest, fetching again the page where the first stopped.
	args := object{"statement": statement, "limit": 20000}
	read := 0
	for call := range 2 {
		res := fetch(t, w, gpp.Limits{MaxRows: 20000, MaxCellChars: 8192, MaxResponseBytes: 32 << 20}, args)
		if frame := int64(len(raw(res.Table))); frame > frameRoom+1<<10 || call == 0 && (frame < frameRoom-8<<10 || !res.Truncated || res.Table.NextCursor == "") || call == 1 && (res.Truncated || res.Table.NextCursor != "") {
			t.Fatalf("call %d: %d rows in %d bytes, truncated %v, cursor %q", call, len(res.Table.Rows), frame, res.Truncated, res.Table.NextCursor)
		}
		for _, id := range ids(t, res) {
			if id != read {
				t.Fatalf("row %d has id %d", read, id)
			}
			read++
		}
		args["cursor"] = res.Table.NextCursor
	}
	if sizes := g.asked("big"); read != 20000 || len(sizes) != 21 {
		t.Fatalf("%d rows in %d requests", read, len(sizes))
	}
	// Calls within the default limits of a development connection, each cut
	// by the response size, read every row once.
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
	next, calls := 0, 0
	args = object{"statement": statement, "limit": 1000}
	for {
		calls++
		res := fetch(t, w, limits, args)
		for _, id := range ids(t, res) {
			if id != next {
				t.Fatalf("call %d: id %d, want %d", calls, id, next)
			}
			next++
		}
		if res.Table.NextCursor == "" {
			break
		}
		if !res.Truncated || len(res.Table.Rows) == 0 || calls > 100 {
			t.Fatalf("call %d: %d rows, truncated %v", calls, len(res.Table.Rows), res.Truncated)
		}
		args["cursor"] = res.Table.NextCursor
	}
	if next != 20000 {
		t.Fatalf("read %d rows in %d calls", next, calls)
	}
	checkSizes(t, g.asked("big"))
}

func TestCursorWalk(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, blob: bytes.Repeat([]byte{1}, 200), rows: 5000}
	w, _ := g.session(t)
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	args := object{"statement": "SELECT id, v, pair FROM demo.big"}
	next, calls := 0, 0
	for {
		calls++
		args["limit"] = []int{7, 100, 1000, 333, 999, 1}[calls%6]
		res := fetch(t, w, limits, args)
		for _, id := range ids(t, res) {
			if id != next {
				t.Fatalf("call %d: id %d, want %d", calls, id, next)
			}
			next++
		}
		if res.Table.NextCursor == "" || calls > 200 {
			break
		}
		args["cursor"] = res.Table.NextCursor
	}
	if next != 5000 {
		t.Fatalf("read %d rows in %d calls", next, calls)
	}
	checkSizes(t, g.asked("big"))
}

// TestWideRowsStopAtTheBudget reads rows of 4,096 columns. A row takes about
// 20 KB of JSON and 28 KB of text in the table, and the names and types of the
// columns take 84 KB, so 6 rows fit the budget of 391,168 bytes, and the core
// shows them all.
func TestWideRowsStopAtTheBudget(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, rows: 1000}
	w, _ := g.session(t)
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
	statement := "SELECT * FROM demo.wide"
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	res := fetch(t, w, limits, object{"statement": statement, "limit": 1000})
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if fmt.Sprint(ids(t, res)) != "[0 1 2 3 4 5]" || !res.Truncated || res.Table.NextCursor == "" {
		t.Fatal(len(res.Table.Rows), res.Truncated)
	}
	if seen := delivered(t, res, limits); len(seen.Table.Rows) != 6 {
		t.Fatalf("the core showed %d rows", len(seen.Table.Rows))
	}
	// The page takes 16 MiB on each side of the connection. Decoding all of
	// its rows would take about 300 MiB more.
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 200<<20 {
		t.Fatalf("the call allocated %d MiB", grown>>20)
	}
	res = fetch(t, w, limits, object{"statement": statement, "limit": 1000, "cursor": res.Table.NextCursor})
	if fmt.Sprint(ids(t, res)) != "[6 7 8 9 10 11]" {
		t.Fatal(len(res.Table.Rows))
	}
	checkSizes(t, g.asked("wide"))
}

func TestEmptyPagesEndTheCall(t *testing.T) {
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	res := fetch(t, w, gpp.Limits{MaxRows: 1000, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id FROM demo.empty"})
	if len(res.Table.Rows) != 0 || res.Table.NextCursor == "" || res.Truncated {
		t.Fatal(res)
	}
	if sizes := g.asked("empty"); len(sizes) != 64 {
		t.Fatalf("%d requests", len(sizes))
	}
}

func TestTraceOnlyTheFirstPage(t *testing.T) {
	g := &pages{sizes: map[string][]int{}}
	server := &fixture{answer: g.answer}
	w := worker.Session{Dial: server.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }, Seal: func(context.Context, string, json.RawMessage, int64) (string, error) {
		return "sealed", nil
	}}
	d := Drivers()["cassandra"]
	args := raw(object{"statement": "SELECT id FROM demo.empty LIMIT 5", "trace": true})
	view := d.Preview(gpp.DescribeActionParams{Connection: demo(), Call: gpp.ToolCall{Tool: query, Arguments: args}})
	res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: query, Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 64 << 10}, Approved: true, ApprovalID: "yes", ApprovedPayload: view.Payload})
	if err != nil || res.Table == nil || res.Table.NextCursor == "" || len(g.asked("empty")) != 64 || server.traced.Load() != 1 {
		t.Fatal(res, err, len(g.asked("empty")), server.traced.Load())
	}
}

func TestRowCap(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, blob: []byte{1}, rows: 20005}
	w, _ := g.session(t)
	res := fetch(t, w, gpp.Limits{MaxRows: 30000, MaxResponseBytes: 16 << 20}, object{"statement": "SELECT id, v, pair FROM demo.big", "limit": 25000})
	if len(res.Table.Rows) != 20000 || res.Table.NextCursor == "" || res.Truncated {
		t.Fatal(len(res.Table.Rows), res.Table.NextCursor)
	}
}

func TestMismatchedRows(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, rows: 100}
	w, _ := g.session(t)
	limits := gpp.Limits{MaxRows: 1000, MaxResponseBytes: 64 << 10}
	if _, err := call(t, w, limits, object{"statement": "SELECT * FROM demo.bad", "limit": 10}); err == nil || err.Error() != badCell.Error() {
		t.Fatal(err)
	}
	// Once a change was sent, a malformed answer leaves its outcome unknown.
	d := Drivers()["cassandra"]
	args := raw(object{"statement": "UPDATE demo.big SET v = 0x00 WHERE id = 1 IF EXISTS"})
	approved, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: demo(), Call: gpp.ToolCall{Tool: execute, Arguments: args}, Limits: limits})
	if err != nil || approved.Preview == nil {
		t.Fatal(approved, err)
	}
	_, err = d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: execute, Arguments: args, Limits: limits, Approved: true, ApprovedPayload: approved.Preview.Payload})
	if err == nil || err.Error() != unknown.Error() || len(g.asked("update")) != 1 {
		t.Fatal(err, g.asked("update"))
	}
}

func TestLookupsStopAt16MiB(t *testing.T) {
	name := strings.Repeat("k", 8000)
	var bad atomic.Bool
	server := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT keyspace_name, replication FROM system_schema.keyspaces" {
			return false
		}
		if bad.Load() {
			b.result([]column{{"keyspace_name", typeBytes(9)}}, nil, 1, func(b *frame, i int) {
				b.i(3)
				b.WriteString("abc")
			})
			return true
		}
		from := 0
		if len(r.state) == 4 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		var state []byte
		if from+r.size < 3000 {
			state = binary.BigEndian.AppendUint32(nil, uint32(from+r.size))
		}
		b.result([]column{{"keyspace_name", typeBytes(0xd)}}, state, r.size, func(b *frame, i int) {
			b.i(len(name))
			b.WriteString(name)
		})
		return true
	}}
	w := worker.Session{Dial: server.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	p := gpp.ExecuteParams{Connection: demo(), Tool: list, Arguments: raw(object{}), Limits: gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}}
	if _, err := Drivers()["cassandra"].Execute(t.Context(), w, p); err == nil || err.Error() != tooMuch.Error() {
		t.Fatal(err)
	}
	bad.Store(true)
	if _, err := Drivers()["cassandra"].Execute(t.Context(), w, p); err == nil || err.Error() != badCell.Error() {
		t.Fatal(err)
	}
}

// changed serves the table demo.<table>. Its first page holds firstRows rows
// under first and its second and last page 3 rows under second, of the table
// source, as a SELECT * returns when the table changes between two requests.
// An int cell holds its row number and a text cell its column's name and row
// number, so a row shown under the other page's names gives itself away.
func changed(table string, first, second []column, source string, firstRows int, requests *atomic.Int32) func(r asked, b *frame) bool {
	return func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo."+table) {
			return false
		}
		requests.Add(1)
		columns, from, n, state, of := first, 0, firstRows, binary.BigEndian.AppendUint32(nil, uint32(firstRows)), "big"
		if len(r.state) > 0 {
			columns, from, n, state, of = second, firstRows, 3, nil, source
		}
		b.resultOf(of, columns, state, n, func(b *frame, i int) {
			for _, c := range columns {
				if c.typ[1] == 9 {
					b.i(4)
					b.i(from + i)
				} else {
					v := fmt.Sprintf("%s-%d", c.name, from+i)
					b.i(len(v))
					b.WriteString(v)
				}
			}
		})
		return true
	}
}

// shows describes the columns and rows of a result.
func shows(res gpp.ToolResult) string {
	var columns []string
	for _, c := range res.Table.Columns {
		columns = append(columns, c.Name+":"+c.Type+"@"+c.SourceTable)
	}
	return fmt.Sprint(columns, res.Table.Rows)
}

// TestColumnsChangeBetweenPages reads a result whose columns change between
// two pages of one call. The rows kept so far end the call, and the next call
// starts at the changed page with its own columns.
func TestColumnsChangeBetweenPages(t *testing.T) {
	text := func(name string) column { return column{name, typeBytes(0xd)} }
	number := func(name string) column { return column{name, typeBytes(9)} }
	for _, tc := range []struct {
		name          string
		first, second []column
		source        string
		firstRows     int
		calls         []string
		// requests counts those of every call: a call that ends at a
		// change has fetched the changed page, and the next fetches it
		// again.
		requests int32
	}{
		// DROP c1 and ADD c9 keep the number of columns.
		{"renamed", []column{number("id"), text("c1"), text("c2")}, []column{number("id"), text("c2"), text("c9")}, "big", 3, []string{
			"[id:int@big c1:text@big c2:text@big] [[0 c1-0 c2-0] [1 c1-1 c2-1] [2 c1-2 c2-2]]",
			"[id:int@big c2:text@big c9:text@big] [[3 c2-3 c9-3] [4 c2-4 c9-4] [5 c2-5 c9-5]]",
		}, 3},
		{"added", []column{number("id")}, []column{number("id"), text("extra")}, "big", 3, []string{
			"[id:int@big] [[0] [1] [2]]",
			"[id:int@big extra:text@big] [[3 extra-3] [4 extra-4] [5 extra-5]]",
		}, 3},
		{"retyped", []column{number("id"), number("v")}, []column{number("id"), text("v")}, "big", 3, []string{
			"[id:int@big v:int@big] [[0 0] [1 1] [2 2]]",
			"[id:int@big v:text@big] [[3 v-3] [4 v-4] [5 v-5]]",
		}, 3},
		{"from another table", []column{number("id")}, []column{number("id")}, "other", 3, []string{
			"[id:int@big] [[0] [1] [2]]",
			"[id:int@other] [[3] [4] [5]]",
		}, 3},
		// With no row kept yet, the call takes the new columns.
		{"after an empty page", []column{number("id")}, []column{number("id"), text("extra")}, "big", 0, []string{
			"[id:int@big extra:text@big] [[0 extra-0] [1 extra-1] [2 extra-2]]",
		}, 2},
	} {
		var requests atomic.Int32
		g := &pages{sizes: map[string][]int{}}
		w, sealed := g.session(t)
		w.Dial = (&fixture{answer: changed("t", tc.first, tc.second, tc.source, tc.firstRows, &requests)}).dial
		args := object{"statement": "SELECT * FROM demo.t", "limit": 10}
		var calls []string
		for len(calls) < 3 {
			res := fetch(t, w, gpp.Limits{MaxRows: 1000, MaxResponseBytes: 64 << 10}, args)
			calls = append(calls, shows(res))
			if res.Table.NextCursor == "" {
				break
			}
			// The next call starts at the changed page.
			var next cursor
			if err := json.Unmarshal(sealed[strings.TrimPrefix(res.Table.NextCursor, "cs1.")], &next); err != nil || fmt.Sprint(next.State, next.Skip) != fmt.Sprint([]byte{0, 0, 0, byte(tc.firstRows)}, 0) {
				t.Fatalf("%s: %+v %v", tc.name, next, err)
			}
			args["cursor"] = res.Table.NextCursor
		}
		if !slices.Equal(calls, tc.calls) || requests.Load() != tc.requests {
			t.Errorf("%s: %d requests\n%s", tc.name, requests.Load(), strings.Join(calls, "\n"))
		}
	}
	// One more column from the fourth row on, over pages of 3.
	g := &pages{sizes: map[string][]int{}, rows: 9}
	w, _ := g.session(t)
	limits := gpp.Limits{MaxRows: 1000, MaxResponseBytes: 64 << 10}
	res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.shift", "limit": 10})
	if got := shows(res); got != "[id:int@big] [[0] [1] [2]]" || res.Table.NextCursor == "" {
		t.Fatal(got)
	}
	res = fetch(t, w, limits, object{"statement": "SELECT * FROM demo.shift", "limit": 10, "cursor": res.Table.NextCursor})
	if got := shows(res); got != "[id:int@big extra:int@big] [[3 3] [4 4] [5 5] [6 6] [7 7] [8 8]]" || res.Table.NextCursor != "" {
		t.Fatal(got)
	}
	// A failed request has no columns either. It fails the call as before,
	// rather than passing for a change of columns, and the guard says why.
	var requests atomic.Int32
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.failing") {
			return false
		}
		if requests.Add(1) == 1 {
			b.result([]column{idColumn}, []byte{0, 0, 0, 3}, 3, func(b *frame, i int) {
				b.i(4)
				b.i(i)
			})
		}
		// Later replies have no body, which the driver cannot read.
		return true
	}}
	w.Dial = server.dial
	if _, err := call(t, w, limits, object{"statement": "SELECT * FROM demo.failing", "limit": 10}); !errors.Is(err, errProtocol) || requests.Load() != 2 {
		t.Fatal(err, requests.Load())
	}
}

// endless answers match with empty pages that each announce another, as a
// hostile server can, and counts the requests.
func endless(match string, requests *atomic.Int64) *fixture {
	return &fixture{answer: func(r asked, b *frame) bool {
		if r.q != match {
			return false
		}
		n := requests.Add(1)
		b.result([]column{idColumn}, binary.BigEndian.AppendUint32(nil, uint32(n)), 0, nil)
		return true
	}}
}

// TestLookupsPageByHand answers lookups with empty pages that never end. When
// the driver paged, each page took another stack frame until the deadline.
func TestLookupsPageByHand(t *testing.T) {
	limits := gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	secret := func(context.Context, string) (string, error) { return "demo-password", nil }
	// The first lookup of a connection test, which a draft runs without
	// approval.
	var requests atomic.Int64
	w := worker.Session{Dial: endless("SELECT * FROM system.local", &requests).dial, Secret: secret}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := testConnection(ctx, w, gpp.TestParams{Connection: demo(), Limits: limits})
	runtime.ReadMemStats(&after)
	if r.OK || r.Error == nil || r.Error.Code != "cassandra.probe" || r.Error.Message != tooManyPages.Error() || requests.Load() != maxPages {
		t.Fatal(r.Error, requests.Load())
	}
	if grown := int64(after.StackInuse) - int64(before.StackInuse); grown > 16<<20 {
		t.Fatalf("the stack grew by %d MiB", grown>>20)
	}
	// A malformed row is reported as one too, not as a server that did not
	// answer.
	malformed := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT * FROM system.local" {
			return false
		}
		b.result([]column{idColumn}, nil, 1, func(b *frame, i int) {
			b.i(3)
			b.WriteString("abc")
		})
		return true
	}}
	w = worker.Session{Dial: malformed.dial, Secret: secret}
	if r := testConnection(ctx, w, gpp.TestParams{Connection: demo(), Limits: limits}); r.OK || r.Error == nil || r.Error.Message != badCell.Error() {
		t.Fatal(r.Error)
	}
	// The tools and the health check read the same way.
	for _, tc := range []struct {
		tool, match string
		args        object
	}{
		{list, "SELECT keyspace_name, replication FROM system_schema.keyspaces", object{}},
		{describe, "SELECT * FROM system_schema.tables WHERE keyspace_name = ? AND table_name = ?", object{"table": "demo.records"}},
		{cluster, "SELECT host_id, data_center, schema_version FROM system.local", object{}},
		{"health", "SELECT release_version FROM system.local", nil},
	} {
		var requests atomic.Int64
		w := worker.Session{Dial: endless(tc.match, &requests).dial, Secret: secret}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		var err error
		if tc.args == nil {
			err = errors.New(health(ctx, w, gpp.TestParams{Connection: demo(), Limits: limits}).Message)
		} else {
			_, err = Drivers()["cassandra"].Execute(ctx, w, gpp.ExecuteParams{Connection: demo(), Tool: tc.tool, Arguments: raw(tc.args), Limits: limits})
		}
		cancel()
		if err == nil || err.Error() != tooManyPages.Error() || requests.Load() != maxPages {
			t.Errorf("%s: %v after %d requests", tc.tool, err, requests.Load())
		}
	}
}

// TestLookupPages reads a catalog of 2,500 tables in pages. The later pages put
// another column first, and every row is named after its own page.
func TestLookupPages(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	server := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT * FROM system_schema.tables" {
			return false
		}
		mu.Lock()
		sizes = append(sizes, r.size)
		mu.Unlock()
		from := 0
		if len(r.state) == 4 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		n := min(r.size, 2500-from)
		var state []byte
		if from+n < 2500 {
			state = binary.BigEndian.AppendUint32(nil, uint32(from+n))
		}
		columns := []column{{"table_name", typeBytes(0xd)}}
		if from > 0 {
			columns = []column{{"keyspace_name", typeBytes(0xd)}, {"table_name", typeBytes(0xd)}}
		}
		b.result(columns, state, n, func(b *frame, i int) {
			for _, c := range columns {
				v := fmt.Sprintf("%s-%d", c.name, from+i)
				b.i(len(v))
				b.WriteString(v)
			}
		})
		return true
	}}
	w := worker.Session{Dial: server.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	s, _ := parseSettings(demo(), false)
	c, err := open(t.Context(), w, demo(), s, gpp.Limits{MaxRows: 100, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	asked := func() string {
		mu.Lock()
		defer mu.Unlock()
		out := fmt.Sprint(sizes)
		sizes = nil
		return out
	}
	rows, err := c.read("SELECT * FROM system_schema.tables", 20000)
	if got := asked(); err != nil || len(rows) != 2500 || got != "[1000 1000 1000]" {
		t.Fatal(len(rows), err, got)
	}
	for i, row := range rows {
		ks, has := row["keyspace_name"]
		if row["table_name"] != fmt.Sprintf("table_name-%d", i) || has != (i >= 1000) || has && ks != fmt.Sprintf("keyspace_name-%d", i) {
			t.Fatalf("row %d: %v", i, row)
		}
	}
	// A lookup asks for no more rows than it keeps, and stops once it has them.
	rows, err = c.read("SELECT * FROM system_schema.tables", 5)
	if got := asked(); err != nil || len(rows) != 5 || got != "[5]" {
		t.Fatal(len(rows), err, got)
	}
	rows, err = c.read("SELECT * FROM system_schema.tables", 1500)
	if got := asked(); err != nil || len(rows) != 1500 || got != "[1000 500]" {
		t.Fatal(len(rows), err, got)
	}
}

// TestWarningsAcrossPages sends warnings on every page of one call. A warning
// that repeats is kept once, at most five are kept, and each is cut at 500
// characters.
func TestWarningsAcrossPages(t *testing.T) {
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.warned") {
			return false
		}
		from := 0
		if len(r.state) == 4 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		warnings := []string{"Read 100 live rows and 5000 tombstone cells", fmt.Sprintf("page %d", from)}
		if from == 0 {
			warnings = append(warnings, strings.Repeat("€", 600))
		}
		b.warn(warnings...)
		var state []byte
		if from < 5 {
			state = binary.BigEndian.AppendUint32(nil, uint32(from+1))
		}
		b.result([]column{idColumn}, state, 1, func(b *frame, i int) {
			b.i(4)
			b.i(from)
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	res := fetch(t, w, gpp.Limits{MaxRows: 100, MaxResponseBytes: 64 << 10}, object{"statement": "SELECT id FROM demo.warned", "limit": 10})
	var facts struct{ Warnings []string }
	if err := json.Unmarshal(res.StructuredContent, &facts); err != nil || fmt.Sprint(ids(t, res)) != "[0 1 2 3 4 5]" {
		t.Fatal(err, ids(t, res))
	}
	want := []string{"Read 100 live rows and 5000 tombstone cells", "page 0", strings.Repeat("€", 500) + "…‹600 characters›", "page 1", "page 2"}
	if !slices.Equal(facts.Warnings, want) {
		t.Fatalf("%q", facts.Warnings)
	}
}

// TestDeepestCursor opens the deepest cursor that a call accepts, 19,999 rows
// in, with the largest limit: the call drops those rows as they arrive and
// returns the 20,000 after them within the bound on requests.
func TestDeepestCursor(t *testing.T) {
	g := &pages{sizes: map[string][]int{}, blob: []byte{1}, rows: 50000}
	w, sealed := g.session(t)
	limits := gpp.Limits{MaxRows: 20000, MaxCellChars: 8192, MaxResponseBytes: 64 << 20}
	statement := "SELECT id, v, pair FROM demo.big"
	res := fetch(t, w, limits, object{"statement": statement, "limit": 1})
	var first cursor
	if err := json.Unmarshal(sealed[strings.TrimPrefix(res.Table.NextCursor, "cs1.")], &first); err != nil {
		t.Fatal(err)
	}
	sealed["deepest"] = raw(cursor{Hash: first.Hash, Skip: 19999})
	before := len(g.asked("big"))
	res = fetch(t, w, limits, object{"statement": statement, "limit": 20000, "cursor": "cs1.deepest"})
	got := ids(t, res)
	if requests := len(g.asked("big")) - before; len(got) != 20000 || requests > 40 || res.Table.NextCursor == "" || res.Truncated {
		t.Fatal(len(got), requests)
	}
	for i, id := range got {
		if id != 19999+i {
			t.Fatalf("row %d has id %d", i, id)
		}
	}
	checkSizes(t, g.asked("big"))
}
