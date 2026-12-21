package cassandra

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/worker"
)

// rowsOf serves the rows of demo.name, each its cells with nil for null, a
// page at a time: the paging state is the index of the next row.
func rowsOf(name string, cols []column, rows [][][]byte) *fixture {
	return &fixture{answer: func(r asked, b *frame) bool {
		if !strings.Contains(r.q, " FROM demo."+name) {
			return false
		}
		from := 0
		if len(r.state) == 4 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		n := max(0, min(r.size, len(rows)-from))
		var next []byte
		if from+n < len(rows) {
			next = binary.BigEndian.AppendUint32(nil, uint32(from+n))
		}
		size := 0
		for _, row := range rows[from : from+n] {
			for _, cell := range row {
				size += 4 + len(cell)
			}
		}
		b.Grow(size + len(cols)*64 + 1024)
		b.resultOf(name, cols, next, n, func(b *frame, i int) {
			for _, cell := range rows[from+i] {
				if cell == nil {
					b.i(-1)
					continue
				}
				b.i(len(cell))
				b.Write(cell)
			}
		})
		return true
	}}
}

// sensor is a column name of 40 characters.
func sensor(i int) string { return fmt.Sprintf("measurement_value_for_sensor_%011d", i) }

// TestMarkupRowsCountAsTheCoreWrites reads a row of 18 cells of 8,192
// characters of markup, whose <, > and & encoding/json writes in six bytes and
// the core in one. The core writes the row in 155 KB, which fits a response
// of 256 KiB, and the row comes whole; counted as encoding/json writes it,
// 516 KB, it was cut to 6 cells.
func TestMarkupRowsCountAsTheCoreWrites(t *testing.T) {
	cell := strings.Repeat("<b>x</b>", 1024)
	cols := []column{idColumn}
	row := [][]byte{binary.BigEndian.AppendUint32(nil, 1)}
	for i := range 18 {
		cols = append(cols, column{fmt.Sprintf("body%d", i), typeBytes(0xd)})
		row = append(row, []byte(cell))
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("docs", cols, [][][]byte{row}).dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 256 << 10}
	res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.docs"})
	want := append([]any{json.Number("1")}, slices.Repeat([]any{cell}, 18)...)
	seen := delivered(t, res, limits)
	if res.Truncated || len(seen.Table.Rows) != 1 || seen.Truncated || !slices.Equal(numbered(t, seen.Table.Rows[0]), want) {
		t.Fatalf("truncated %v; the core showed %d rows", res.Truncated, len(seen.Table.Rows))
	}
}

// numbered returns the cells of a row read back with numbers as json.Number.
func numbered(t *testing.T, row any) []any {
	t.Helper()
	var cells []any
	decoder := json.NewDecoder(bytes.NewReader(raw(row)))
	decoder.UseNumber()
	if err := decoder.Decode(&cells); err != nil {
		t.Fatal(err)
	}
	return cells
}

// TestFrameBoundsMarkupRows reads 30 rows of 8 cells of 8,192 < at a response
// limit of 32 MiB. The core writes a row in 67 KB, and encoding/json, which
// carries the result to the core, in 393 KB: the frame, at most 8 MiB, ends
// the call after 21 rows, long before the response limit would, and the
// next call reads on from there.
func TestFrameBoundsMarkupRows(t *testing.T) {
	cell := []byte(strings.Repeat("<", 8192))
	cols := []column{idColumn}
	for i := range 8 {
		cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
	}
	var rows [][][]byte
	for id := range 30 {
		row := [][]byte{binary.BigEndian.AppendUint32(nil, uint32(id))}
		for range 8 {
			row = append(row, cell)
		}
		rows = append(rows, row)
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("markup", cols, rows).dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 32 << 20}
	args := object{"statement": "SELECT * FROM demo.markup"}
	var got []int
	for i := range 2 {
		res := fetch(t, w, limits, args)
		got = append(got, ids(t, res)...)
		// The columns and the rows, as add counts them in the frame, fit
		// frameRoom, and one more row would not have.
		frame := int64(len(raw(res.Table.Columns)) - 2 + len(raw(res.Table.Rows)) - 2)
		one := int64(len(raw(res.Table.Rows[0])) + 1)
		if len(raw(res)) > gpp.MaxFrameBytes || frame > frameRoom || i == 0 && (frame+one <= frameRoom || !res.Truncated || res.Table.NextCursor == "") {
			t.Fatalf("call %d: %d rows in a frame of %d bytes, rows and columns %d, truncated %v", i, len(res.Table.Rows), len(raw(res)), frame, res.Truncated)
		}
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != len(res.Table.Rows) {
			t.Fatalf("call %d: the core showed %d of %d rows", i, len(seen.Table.Rows), len(res.Table.Rows))
		}
		if res.Table.NextCursor == "" {
			break
		}
		args["cursor"] = res.Table.NextCursor
	}
	want := make([]int, 30)
	for i := range want {
		want[i] = i
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rows %v", got)
	}
	// The frame also carries the cursor and the warnings, which frameRoom
	// leaves room for: rows of 8.4 KB in JSON fill the frame to its room,
	// with a cursor of a paging state of 6,000 bytes and five warnings of
	// 600 €, and the result stays within the frame.
	cell = []byte(strings.Repeat("<", 1400))
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.filled") {
			return false
		}
		var warnings []string
		for i := range 5 {
			warnings = append(warnings, fmt.Sprintf("%d %s", i, strings.Repeat("€", 600)))
		}
		b.warn(warnings...)
		from := 0
		if len(r.state) > 0 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		// Pages of 500 rows: the call stops in the second, whose state the
		// cursor holds.
		n := min(r.size, 500)
		b.Grow(n*(len(cell)+16) + 8192)
		b.result([]column{idColumn, {"v", typeBytes(0xd)}}, append(binary.BigEndian.AppendUint32(nil, uint32(from+n)), make([]byte, 5996)...), n, func(b *frame, i int) {
			b.i(4)
			b.i(from + i)
			b.i(len(cell))
			b.Write(cell)
		})
		return true
	}}
	res := fetch(t, sealing(server), limits, object{"statement": "SELECT id, v FROM demo.filled", "limit": 1000})
	// Each row ends in its only text, so no cell of the row that would pass
	// frameRoom is left undecoded: add's own count stops it.
	frame := int64(len(raw(res.Table.Columns)) - 2 + len(raw(res.Table.Rows)) - 2)
	one := int64(len(raw(res.Table.Rows[0])) + 1)
	if n := len(res.Table.Rows); n < 900 || n == 1000 || frame > frameRoom || frame+one <= frameRoom || len(raw(res)) > gpp.MaxFrameBytes || len(res.Table.NextCursor) < 10000 {
		t.Fatalf("%d rows in a frame of %d bytes, rows and columns %d, a cursor of %d bytes", n, len(raw(res)), frame, len(res.Table.NextCursor))
	}
}

// TestFirstRowRoom reads first rows of 64 text cells against a response of
// 512 KiB. A first row stays whole up to the response limit less the rest of
// the answer and a 32nd of the limit, which masking may add: a row that takes
// 0.95 of the limit in the answer comes whole. A larger row is cut to fit
// that room, as the core shows it once masked: here 600 values of one digit
// in columns that the core masks by their names, each shown as ‹masked› in 24
// more bytes, 14 KB in all, which the cut counts. Cut to the response limit
// itself, the row would not fit once masked, and the model would see none.
func TestFirstRowRoom(t *testing.T) {
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 512 << 10}
	for _, tc := range []struct {
		letters int
		whole   bool
	}{{7369, true}, {7697, false}} {
		cols := []column{idColumn}
		row := [][]byte{binary.BigEndian.AppendUint32(nil, 1)}
		for i := range 64 {
			cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
			row = append(row, bytes.Repeat([]byte{byte('a' + i%26)}, tc.letters))
		}
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = rowsOf("band", cols, [][][]byte{row}).dial
		res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.band"})
		seen := delivered(t, res, limits)
		cut := strings.Contains(string(raw(res.Table.Rows)), "more cell")
		if res.Truncated == tc.whole || cut == tc.whole || len(seen.Table.Rows) != 1 || tc.whole && limit.Size(seen) < limits.MaxResponseBytes*94/100 {
			t.Fatalf("%d letters: truncated %v, cut %v; the core showed %d rows in %d bytes", tc.letters, res.Truncated, cut, len(seen.Table.Rows), limit.Size(seen))
		}
	}
	cols := []column{idColumn}
	row := [][]byte{binary.BigEndian.AppendUint32(nil, 1)}
	for i := range 600 {
		cols = append(cols, column{fmt.Sprintf("c%03d_token", i), typeBytes(9)})
		row = append(row, binary.BigEndian.AppendUint32(nil, 7))
	}
	for i := range 64 {
		cols = append(cols, column{fmt.Sprintf("body%d", i), typeBytes(0xd)})
		row = append(row, bytes.Repeat([]byte("a"), 8000))
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("secrets", cols, [][][]byte{row}).dial
	res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.secrets"})
	if !res.Truncated || !strings.Contains(string(raw(res.Table.Rows)), "more cells") {
		t.Fatalf("truncated %v", res.Truncated)
	}
	seen := masked(t, res, limits)
	if len(seen.Table.Rows) != 1 || seen.Table.Rows[0].([]any)[1] != "‹masked›" || limit.Size(seen) > limits.MaxResponseBytes {
		t.Fatalf("the core showed %d rows of the masked result in %d bytes", len(seen.Table.Rows), limit.Size(seen))
	}
}

// masked is what the model receives of res once the core masks it, as it
// masks a development connection, and then limits it: the protocol's JSON,
// the masker and the limiter, as the core runs them.
func masked(t *testing.T, res gpp.ToolResult, limits gpp.Limits) gpp.ToolResult {
	t.Helper()
	var back gpp.ToolResult
	if err := json.Unmarshal(raw(res), &back); err != nil {
		t.Fatal(err)
	}
	return limit.Limit(mask.NewMasker(mask.NewSecretFingerprints()).Result(back, mask.NewTaint(), mask.SecretsOnly).Result, limits, 0)
}

// TestFieldsShareTheCellLimitInCharacters reads UDTs, tuples and lists whose
// fields together pass the cell limit in bytes but not in the characters the
// core shows, which the cell limit counts: they come whole. A Japanese text
// of 3,000 characters takes 9,000 bytes.
func TestFieldsShareTheCellLimitInCharacters(t *testing.T) {
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	integer := gocql.NewNativeType(4, gocql.TypeInt, "")
	japanese := strings.Repeat("日本語の説明文です。", 300)
	comment := gocql.UDTTypeInfo{Keyspace: "demo", Name: "comment", Elements: []gocql.UDTField{{Name: "body", Type: text}, {Name: "author", Type: text}, {Name: "likes", Type: integer}}}
	pair := gocql.TupleTypeInfo{Elems: []gocql.TypeInfo{text, text, integer}}
	list := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.UTF8Type)")
	for _, tc := range []struct {
		name       string
		info       gocql.TypeInfo
		v, want    any
		characters int
	}{
		{"comment UDT", comment, object{"body": japanese, "author": "ana", "likes": 7}, object{"body": japanese, "author": "ana", "likes": json.Number("7")}, 3000},
		{"tuple", pair, []any{japanese, japanese, 5}, []any{japanese, japanese, json.Number("5")}, 6000},
		// Two texts fit, with their quotes, and the third is cut where the
		// limit ends; the fourth is counted.
		{"list", list, []any{japanese, japanese, japanese, japanese}, []any{japanese, japanese, string([]rune(japanese)[:8192-2*3002]) + "…‹9000 bytes›", "…‹1 more item›"}, 9000},
	} {
		data, err := encode(tc.info, tc.v, 0)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		v, err := readValue(tc.info, data, 8192, 0)
		var got any
		decoder := json.NewDecoder(bytes.NewReader(raw(v)))
		decoder.UseNumber()
		if err != nil || decoder.Decode(&got) != nil || string(raw(got)) != string(raw(tc.want)) {
			t.Fatalf("%s: %v %.120s", tc.name, err, raw(v))
		}
	}
	// The limit still holds for characters: two ASCII texts of 5,000 pass
	// it. The second is cut where the limit ends, after the first with its
	// quotes and the name of the first with its own, and the field after
	// them is counted.
	note := gocql.UDTTypeInfo{Keyspace: "demo", Name: "note", Elements: []gocql.UDTField{{Name: "a", Type: text}, {Name: "b", Type: text}, {Name: "flag", Type: integer}}}
	data, err := encode(note, object{"a": strings.Repeat("x", 5000), "b": strings.Repeat("y", 5000), "flag": 1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := readValue(note, data, 8192, 0); err != nil || v.(object)["…"] != "‹1 more field›" || v.(object)["b"] != strings.Repeat("y", 8192-5002-len(`"a"`))+"…‹5000 bytes›" {
		t.Fatalf("%v %.80v", err, v)
	}
	// The count stops once it passes the limit left: a value costs no more
	// work than the limit.
	if n := spent(strings.Repeat("日", 100000), 100); n <= 100 || n > 101 {
		t.Fatalf("counted %d characters past a limit of 100", n)
	}
}

// TestListItemsSpendNoKey reads lists and sets of small values whose JSON is
// well within the cell limit of 8,192 characters: they come whole, since an
// item has no key to spend the limit. The entries of a map spend their keys.
func TestListItemsSpendNoKey(t *testing.T) {
	native := func(class string) gocql.TypeInfo {
		return gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal."+class)
	}
	items := func(n int, item func(i int) []byte) []byte {
		data := binary.BigEndian.AppendUint32(nil, uint32(n))
		for i := range n {
			data = binary.BigEndian.AppendUint32(data, uint32(len(item(i))))
			data = append(data, item(i)...)
		}
		return data
	}
	for _, tc := range []struct {
		name  string
		info  gocql.TypeInfo
		n     int
		item  func(i int) []byte
		shown int
	}{
		{"list<int> of 7", native("ListType(org.apache.cassandra.db.marshal.Int32Type)"), 2000, func(int) []byte { return binary.BigEndian.AppendUint32(nil, 7) }, 2000},
		{"set<int>", native("SetType(org.apache.cassandra.db.marshal.Int32Type)"), 1800, func(i int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(i)) }, 1800},
		{"list<boolean>", native("ListType(org.apache.cassandra.db.marshal.BooleanType)"), 1500, func(int) []byte { return []byte{1} }, 1500},
		{"list<text> of ab", native("ListType(org.apache.cassandra.db.marshal.UTF8Type)"), 1300, func(int) []byte { return []byte("ab") }, 1300},
		// Each entry spends its key of 6 characters with its quotes and its
		// value of 1: 1,171 entries pass the limit of 8,192.
		{"map<text, int>", native("MapType(org.apache.cassandra.db.marshal.UTF8Type,org.apache.cassandra.db.marshal.Int32Type)"), 2000, nil, 1171},
	} {
		var data []byte
		if tc.item != nil {
			data = items(tc.n, tc.item)
		} else {
			data = binary.BigEndian.AppendUint32(nil, uint32(tc.n))
			for i := range tc.n {
				key := fmt.Sprintf("%03d", i%1000) + string(rune('a'+i/1000))
				data = append(binary.BigEndian.AppendUint32(data, uint32(len(key))), key...)
				data = append(binary.BigEndian.AppendUint32(data, 4), 0, 0, 0, 1)
			}
		}
		v, err := readValue(tc.info, data, 8192, 0)
		shown, counted := 0, ""
		switch v := v.(type) {
		case []any:
			shown = len(v)
			if s, ok := v[len(v)-1].(string); ok && strings.HasPrefix(s, "…") {
				shown, counted = shown-1, s
			}
		case object:
			shown = len(v)
			if s, ok := v["…"].(string); ok {
				shown, counted = shown-1, s
			}
		}
		want := ""
		if tc.shown < tc.n {
			want = fmt.Sprintf("…‹%d more entries›", tc.n-tc.shown)
			if _, ok := v.(object); ok {
				want = want[len("…"):]
			}
		}
		if err != nil || shown != tc.shown || counted != want {
			t.Fatalf("%s: %v, %d shown, %q", tc.name, err, shown, counted)
		}
	}
}

// TestWideCurrentRowKeepsItsFlag runs conditional changes that do not apply,
// whose current row holds texts of 8,192 letters and many null columns named
// in 40 characters, against a response of 64 KiB. The cut row reserves a
// marker, with its key, for every cell it leaves out, so the model always
// receives whether the change applied and the sentence that says so. With
// 2,000 null columns, the keys alone pass the room: the row leaves out the
// cells that do not fit with their keys, and counts them under the key ….
func TestWideCurrentRowKeepsItsFlag(t *testing.T) {
	d := Drivers()["cassandra"]
	text := []byte(strings.Repeat("a", 8192))
	for _, tc := range []struct {
		texts, nulls int
		markers      bool
	}{{6, 800, true}, {2, 2000, false}} {
		cols := []column{{"[applied]", typeBytes(4)}}
		row := [][]byte{{0}}
		for i := range tc.texts {
			cols = append(cols, column{fmt.Sprintf("body%d", i), typeBytes(0xd)})
			row = append(row, text)
		}
		for i := range tc.nulls {
			cols = append(cols, column{sensor(i), typeBytes(9)})
			row = append(row, nil)
		}
		table := fmt.Sprintf("wide%d", tc.nulls)
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = (&fixture{answer: func(q asked, b *frame) bool {
			if !strings.HasPrefix(q.q, "UPDATE") || !strings.Contains(q.q, " demo."+table+" ") {
				return false
			}
			b.resultOf(table, cols, nil, 1, func(b *frame, _ int) {
				for _, cell := range row {
					if cell == nil {
						b.i(-1)
						continue
					}
					b.i(len(cell))
					b.Write(cell)
				}
			})
			return true
		}}).dial
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
		change := raw(object{"statement": "UPDATE demo." + table + " SET v = 0x00 WHERE id = 1 IF EXISTS"})
		prepared, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: demo(), Call: gpp.ToolCall{Tool: execute, Arguments: change}, Limits: limits})
		if err != nil || prepared.Preview == nil {
			t.Fatal(prepared, err)
		}
		res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: execute, Arguments: change, Limits: limits, Approved: true, ApprovedPayload: prepared.Preview.Payload})
		if err != nil {
			t.Fatal(err)
		}
		seen := delivered(t, res, limits)
		var outcome struct {
			Applied *bool
			Current map[string]any
		}
		if json.Unmarshal(seen.StructuredContent, &outcome) != nil || outcome.Applied == nil || *outcome.Applied || !seen.Truncated || *seen.Content[0].Text != "Condition did not hold for UPDATE on "+"demo."+table+". The current row is cut to fit the size limit: select fewer of its columns to see the rest." {
			t.Fatalf("%d nulls: the model got %.200s", tc.nulls, seen.StructuredContent)
		}
		// Every column is there, by its key or in the count.
		counted := 0
		if s, ok := outcome.Current["…"].(string); ok {
			if _, err := fmt.Sscanf(s, "‹%d more cells›", &counted); err != nil {
				t.Fatalf("%d nulls: %q", tc.nulls, s)
			}
		}
		kept := len(outcome.Current)
		if counted > 0 {
			kept--
		}
		if kept+counted != tc.texts+tc.nulls || (counted == 0) != tc.markers || outcome.Current["body0"] != string(text) {
			t.Fatalf("%d nulls: %d keys and %d counted", tc.nulls, kept, counted)
		}
	}
	// A column named … keeps its key, and the count takes the next.
	p := page{shown: record, columns: []gpp.Column{{Name: "[applied]"}, {Name: "…"}, {Name: "a"}, {Name: "b"}}}
	p.rows = [][]any{{false, "x", leftOut(2), leftOut(0)}}
	if got := p.records()[0]; len(got) != 3 || got["…"] != "x" || got["……"] != "‹2 more cells›" {
		t.Fatal(got)
	}
	// The flag stays even where it leaves no room for the count of the rest.
	native := gocql.NewNativeType(4, gocql.TypeText, "")
	columns := []gocql.ColumnInfo{{Name: "[applied]", TypeInfo: gocql.NewNativeType(4, gocql.TypeBoolean, "")}, {Name: "a", TypeInfo: native}, {Name: "b", TypeInfo: native}, {Name: "c", TypeInfo: native}}
	p = page{shown: record, columns: describeColumns(columns), first: 25}
	if !p.add([]any{false, "x", "y", "z"}, columns, 25) {
		t.Fatal("refused the row")
	}
	if got := p.records()[0]; len(got) != 2 || got["[applied]"] != false || got["…"] != "‹3 more cells›" {
		t.Fatal(got)
	}
	// And where the rest of the answer leaves the row no room at all, it is
	// counted whole with the count.
	p = page{shown: record, columns: describeColumns(columns), first: 0}
	if !p.add([]any{false, "x", "y", "z"}, columns, 25) {
		t.Fatal("refused the row")
	}
	if got := p.records()[0]; len(got) != 2 || got["[applied]"] != false || got["…"] != "‹3 more cells›" || p.bytes != int64(len(`{"[applied]":false,"…":"‹3 more cells›"}`)) {
		t.Fatal(got, p.bytes)
	}
}

// TestWideFirstRowFitsItsMarkers reads two rows of a table whose second
// column holds a text of 8,192 letters and whose 420 other columns, named in
// 40 characters, hold small integers, at a response limit of 64 KiB. The
// names and types take 0.58 of the limit, and a row does not fit whole. A
// marker takes more than a small integer in a column that wide, so the row
// is cut where the cells kept and a marker for every cell after them fit:
// after the id. The core shows each row, one a call.
func TestWideFirstRowFitsItsMarkers(t *testing.T) {
	text := []byte(strings.Repeat("a", 8192))
	cols := []column{idColumn, {"body", typeBytes(0xd)}}
	for i := range 420 {
		cols = append(cols, column{sensor(i), typeBytes(9)})
	}
	var rows [][][]byte
	for id := range 2 {
		row := [][]byte{binary.BigEndian.AppendUint32(nil, uint32(id)), text}
		for range 420 {
			row = append(row, binary.BigEndian.AppendUint32(nil, 0))
		}
		rows = append(rows, row)
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("sensors", cols, rows).dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	args := object{"statement": "SELECT * FROM demo.sensors"}
	for i := range 2 {
		res := fetch(t, w, limits, args)
		want := append([]any{json.Number(fmt.Sprint(i)), "…‹421 more cells›"}, slices.Repeat([]any{"…"}, 420)...)
		seen := delivered(t, res, limits)
		if len(res.Table.Rows) != 1 || !res.Truncated || len(seen.Table.Rows) != 1 || !slices.Equal(numbered(t, seen.Table.Rows[0]), want) || (res.Table.NextCursor == "") != (i == 1) {
			t.Fatalf("call %d: %d rows, truncated %v; the core showed %d", i, len(res.Table.Rows), res.Truncated, len(seen.Table.Rows))
		}
		args["cursor"] = res.Table.NextCursor
	}
}

// TestDecodingStopsAtTheRoom decodes cells that take far more memory than
// bytes: UDTs of null fields, which take 47 times their bytes, and lists of
// tinyint, ten times. A row's cells share what the call may still take: the
// room left in the answer, at least 2 bytes for each value they decode, and
// in the frame; or for a lookup 16 MiB at 64 bytes a value. Once that is
// spent, the cells left are not decoded and cost nothing, so memory follows
// the room, not the frame.
func TestDecodingStopsAtTheRoom(t *testing.T) {
	integer := gocql.NewNativeType(4, gocql.TypeInt, "")
	udt := gocql.UDTTypeInfo{Keyspace: "demo", Name: "nulls"}
	for i := range 2000 {
		udt.Elements = append(udt.Elements, gocql.UDTField{Name: fmt.Sprintf("%x", i), Type: integer})
	}
	nulls := bytes.Repeat([]byte{0xff, 0xff, 0xff, 0xff}, 2000)
	tiny := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.ByteType)")
	zeros := binary.BigEndian.AppendUint32(nil, 8192)
	for range 8192 {
		zeros = append(binary.BigEndian.AppendUint32(zeros, 1), 0)
	}
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	for _, tc := range []struct {
		name    string
		info    gocql.TypeInfo
		data    []byte
		row     decoding
		decoded int
		most    uint64
	}{
		// A UDT shows 941 null fields in 10,111 bytes: 7 fill 64 KiB.
		{"UDT, table", udt, nulls, decoding{left: 64 << 10, frame: frameRoom}, 7, 4 << 20},
		// A list shows 8,192 zeros in 16,385 bytes and spends 16,386 for its
		// 8,193 values: 4 fill 64 KiB.
		{"list, table", tiny, zeros, decoding{left: 64 << 10, frame: frameRoom}, 4, 4 << 20},
		// A lookup spends 64 bytes for each of the 1,883 values of a UDT,
		// its fields with their names, and the 8,193 of a list: 140 and 32
		// fill 16 MiB.
		{"UDT, lookup", udt, nulls, decoding{left: maxLookup, frame: math.MaxInt64, lookup: true}, 140, 48 << 20},
		{"list, lookup", tiny, zeros, decoding{left: maxLookup, frame: math.MaxInt64, lookup: true}, 32, 24 << 20},
		// A value written before fields were added to its type holds none
		// of them: they are null, and spend as much.
		{"UDT of an older shape, lookup", udt, nulls[:4], decoding{left: maxLookup, frame: math.MaxInt64, lookup: true}, 140, 48 << 20},
		// A text of 8,192 < takes 49,154 bytes of the frame: the third
		// passes 100,000.
		{"markup, frame", text, bytes.Repeat([]byte("<"), 8192), decoding{left: 1 << 40, frame: 100000}, 3, 1 << 20},
	} {
		row := tc.row
		decoded := 0
		grown := allocated(func() {
			for decoded < 2*tc.decoded && !row.spent() {
				c := cell{max: 8192, row: &row}
				c.UnmarshalCQL(tc.info, tc.data)
				decoded++
			}
		})
		if decoded != tc.decoded || grown > tc.most {
			t.Fatalf("%s: %d cells decoded, %d MiB in all", tc.name, decoded, grown>>20)
		}
		// TotalAlloc includes unrelated goroutines. Measure the hot path
		// over many fresh cells and check every skip, including the first.
		before := row
		allocs := testing.AllocsPerRun(100, func() {
			c := cell{max: 8192, row: &row}
			err := c.UnmarshalCQL(tc.info, tc.data)
			if _, ok := c.value.(skipped); err != nil || !ok || row != before {
				t.Fatalf("%s: spent row returned %T, %v, budget changed: %v", tc.name, c.value, err, row != before)
			}
		})
		if allocs != 0 {
			t.Fatalf("%s: %.0f allocations per skipped cell", tc.name, allocs)
		}
	}
	// Through a query at 64 KiB, a row of 200 lists of 8,192 zeros, in a
	// frame of 8 MiB, decodes 4 of them, and shows the 3 that fit, in 18 MiB
	// allocated; decoding all took 112 MiB. A connection test, whose lookup
	// of system.local keeps its rows, refuses 100 of them, decoded 32 at
	// most, in 24 MiB; decoding all took 56 MiB. The response limit plays no
	// part. The bounds leave room for the race detector, which allocates
	// half as much again.
	cols := []column{idColumn}
	row := [][]byte{binary.BigEndian.AppendUint32(nil, 1)}
	for i := range 200 {
		cols = append(cols, column{fmt.Sprintf("l%d", i), typeBytes(0x20, 0x14)})
		row = append(row, zeros)
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("lists", cols, [][][]byte{row}).dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	var res gpp.ToolResult
	if grown := allocated(func() { res = fetch(t, w, limits, object{"statement": "SELECT * FROM demo.lists"}) }); grown > 64<<20 {
		t.Fatalf("the query took %d MiB", grown>>20)
	}
	list := "[" + strings.Repeat("0,", 8191) + "0]"
	want := "[1," + strings.Repeat(list+",", 3) + `"…‹197 more cells›"` + strings.Repeat(`,"…"`, 196) + "]"
	if seen := delivered(t, res, limits); len(seen.Table.Rows) != 1 || !res.Truncated || string(raw(seen.Table.Rows[0])) != want {
		t.Fatalf("the core showed %d rows: %.200s", len(seen.Table.Rows), raw(seen.Table.Rows))
	}
	local := []column{{"cluster_name", typeBytes(0xd)}, {"release_version", typeBytes(0xd)}}
	for i := range 100 {
		local = append(local, column{fmt.Sprintf("l%d", i), typeBytes(0x20, 0x14)})
	}
	server := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT * FROM system.local" {
			return false
		}
		b.Grow(100*len(zeros) + 4096)
		b.result(local, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.WriteString("demo")
			b.i(5)
			b.WriteString("5.0.9")
			for range 100 {
				b.i(len(zeros))
				b.Write(zeros)
			}
		})
		return true
	}}
	draft := w
	draft.Dial = server.dial
	var r gpp.TestResult
	if grown := allocated(func() {
		r = testConnection(t.Context(), draft, gpp.TestParams{Connection: demo(), Limits: gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 20}})
	}); grown > 48<<20 {
		t.Fatalf("the connection test took %d MiB", grown>>20)
	}
	if r.OK || r.Error == nil || r.Error.Message != tooMuch.Error() {
		t.Fatal(r.Error)
	}
}

// TestRepeatedKeysSpendTheRoom reads a map whose 1,000 entries repeat one
// key: the answer shows one entry, but every entry is decoded, and each of
// its values spends the room of the row, so the next cell is not decoded.
func TestRepeatedKeysSpendTheRoom(t *testing.T) {
	info := gocql.NewNativeType(4, gocql.TypeCustom, "org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.Int32Type,org.apache.cassandra.db.marshal.Int32Type)")
	data := binary.BigEndian.AppendUint32(nil, 1000)
	for range 1000 {
		data = append(binary.BigEndian.AppendUint32(data, 4), 0, 0, 0, 1)
		data = append(binary.BigEndian.AppendUint32(data, 4), 0, 0, 0, 1)
	}
	row := decoding{left: 2000, frame: frameRoom}
	first := cell{max: 8192, row: &row}
	if err := first.UnmarshalCQL(info, data); err != nil || string(raw(first.value)) != `{"1":1}` || !row.spent() {
		t.Fatal(err, first.value, row)
	}
	next := cell{max: 8192, row: &row}
	if err := next.UnmarshalCQL(info, data); err != nil || next.value != (skipped{}) {
		t.Fatal(err, next.value)
	}
	// Through a query at 64 KiB: maps of 4,096 entries of one key, each
	// shown in 7 bytes and spending 16,386, leave cells undecoded once 4
	// have spent the room, and the row is cut before them. Column names of
	// 60 characters take 14 KB of the room, which leaves 3.
	data = binary.BigEndian.AppendUint32(nil, 4096)
	for range 4096 {
		data = append(binary.BigEndian.AppendUint32(data, 4), 0, 0, 0, 1)
		data = append(binary.BigEndian.AppendUint32(data, 4), 0, 0, 0, 1)
	}
	for _, tc := range []struct {
		name  string
		shown int
	}{{"m%d", 4}, {"m%03d" + strings.Repeat("n", 56), 3}} {
		cols := []column{idColumn}
		cells := [][]byte{binary.BigEndian.AppendUint32(nil, 1)}
		for i := range 100 {
			cols = append(cols, column{fmt.Sprintf(tc.name, i), typeBytes(0x21, 9, 9)})
			cells = append(cells, data)
		}
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = rowsOf("maps", cols, [][][]byte{cells}).dial
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
		res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.maps"})
		left := 100 - tc.shown
		want := "[1," + strings.Repeat(`{"1":1},`, tc.shown) + `"…` + more(left, "cell", "cells") + `"` + strings.Repeat(`,"…"`, left-1) + "]"
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != 1 || !res.Truncated || string(raw(seen.Table.Rows[0])) != want {
			t.Fatalf("names like %q: the core showed %d rows: %.200s", tc.name, len(seen.Table.Rows), raw(seen.Table.Rows))
		}
	}
}

// sealing returns a session on server whose cursors are as long as the vault
// makes them: the header of the handle in base64, a dot, and in base64 a
// nonce of 24 bytes, the payload and a tag of 16 bytes.
func sealing(server *fixture) worker.Session {
	var mu sync.Mutex
	sealed := map[string]json.RawMessage{}
	return worker.Session{
		Dial:   server.dial,
		Secret: func(context.Context, string) (string, error) { return "demo-password", nil },
		Seal: func(_ context.Context, kind string, v json.RawMessage, _ int64) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			header := base64.RawURLEncoding.EncodeToString(raw(object{"p": kind, "c": demo().ID, "x": 1798761600}))
			body := []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 24+len(v)+16)))
			copy(body, strconv.Itoa(len(sealed)))
			id := header + "." + string(body)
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
	}
}

// TestRowsLeaveRoomForTheRest reads rows a page at a time from a server whose
// paging state takes 6,000 bytes and which sends five warnings of 600 € from
// its second page on, against a response of 64 KiB. The cursor, shown twice,
// takes 20 KB of the answer, and the warnings 7.6 KB: more than the budget of
// a call leaves. A first row is cut to the room that the rest of the answer
// leaves, and ends the call; later rows stop at that room too, which each
// page's warnings take from. The core shows every row that a call returns.
func TestRowsLeaveRoomForTheRest(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cells, letters int
	}{{"a first row of 64 cells of 1,000 letters", 64, 1000}, {"rows of 4 cells of 900 letters", 4, 900}} {
		cols := []column{idColumn}
		for i := range tc.cells {
			cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
		}
		cell := strings.Repeat("a", tc.letters)
		server := &fixture{answer: func(r asked, b *frame) bool {
			if !strings.HasSuffix(r.q, " FROM demo.rest") {
				return false
			}
			from := 0
			if len(r.state) > 0 {
				from = int(binary.BigEndian.Uint32(r.state))
			}
			if from > 0 {
				var warnings []string
				for i := range 5 {
					warnings = append(warnings, fmt.Sprintf("%d %s", i, strings.Repeat("€", 600)))
				}
				b.warn(warnings...)
			}
			n := min(r.size, 1)
			var state []byte
			if from+n < 40 {
				state = append(binary.BigEndian.AppendUint32(nil, uint32(from+n)), make([]byte, 5996)...)
			}
			b.result(cols, state, n, func(b *frame, i int) {
				b.i(4)
				b.i(from + i)
				for range tc.cells {
					b.i(len(cell))
					b.WriteString(cell)
				}
			})
			return true
		}}
		w := sealing(server)
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
		args := object{"statement": "SELECT * FROM demo.rest"}
		from := 0
		for i := range 2 {
			res := fetch(t, w, limits, args)
			seen := delivered(t, res, limits)
			if len(res.Table.NextCursor) < 10000 || !res.Truncated || len(res.Table.Rows) == 0 || ids(t, res)[0] != from || len(seen.Table.Rows) != len(res.Table.Rows) || limit.Size(seen) > limits.MaxResponseBytes {
				t.Fatalf("%s, call %d: %d rows, a cursor of %d bytes; the core showed %d rows in %d bytes", tc.name, i, len(res.Table.Rows), len(res.Table.NextCursor), len(seen.Table.Rows), limit.Size(seen))
			}
			from += len(res.Table.Rows)
			args["cursor"] = res.Table.NextCursor
		}
	}
}

// TestFirstRowEndsTheCall reads a first page whose only row, kept whole,
// takes 0.88 of a response of 64 KiB, more than the budget of a call, and a
// second page with five warnings of 600 €. The call ends after the first
// page: the warnings of the second would not fit the answer with the row.
func TestFirstRowEndsTheCall(t *testing.T) {
	cols := []column{idColumn}
	for i := range 47 {
		cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
	}
	cell := strings.Repeat("a", 800)
	var requests atomic.Int32
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.wide") {
			return false
		}
		requests.Add(1)
		from := 0
		if len(r.state) == 4 {
			from = int(binary.BigEndian.Uint32(r.state))
		}
		if from > 0 {
			var warnings []string
			for i := range 5 {
				warnings = append(warnings, fmt.Sprintf("%d %s", i, strings.Repeat("€", 600)))
			}
			b.warn(warnings...)
		}
		var state []byte
		if from < 2 {
			state = binary.BigEndian.AppendUint32(nil, uint32(from+1))
		}
		b.result(cols, state, 1, func(b *frame, i int) {
			b.i(4)
			b.i(from)
			for range 47 {
				b.i(len(cell))
				b.WriteString(cell)
			}
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.wide"})
	seen := delivered(t, res, limits)
	if requests.Load() != 1 || len(res.Table.Rows) != 1 || strings.Contains(string(raw(res.Table.Rows)), "more cell") || res.Table.NextCursor == "" || len(seen.Table.Rows) != 1 || limit.Size(seen) < limits.MaxResponseBytes*85/100 {
		t.Fatalf("%d requests, %d rows, truncated %v; the core showed %d rows in %d bytes", requests.Load(), len(res.Table.Rows), res.Truncated, len(seen.Table.Rows), limit.Size(seen))
	}
}

// TestLookupsPassTheFrame runs a connection test against a server whose
// system.local takes 9 MB in JSON, past frameRoom and within maxLookup. A
// lookup keeps its rows in the worker and sends none of them, so the frame
// does not bound it.
func TestLookupsPassTheFrame(t *testing.T) {
	local := []column{{"cluster_name", typeBytes(0xd)}, {"release_version", typeBytes(0xd)}}
	for i := range 1100 {
		local = append(local, column{fmt.Sprintf("t%d", i), typeBytes(0xd)})
	}
	text := strings.Repeat("a", 8192)
	server := &fixture{answer: func(r asked, b *frame) bool {
		if r.q != "SELECT * FROM system.local" {
			return false
		}
		b.Grow(1100*(len(text)+4) + 4096)
		b.result(local, nil, 1, func(b *frame, i int) {
			b.i(4)
			b.WriteString("demo")
			b.i(5)
			b.WriteString("5.0.9")
			for range 1100 {
				b.i(len(text))
				b.WriteString(text)
			}
		})
		return true
	}}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = server.dial
	if size := int64(1100 * len(raw(text))); size <= frameRoom || size >= maxLookup {
		t.Fatal(size)
	}
	r := testConnection(t.Context(), w, gpp.TestParams{Connection: demo(), Limits: gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}})
	if !r.OK {
		t.Fatal(r.Error)
	}
}

// TestCutFirstRowLeavesTheMaskingShare cuts a first row of 600 texts of 40
// letters at 64 KiB, with a cursor as long as the vault makes it. Nothing is
// masked, so the answer leaves the share of the limit that masking may take
// whole: the reserves for the rest of the answer cover what it takes.
func TestCutFirstRowLeavesTheMaskingShare(t *testing.T) {
	cols := []column{idColumn}
	for i := range 600 {
		cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
	}
	cell := strings.Repeat("a", 40)
	server := &fixture{answer: func(r asked, b *frame) bool {
		if !strings.HasSuffix(r.q, " FROM demo.share") {
			return false
		}
		b.result(cols, binary.BigEndian.AppendUint32(nil, 1), 1, func(b *frame, i int) {
			b.i(4)
			b.i(0)
			for range 600 {
				b.i(len(cell))
				b.WriteString(cell)
			}
		})
		return true
	}}
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	res := fetch(t, sealing(server), limits, object{"statement": "SELECT * FROM demo.share"})
	seen := delivered(t, res, limits)
	share := limits.MaxResponseBytes / maskRoom
	if size := limit.Size(seen); len(seen.Table.Rows) != 1 || !strings.Contains(string(raw(seen.Table.Rows)), "more cells") || res.Table.NextCursor == "" || size > limits.MaxResponseBytes-share || size < limits.MaxResponseBytes-share-1024 {
		t.Fatalf("the core showed %d rows in %d bytes, of %d less %d for masking", len(seen.Table.Rows), size, limits.MaxResponseBytes, share)
	}
}

// TestMaskedRowsReachTheModel reads rows holding values that the core masks
// by the keys that hold them, and checks them as the model receives them,
// masked: a list of 250 small integers in a column named api_token, and a
// list of 250 UDTs whose field token holds one. The core shows each integer
// as ‹masked› in 13 more bytes, 3.3 KB a row. First rows near 64 KiB, with
// seven texts of 7,000 letters and two fillers, were cut to the room as if
// unmasked, and the core dropped those that masking took past the limit while
// the cursor passed them; later rows of the list and a text of 300 letters
// filled the budget unmasked, and the core dropped more than half of them.
// Every row now reaches the model.
func TestMaskedRowsReachTheModel(t *testing.T) {
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 64 << 10}
	value := func(v []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(v))), v...) }
	name := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	seven := binary.BigEndian.AppendUint32(nil, 7)
	list := binary.BigEndian.AppendUint32(nil, 250)
	sessions := binary.BigEndian.AppendUint32(nil, 250)
	for i := range 250 {
		list = append(list, value(seven)...)
		sessions = append(sessions, value(slices.Concat(value(binary.BigEndian.AppendUint32(nil, uint32(i))), value(seven)))...)
	}
	session := slices.Concat(typeBytes(0x20, 0x30), name("demo"), name("session"), typeBytes(2), name("id"), typeBytes(9), name("token"), typeBytes(9))
	for _, tc := range []struct {
		secret  column
		cell    []byte
		fillers []int
	}{
		{column{"api_token", typeBytes(0x20, 9)}, list, []int{4200, 4300, 4350}},
		{column{"sessions", session}, sessions, []int{1950, 2050, 4000, 4250}},
	} {
		for _, filler := range tc.fillers {
			cols := []column{idColumn, tc.secret}
			for i := range 7 {
				cols = append(cols, column{fmt.Sprintf("body%d", i), typeBytes(0xd)})
			}
			cols = append(cols, column{"filler1", typeBytes(0xd)}, column{"filler2", typeBytes(0xd)})
			var rows [][][]byte
			for id := range 2 {
				row := [][]byte{binary.BigEndian.AppendUint32(nil, uint32(id)), tc.cell}
				for i := range 7 {
					row = append(row, bytes.Repeat([]byte{byte('a' + i)}, 7000))
				}
				rows = append(rows, append(row, bytes.Repeat([]byte("y"), filler), bytes.Repeat([]byte("z"), filler)))
			}
			g := &pages{sizes: map[string][]int{}}
			w, _ := g.session(t)
			w.Dial = rowsOf("secrets", cols, rows).dial
			args := object{"statement": "SELECT * FROM demo.secrets"}
			var got []int
			for range 4 {
				res := fetch(t, w, limits, args)
				seen := masked(t, res, limits)
				if len(res.Table.Rows) == 0 || len(seen.Table.Rows) != len(res.Table.Rows) || limit.Size(seen) > limits.MaxResponseBytes {
					t.Fatalf("%s, fillers of %d: the core showed %d of %d rows once masked, in %d bytes", tc.secret.name, filler, len(seen.Table.Rows), len(res.Table.Rows), limit.Size(seen))
				}
				got = append(got, ids(t, res)...)
				if res.Table.NextCursor == "" {
					break
				}
				args["cursor"] = res.Table.NextCursor
			}
			if !slices.Equal(got, []int{0, 1}) {
				t.Fatalf("%s, fillers of %d: rows %v", tc.secret.name, filler, got)
			}
		}
	}
	cols := []column{idColumn, {"api_token", typeBytes(0x20, 9)}, {"body", typeBytes(0xd)}}
	var rows [][][]byte
	for id := range 60 {
		rows = append(rows, [][]byte{binary.BigEndian.AppendUint32(nil, uint32(id)), list, bytes.Repeat([]byte("b"), 300)})
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("tokens", cols, rows).dial
	args := object{"statement": "SELECT * FROM demo.tokens", "limit": 1000}
	var got []int
	for range 60 {
		res := fetch(t, w, limits, args)
		if seen := masked(t, res, limits); len(seen.Table.Rows) != len(res.Table.Rows) || limit.Size(seen) > limits.MaxResponseBytes {
			t.Fatalf("after %d rows: the core showed %d of %d rows once masked, in %d bytes", len(got), len(seen.Table.Rows), len(res.Table.Rows), limit.Size(seen))
		}
		got = append(got, ids(t, res)...)
		if res.Table.NextCursor == "" {
			break
		}
		args["cursor"] = res.Table.NextCursor
	}
	if len(got) != 60 || got[59] != 59 {
		t.Fatalf("rows %v", got)
	}
}

// TestTraceHasItsRoom runs a traced query at 8 KiB whose first row, 60 texts
// of 100 letters, is cut to the room, with a cursor as long as the vault
// makes it, on a server whose trace records 33 events with times of 20
// digits: the summary of the trace, with 32 of them, takes 0.8 KB of the
// answer, which traceRoom reserves. The core shows the row and leaves the
// share of masking whole.
func TestTraceHasItsRoom(t *testing.T) {
	cols := []column{idColumn}
	for i := range 60 {
		cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
	}
	cell := strings.Repeat("a", 100)
	elapsed := binary.BigEndian.AppendUint64(nil, 1<<63)
	server := &fixture{trace: []byte("0123456789abcdef"), answer: func(r asked, b *frame) bool {
		switch {
		case strings.Contains(r.q, " FROM system_traces.sessions "):
			b.resultOf("sessions", []column{{"duration", typeBytes(2)}}, nil, 1, func(b *frame, _ int) {
				b.i(8)
				b.Write(elapsed)
			})
		case strings.Contains(r.q, " FROM system_traces.events "):
			b.resultOf("events", []column{{"source_elapsed", typeBytes(2)}}, nil, 33, func(b *frame, _ int) {
				b.i(8)
				b.Write(elapsed)
			})
		case strings.HasSuffix(r.q, " FROM demo.traced"):
			b.result(cols, nil, 2, func(b *frame, i int) {
				b.i(4)
				b.i(i)
				for range 60 {
					b.i(len(cell))
					b.WriteString(cell)
				}
			})
		default:
			return false
		}
		return true
	}}
	w := sealing(server)
	d := Drivers()["cassandra"]
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 8 << 10}
	args := raw(object{"statement": "SELECT * FROM demo.traced", "trace": true})
	view := d.Preview(gpp.DescribeActionParams{Connection: demo(), Call: gpp.ToolCall{Tool: query, Arguments: args}})
	res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: query, Limits: limits, Approved: true, ApprovalID: "yes", ApprovedPayload: view.Payload})
	if err != nil || res.Table == nil {
		t.Fatal(res, err)
	}
	var facts struct {
		Trace struct{ EventElapsedUs []any }
	}
	seen := delivered(t, res, limits)
	share := limits.MaxResponseBytes / maskRoom
	if size := limit.Size(seen); json.Unmarshal(res.StructuredContent, &facts) != nil || len(facts.Trace.EventElapsedUs) != 32 || !res.Truncated || len(res.Table.NextCursor) < 200 || ids(t, res)[0] != 0 || len(seen.Table.Rows) != 1 || size > limits.MaxResponseBytes-share || size < limits.MaxResponseBytes-share-1024 {
		t.Fatalf("%d times traced; the core showed %d rows in %d bytes, of %d less %d for masking: %s", len(facts.Trace.EventElapsedUs), len(seen.Table.Rows), size, limits.MaxResponseBytes, share, res.StructuredContent)
	}
}

// TestCutCurrentRowLeavesTheRest runs a conditional change that does not
// apply at 8 KiB and at 4 KiB, whose current row of 100 texts of 100 letters
// is cut to the room. The keys and sentences of the answer take 0.2 KB of it,
// which restOfRecord reserves: the answer leaves the share of masking whole.
func TestCutCurrentRowLeavesTheRest(t *testing.T) {
	d := Drivers()["cassandra"]
	cols := []column{{"[applied]", typeBytes(4)}}
	row := [][]byte{{0}}
	for i := range 100 {
		cols = append(cols, column{fmt.Sprintf("c%d", i), typeBytes(0xd)})
		row = append(row, bytes.Repeat([]byte("a"), 100))
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = (&fixture{answer: func(q asked, b *frame) bool {
		if !strings.HasPrefix(q.q, "UPDATE") || !strings.Contains(q.q, " demo.rest ") {
			return false
		}
		b.resultOf("rest", cols, nil, 1, func(b *frame, _ int) {
			for _, cell := range row {
				b.i(len(cell))
				b.Write(cell)
			}
		})
		return true
	}}).dial
	for _, size := range []int64{8 << 10, 4 << 10} {
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: size}
		change := raw(object{"statement": "UPDATE demo.rest SET v = 0x00 WHERE id = 1 IF EXISTS"})
		prepared, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: demo(), Call: gpp.ToolCall{Tool: execute, Arguments: change}, Limits: limits})
		if err != nil || prepared.Preview == nil {
			t.Fatal(prepared, err)
		}
		res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: execute, Arguments: change, Limits: limits, Approved: true, ApprovedPayload: prepared.Preview.Payload})
		if err != nil {
			t.Fatal(err)
		}
		seen := delivered(t, res, limits)
		var outcome struct {
			Applied *bool
			Current map[string]any
		}
		share := size / maskRoom
		if answer := limit.Size(seen); json.Unmarshal(seen.StructuredContent, &outcome) != nil || outcome.Applied == nil || *outcome.Applied || len(outcome.Current) != 100 || !seen.Truncated || answer > size-share || answer < size-share-1024 {
			t.Fatalf("%d KiB: the core showed %d bytes, of %d less %d for masking: %.200s", size>>10, answer, size, share, seen.StructuredContent)
		}
	}
}

// TestOutcomeOutlastsTheRoom runs conditional changes that do not apply at
// 8 KiB, with five warnings of 491 to 500 characters of €, which take 7.4 to
// 7.5 KB of the answer: they leave the current row less room than its flag
// and the count of the cells it leaves out take, or none. The answer still
// says whether the change applied, with every warning and the count: a flag
// cut with the rest made the change look unconfirmed, and a row sized to the
// budget pushed two warnings out.
func TestOutcomeOutlastsTheRoom(t *testing.T) {
	d := Drivers()["cassandra"]
	small := [][]byte{{0}, binary.BigEndian.AppendUint32(nil, 1), []byte("current value")}
	large := [][]byte{{0}, binary.BigEndian.AppendUint32(nil, 1), bytes.Repeat([]byte("a"), 3000), bytes.Repeat([]byte("b"), 3000), bytes.Repeat([]byte("c"), 3000)}
	for _, tc := range []struct {
		row   [][]byte
		chars int
	}{{small, 491}, {small, 492}, {large, 495}, {large, 500}} {
		cols := []column{{"[applied]", typeBytes(4)}, idColumn}
		for i := range len(tc.row) - 2 {
			cols = append(cols, column{fmt.Sprintf("note%d", i), typeBytes(0xd)})
		}
		var warnings []string
		for i := range 5 {
			warnings = append(warnings, fmt.Sprintf("%d %s", i, strings.Repeat("€", tc.chars-2)))
		}
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = (&fixture{answer: func(q asked, b *frame) bool {
			if !strings.HasPrefix(q.q, "UPDATE") || !strings.Contains(q.q, " demo.warned ") {
				return false
			}
			b.warn(warnings...)
			b.resultOf("warned", cols, nil, 1, func(b *frame, _ int) {
				for _, cell := range tc.row {
					b.i(len(cell))
					b.Write(cell)
				}
			})
			return true
		}}).dial
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 8 << 10}
		change := raw(object{"statement": "UPDATE demo.warned SET note0 = 'x' WHERE id = 1 IF note0 = 'y'"})
		prepared, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: demo(), Call: gpp.ToolCall{Tool: execute, Arguments: change}, Limits: limits})
		if err != nil || prepared.Preview == nil {
			t.Fatal(prepared, err)
		}
		res, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: demo(), Tool: execute, Arguments: change, Limits: limits, Approved: true, ApprovedPayload: prepared.Preview.Payload})
		if err != nil {
			t.Fatalf("warnings of %d characters: %v", tc.chars, err)
		}
		seen := delivered(t, res, limits)
		var outcome struct {
			Applied  *bool
			Current  map[string]any
			Warnings []string
		}
		want := object{"…": more(len(tc.row)-1, "cell", "cells")}
		if json.Unmarshal(seen.StructuredContent, &outcome) != nil || outcome.Applied == nil || *outcome.Applied || string(raw(outcome.Current)) != string(raw(want)) || !slices.Equal(outcome.Warnings, warnings) || limit.Size(seen) > limits.MaxResponseBytes {
			t.Fatalf("warnings of %d characters: the core showed %d bytes: %.200s", tc.chars, limit.Size(seen), seen.StructuredContent)
		}
	}
}

// TestTinyLimitShowsMarkers reads six rows of an id and a text of 600
// letters at a response limit of 1 KiB, whose rest of the answer leaves the
// rows no room: each call cuts its row to its markers, which the core shows,
// and moves on. Sized to the budget instead, the rows passed the limit, and
// the core showed none.
func TestTinyLimitShowsMarkers(t *testing.T) {
	cols := []column{idColumn, {"body", typeBytes(0xd)}}
	var rows [][][]byte
	for id := range 6 {
		rows = append(rows, [][]byte{binary.BigEndian.AppendUint32(nil, uint32(id)), bytes.Repeat([]byte("q"), 600)})
	}
	g := &pages{sizes: map[string][]int{}}
	w, _ := g.session(t)
	w.Dial = rowsOf("tiny", cols, rows).dial
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: 1 << 10}
	args := object{"statement": "SELECT * FROM demo.tiny", "limit": 1000}
	for i := range 6 {
		res := fetch(t, w, limits, args)
		seen := delivered(t, res, limits)
		if len(seen.Table.Rows) != 1 || string(raw(seen.Table.Rows[0])) != `["…‹2 more cells›","…"]` || !res.Truncated || (res.Table.NextCursor == "") != (i == 5) || limit.Size(seen) > limits.MaxResponseBytes {
			t.Fatalf("call %d: the core showed %d rows in %d bytes: %s", i, len(seen.Table.Rows), limit.Size(seen), raw(seen.Table.Rows))
		}
		args["cursor"] = res.Table.NextCursor
	}
}

// TestUndecodedTupleIsCut reads a tuple after cells that spend the room of
// the row in values that the answer does not show, maps whose 4,096 entries
// repeat one key, and a tuple whose first element is such a map. The driver
// hands each element of a tuple to a cell of its own: once one is left
// undecoded, the row is cut before the tuple, which showed {} where the
// server sent numbers.
func TestUndecodedTupleIsCut(t *testing.T) {
	element := func(v []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(v))), v...) }
	repeated := binary.BigEndian.AppendUint32(nil, 4096)
	for range 4096 {
		repeated = append(repeated, slices.Concat(element([]byte{0, 0, 0, 1}), element([]byte{0, 0, 0, 1}))...)
	}
	number := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
	maps := []column{idColumn}
	mapRow := [][]byte{number(1)}
	for i := range 4 {
		maps = append(maps, column{fmt.Sprintf("m%d", i), typeBytes(0x21, 9, 9)})
		mapRow = append(mapRow, repeated)
	}
	for _, tc := range []struct {
		cols  []column
		row   [][]byte
		limit int64
		want  string
	}{
		{append(maps, column{"t", typeBytes(0x31, 2, 9, 9)}, column{"x", typeBytes(9)}), append(mapRow, slices.Concat(element(number(5)), element(number(6))), number(9)), 64 << 10, `[1,{"1":1},{"1":1},{"1":1},{"1":1},"…‹2 more cells›","…"]`},
		{[]column{idColumn, {"t", typeBytes(0x31, 2, 0x21, 9, 9, 9)}, {"x", typeBytes(9)}}, [][]byte{number(1), slices.Concat(element(repeated), element(number(6))), number(9)}, 16 << 10, `[1,"…‹2 more cells›","…"]`},
	} {
		g := &pages{sizes: map[string][]int{}}
		w, _ := g.session(t)
		w.Dial = rowsOf("tuples", tc.cols, [][][]byte{tc.row}).dial
		limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8192, MaxResponseBytes: tc.limit}
		res := fetch(t, w, limits, object{"statement": "SELECT * FROM demo.tuples"})
		if seen := delivered(t, res, limits); len(seen.Table.Rows) != 1 || !res.Truncated || string(raw(seen.Table.Rows[0])) != tc.want {
			t.Fatalf("at %d KiB: the core showed %d rows: %.200s", tc.limit>>10, len(seen.Table.Rows), raw(seen.Table.Rows))
		}
	}
}
