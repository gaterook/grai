package cassandra

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/mask"
)

// randomText returns a string of the characters that JSON writes in more than
// one byte, and of others. With plain, it holds none of the characters that
// encoding/json escapes and the core does not: <, > and &, which the core
// writes in one byte, and the line and paragraph separators, in three.
func randomText(r *rand.Rand, plain bool) string {
	pieces := []string{"a", "Z", "7", " ", "\"", "\\", "\b", "\f", "\n", "\r", "\t", "\x00", "\x01", "\x1f", "\x7f", "é", "日", "😀", "\xff", "\xc3", "\xe2\x82", "…", "‹"}
	if !plain {
		pieces = append(pieces, "<", ">", "&", "\u2028", "\u2029")
	}
	var b strings.Builder
	n := r.IntN(12)
	if r.IntN(6) == 0 {
		n = 150 + r.IntN(120)
	}
	for range n {
		b.WriteString(pieces[r.IntN(len(pieces))])
	}
	return b.String()
}

// randomValue returns a value like those that readValue returns. With plain,
// it holds no text but plain text, and no negative zero, which encoding/json
// writes as -0 and the core as 0.
func randomValue(r *rand.Rand, plain bool, depth int) any {
	floats := []float64{0, 5e-324, -5e-324, 1e-7, 1e-6, 123.456, 1e20, 1e21, -1.5e300, math.MaxFloat64, 0.1, 1 << 53}
	if !plain {
		floats = append(floats, math.Copysign(0, -1))
	}
	switch k := r.IntN(14); {
	case k == 0:
		return nil
	case k == 1:
		return r.IntN(2) == 0
	case k == 2:
		return int64(r.IntN(1<<53+1)) - int64(r.IntN(1<<53+1))
	case k == 3:
		return []any{int(r.Int32()), int8(r.IntN(256) - 128), int16(r.IntN(1<<16) - 1<<15)}[r.IntN(3)]
	case k == 4:
		return floats[r.IntN(len(floats))]
	case k == 5:
		return math.Float64frombits(r.Uint64()&^(0x7ff<<52) | uint64(r.IntN(0x7ff))<<52)
	case k == 6:
		return []float32{0.1, 1e-7, 1e-6, 3.4e38, -2.5, float32(r.NormFloat64())}[r.IntN(6)]
	case k <= 9 || depth >= 3:
		return randomText(r, plain)
	case k <= 11:
		out := []any{}
		for range r.IntN(6) {
			out = append(out, randomValue(r, plain, depth+1))
		}
		return out
	default:
		out := object{}
		for range r.IntN(5) {
			out[randomText(r, plain)] = randomValue(r, plain, depth+1)
		}
		return out
	}
}

// TestSizeMatchesJSON compares the measure of values like those that readValue
// returns with their JSON, as encoding/json writes it, and with what the core
// shows for them: its own JSON of the value read back as the protocol reads
// it, every number a float64, and the text of the value as a cell of a table.
func TestSizeMatchesJSON(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		v := randomValue(r, i%2 == 0, 0)
		data := raw(v)
		m := unbounded()
		m.value(v)
		if m.json != int64(len(data)) {
			t.Fatalf("value %d: measured %d bytes, JSON takes %d: %.200s", i, m.json, len(data), data)
		}
		// With a limit, the measure stops past it, and never before: within
		// the last step, a character, a number or a key with its colon and
		// the start of its value, 32 bytes at most.
		bound := int64(r.IntN(len(data) + 2))
		if got := size(v, bound); got > bound != (int64(len(data)) > bound) || got > int64(len(data)) || got > bound+32 {
			t.Fatalf("value %d: measured %d bytes up to %d, JSON takes %d", i, got, bound, len(data))
		}
		var back any
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(err)
		}
		core, err := canonical.Marshal(back)
		if err != nil {
			t.Fatal(err)
		}
		if m.runes != int64(utf8.RuneCount(core)) || m.runes+m.extra != int64(len(core)) {
			t.Fatalf("value %d: measured %d characters and %d bytes, the core writes %d and %d: %.200s", i, m.runes, m.runes+m.extra, utf8.RuneCount(core), len(core), core)
		}
		// So does the measure of the core's writing, whose last step can be
		// a number spelled out in full, in 326 characters at most.
		bound = int64(r.IntN(len(core) + 2))
		if got := written(v, bound); got > bound != (int64(len(core)) > bound) || got > int64(len(core)) || got > bound+340 {
			t.Fatalf("value %d: measured %d bytes of the core's writing up to %d, it takes %d", i, got, bound, len(core))
		}
		// The text of the value as the only cell of a table is its last line.
		text := limit.RenderTableText(&gpp.Table{Columns: []gpp.Column{{Name: "c"}}, Rows: []any{[]any{back}}}, 1, false, "", 0)
		cell := text[strings.LastIndexByte(text, '\n')+1:]
		runes, bytes := shownText(m.runes, m.extra)
		if s, ok := v.(string); ok {
			runes, bytes = tableText(s)
		}
		exact := m.runes <= textCell
		if _, ok := v.(string); ok {
			exact = true
		}
		if runes != utf8.RuneCountInString(cell) || bytes < len(cell) || exact && bytes != len(cell) {
			t.Fatalf("value %d: counted a cell of %d characters and %d bytes, the core shows %d and %d: %q", i, runes, bytes, utf8.RuneCountInString(cell), len(cell), cell)
		}
	}
}

// TestAnswerSizes compares what a page counts for its rows with what the core
// adds to the answer for them: random tables, each kept whole by add and shown
// by the core's limiter, and the current row of a conditional change. add
// counts every row as the core shows it, except where it counts more: for a
// negative zero, which encoding/json writes as -0 and the core as 0, and for
// a value whose text in the table is cut, which add bounds. Tables without
// them are counted to the byte, the characters that encoding/json escapes and
// the core does not included. In the frame, the columns and the rows take
// their JSON as encoding/json writes it, to the byte.
func TestAnswerSizes(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	unlimited := gpp.Limits{MaxRows: 100000, MaxResponseBytes: 1 << 40}
	exact := 0
	for i := range 2000 {
		plain := i%2 == 0
		columns := make([]gocql.ColumnInfo, 1+r.IntN(8))
		for j := range columns {
			name := fmt.Sprintf("c%d", j)
			if r.IntN(3) == 0 {
				name += randomText(r, plain)
			}
			columns[j] = gocql.ColumnInfo{Name: name, TypeInfo: text}
		}
		var rows [][]any
		for range 1 + r.IntN(6) {
			row := make([]any, len(columns))
			for j := range row {
				row[j] = randomValue(r, plain, 1)
			}
			rows = append(rows, row)
		}
		// What the core adds for the columns and rows: the answer less the
		// same answer without columns, whose rows are empty.
		answer := func(columns []gpp.Column, rows [][]any) int64 {
			table := &gpp.Table{Columns: columns, Rows: []any{}}
			for _, row := range rows {
				table.Rows = append(table.Rows, row)
			}
			return limit.Size(delivered(t, gpp.ToolResult{Table: table}, unlimited))
		}
		p := page{shown: table, columns: describeColumns(columns), first: math.MaxInt64 / 2}
		for _, row := range rows {
			if !p.add(row, columns, math.MaxInt64/2) {
				t.Fatal("refused a row")
			}
		}
		k := int64(len(rows))
		empty := make([][]any, len(rows))
		for j := range empty {
			empty[j] = []any{}
		}
		added := answer(p.columns, rows) - answer(nil, empty)
		// The empty rows take their brackets and the commas between them.
		counted := p.bytes - 2*k - (k - 1)
		cut, negative := false, false
		for _, row := range rows {
			for _, v := range row {
				m := unbounded()
				m.value(v)
				_, isText := v.(string)
				cut = cut || m.runes > textCell && !isText
				negative = negative || negativeZero(v)
			}
		}
		if counted < added || !cut && !negative && counted != added {
			t.Fatalf("table %d: counted %d bytes, the core adds %d", i, counted, added)
		}
		if !cut && !negative {
			exact++
		}
		if frame := int64(len(raw(p.columns)) - 2 + len(raw(rows)) - 2); p.frame != frame {
			t.Fatalf("table %d: counted %d bytes in the frame, encoding/json writes %d", i, p.frame, frame)
		}
		// The current row of a conditional change, keyed by column.
		p = page{shown: record, columns: describeColumns(columns), first: math.MaxInt64 / 2}
		if !p.add(rows[0], columns, math.MaxInt64/2) {
			t.Fatal("refused a row")
		}
		var back any
		if err := json.Unmarshal(raw(p.records()[0]), &back); err != nil {
			t.Fatal(err)
		}
		written, err := canonical.Marshal(back)
		if err != nil {
			t.Fatal(err)
		}
		if p.bytes < int64(len(written)) || !negativeZero(rows[0]) && p.bytes != int64(len(written)) {
			t.Fatalf("record %d: counted %d bytes, the core writes %d", i, p.bytes, len(written))
		}
		if p.frame != int64(len(raw(p.records()[0]))) {
			t.Fatalf("record %d: counted %d bytes in the frame, encoding/json writes %d", i, p.frame, len(raw(p.records()[0])))
		}
	}
	if exact < 300 {
		t.Fatalf("only %d tables were counted to the byte", exact)
	}
}

// TestMaskedSizes compares what a page counts for rows whose values the core
// masks by the keys that hold them with what the core adds for them once
// masked: random tables and current rows whose column names, UDT fields and
// map keys mark values secret, as api_token, ADMIN_PW and credentials do, or
// as the name a name/value pair holds does, or do not, as next_token, mypw
// and secrets do. The core shows a masked value as ‹masked›, and add counts
// the larger of the two: these values are no longer than ‹masked›, so every
// row is counted to the byte, unless the text of a cell is cut.
func TestMaskedSizes(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	text := gocql.NewNativeType(4, gocql.TypeText, "")
	unlimited := gpp.Limits{MaxRows: 100000, MaxResponseBytes: 1 << 40}
	keys := []string{"id", "note", "", "-", "api_token", "Token", "pwd", "secret", "secrets", "db_pass", "credentials", "client-key", "next_token", "pw", "ADMIN_PW", "db-pw", "mypw", "name", "Key", "variable_name", "Header-Name", "env name", "value", "Values", "Value_", "string_value", "parameter.value", "valuex", "items"}
	// Names that a pair may hold, short enough to be values: some mark its
	// value secret, my token does not, as no identifier.
	names := []string{"password", "pw", "ADMIN_PW", "db-pw", "mypw", "secret", "Token", "a:secret", "my token", "note"}
	var value func(depth int) any
	value = func(depth int) any {
		switch k := r.IntN(12); {
		case k == 0:
			return nil
		case k == 1:
			return r.IntN(2) == 0
		case k == 2:
			return r.IntN(100000)
		case k == 3:
			return []any{"", mask.Mask}[r.IntN(2)]
		case k == 4:
			return names[r.IntN(len(names))]
		case k <= 6 || depth >= 2:
			return strings.Repeat(string(rune('a'+r.IntN(26))), r.IntN(9))
		case k <= 8:
			out := []any{}
			for range r.IntN(4) {
				out = append(out, value(depth+1))
			}
			return out
		default:
			out := object{}
			for range r.IntN(4) {
				out[keys[r.IntN(len(keys))]] = value(depth + 1)
			}
			return out
		}
	}
	// recordOf checks the current row of a conditional change, keyed by
	// column, as the core masks it, and reports whether the core masked any
	// of its values.
	recordOf := func(i int, columns []gocql.ColumnInfo, row []any) bool {
		p := page{shown: record, columns: describeColumns(columns), first: math.MaxInt64 / 2}
		if !p.add(row, columns, math.MaxInt64/2) {
			t.Fatal("refused a row")
		}
		var back, plain any
		if err := json.Unmarshal(masked(t, gpp.ToolResult{StructuredContent: raw(p.records()[0])}, unlimited).StructuredContent, &back); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw(p.records()[0]), &plain); err != nil {
			t.Fatal(err)
		}
		written, err := canonical.Marshal(back)
		if err != nil {
			t.Fatal(err)
		}
		unmasked, err := canonical.Marshal(plain)
		if err != nil {
			t.Fatal(err)
		}
		if p.bytes != int64(len(written)) {
			t.Fatalf("record %d: counted %d bytes, the core writes %d once masked: %s", i, p.bytes, len(written), written)
		}
		if p.frame != int64(len(raw(p.records()[0]))) {
			t.Fatalf("record %d: counted %d bytes in the frame, encoding/json writes %d", i, p.frame, len(raw(p.records()[0])))
		}
		return string(written) != string(unmasked)
	}
	// A pair's name counts when it is an identifier of 128 characters at
	// most.
	pair := []gocql.ColumnInfo{{Name: "name", TypeInfo: text}, {Name: "value", TypeInfo: text}}
	for n, secret := range map[int]bool{128: true, 129: false} {
		name := strings.Repeat("a", n-len("password")) + "password"
		if recordOf(-n, pair, []any{name, "x"}) != secret {
			t.Fatalf("a pair named in %d characters: masked %v", n, !secret)
		}
	}
	exact, maskedRecords := 0, 0
	for i := range 1500 {
		columns := make([]gocql.ColumnInfo, 1+r.IntN(6))
		for j, k := range r.Perm(len(keys))[:len(columns)] {
			columns[j] = gocql.ColumnInfo{Name: keys[k], TypeInfo: text}
		}
		var rows [][]any
		for range 1 + r.IntN(4) {
			row := make([]any, len(columns))
			for j := range row {
				row[j] = value(0)
			}
			rows = append(rows, row)
		}
		// What the core adds for the columns and rows once masked: the
		// answer less the same answer without columns, whose rows are empty.
		answer := func(columns []gpp.Column, rows [][]any) int64 {
			table := &gpp.Table{Columns: columns, Rows: []any{}}
			for _, row := range rows {
				table.Rows = append(table.Rows, row)
			}
			return limit.Size(masked(t, gpp.ToolResult{Table: table}, unlimited))
		}
		p := page{shown: table, columns: describeColumns(columns), first: math.MaxInt64 / 2}
		for _, row := range rows {
			if !p.add(row, columns, math.MaxInt64/2) {
				t.Fatal("refused a row")
			}
		}
		k := int64(len(rows))
		empty := make([][]any, len(rows))
		for j := range empty {
			empty[j] = []any{}
		}
		added := answer(p.columns, rows) - answer(nil, empty)
		counted := p.bytes - 2*k - (k - 1)
		cut := false
		for _, row := range rows {
			for j, v := range row {
				m := unbounded()
				m.masks = true
				m.walk(v, p.secrets[j])
				_, isText := v.(string)
				cut = cut || m.runes > textCell && !isText
			}
		}
		if counted < added || !cut && counted != added {
			t.Fatalf("table %d: counted %d bytes, the core adds %d once masked: %s %s", i, counted, added, raw(p.columns), raw(rows))
		}
		if !cut {
			exact++
		}
		if frame := int64(len(raw(p.columns)) - 2 + len(raw(rows)) - 2); p.frame != frame {
			t.Fatalf("table %d: counted %d bytes in the frame, encoding/json writes %d", i, p.frame, frame)
		}
		if recordOf(i, columns, rows[0]) {
			maskedRecords++
		}
	}
	if exact < 1000 || maskedRecords < 500 {
		t.Fatalf("%d tables counted to the byte, %d records masked", exact, maskedRecords)
	}
}

// negativeZero reports whether v holds a negative zero.
func negativeZero(v any) bool {
	switch v := v.(type) {
	case float64:
		return v == 0 && math.Signbit(v)
	case float32:
		return v == 0 && math.Signbit(float64(v))
	case []any:
		return slices.ContainsFunc(v, negativeZero)
	case object:
		for _, item := range v {
			if negativeZero(item) {
				return true
			}
		}
	}
	return false
}
