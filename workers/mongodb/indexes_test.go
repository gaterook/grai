package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// indexRow returns a listIndexes row: version 2, a key and a name, then more.
func indexRow(name string, key []byte, more ...[]byte) []byte {
	return document(append([][]byte{element(0x10, "v", int32Value(2)), element(0x03, "key", key), element(0x02, "name", bsonString(name))}, more...)...)
}

// prepareDrop prepares mongo_drop_index for the named index of store.items,
// whose listing is rows.
func prepareDrop(ctx context.Context, t *testing.T, rows []byte, name string) gpp.PreparedAction {
	t.Helper()
	args := raw(object{"collection": "items", "name": name})
	s := &server{t: t, raw: map[string][]byte{"listindexes": rows}}
	p, err := prepare(ctx, s.session(), gpp.PrepareParams{Connection: config, Call: gpp.ToolCall{Tool: "mongo_drop_index", Arguments: args}, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// impactValues returns the values of a prepared action's impact fields with
// the given label.
func impactValues(p gpp.PreparedAction, label string) []string {
	var values []string
	if p.Preview != nil {
		for _, f := range p.Preview.Impact {
			if f.Label == label {
				values = append(values, f.Value)
			}
		}
	}
	return values
}

// Real indexes keep their keys and definitions exactly as before the byte
// limits: compound, text, 2dsphere, wildcard, partial, hashed, TTL and unique
// ones, a key of MongoDB's most fields with long names, and a key on a path
// of 300 characters.
func TestRealIndexKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	created := bson.NewDateTimeFromTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC))
	path := "metadata." + strings.Repeat("p", 291)
	widest, widestJSON := bson.D{}, []string{}
	for i := range 32 {
		name := fmt.Sprintf("%02d", i) + strings.Repeat("f", 248)
		widest = append(widest, bson.E{Key: name, Value: int32(1)})
		widestJSON = append(widestJSON, `"`+name+`":1`)
	}
	tests := []struct {
		name       string
		row        bson.D
		key        string
		unique     bool
		definition string
	}{
		{"_id_", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "_id", Value: int32(1)}}}, {Key: "name", Value: "_id_"}}, `{"_id":1}`, false, ""},
		{"a_1_b_-1_c.d_1", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "a", Value: int32(1)}, {Key: "b", Value: int32(-1)}, {Key: "c.d", Value: int32(1)}}}, {Key: "name", Value: "a_1_b_-1_c.d_1"}},
			`{"a":1,"b":-1,"c.d":1}`, false, `{"v":2,"key":{"a":1,"b":-1,"c.d":1},"name":"a_1_b_-1_c.d_1"}`},
		{"title_text_body_text", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "_fts", Value: "text"}, {Key: "_ftsx", Value: int32(1)}}}, {Key: "name", Value: "title_text_body_text"},
			{Key: "weights", Value: bson.D{{Key: "body", Value: int32(1)}, {Key: "title", Value: int32(10)}}}, {Key: "default_language", Value: "english"}, {Key: "language_override", Value: "language"}, {Key: "textIndexVersion", Value: int32(3)}},
			`{"_fts":"text","_ftsx":1}`, false, `{"v":2,"key":{"_fts":"text","_ftsx":1},"name":"title_text_body_text","weights":{"body":1,"title":10},"default_language":"english","language_override":"language","textIndexVersion":3}`},
		{"location_2dsphere", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "location", Value: "2dsphere"}}}, {Key: "name", Value: "location_2dsphere"}, {Key: "2dsphereIndexVersion", Value: int32(3)}},
			`{"location":"2dsphere"}`, false, `{"v":2,"key":{"location":"2dsphere"},"name":"location_2dsphere","2dsphereIndexVersion":3}`},
		{"$**_1", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "$**", Value: int32(1)}}}, {Key: "name", Value: "$**_1"}, {Key: "wildcardProjection", Value: bson.D{{Key: "secret", Value: int32(0)}}}},
			`{"$**":1}`, false, `{"v":2,"key":{"$**":1},"name":"$**_1","wildcardProjection":{"secret":0}}`},
		{"status_1_created_-1", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "status", Value: int32(1)}, {Key: "created", Value: int32(-1)}}}, {Key: "name", Value: "status_1_created_-1"},
			{Key: "partialFilterExpression", Value: bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: bson.A{"open", "held"}}}}, {Key: "created", Value: bson.D{{Key: "$gt", Value: created}}}}}},
			`{"status":1,"created":-1}`, false, `{"v":2,"key":{"status":1,"created":-1},"name":"status_1_created_-1","partialFilterExpression":{"status":{"$in":["open","held"]},"created":{"$gt":{"$date":"2024-01-01T00:00:00Z"}}}}`},
		{"user_hashed", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "user", Value: "hashed"}}}, {Key: "name", Value: "user_hashed"}},
			`{"user":"hashed"}`, false, `{"v":2,"key":{"user":"hashed"},"name":"user_hashed"}`},
		{"expires_1", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "expires", Value: int32(1)}}}, {Key: "name", Value: "expires_1"}, {Key: "expireAfterSeconds", Value: int32(3600)}},
			`{"expires":1}`, false, `{"v":2,"key":{"expires":1},"name":"expires_1","expireAfterSeconds":3600}`},
		{"email_1", bson.D{{Key: "v", Value: int32(2)}, {Key: "unique", Value: true}, {Key: "key", Value: bson.D{{Key: "email", Value: int32(1)}}}, {Key: "name", Value: "email_1"}, {Key: "collation", Value: bson.D{{Key: "locale", Value: "en"}, {Key: "strength", Value: int32(2)}}}},
			`{"email":1}`, true, `{"v":2,"unique":true,"key":{"email":1},"name":"email_1","collation":{"locale":"en","strength":2}}`},
		// An older index: a double and a long, and a name outside ASCII.
		{"имя_1_n_-1", bson.D{{Key: "v", Value: int32(1)}, {Key: "key", Value: bson.D{{Key: "имя", Value: 1.0}, {Key: "n", Value: int64(-1)}}}, {Key: "name", Value: "имя_1_n_-1"}},
			`{"имя":1.0,"n":-1}`, false, `{"v":1,"key":{"имя":1.0,"n":-1},"name":"имя_1_n_-1"}`},
		{"widest", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: widest}, {Key: "name", Value: "widest"}},
			"{" + strings.Join(widestJSON, ",") + "}", false, `{"v":2,"key":{` + strings.Join(widestJSON, ",") + `},"name":"widest"}`},
		{"long_path_1", bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: path, Value: int32(1)}}}, {Key: "name", Value: "long_path_1"}},
			`{"` + path + `":1}`, false, `{"v":2,"key":{"` + path + `":1},"name":"long_path_1"}`},
	}
	rows := make([][]byte, len(tests))
	for i, tt := range tests {
		b, err := bson.Marshal(tt.row)
		if err != nil {
			t.Fatal(err)
		}
		rows[i] = b
	}
	listing := cursorReply(rows...)
	d, err := describeWith(ctx, t, config, map[string][]byte{"listindexes": listing}, "store.items")
	if err != nil || len(d.Object.Indexes) != len(tests) || d.Object.IndexesTruncated || d.Object.Note != "" {
		t.Fatalf("%v %d %t %q", err, len(d.Object.Indexes), d.Object.IndexesTruncated, d.Object.Note)
	}
	for i, tt := range tests {
		if idx := d.Object.Indexes[i]; idx.Name != tt.name || string(idx.Key) != tt.key || idx.Unique != tt.unique {
			t.Fatalf("%s: %+v", tt.name, idx)
		}
		if tt.definition == "" {
			continue
		}
		p := prepareDrop(ctx, t, listing, tt.name)
		if def := impactValues(p, "Definition"); p.Outcome != gpp.PreparedApproval || len(def) != 1 || def[0] != tt.definition {
			t.Fatalf("%s: %+v %q", tt.name, p, def)
		}
	}
}

// codeWithScope returns the value of a code with scope element: the code and
// an empty scope.
func codeWithScope(code string) []byte {
	s := append(bsonString(code), document()...)
	return append(binary.LittleEndian.AppendUint32(nil, uint32(4+len(s))), s...)
}

// A hostile server can put megabytes into an index key that count as one
// element: a field name, or JavaScript, symbol, regular expression, DBPointer
// or code text, which the JSON writer escapes to six bytes per control
// byte. Eight keys of 2 MiB made describe_connection return 96 MiB and
// allocate 1.3 GB. Keys larger than maxIndexJSON now list as their size.
func TestIndexKeyBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	const n = 2 << 20
	control := strings.Repeat("\x01", n)
	keys := [][]byte{
		document(element(0x10, control, int32Value(1))),
		document(element(0x10, strings.Repeat("\xff", n), int32Value(1))),
		document(element(0x0D, "a", bsonString(control))),
		document(element(0x0E, "a", bsonString(control))),
		document(element(0x0B, "a", append([]byte(control+"\x00"), 0))),
		document(element(0x0C, "a", append(bsonString(control), make([]byte, 12)...))),
		document(element(0x0F, "a", codeWithScope(control))),
		document(element(0x02, "a", bsonString(control))),
	}
	// Under maxIndexJSON as BSON, but 60 field names of control bytes render
	// to 90 KB of JSON.
	fields := make([][]byte, 60)
	for i := range fields {
		fields[i] = element(0x10, fmt.Sprintf("%02d", i)+strings.Repeat("\x01", 248), int32Value(1))
	}
	keys = append(keys, document(fields...))
	if len(keys[8]) > maxIndexJSON {
		t.Fatal(len(keys[8]))
	}
	rows := make([][]byte, len(keys))
	for i, key := range keys {
		rows[i] = indexRow(fmt.Sprintf("i%d", i), key)
	}
	raw := map[string][]byte{"listindexes": cursorBatch(7, "firstBatch", rows[:5]...), "getmore": cursorBatch(0, "nextBatch", rows[5:]...)}
	var r gpp.DescribeConnectionResult
	var err error
	grown := allocated(func() {
		r, err = describe(ctx, (&server{t: t, raw: raw}).session(), gpp.DescribeConnectionParams{Connection: config, Object: "store.items"})
	})
	var d described
	if err != nil || json.Unmarshal(r.Value, &d) != nil || len(d.Object.Indexes) != len(keys) || d.Object.IndexesTruncated {
		t.Fatalf("%v %.300s", err, r.Value)
	}
	for i, idx := range d.Object.Indexes {
		if want := fmt.Sprintf(`"[index key, %d bytes]"`, len(keys[i])); idx.Name != fmt.Sprintf("i%d", i) || string(idx.Key) != want {
			t.Fatalf("%d: %.100s, want %s", i, idx.Key, want)
		}
	}
	// The replies are 16 MiB, which the test server and the driver hold
	// twice over.
	if len(r.Value) > 16<<10 || grown > 128<<20 {
		t.Fatalf("result of %d bytes, %d bytes allocated", len(r.Value), grown)
	}
}

// The byte limits of one key hold at the exact byte, for its BSON and for
// its JSON as the result holds it.
func TestIndexKeyLimits(t *testing.T) {
	left := maxElements
	key := func(row []byte) string {
		t.Helper()
		b, err := indexKey(row, &left)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	marker := func(key []byte) string { return fmt.Sprintf(`"[index key, %d bytes]"`, len(key)) }
	// A row without a key, or with a key that is not a document, lists an
	// empty key, as before.
	if got := key(document(element(0x02, "name", bsonString("i")))); got != "{}" {
		t.Fatal(got)
	}
	if got := key(document(element(0x02, "key", bsonString("a")))); got != "{}" {
		t.Fatal(got)
	}
	// BSON of exactly maxIndexJSON bytes is decoded, and its long name is
	// shortened at maxKeyName characters. One byte more is not decoded.
	exact := document(element(0x10, strings.Repeat("a", maxIndexJSON-11), int32Value(1)))
	if len(exact) != maxIndexJSON {
		t.Fatal(len(exact))
	}
	if got := key(indexRow("i", exact)); got != `{"`+strings.Repeat("a", maxKeyName)+`…":1}` {
		t.Fatalf("%.300s", got)
	}
	over := document(element(0x10, strings.Repeat("a", maxIndexJSON-10), int32Value(1)))
	if got := key(indexRow("i", over)); got != marker(over) {
		t.Fatalf("%.300s", got)
	}
	// A key that is not decoded spends none of the elements all keys share:
	// one with more elements than all keys may have is listed, not refused,
	// and a smaller one leaves the elements as they were.
	for _, n := range []int{maxElements + 1, 10000} {
		big := document(nulls(n))
		before := left
		if got := key(indexRow("i", big)); got != marker(big) || left != before {
			t.Fatalf("%d nulls: %.100s, %d elements spent", n, got, before-left)
		}
	}
	// Field names keep maxKeyName characters, and values 256, as before.
	// Names that share their first maxKeyName characters stay distinct.
	n, v := strings.Repeat("n", maxKeyName), strings.Repeat("v", 256)
	if got := key(indexRow("i", document(element(0x02, n, bsonString(v))))); got != `{"`+n+`":"`+v+`"}` {
		t.Fatalf("%.300s", got)
	}
	long := document(element(0x02, n+"a", bsonString(v+"v")), element(0x10, n+"b", int32Value(1)))
	if got := key(indexRow("i", long)); got != `{"`+n+`…":"`+v+`…","`+n+`…(2)":1}` {
		t.Fatalf("%.300s", got)
	}
	// JSON of exactly maxIndexJSON bytes is listed, and one byte more is
	// not. The result escapes < to six bytes, and the limit counts them.
	build := func(extra int) ([]byte, string) {
		var fields [][]byte
		var parts []string
		for i := range 14 {
			name := strings.Repeat("<", 200) + fmt.Sprintf("%03d", i)
			if i == 13 {
				name = strings.Repeat("<", 100) + strings.Repeat("a", 74+extra)
			}
			fields = append(fields, element(0x10, name, int32Value(1)))
			parts = append(parts, `"`+strings.ReplaceAll(name, "<", `\u003c`)+`":1`)
		}
		return document(fields...), "{" + strings.Join(parts, ",") + "}"
	}
	k, want := build(0)
	if len(want) != maxIndexJSON || len(k) > maxIndexJSON {
		t.Fatal(len(want), len(k))
	}
	if got := key(indexRow("i", k)); got != want {
		t.Fatalf("%.300s", got)
	}
	k, want = build(1)
	if len(want) != maxIndexJSON+1 {
		t.Fatal(len(want))
	}
	if got := key(indexRow("i", k)); got != marker(k) {
		t.Fatalf("%.300s", got)
	}
}

// All listed indexes share maxIndexesJSON bytes. The listing stops at the
// first index that does not fit, says so, and decodes no key after it.
func TestIndexListBudget(t *testing.T) {
	var l indexList
	l.add(make(json.RawMessage, maxIndexesJSON-10))
	l.add(make(json.RawMessage, 10))
	if l.more || len(l.entries) != 2 || l.size != maxIndexesJSON {
		t.Fatalf("%t %d %d", l.more, len(l.entries), l.size)
	}
	l.add(json.RawMessage("1"))
	l.add(json.RawMessage(""))
	if !l.more || len(l.entries) != 2 || l.size != maxIndexesJSON {
		t.Fatalf("%t %d %d", l.more, len(l.entries), l.size)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// 50 indexes of 21,321 bytes of JSON each: a key of 60 long names and a
	// name of 1,000 < escaped to six bytes each. 49 of them fit.
	var fields [][]byte
	var parts []string
	for i := range 60 {
		name := fmt.Sprintf("%02d", i) + strings.Repeat("k", 248)
		fields = append(fields, element(0x10, name, int32Value(1)))
		parts = append(parts, `"`+name+`":1`)
	}
	key, keyJSON := document(fields...), "{"+strings.Join(parts, ",")+"}"
	var rows [][]byte
	total, fit := 0, 0
	for i := range 50 {
		name := strings.Repeat("<", 1000) + fmt.Sprintf("%02d", i)
		rows = append(rows, indexRow(name, key))
		entry := `{"key":` + keyJSON + `,"name":"` + strings.ReplaceAll(name, "<", `\u003c`) + `"}`
		if total += len(entry); total <= maxIndexesJSON {
			fit++
		}
	}
	// Then 50 keys of 8,189 nulls: decoding them would take the elements past
	// the cap of one document.
	for i := range 50 {
		rows = append(rows, indexRow(fmt.Sprintf("n%d", i), document(nulls(8189))))
	}
	// A sample with more distinct field names than are listed.
	names := make([][]byte, maxFields+1)
	for i := range names {
		names[i] = element(0x0A, fmt.Sprintf("f%d", i), nil)
	}
	raw := map[string][]byte{"listindexes": cursorBatch(7, "firstBatch", rows[:50]...), "getmore": cursorBatch(0, "nextBatch", rows[50:]...), "aggregate": cursorReply(document(names...))}
	r, err := describe(ctx, (&server{t: t, raw: raw}).session(), gpp.DescribeConnectionParams{Connection: config, Object: "store.items"})
	var out struct {
		Object struct {
			Indexes          []json.RawMessage
			IndexesTruncated bool
			FieldsTruncated  bool
			Note             string
		}
	}
	if err != nil || json.Unmarshal(r.Value, &out) != nil {
		t.Fatalf("%v %.300s", err, r.Value)
	}
	size := 0
	for _, entry := range out.Object.Indexes {
		size += len(entry)
	}
	note := fmt.Sprintf("The indexes take more than 1 MiB as JSON, and the first %d are listed. Use mongo_aggregate with a $indexStats stage to read the others. "+
		"The sampled documents have more than 1,000 distinct top-level field names, and 1,000 are listed. Use mongo_find with a projection to read the others.", fit)
	if fit != 49 || len(out.Object.Indexes) != fit || size > maxIndexesJSON || !out.Object.IndexesTruncated || !out.Object.FieldsTruncated || out.Object.Note != note {
		t.Fatalf("%d of %d listed, %d bytes, %t %t %q", len(out.Object.Indexes), fit, size, out.Object.IndexesTruncated, out.Object.FieldsTruncated, out.Object.Note)
	}
	if want := `{"key":` + keyJSON + `,"name":"` + strings.Repeat(`\u003c`, 1000) + `00"}`; string(out.Object.Indexes[0]) != want {
		t.Fatalf("%.300s", out.Object.Indexes[0])
	}
}

// drop_index's approval preview shows real definitions with long option
// lists whole. Servers 8.2 and 9.0 store these: 2,000 projected fields take
// 44 KB as BSON, an $in of 1,000 strings 21 KB, an $in of 600 ObjectIds 22 KB
// as JSON, and 700 text weights 15 KB.
func TestLongIndexDefinitions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	projection := bson.D{}
	for i := range 2000 {
		projection = append(projection, bson.E{Key: fmt.Sprintf("attributes.f%04d", i), Value: int32(1)})
	}
	statuses := bson.A{}
	for i := range 1000 {
		statuses = append(statuses, fmt.Sprintf("status-%04d", i))
	}
	owners := bson.A{}
	for i := range 600 {
		owners = append(owners, bson.ObjectID{0x65, 0xca, 0x5a, 0x3c, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
	}
	weights := bson.D{}
	for i := range 700 {
		weights = append(weights, bson.E{Key: fmt.Sprintf("description_%03d", i), Value: int32(1 + i%10)})
	}
	for _, row := range []bson.D{
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "$**", Value: int32(1)}}}, {Key: "name", Value: "$**_1"}, {Key: "wildcardProjection", Value: projection}},
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "status", Value: int32(1)}}}, {Key: "name", Value: "status_1"},
			{Key: "partialFilterExpression", Value: bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: statuses}}}}}},
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "owner", Value: int32(1)}}}, {Key: "name", Value: "owner_1"},
			{Key: "partialFilterExpression", Value: bson.D{{Key: "owner", Value: bson.D{{Key: "$in", Value: owners}}}}}},
		{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "_fts", Value: "text"}, {Key: "_ftsx", Value: int32(1)}}}, {Key: "name", Value: "descriptions_text"},
			{Key: "weights", Value: weights}, {Key: "default_language", Value: "english"}, {Key: "language_override", Value: "language"}, {Key: "textIndexVersion", Value: int32(3)}},
	} {
		b, err := bson.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		full, name := string(relaxed(row, 1024, nil)), row[2].Value.(string)
		if def := impactValues(prepareDrop(ctx, t, cursorReply(b), name), "Definition"); len(def) != 1 || def[0] != full {
			t.Fatalf("%s: %.300q", name, def)
		}
	}
}

// The approval preview's cost is bounded by its caps. Definitions filled up
// to maxDefinitionBSON bytes or maxDefinitionElements elements with shapes
// that cost the most to render each allocate at most 32 MiB, where one of
// 1 MiB allocated up to 206 MiB.
func TestDropIndexDefinitionCost(t *testing.T) {
	cost := document(element(0x10, "cost", int32Value(1)))
	for _, e := range [][]byte{
		element(0x0B, "", []byte(strings.Repeat("\x01", 8)+"\x00"+strings.Repeat("\x01", 8)+"\x00")),
		element(0x0A, strings.Repeat("\x01", 64), nil),
		{0x06, 0},
	} {
		// v, key, cost, name and weights are five elements of the row.
		n := min((maxDefinitionBSON-200)/len(e), maxDefinitionElements-5)
		row := indexRow("cost_1", cost, element(0x03, "weights", document(bytes.Repeat(e, n))))
		var def string
		grown := allocated(func() { def = indexDefinition(row) })
		if len(row) > maxDefinitionBSON || len(def) > maxDefinitionJSON || !strings.HasSuffix(def, " bytes of JSON]") || grown > 32<<20 {
			t.Fatalf("%x: %d bytes, %.100q, %d bytes allocated", e[:2], len(row), def, grown)
		}
	}
}

// drop_index's approval preview shows the definition of the index to drop:
// its JSON, or the start of it and its length past maxDefinitionJSON bytes,
// or its size when it has more bytes or elements than GRAI decodes.
func TestDropIndexDefinition(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	drop := func(row []byte) string {
		t.Helper()
		p := prepareDrop(ctx, t, cursorReply(row), "cost_1")
		def := impactValues(p, "Definition")
		if p.Outcome != gpp.PreparedApproval || len(def) != 1 {
			t.Fatalf("%+v", p)
		}
		return def[0]
	}
	decoded := func(row []byte) string {
		t.Helper()
		var index bson.D
		if err := bson.Unmarshal(row, &index); err != nil {
			t.Fatal(err)
		}
		return string(relaxed(index, 1024, nil))
	}
	cut := func(full string) string {
		note := fmt.Sprintf(" [index definition, %d bytes of JSON]", len(full))
		return clipBytes(full[:maxDefinitionJSON], maxDefinitionJSON-len(note)) + note
	}
	cost := document(element(0x10, "cost", int32Value(1)))
	// BSON of exactly maxDefinitionBSON bytes is decoded, its long string
	// shortened at 1,024 characters. One byte more gives only the size.
	padded := func(n int) []byte {
		return indexRow("cost_1", cost, element(0x02, "pad", bsonString(strings.Repeat("p", n))))
	}
	base := len(padded(0))
	exact, over := padded(maxDefinitionBSON-base), padded(maxDefinitionBSON-base+1)
	if len(exact) != maxDefinitionBSON {
		t.Fatal(len(exact))
	}
	if def := drop(exact); def != `{"v":2,"key":{"cost":1},"name":"cost_1","pad":"`+strings.Repeat("p", 1024)+`…"}` {
		t.Fatalf("%.300q", def)
	}
	if def := drop(over); def != fmt.Sprintf("[index definition, %d bytes]", len(over)) {
		t.Fatalf("%.300q", def)
	}
	// So is one of exactly maxDefinitionElements elements, and one more
	// gives only the size: v, key, cost, name, weights and the nulls.
	nulled := func(n int) []byte { return indexRow("cost_1", cost, element(0x03, "weights", document(nulls(n)))) }
	exact, over = nulled(maxDefinitionElements-5), nulled(maxDefinitionElements-4)
	if def := drop(exact); def != cut(decoded(exact)) {
		t.Fatalf("%.300q", def)
	}
	if def := drop(over); def != fmt.Sprintf("[index definition, %d bytes]", len(over)) {
		t.Fatalf("%.300q", def)
	}
	// JSON of exactly maxDefinitionJSON bytes is shown whole. One byte more
	// shows its start and its length: 65 weights of 1,000-character names,
	// and one whose name sets the length.
	weighted := func(n int) []byte {
		fields := make([][]byte, 0, 66)
		for i := range 65 {
			fields = append(fields, element(0x10, fmt.Sprintf("%02d", i)+strings.Repeat("w", 998), int32Value(1)))
		}
		fields = append(fields, element(0x10, strings.Repeat("x", n), int32Value(1)))
		return indexRow("cost_1", cost, element(0x03, "weights", document(fields...)))
	}
	n := maxDefinitionJSON - len(decoded(weighted(0)))
	if n <= 0 || n >= 1024 || len(decoded(weighted(n))) != maxDefinitionJSON {
		t.Fatal(n)
	}
	if row := weighted(n); drop(row) != decoded(row) {
		t.Fatal("not shown whole")
	}
	row := weighted(n + 1)
	full := decoded(row)
	if def := drop(row); len(full) != maxDefinitionJSON+1 || def != cut(full) || len(def) > maxDefinitionJSON || !strings.HasPrefix(full, strings.TrimSuffix(def[:strings.LastIndex(def, " [")], "…")) {
		t.Fatalf("%d %.300q", len(full), def)
	}
	// A definition within the caps whose texts render to six times their
	// size: 250 weights named with 1,024 characters, mostly control bytes,
	// 1.5 MB of JSON. A definition of 1 MiB so made allocated 78 MiB.
	loud := make([][]byte, 250)
	for i := range loud {
		loud[i] = element(0x10, fmt.Sprintf("%03d", i)+strings.Repeat("\x01", 1021), int32Value(1))
	}
	row = indexRow("cost_1", cost, element(0x03, "weights", document(loud...)))
	full = decoded(row)
	var def string
	grown := allocated(func() { def = drop(row) })
	if len(row) > maxDefinitionBSON || len(full) < 1_500_000 || def != cut(full) || grown > 48<<20 {
		t.Fatalf("%d %d %.300q, %d bytes allocated", len(row), len(full), def, grown)
	}
	// Only the shown part of the JSON is copied: the preview allocates what
	// decoding and rendering take, and not another 1.5 MB.
	need := allocated(func() {
		var index bson.D
		_ = unmarshal(row, &index)
		_ = relaxed(index, 1024, nil)
	})
	if grown = allocated(func() { def = indexDefinition(row) }); def != cut(full) || grown > need+512<<10 {
		t.Fatalf("%d bytes allocated, %d to decode and render", grown, need)
	}
	// An index whose key has one field named with 8 MiB of control bytes
	// gave a definition of 48 MiB and allocated 440 MiB. It is not decoded.
	huge := indexRow("cost_1", document(element(0x10, strings.Repeat("\x01", 8<<20), int32Value(1))))
	reply := cursorReply(huge)
	var p gpp.PreparedAction
	grown = allocated(func() { p = prepareDrop(ctx, t, reply, "cost_1") })
	if def := impactValues(p, "Definition"); p.Outcome != gpp.PreparedApproval || len(def) != 1 || def[0] != fmt.Sprintf("[index definition, %d bytes]", len(huge)) || grown > 64<<20 {
		t.Fatalf("%.300q, %d bytes allocated", def, grown)
	}
}

// FuzzIndexRendering checks what any row a server may send renders to: an
// index key is valid JSON of at most maxIndexJSON bytes, a definition is
// valid UTF-8 of at most maxDefinitionJSON bytes and valid JSON unless cut or
// too large, and a decoded document gives valid JSON with or without a limit.
// go test runs only the seeds.
func FuzzIndexRendering(f *testing.F) {
	for _, seed := range checkSeeds(f) {
		f.Add(seed)
		f.Add(indexRow("i", seed))
	}
	f.Add(indexRow("i", document(element(0x0C, "p", append(bsonString(`a"b\c`), make([]byte, 12)...)))))
	// A key under maxIndexJSON bytes whose JSON is larger: 60 names of
	// control bytes.
	fields := make([][]byte, 60)
	for i := range fields {
		fields[i] = element(0x10, fmt.Sprintf("%02d", i)+strings.Repeat("\x01", 248), int32Value(1))
	}
	f.Add(indexRow("i", document(fields...)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if checkRow(b) != nil {
			return
		}
		left := maxElements
		if key, err := indexKey(b, &left); err == nil && (len(key) > maxIndexJSON || !json.Valid(key) || !utf8.Valid(key)) {
			t.Fatalf("key %.200q: %x", key, b)
		}
		def := indexDefinition(b)
		if len(def) > maxDefinitionJSON || !utf8.ValidString(def) {
			t.Fatalf("definition %.200q: %x", def, b)
		}
		if def != "" && !strings.HasPrefix(def, "[index definition, ") && !strings.HasSuffix(def, " bytes of JSON]") && !json.Valid([]byte(def)) {
			t.Fatalf("definition %.200q: %x", def, b)
		}
		var doc bson.D
		if unmarshal(b, &doc) != nil {
			return
		}
		for _, limit := range []int{0, 4, 256} {
			if out := relaxed(doc, limit, nil); !json.Valid(out) || !utf8.Valid(out) {
				t.Fatalf("limit %d: %.200q: %x", limit, out, b)
			}
		}
		// Callers skip a value whose lower bound does not fit, so the bound
		// must never pass the length of the JSON.
		checkLeastJSON(t, doc)
	})
}
