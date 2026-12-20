package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// allocated returns how many bytes the process allocated while f ran.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func int32Value(n int32) []byte    { return binary.LittleEndian.AppendUint32(nil, uint32(n)) }
func int64Value(n int64) []byte    { return binary.LittleEndian.AppendUint64(nil, uint64(n)) }
func doubleValue(f float64) []byte { return binary.LittleEndian.AppendUint64(nil, math.Float64bits(f)) }

// nulls returns n null elements with empty names, the cheapest BSON has and
// 186 bytes each to decode.
func nulls(n int) []byte { return bytes.Repeat([]byte{0x0A, 0}, n) }

// collectionRow returns a listCollections row: a name, a type and n null
// fields.
func collectionRow(name, kind string, n int) []byte {
	return document(element(0x02, "name", bsonString(name)), element(0x02, "type", bsonString(kind)), nulls(n))
}

// described is what describe_connection returns, in the parts these tests read.
type described struct {
	Object struct {
		Indexes []struct {
			Name   string
			Key    json.RawMessage
			Unique bool
		}
		IndexesTruncated bool
		Fields           map[string][]string
		Sampled          int
		FieldsTruncated  bool
		Note             string
	}
	Databases []struct {
		Name        string
		Collections []struct {
			Name               string
			Type               string
			EstimatedDocuments *int64
		}
	}
	Truncated bool
}

func describeWith(ctx context.Context, t *testing.T, cfg gpp.ConnectionConfig, raw map[string][]byte, object string) (described, error) {
	var out described
	r, err := describe(ctx, (&server{t: t, raw: raw}).session(), gpp.DescribeConnectionParams{Connection: cfg, Object: object})
	if err == nil {
		err = json.Unmarshal(r.Value, &out)
	}
	return out, err
}

// Collection listings are read field by field, across batches and however
// wide their rows are. A decoded row held up to 17 times its size until the
// call ended, and the server decides how many rows there are.
func TestWideListingRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cfg := config
	cfg.Config = json.RawMessage(`{"connection":{"host":"db.test","databases":["store"]},"advanced":{"namespaceAllowlist":["store.*"]}}`)
	n := maxElements - 10
	first := cursorBatch(7, "firstBatch", collectionRow("a", "collection", n), collectionRow("b", "collection", n), collectionRow("c", "view", n))
	// A row wider than any document GRAI decodes is read as well.
	next := [][]byte{collectionRow("d", "collection", n), collectionRow("e", "collection", 2*maxElements), collectionRow("system.views", "collection", n)}
	storage := cursorReply(document(element(0x10, "documents", int32Value(4)), element(0x12, "storageBytes", int64Value(100)), element(0x01, "indexBytes", doubleValue(8))))
	raw := map[string][]byte{"listcollections": first, "getmore": cursorBatch(0, "nextBatch", next...), "aggregate": storage}

	// Statistics leave out collections outside the allowlist and system
	// collections, even allowlisted ones.
	statsCfg := config
	statsCfg.Config = json.RawMessage(`{"connection":{"host":"db.test","databases":["store"]},"advanced":{"namespaceAllowlist":["store.a","store.b","store.c","store.d","store.e","store.system.views"]}}`)
	statsRaw := map[string][]byte{"listcollections": first, "getmore": cursorBatch(0, "nextBatch", append(next[:3:3], collectionRow("private", "collection", 0))...), "aggregate": storage}
	type totals struct {
		Collections, Documents, StorageBytes, IndexBytes int
		Truncated                                        bool
	}
	stats := func(raw map[string][]byte, maxRows int) (out totals) {
		t.Helper()
		p := gpp.ExecuteParams{Connection: statsCfg, Tool: "mongo_database_stats", Arguments: json.RawMessage(`{}`), Limits: gpp.Limits{MaxRows: maxRows, MaxCellChars: 256, MaxResponseBytes: 1 << 16, StatementTimeoutMs: 5000}}
		r, err := execute(ctx, (&server{t: t, raw: raw}).session(), p)
		if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil {
			t.Fatalf("%v %s", err, r.StructuredContent)
		}
		return out
	}
	var out totals
	grown := allocated(func() { out = stats(statsRaw, 100) })
	if out.Collections != 5 || out.Documents != 20 || out.StorageBytes != 500 || out.IndexBytes != 40 || out.Truncated {
		t.Fatalf("%+v", out)
	}
	// The replies are 3.5 MB. Decoding a row of just under maxElements
	// fields allocates 46 MiB and kept 9 MiB until the call ended.
	if grown > 64<<20 {
		t.Fatalf("database statistics allocated %d bytes", grown)
	}
	if out = stats(statsRaw, 3); out.Collections != 3 || out.Documents != 12 || !out.Truncated {
		t.Fatalf("%+v", out)
	}
	// At most 1,000 rows are read for names, whichever are kept.
	for _, rows := range []int{1000, 1001} {
		system := make([][]byte, rows)
		for i := range system {
			system[i] = collectionRow(fmt.Sprintf("system.c%d", i), "collection", 0)
		}
		if out = stats(map[string][]byte{"listcollections": cursorReply(system...)}, 100); out.Collections != 0 || out.Truncated != (rows > 1000) {
			t.Fatalf("%d rows: %+v", rows, out)
		}
	}

	var d described
	var err error
	grown = allocated(func() { d, err = describeWith(ctx, t, cfg, raw, "") })
	if err != nil || len(d.Databases) != 1 || len(d.Databases[0].Collections) != 5 || d.Truncated {
		t.Fatalf("%v %+v", err, d)
	}
	for i, c := range d.Databases[0].Collections {
		name, kind := string(rune('a'+i)), "collection"
		if name == "c" {
			kind = "view"
		}
		// Collections are counted, and views are not.
		if c.Name != name || c.Type != kind || (c.EstimatedDocuments != nil) != (kind == "collection") || c.EstimatedDocuments != nil && *c.EstimatedDocuments != 12 {
			t.Fatalf("%d: %+v", i, c)
		}
	}
	if grown > 64<<20 {
		t.Fatalf("describe_connection allocated %d bytes", grown)
	}
	// 200 rows are read per database, and documents are counted only when
	// at most 50 are listed.
	many := make([][]byte, 201)
	for i := range many {
		many[i] = collectionRow(fmt.Sprintf("c%03d", i), "collection", 0)
	}
	d, err = describeWith(ctx, t, cfg, map[string][]byte{"listcollections": cursorReply(many...)}, "")
	if err != nil || len(d.Databases) != 1 || len(d.Databases[0].Collections) != 200 || !d.Truncated {
		t.Fatalf("%v %+v", err, d.Truncated)
	}
	for _, c := range d.Databases[0].Collections {
		if c.EstimatedDocuments != nil || c.Name == "c200" {
			t.Fatalf("%+v", c)
		}
	}
	// A listing that fails lists nothing, as before.
	d, err = describeWith(ctx, t, cfg, map[string][]byte{"listcollections": cursorReply(collectionRow("a", "collection", 0), nested(maxNesting+1, false))}, "")
	if err != nil || len(d.Databases) != 1 || len(d.Databases[0].Collections) != 0 {
		t.Fatalf("%v %+v", err, d)
	}
	// Names and types are clipped. No valid name is longer than a clip.
	long := strings.Repeat("t", 3000)
	d, err = describeWith(ctx, t, cfg, map[string][]byte{"listcollections": cursorReply(collectionRow("x", long, 0), collectionRow(long, "collection", 0))}, "")
	if err != nil || len(d.Databases[0].Collections) != 1 || d.Databases[0].Collections[0].Type != clip(long) {
		t.Fatalf("%v %+v", err, d)
	}
}

// describe_connection summarizes a sample from the top level of each
// document, whatever its values hold, and lists at most maxFields names.
func TestDescribeSample(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sample := func(raw map[string][]byte) (described, error) {
		return describeWith(ctx, t, config, raw, "store.items")
	}
	// A legitimate document too wide to decode: 300,000 readings.
	readings := make([][]byte, 300000)
	for i := range readings {
		readings[i] = element(0x01, strconv.Itoa(i), doubleValue(float64(i)))
	}
	wideDoc := document(element(0x02, "sensor", bsonString("s1")), element(0x04, "readings", document(readings...)))
	d, err := sample(map[string][]byte{"aggregate": cursorReply(wideDoc)})
	want := map[string][]string{"readings": {"array"}, "sensor": {"string"}}
	if err != nil || d.Object.Sampled != 1 || !reflect.DeepEqual(d.Object.Fields, want) || d.Object.FieldsTruncated || d.Object.Note != "" {
		t.Fatalf("%v %+v", err, d.Object)
	}
	// Every type is named as before, and a field's types are sorted.
	id := bson.ObjectID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	all, err := bson.Marshal(bson.D{
		{Key: "double", Value: 1.5}, {Key: "string", Value: "é"}, {Key: "doc", Value: bson.D{{Key: "x", Value: int32(1)}}},
		{Key: "array", Value: bson.A{int32(1)}}, {Key: "binary", Value: bson.Binary{Subtype: 4, Data: make([]byte, 16)}},
		{Key: "old binary", Value: bson.Binary{Subtype: 2, Data: []byte{1}}}, {Key: "undefined", Value: bson.Undefined{}},
		{Key: "id", Value: id}, {Key: "bool", Value: true}, {Key: "date", Value: bson.DateTime(1)}, {Key: "null", Value: nil},
		{Key: "regex", Value: bson.Regex{Pattern: "a", Options: "i"}}, {Key: "pointer", Value: bson.DBPointer{DB: "store.items", Pointer: id}},
		{Key: "js", Value: bson.JavaScript("f()")}, {Key: "symbol", Value: bson.Symbol("s")},
		{Key: "scope", Value: bson.CodeWithScope{Code: "f()", Scope: bson.D{}}}, {Key: "int32", Value: int32(1)},
		{Key: "timestamp", Value: bson.Timestamp{T: 1, I: 2}}, {Key: "int64", Value: int64(1)},
		{Key: "decimal", Value: bson.NewDecimal128(1, 2)}, {Key: "min", Value: bson.MinKey{}}, {Key: "max", Value: bson.MaxKey{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err = sample(map[string][]byte{"aggregate": cursorReply(document(element(0x02, "int32", bsonString("text"))), all, document(element(0x10, "int32", int32Value(2))))})
	want = map[string][]string{
		"double": {"double"}, "string": {"string"}, "doc": {"object"}, "array": {"array"}, "binary": {"binData"}, "old binary": {"binData"},
		"undefined": {"other"}, "id": {"objectId"}, "bool": {"bool"}, "date": {"date"}, "null": {"null"}, "regex": {"regex"},
		"pointer": {"other"}, "js": {"other"}, "symbol": {"other"}, "scope": {"other"}, "int32": {"int", "string"},
		"timestamp": {"timestamp"}, "int64": {"long"}, "decimal": {"decimal"}, "min": {"other"}, "max": {"other"},
	}
	if err != nil || d.Object.Sampled != 3 || !reflect.DeepEqual(d.Object.Fields, want) || d.Object.FieldsTruncated {
		t.Fatalf("%v %+v", err, d.Object)
	}
	// At most 20 documents are read.
	many := make([][]byte, 21)
	for i := range many {
		many[i] = document(element(0x10, "i", int32Value(int32(i))))
	}
	if d, err = sample(map[string][]byte{"aggregate": cursorReply(many...)}); err != nil || d.Object.Sampled != 20 {
		t.Fatalf("%v %d", err, d.Object.Sampled)
	}
	// Documents that use data as field names: 20 of 30,000 names each, over
	// two batches. The first 1,000 names are listed, each clipped.
	docs := make([][]byte, 20)
	for i := range docs {
		fields := make([][]byte, 30000)
		for j := range fields {
			fields[j] = element(0x0A, fmt.Sprintf("f%d_%d", i, j), nil)
		}
		if i == 0 {
			fields[1] = element(0x0A, strings.Repeat("n", 3000), nil)
		}
		docs[i] = document(fields...)
	}
	raw := map[string][]byte{"aggregate": cursorBatch(7, "firstBatch", docs[:10]...), "getmore": cursorBatch(0, "nextBatch", docs[10:]...)}
	grown := allocated(func() { d, err = sample(raw) })
	if err != nil || d.Object.Sampled != 20 || len(d.Object.Fields) != maxFields || !d.Object.FieldsTruncated || !strings.Contains(d.Object.Note, "1,000") {
		t.Fatalf("%v %d %d %t %q", err, d.Object.Sampled, len(d.Object.Fields), d.Object.FieldsTruncated, d.Object.Note)
	}
	for _, name := range []string{"f0_0", clip(strings.Repeat("n", 3000)), "f0_999"} {
		if !reflect.DeepEqual(d.Object.Fields[name], []string{"null"}) {
			t.Fatalf("%.20q: %v", name, d.Object.Fields[name])
		}
	}
	if _, ok := d.Object.Fields["f0_1000"]; ok {
		t.Fatal("listed more than the first names")
	}
	// The replies are 7 MB. Decoding them whole allocates over 100 MiB, and
	// the summary used to keep all 600,000 names.
	if grown > 64<<20 {
		t.Fatalf("describe_connection allocated %d bytes", grown)
	}
	// Malformed and over-nested documents are still refused.
	hidden := document(element(0x05, "b", oldBinary(0, element(0x03, "x", nested(maxNesting, false)))))
	small := document(element(0x10, "n", int32Value(1)))
	unterminated := append(bytes.Clone(small[:len(small)-1]), 1)
	for _, tt := range []struct {
		doc  []byte
		want error
	}{{nested(maxNesting+1, false), errNested}, {hidden, errMalformed}, {unterminated, errMalformed}} {
		if _, err := sample(map[string][]byte{"aggregate": cursorReply(tt.doc)}); err != tt.want {
			t.Fatalf("%v", err)
		}
	}
}

// Index listings are read field by field too. Only index keys of at most
// maxIndexJSON bytes are decoded, together at most as many elements as one
// document, and a change decodes only the index it drops.
func TestIndexRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	one := func(field string) []byte { return document(element(0x10, field, int32Value(1))) }
	// Fields other than the key are never decoded, however wide.
	wideFilter := element(0x03, "partialFilterExpression", document(nulls(maxElements+10)))
	rows := cursorReply(indexRow("_id_", one("_id")), indexRow("email_1", one("email"), element(0x08, "unique", []byte{1})), indexRow("a_1", one("a"), wideFilter, element(0x08, "unique", []byte{0})))
	d, err := describeWith(ctx, t, config, map[string][]byte{"listindexes": rows}, "store.items")
	if err != nil || len(d.Object.Indexes) != 3 {
		t.Fatalf("%v %+v", err, d.Object)
	}
	for i, want := range []struct {
		name, key string
		unique    bool
	}{{"_id_", `{"_id":1}`, false}, {"email_1", `{"email":1}`, true}, {"a_1", `{"a":1}`, false}} {
		if idx := d.Object.Indexes[i]; idx.Name != want.name || string(idx.Key) != want.key || idx.Unique != want.unique {
			t.Fatalf("%d: %+v", i, idx)
		}
	}
	// Keys that are decoded share the element cap of one document: 32 keys
	// of 8,189 nulls, each just under maxIndexJSON bytes, and one more key
	// that takes the elements up to the cap or one past it.
	capped := func(last int) []byte {
		keys := make([][]byte, 33)
		for i := range 32 {
			keys[i] = indexRow(fmt.Sprintf("k%d", i), document(nulls(8189)))
		}
		keys[32] = indexRow("last", document(nulls(last)))
		return cursorReply(keys...)
	}
	if len(document(nulls(8189))) != maxIndexJSON-1 || 32*8189+96 != maxElements {
		t.Fatal("the keys do not reach the cap")
	}
	if _, err := describeWith(ctx, t, config, map[string][]byte{"listindexes": capped(96)}, "store.items"); err != nil {
		t.Fatal(err)
	}
	if _, err := describeWith(ctx, t, config, map[string][]byte{"listindexes": capped(97)}, "store.items"); err != errKeys {
		t.Fatal(err)
	}
	// A key the check passes but the decoder refuses: a boolean of 2.
	if _, err := describeWith(ctx, t, config, map[string][]byte{"listindexes": cursorReply(indexRow("x", document(element(0x08, "a", []byte{2}))))}, "store.items"); err != errMalformed {
		t.Fatal(err)
	}

	prepareWith := func(tool, args string, rows []byte) gpp.PreparedAction {
		t.Helper()
		s := &server{t: t, raw: map[string][]byte{"listindexes": rows}}
		prepared, err := prepare(ctx, s.session(), gpp.PrepareParams{Connection: config, Call: gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	// Only the first index of the name is shown, and only it is decoded.
	twice := cursorReply(indexRow("cost_1", one("cost")), indexRow("cost_1", one("price")), indexRow("b_1", document(nulls(maxElements+10))))
	p := prepareWith("mongo_drop_index", `{"collection":"items","name":"cost_1"}`, twice)
	if def := impactValues(p, "Definition"); p.Outcome != gpp.PreparedApproval || len(def) != 1 || !strings.Contains(def[0], `"key":{"cost":1}`) {
		t.Fatalf("%+v %v", p, def)
	}
	// Names are compared whole: one of 2,000 bytes matches only itself.
	long := strings.Repeat("é", 1000)
	clipped := indexRow(clip(long), one("a"))
	p = prepareWith("mongo_drop_index", `{"collection":"items","name":"`+long+`"}`, cursorReply(clipped, indexRow(long, one("cost"))))
	if def := impactValues(p, "Definition"); p.Outcome != gpp.PreparedApproval || len(def) != 1 || !strings.Contains(def[0], `"key":{"cost":1}`) {
		t.Fatalf("%+v %v", p, def)
	}
	if p = prepareWith("mongo_drop_index", `{"collection":"items","name":"`+long+`"}`, cursorReply(clipped)); p.Outcome != gpp.PreparedReject || p.Message != "This index does not exist." {
		t.Fatalf("%+v", p)
	}
	// An index too large to decode is still found, and its definition gives
	// only its size.
	p = prepareWith("mongo_drop_index", `{"collection":"items","name":"b_1"}`, twice)
	wide := indexRow("b_1", document(nulls(maxElements+10)))
	if def := impactValues(p, "Definition"); p.Outcome != gpp.PreparedApproval || len(def) != 1 || def[0] != fmt.Sprintf("[index definition, %d bytes]", len(wide)) {
		t.Fatalf("%+v %v", p, def)
	}
	// A small index the decoder refuses, a boolean of 2, has no definition.
	p = prepareWith("mongo_drop_index", `{"collection":"items","name":"b_1"}`, cursorReply(indexRow("b_1", one("b"), element(0x08, "unique", []byte{2}))))
	if p.Outcome != gpp.PreparedApproval || len(impactValues(p, "Definition")) != 0 {
		t.Fatalf("%+v", p)
	}
	// Existing indexes are listed clipped, and a name in use is reported.
	p = prepareWith("mongo_create_index", `{"collection":"items","keys":{"z":1},"name":"cost_1"}`, cursorReply(indexRow(long+long, one("a")), indexRow("cost_1", one("cost"))))
	if existing := impactValues(p, "Existing indexes"); p.Outcome != gpp.PreparedApproval || len(existing) != 1 || existing[0] != clip(long+long)+", cost_1" || len(p.Preview.Warnings) != 1 || p.Preview.Warnings[0] != "An index already exists with this name." || len(impactValues(p, "Definition")) != 0 {
		t.Fatalf("%+v %v", p, existing)
	}
	// After 101 indexes the listing may be cut, so a missing name is not
	// reported as missing.
	hundreds := make([][]byte, 101)
	for i := range hundreds {
		hundreds[i] = indexRow(fmt.Sprintf("i%d_1", i), one(fmt.Sprintf("i%d", i)))
	}
	if p = prepareWith("mongo_drop_index", `{"collection":"items","name":"zzz"}`, cursorReply(hundreds...)); p.Outcome != gpp.PreparedApproval {
		t.Fatalf("%+v", p)
	}
	if p = prepareWith("mongo_drop_index", `{"collection":"items","name":"zzz"}`, cursorReply(hundreds[:100]...)); p.Outcome != gpp.PreparedReject || p.Message != "This index does not exist." {
		t.Fatalf("%+v", p)
	}
}

// Renaming pins the source collection's UUID, which only the listed row of
// that very collection may give.
func TestRenameUUID(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	uuid := bytes.Repeat([]byte{7}, 16)
	row := func(name, kind string, info []byte, more ...[]byte) []byte {
		return document(append([][]byte{element(0x02, "name", bsonString(name)), element(0x02, "type", bsonString(kind)), info}, more...)...)
	}
	binData := func(subtype byte, data []byte) []byte {
		return append(append(int32Value(int32(len(data))), subtype), data...)
	}
	info := func(uuid []byte) []byte { return element(0x03, "info", document(element(0x05, "uuid", uuid))) }
	call := gpp.ToolCall{Tool: "mongo_rename_collection", Arguments: json.RawMessage(`{"collection":"items","destination":"new"}`)}
	for _, tt := range []struct {
		name string
		row  []byte
		ok   bool
	}{
		// Other fields are never decoded, however wide.
		{"collection", row("items", "collection", info(binData(4, uuid)), element(0x03, "options", document(nulls(maxElements+10)))), true},
		{"other name", row("item", "collection", info(binData(4, uuid))), false},
		{"view", row("items", "view", info(binData(4, uuid))), false},
		{"UUID of subtype 3", row("items", "collection", info(binData(3, uuid))), false},
		{"UUID of 15 bytes", row("items", "collection", info(binData(4, uuid[:15]))), false},
		{"info not a document", row("items", "collection", element(0x04, "info", document(element(0x05, "uuid", binData(4, uuid))))), false},
	} {
		s := &server{t: t, raw: map[string][]byte{"listcollections": cursorReply(tt.row)}}
		prepared, err := prepare(ctx, s.session(), gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !tt.ok {
			if prepared.Outcome != gpp.PreparedReject || !strings.HasPrefix(prepared.Message, "Cannot verify the source collection UUID.") {
				t.Fatalf("%s: %+v", tt.name, prepared)
			}
			continue
		}
		var payload approved
		if prepared.Outcome != gpp.PreparedApproval || json.Unmarshal(prepared.Preview.Payload, &payload) != nil || !bytes.Equal(payload.UUID, uuid) {
			t.Fatalf("%s: %+v", tt.name, prepared)
		}
	}
}

// A listing without rows means the collection does not exist, and the first
// row tells a view from a collection.
func TestCollectionExistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	none := map[string][]byte{"listcollections": cursorReply(), "find": cursorReply()}
	find := gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits}
	r, err := execute(ctx, (&server{t: t, raw: none}).session(), find)
	if err != nil || !bytes.Contains(r.StructuredContent, []byte("The collection does not exist.")) {
		t.Fatalf("%v %s", err, r.StructuredContent)
	}
	res := probe(ctx, (&server{t: t, raw: none}).session(), gpp.TestParams{Connection: config})
	if !res.OK || len(res.Hints) != 1 || res.Hints[0].Code != "mongo.allowlist-not-found" || res.Hints[0].Text != "Not visible: store.items, store.new" {
		t.Fatalf("%+v", res.Hints)
	}
	prepareWith := func(tool, args string, raw map[string][]byte) gpp.PreparedAction {
		t.Helper()
		call := gpp.ToolCall{Tool: tool, Arguments: json.RawMessage(args)}
		prepared, err := prepare(ctx, (&server{t: t, raw: raw}).session(), gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	if p := prepareWith("mongo_drop_collection", `{"collection":"items"}`, none); p.Outcome != gpp.PreparedReject || p.Message != "This collection does not exist. There is nothing to drop." {
		t.Fatalf("%+v", p)
	}
	if p := prepareWith("mongo_insert", `{"collection":"items","documents":[{"a":1}]}`, none); p.Outcome != gpp.PreparedApproval || len(p.Preview.Warnings) != 1 || p.Preview.Warnings[0] != "MongoDB will create the missing collection." {
		t.Fatalf("%+v", p)
	}
	view := map[string][]byte{"listcollections": cursorReply(collectionRow("items", "view", 0))}
	if p := prepareWith("mongo_drop_collection", `{"collection":"items"}`, view); p.Outcome != gpp.PreparedApproval || len(p.Preview.Impact) != 1 || p.Preview.Impact[0] != (gpp.ActionField{Label: "Type", Value: "view"}) {
		t.Fatalf("%+v", p)
	}
}
