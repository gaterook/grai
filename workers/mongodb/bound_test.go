package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// bound shortens every text the JSON carries as it shortens strings: field
// names, and JavaScript, symbol, regular expression, DBPointer and code text.
func TestBoundText(t *testing.T) {
	id := bson.ObjectID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	doc := bson.D{
		{Key: "name-long", Value: "value-long"},
		{Key: "js", Value: bson.JavaScript("function")},
		{Key: "sym", Value: bson.Symbol("symbol")},
		{Key: "re", Value: bson.Regex{Pattern: "pattern", Options: "imsxlu"}},
		{Key: "ptr", Value: bson.DBPointer{DB: "db.coll", Pointer: id}},
		{Key: "cws", Value: bson.CodeWithScope{Code: "function", Scope: bson.D{{Key: "scopekey", Value: "scopevalue"}}}},
		{Key: "arr", Value: bson.A{"element"}},
		{Key: "bin", Value: bson.Binary{Data: make([]byte, 300)}},
		// Four characters in eight bytes are kept. Five are cut at a
		// character, and invalid UTF-8 becomes U+FFFD, as before.
		{Key: "éééé", Value: "éééé"},
		{Key: "ééééé", Value: "\xff\xff\xff\xff\xff"},
	}
	cut := 0
	want := `{"name…":"valu…","js":{"$code":"func…"},"sym":{"$symbol":"symb…"},"re":{"$regularExpression":{"pattern":"patt…","options":"imsx…"}},` +
		`"ptr":{"$dbPointer":{"$ref":"db.c…","$id":{"$oid":"0102030405060708090a0b0c"}}},"cws":{"$code":"func…","$scope":{"scop…":"scop…"}},` +
		`"arr":["elem…"],"bin":"[binary, 300 bytes]","éééé":"éééé","éééé…":"` + strings.Repeat("\uFFFD", 4) + `…"}`
	if got := string(relaxed(doc, 4, &cut)); got != want || cut != 14 {
		t.Fatalf("%d %s", cut, got)
	}
	// Without a limit nothing changes, as the approval preview of a command
	// needs.
	cut = 0
	whole, err := bson.MarshalExtJSON(doc, false, false)
	if got := relaxed(doc, 0, &cut); err != nil || string(got) != string(whole) || cut != 0 {
		t.Fatalf("%v %d %s", err, cut, got)
	}
	// The JSON writer copies a DBPointer's namespace unescaped: a quote in it
	// broke the whole result.
	odd := `a"b\c` + "\x01"
	for _, limit := range []int{0, 256} {
		b := relaxed(bson.D{{Key: "p", Value: bson.DBPointer{DB: odd, Pointer: id}}}, limit, nil)
		var v struct {
			P struct {
				Pointer struct {
					Ref string `json:"$ref"`
					ID  struct {
						OID string `json:"$oid"`
					} `json:"$id"`
				} `json:"$dbPointer"`
			} `json:"p"`
		}
		if err := json.Unmarshal(b, &v); err != nil || v.P.Pointer.Ref != odd || v.P.Pointer.ID.OID != id.Hex() {
			t.Fatalf("%d: %v %s", limit, err, b)
		}
	}
	// Only the kept part of a long text is converted: the whole conversion
	// took four bytes per character.
	long := strings.Repeat("é", 2<<20)
	var short string
	if grown := allocated(func() { short = shorten(long, 256, nil) }); short != strings.Repeat("é", 256)+"…" || grown > 1<<20 {
		t.Fatalf("%d bytes allocated, %d bytes kept", grown, len(short))
	}
}

// Results that shorten field names say so.
func TestShortenedNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 256, MaxResponseBytes: 8 << 20, StatementTimeoutMs: 2000}
	name := strings.Repeat("n", 300)
	row := document(element(0x10, name, int32Value(1)), element(0x0D, "code", bsonString(strings.Repeat("c", 300))))
	s := &server{t: t, raw: map[string][]byte{"find": cursorReply(row), "explain": document(element(0x03, "queryPlanner", document(element(0x10, name, int32Value(1)))), okElement)}}
	var out struct {
		Documents []map[string]json.RawMessage
		Explain   map[string]map[string]int
		Warnings  []string
	}
	r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || len(out.Documents) != 1 || len(out.Warnings) != 1 || out.Warnings[0] != "Shortened 2 long values or field names. Project only the fields you need." {
		t.Fatalf("%v %.300s", err, r.StructuredContent)
	}
	if _, ok := out.Documents[0][name[:256]+"…"]; !ok || string(out.Documents[0]["code"]) != `{"$code":"`+strings.Repeat("c", 256)+`…"}` {
		t.Fatalf("%.300s", r.StructuredContent)
	}
	out.Warnings = nil
	r, err = execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_explain", Arguments: json.RawMessage(`{"collection":"items","filter":{"x":1}}`), Limits: limits})
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || len(out.Warnings) != 1 || out.Warnings[0] != "Long values or field names were shortened." || out.Explain["queryPlanner"][name[:256]+"…"] != 1 {
		t.Fatalf("%v %.300s", err, r.StructuredContent)
	}
	// Two names that share their first 8,192 characters, the cell limit
	// GRAI uses, read as one field and lost a value. Real servers store such
	// documents.
	prefix := strings.Repeat("k", 8<<10)
	row = document(element(0x02, prefix+"/first", bsonString("first")), element(0x02, prefix+"/second", bsonString("second")))
	s = &server{t: t, raw: map[string][]byte{"find": cursorReply(row)}}
	limits.MaxCellChars = 8 << 10
	out.Documents, out.Warnings = nil, nil
	r, err = execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || len(out.Documents) != 1 || len(out.Documents[0]) != 2 ||
		string(out.Documents[0][prefix+"…"]) != `"first"` || string(out.Documents[0][prefix+"…(2)"]) != `"second"` ||
		len(out.Warnings) != 1 || out.Warnings[0] != "Shortened 2 long values or field names. Project only the fields you need." {
		t.Fatalf("%v %.300s", err, r.StructuredContent)
	}
}

// explain, find and aggregate leave out a document whose JSON cannot fit
// without rendering it. A hostile server's document of 1,900 texts of 8,192
// control bytes, each within the cell limit, takes 15.6 MB and renders to
// 94 MB: one call allocated 871 MiB in explain and 960 MiB in find. The
// results are as before: the plan summary, or no document, with the same
// warnings.
func TestDocumentBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 256 << 10, StatementTimeoutMs: 20000}
	loud := strings.Repeat("\x01", 8<<10)
	texts := make([][]byte, 1900)
	for i := range texts {
		texts[i] = element(0x02, strconv.Itoa(i), bsonString(loud))
	}
	parsed := document(element(0x03, "x", document(element(0x04, "$in", document(texts...)))))
	reply := document(element(0x03, "queryPlanner", document(element(0x03, "parsedQuery", parsed), element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("COLLSCAN")))))), okElement)
	out, content, size, grown := explain(ctx, t, reply, limits)
	if out.Summary == nil || !out.Summary.CollectionScan || string(out.Explain) != "null" || !out.Truncated || out.TruncatedReason == nil || *out.TruncatedReason != "size_limit" ||
		!slices.Equal(out.Warnings, []string{"The explain response exceeded the size limit. The plan summary is available."}) || size > 4<<10 || grown > 160<<20 {
		t.Fatalf("%d bytes, %d allocated: %.300s", size, grown, content)
	}

	small := document(element(0x10, "n", int32Value(1)))
	row := document(element(0x04, "a", document(texts...)))
	for _, tt := range []struct {
		tool, arguments string
		reply           []byte
		returned        int
		warnings        []string
	}{
		{"mongo_find", `{"collection":"items"}`, cursorReply(row), 0, []string{"The first document exceeded the size limit. Project fewer fields."}},
		{"mongo_aggregate", `{"collection":"items","pipeline":[{"$match":{"x":1}}]}`, cursorReply(row), 0, []string{"The first document exceeded the size limit. Project fewer fields."}},
		{"mongo_find", `{"collection":"items"}`, cursorReply(small, row), 1, []string{}},
	} {
		s := &server{t: t, raw: map[string][]byte{tt.tool[len("mongo_"):]: tt.reply}}
		var r gpp.ToolResult
		var err error
		grown := allocated(func() {
			r, err = execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: tt.tool, Arguments: json.RawMessage(tt.arguments), Limits: limits})
		})
		var got struct {
			Returned        int
			Truncated       bool
			TruncatedReason string
			Warnings        []string
		}
		if err != nil || json.Unmarshal(r.StructuredContent, &got) != nil || got.Returned != tt.returned || !got.Truncated || got.TruncatedReason != "size_limit" ||
			!slices.Equal(got.Warnings, tt.warnings) || grown > 160<<20 {
			t.Fatalf("%s: %v, %d allocated: %.300s", tt.tool, err, grown, r.StructuredContent)
		}
	}

	// A document left out for size does not count as shortened, whether
	// its bound or its JSON did not fit: only the values of documents
	// returned do. The second document's numbers take 23 bytes each and
	// count 3 in the bound.
	long := element(0x02, "s", bsonString(strings.Repeat("v", 300)))
	numbers := [][]byte{long}
	for i := range 60 {
		numbers = append(numbers, element(0x01, fmt.Sprintf("d%02d", i), doubleValue(1.2345678901234567e+300)))
	}
	limits = gpp.Limits{MaxRows: 10, MaxCellChars: 256, MaxResponseBytes: 4096, StatementTimeoutMs: 20000}
	// Find counts a document's JSON as written, so a document of < > & that
	// fits so is returned, though a result escapes them in six bytes.
	markup := document(element(0x02, "a", bsonString(strings.Repeat("<", 250))), element(0x02, "b", bsonString(strings.Repeat("&", 250))))
	s := &server{t: t, raw: map[string][]byte{"find": cursorReply(markup)}}
	r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
	var found struct {
		Returned  int
		Truncated bool
	}
	if err != nil || json.Unmarshal(r.StructuredContent, &found) != nil || found.Returned != 1 || found.Truncated {
		t.Fatalf("%v %.300s", err, r.StructuredContent)
	}
	for _, second := range [][]byte{document(texts[:20]...), document(numbers...)} {
		s := &server{t: t, raw: map[string][]byte{"find": cursorReply(document(long), second)}}
		r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
		var got struct {
			Returned        int
			TruncatedReason string
			Warnings        []string
		}
		if err != nil || json.Unmarshal(r.StructuredContent, &got) != nil || got.Returned != 1 || got.TruncatedReason != "size_limit" ||
			!slices.Equal(got.Warnings, []string{"Shortened 1 long values or field names. Project only the fields you need."}) {
			t.Fatalf("%v %.300s", err, r.StructuredContent)
		}
	}
}

// find renders a document only when its JSON can fit twice, as the text and
// the structured content carry it: the bound of 32 texts of 8,192 control
// bytes is three quarters of the budget, so the document is not rendered.
// Rendering it allocated 15 MB to write 1.6 MB of JSON, only to drop it. A
// document whose JSON fills the budget to the byte is returned, and one with
// a character more is not.
func TestFindBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	find := func(limits gpp.Limits, row []byte) (int, string, []string, uint64) {
		t.Helper()
		s := &server{t: t, raw: map[string][]byte{"find": cursorReply(row)}}
		var r gpp.ToolResult
		var err error
		grown := allocated(func() {
			r, err = execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
		})
		var got struct {
			Returned        int
			TruncatedReason string
			Warnings        []string
		}
		if err != nil || json.Unmarshal(r.StructuredContent, &got) != nil {
			t.Fatalf("%v %.300s", err, r.StructuredContent)
		}
		return got.Returned, got.TruncatedReason, got.Warnings, grown
	}
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 2 << 20, StatementTimeoutMs: 20000}
	budget := max(4096, limits.MaxResponseBytes) - 1024
	texts := make([][]byte, 32)
	for i := range texts {
		texts[i] = element(0x02, fmt.Sprintf("%02d", i), bsonString(strings.Repeat("\x01", 8<<10)))
	}
	row := document(texts...)
	var doc bson.D
	if err := bson.Unmarshal(row, &doc); err != nil {
		t.Fatal(err)
	}
	if least := int64(leastJSON(doc, 8<<10, 8<<10, asWritten)); least+2 > budget || 2*least+2 <= budget {
		t.Fatalf("a bound of %d bytes for a budget of %d", least, budget)
	}
	if returned, why, warnings, grown := find(limits, row); returned != 0 || why != "size_limit" ||
		!slices.Equal(warnings, []string{"The first document exceeded the size limit. Project fewer fields."}) || grown > 8<<20 {
		t.Fatalf("%d returned, %q, %q, %d bytes allocated", returned, why, warnings, grown)
	}
	limits.MaxResponseBytes = 8 << 10
	budget = max(4096, limits.MaxResponseBytes) - 1024
	fill := int(budget-2)/2 - len(`{"s":""}`)
	for _, tt := range []struct{ n, returned int }{{fill, 1}, {fill + 1, 0}} {
		if returned, why, _, _ := find(limits, document(element(0x02, "s", bsonString(strings.Repeat("x", tt.n))))); returned != tt.returned || (why == "size_limit") != (tt.returned == 0) {
			t.Fatalf("%d characters: %d returned, %q", tt.n, returned, why)
		}
	}
}

// find counts each document as the host's limiter does: as written in the
// text, and in canonical form in the structured content. It returns as many
// documents as fit its budget so, and the result fits the limit. Counting
// them as written twice returned too many documents of the widest doubles,
// 24 bytes each as written and 319 in canonical form: 169 of 50 doubles at
// 512 KiB, in a result the host counted at 3 MB. It returned too few of
// U+2028, six bytes as written and three in canonical form, and refused a
// first document of them whose JSON fits. The text carries < > & as
// written, in one byte.
func TestFindHostSize(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	find := func(limits gpp.Limits, rows ...[]byte) (int, string, int64) {
		t.Helper()
		s := &server{t: t, raw: map[string][]byte{"find": cursorReply(rows...)}}
		r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items","limit":1000}`), Limits: limits})
		var got struct {
			Returned        int
			TruncatedReason string
		}
		if err != nil || json.Unmarshal(r.StructuredContent, &got) != nil {
			t.Fatalf("%v %.300s", err, r.StructuredContent)
		}
		return got.Returned, got.TruncatedReason, limit.Size(r)
	}
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 8 << 10, MaxResponseBytes: 64 << 10, StatementTimeoutMs: 20000}
	doubles := make([][]byte, 50)
	for i := range doubles {
		doubles[i] = element(0x01, fmt.Sprintf("d%02d", i), doubleValue(-1.2345678901234567e-300))
	}
	for _, row := range [][]byte{
		document(doubles...),
		document(element(0x02, "s", bsonString(strings.Repeat("\u2028", 100)))),
		document(element(0x02, "s", bsonString(strings.Repeat("x", 300)))),
		document(element(0x02, "s", bsonString(strings.Repeat("&", 300)))),
	} {
		rows := slices.Repeat([][]byte{row}, 400)
		// want is how many of the documents fit the budget as the host
		// counts each: its JSON as text and in canonical form.
		var doc bson.D
		if err := bson.Unmarshal(row, &doc); err != nil {
			t.Fatal(err)
		}
		data := relaxed(doc, 8<<10, nil)
		cost := limit.Size(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(data))}, StructuredContent: data}) + 2
		want := int((max(4096, limits.MaxResponseBytes) - 1024) / cost)
		if returned, why, size := find(limits, rows...); returned != want || why != "size_limit" || size > limits.MaxResponseBytes {
			t.Fatalf("%.60s: %d returned of %d, %q, a result of %d bytes", data, returned, want, why, size)
		}
	}
	// Each document also takes a line break in the text and a comma in the
	// structured content: at 4 KiB, 512 empty documents fill the budget of
	// 3,072 bytes.
	limits.MaxResponseBytes = 4 << 10
	if returned, why, size := find(limits, slices.Repeat([][]byte{document()}, 1000)...); returned != 512 || why != "size_limit" || size > limits.MaxResponseBytes {
		t.Fatalf("%d returned, %q, a result of %d bytes", returned, why, size)
	}
	// The bound of a document of 700 U+2028 counts its JSON at 6,316 bytes
	// as the host does, within the budget of 7,168, and 8,416 as written
	// twice.
	limits.MaxResponseBytes = 8 << 10
	if returned, why, size := find(limits, document(element(0x02, "s", bsonString(strings.Repeat("\u2028", 700))))); returned != 1 || why != "" || size > limits.MaxResponseBytes {
		t.Fatalf("%d returned, %q, a result of %d bytes", returned, why, size)
	}
}

// Names that share their first maxChars characters stay distinct: the
// second and later get a counter, within each document. A name of exactly
// one character more, ending with the ellipsis, is shortened to itself and
// counts as shortened.
func TestShortenedNamesDistinct(t *testing.T) {
	doc := bson.D{
		{Key: "abcdX", Value: int32(1)},
		{Key: "abcdY", Value: int32(2)},
		{Key: "abcd", Value: int32(3)},
		{Key: "abcd…", Value: int32(4)},
		{Key: "abcd…(2)", Value: int32(5)},
		{Key: "sub", Value: bson.D{{Key: "abcdX", Value: int32(6)}, {Key: "abcdZ", Value: int32(7)}}},
		{Key: "list", Value: bson.A{bson.D{{Key: "abcdQ", Value: int32(8)}}, bson.D{{Key: "abcdR", Value: int32(9)}}}},
	}
	cut := 0
	want := `{"abcd…":1,"abcd…(2)":2,"abcd":3,"abcd…(3)":4,"abcd…(4)":5,"sub":{"abcd…":6,"abcd…(2)":7},"list":[{"abcd…":8},{"abcd…":9}]}`
	if got := string(relaxed(doc, 4, &cut)); got != want || cut != 8 {
		t.Fatalf("%d %s", cut, got)
	}
}

// FuzzShortenedNames checks that shortening never merges field names: a
// document of distinct names renders to as many distinct keys at any limit,
// and each shortened name counts once. go test runs only the seeds.
func FuzzShortenedNames(f *testing.F) {
	f.Add("abcdX\nabcdY\nabcd\nabcd…\nabcd…(2)\nabcd…(3)x", uint8(4))
	f.Add("ééééa\néééé\nééééb\néééé…\néééé…(2)", uint8(4))
	f.Add("a\nb\nab\nabc\nabd\na…\na…(2)\na…(3)", uint8(1))
	f.Fuzz(func(t *testing.T, names string, limit uint8) {
		maxChars := int(limit % 16)
		doc := bson.D{}
		seen := map[string]bool{}
		want := 0
		for i, name := range strings.Split(names, "\n") {
			// BSON names hold no zero byte, and invalid UTF-8 names already
			// read alike when kept whole.
			if !utf8.ValidString(name) || strings.ContainsRune(name, 0) || seen[name] {
				return
			}
			seen[name] = true
			doc = append(doc, bson.E{Key: name, Value: int32(i)})
			if maxChars > 0 && utf8.RuneCountInString(name) > maxChars {
				want++
			}
		}
		cut := 0
		var out map[string]int32
		if err := json.Unmarshal(relaxed(doc, maxChars, &cut), &out); err != nil || len(out) != len(doc) || cut != want {
			t.Fatalf("limit %d: %v, %d of %d names, %d cut, want %d: %q", maxChars, err, len(out), len(doc), cut, want, names)
		}
	})
}

// forms are the forms leastJSON counts in.
var forms = []form{asWritten, inResult, atHost}

// leastJSON counts texts exactly as each form writes them and every other
// value at its shortest form: it equals the length of the JSON for the
// shortest value of each kind and for texts of each kind of character, cut
// or kept whole, and stays below it otherwise.
func TestLeastJSON(t *testing.T) {
	for c := range 128 {
		for _, f := range forms {
			doc := bson.D{{Key: "k" + string(rune(c)), Value: string(rune(c))}}
			if c == 0 {
				doc[0].Key = "k"
			}
			if least, n := leastJSON(doc, 256, 256, f), renderedLen(t, doc, 256, 256, f); least != n {
				t.Fatalf("%#x, form %d: least %d, JSON %d", c, f, least, n)
			}
		}
	}
	zero, err := bson.ParseDecimal128("0")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 1000)
	for _, tt := range []struct {
		doc      bson.D
		maxChars int
		maxName  int
		exact    bool
	}{
		// An invalid byte kept whole is written as \ufffd, and as U+FFFD
		// when the text is cut or is the options of a regular expression.
		{bson.D{{Key: "v", Value: "\xff"}}, 256, 256, true},
		{bson.D{{Key: "v", Value: strings.Repeat("\xff", 5)}}, 4, 4, true},
		{bson.D{{Key: "v", Value: bson.Regex{Pattern: "\xff", Options: "\xff\x01"}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: "\u2028\u2029\uFFFD" + "é€\U0001F600"}}, 256, 256, true},
		{bson.D{{Key: "v", Value: strings.Repeat("é", 5)}}, 4, 4, true},
		{bson.D{{Key: "v", Value: long}}, 0, 0, true},
		{bson.D{{Key: "v", Value: long}}, 256, 256, true},
		{bson.D{{Key: strings.Repeat("n", 2000), Value: long}}, maxKeyText, maxKeyName, true},
		{bson.D{{Key: strings.Repeat("\x01", 300), Value: "\x01"}}, 256, 256, true},
		{bson.D{{Key: "a", Value: bson.D{{Key: "b", Value: bson.A{"c", bson.A{}}}}}, {Key: "d", Value: bson.D{}}}, 256, 256, true},
		// Each kind of value at its shortest.
		{bson.D{{Key: "v", Value: int32(0)}}, 256, 256, true},
		{bson.D{{Key: "v", Value: int64(0)}}, 256, 256, true},
		{bson.D{{Key: "v", Value: int64(1<<53 + 1)}}, 256, 256, true},
		{bson.D{{Key: "v", Value: 0.0}}, 256, 256, true},
		{bson.D{{Key: "v", Value: true}}, 256, 256, true},
		{bson.D{{Key: "v", Value: nil}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.ObjectID{1}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.DateTime(-1)}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Timestamp{}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: zero}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.MinKey{}}, {Key: "w", Value: bson.MaxKey{}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Undefined{}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Binary{Data: make([]byte, 5)}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Binary{Data: make([]byte, 256)}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Binary{Data: make([]byte, 257)}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Binary{Data: make([]byte, 257)}}}, 0, 0, true},
		{bson.D{{Key: "v", Value: bson.JavaScript("")}, {Key: "w", Value: bson.Symbol("")}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.Regex{}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.DBPointer{DB: "a.b"}}}, 256, 256, true},
		{bson.D{{Key: "v", Value: bson.CodeWithScope{Code: "", Scope: bson.D{{Key: "s", Value: "<"}}}}}, 256, 256, true},
		// Longer forms, and the counter of a shortened name, count less.
		{bson.D{{Key: "v", Value: int32(12345)}}, 256, 256, false},
		{bson.D{{Key: "v", Value: int64(-(1 << 53) - 1)}}, 256, 256, false},
		{bson.D{{Key: "v", Value: int64(1 << 53)}, {Key: "w", Value: int64(-(1 << 53))}}, 256, 256, false},
		{bson.D{{Key: "v", Value: 12.25}}, 256, 256, false},
		{bson.D{{Key: "v", Value: false}}, 256, 256, false},
		{bson.D{{Key: "v", Value: bson.DateTime(0)}}, 256, 256, false},
		{bson.D{{Key: "v", Value: bson.Timestamp{T: 10}}}, 256, 256, false},
		{bson.D{{Key: "v", Value: bson.Binary{Data: make([]byte, 1000)}}}, 256, 256, false},
		{bson.D{{Key: "abcdX", Value: int32(1)}, {Key: "abcdY", Value: int32(2)}}, 4, 4, false},
	} {
		for _, f := range forms {
			least, n := leastJSON(tt.doc, tt.maxChars, tt.maxName, f), renderedLen(t, tt.doc, tt.maxChars, tt.maxName, f)
			if least > n || tt.exact != (least == n) {
				t.Fatalf("%.200q, form %d: least %d, JSON %d", extJSON(bound(tt.doc, tt.maxChars, tt.maxName, nil)), f, least, n)
			}
		}
	}
	// htmlLen counts what json.Marshal writes for compact JSON in a result.
	for _, b := range []string{`{"a":"<>&b"}`, `["` + "\u2028\u2029\u2027\u202a" + `"]`, `{}`} {
		if escaped, err := json.Marshal(json.RawMessage(b)); err != nil || htmlLen([]byte(b)) != len(escaped) {
			t.Fatalf("%q: %v, htmlLen %d, written %d", b, err, htmlLen([]byte(b)), len(escaped))
		}
	}
}

// canonicalLen counts JSON as the host's limiter counts structured content,
// and hostLen as it counts a result that carries the JSON as text too, for
// every escape and kind of number json.Marshal and the JSON writer write:
// doubles in plain notation, 1E+07 as 10000000 and 1.0 as 1, and < > &,
// U+2028, U+2029 and U+FFFD as UTF-8. These numbers are the doubles of the
// widest plain forms, the least and the largest, and their neighbours.
func TestCanonicalLen(t *testing.T) {
	numbers := []string{"0", "-0.0", "0.0", "1.0", "-1", "2.5", "0.5", "12.25", "100.0", "1000", "0.001", "10.5", "1E+07", "1E-05", "1.5E+300",
		"-1.2345678901234567E-300", "1.2345678901234567E+300", "5E-324", "-4.9406564584124654E-324", "1.7976931348623157E+308",
		"2.2250738585072014E-308", "-9007199254740992", "9223372036854775807", "123456789.125", "1E+21", "1.0000000000000002",
		// Forms neither writer writes.
		"0.05E+2", "0.0012E-2", "100E-2", "0E+00", "-0.5e1"}
	cases := []string{`{}`, `[]`, `null`, `[true,false,null]`, `{"a":{"b":[1,[2.0,{"c":true}],null]},"d":"e"}`,
		`{"s":"\u003c\u003e\u0026\u2028\u2029\ufffd\u0001\u001f\b\f\n\r\t\"\\é€😀x"}`, `{"\u003ck\u0026":"<>&` + "\u2028" + `"}`,
		// Neither writer writes these, but they count as the limiter counts
		// them: upper-case escapes, and invalid bytes, which it reads as
		// U+FFFD.
		`{"s":"\u00E9\u001F\uFFFD\u2028\u003C"}`, "{\"s\":\"a\xffb\xe2\x80\"}"}
	cases = append(cases, `[`+strings.Join(numbers, ",")+`]`)
	for _, n := range numbers {
		cases = append(cases, n, `{"n":`+n+`}`)
	}
	for _, b := range cases {
		if !json.Valid([]byte(b)) {
			t.Fatalf("%q is not JSON", b)
		}
		structured := limit.Size(gpp.ToolResult{StructuredContent: json.RawMessage(b)})
		escaped, err := json.Marshal(json.RawMessage(b))
		if err != nil {
			t.Fatal(err)
		}
		twice := limit.Size(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(escaped))}, StructuredContent: escaped})
		if int64(canonicalLen([]byte(b))) != structured || int64(canonicalLen(escaped)) != structured || int64(hostLen([]byte(b))) != twice || int64(hostLen(escaped)) != twice {
			t.Fatalf("%q: canonicalLen %d, host %d; hostLen %d, host %d", b, canonicalLen([]byte(b)), structured, hostLen([]byte(b)), twice)
		}
	}
	// It reads no memory of its own.
	b := []byte(`{"a":[1E+07,-1.2345678901234567E-300],"b":"\u003c\u2028x"}`)
	if spent := allocated(func() { _ = canonicalLen(b) }); spent != 0 {
		t.Fatalf("%d bytes allocated", spent)
	}
}

// renderedLen returns the length of doc's JSON after bound, counted in form
// f: as written, escaped as in a result, or as the host's limiter counts
// structured content.
func renderedLen(t *testing.T, doc bson.D, maxChars, maxName int, f form) int {
	t.Helper()
	out := extJSON(bound(doc, maxChars, maxName, nil))
	switch f {
	case inResult:
		escaped, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return len(escaped)
	case atHost:
		return int(limit.Size(gpp.ToolResult{StructuredContent: out}))
	}
	return len(out)
}

// checkLeastJSON checks that leastJSON never passes the length of doc's JSON
// in any form, as a key or as a document at the limits GRAI uses, that
// htmlLen counts exactly what json.Marshal writes for it, and that
// canonicalLen and hostLen count exactly what the host's limiter counts. The
// canonical form keeps one member of a name an object gives twice, so there
// the host may count less.
func checkLeastJSON(t *testing.T, doc bson.D) {
	t.Helper()
	for _, limits := range [][2]int{{0, 0}, {4, 4}, {256, 256}, {maxKeyText, maxKeyName}} {
		out := extJSON(bound(doc, limits[0], limits[1], nil))
		escaped, err := json.Marshal(out)
		if err != nil || htmlLen(out) != len(escaped) {
			t.Fatalf("limits %v: %v, htmlLen %d, written %d: %.200q", limits, err, htmlLen(out), len(escaped), out)
		}
		host := int(limit.Size(gpp.ToolResult{StructuredContent: out}))
		twice := int(limit.Size(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(string(escaped))}, StructuredContent: escaped}))
		unique := !duplicateNames(t, out)
		if c, h := canonicalLen(out), hostLen(out); c != host && (unique || c < host) || h != twice && (unique || h < twice) {
			t.Fatalf("limits %v: canonicalLen %d, host %d; hostLen %d, host %d: %.200q", limits, c, host, h, twice, out)
		}
		least, html, canonical := leastJSON(doc, limits[0], limits[1], asWritten), leastJSON(doc, limits[0], limits[1], inResult), leastJSON(doc, limits[0], limits[1], atHost)
		if least > len(out) || html > len(escaped) || unique && canonical > host {
			t.Fatalf("limits %v: least %d, %d and %d, JSON %d, %d and %d: %.200q", limits, least, html, canonical, len(out), len(escaped), host, out)
		}
	}
}

// duplicateNames reports whether JSON b gives a name twice in one object.
func duplicateNames(t *testing.T, b []byte) bool {
	t.Helper()
	type level struct {
		names map[string]bool // nil in an array
		name  bool            // the next token of this object is a name
	}
	var open []*level
	// done marks the end of a value: in an object, a name comes next.
	done := func() {
		if len(open) > 0 && open[len(open)-1].names != nil {
			open[len(open)-1].name = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			t.Fatalf("%v: %.200q", err, b)
		}
		if n := len(open); n > 0 && open[n-1].names != nil && open[n-1].name && tok != json.Delim('}') {
			name := tok.(string)
			if open[n-1].names[name] {
				return true
			}
			open[n-1].names[name], open[n-1].name = true, false
			continue
		}
		switch tok {
		case json.Delim('{'):
			open = append(open, &level{names: map[string]bool{}, name: true})
		case json.Delim('['):
			open = append(open, &level{})
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
			done()
		default:
			done()
		}
	}
}

// leastGen builds documents with every kind of value from fuzz input, with
// texts of each kind of character near the limits leastJSON counts against.
type leastGen struct {
	b []byte
	i int
}

func (g *leastGen) next() int {
	if g.i >= len(g.b) {
		return 0
	}
	g.i++
	return int(g.b[g.i-1])
}

func (g *leastGen) uint64() uint64 {
	var v uint64
	for range 8 {
		v = v<<8 | uint64(g.next())
	}
	return v
}

// text returns about around characters of one kind, or a mix of them.
func (g *leastGen) text(around int) string {
	units := []string{"a", "\x01", "\n", "\b", `"`, `\`, "<", "&", "\x7f", "\x00", "é", "€", "\U0001F600", "\xff", "\xe2\x80", "\u2028", "\uFFFD", "…", "(2)"}
	n := max(around-4+g.next()%9, 0)
	if k := g.next() % (len(units) + 1); k < len(units) {
		return strings.Repeat(units[k], n)
	}
	var s strings.Builder
	for range n {
		s.WriteString(units[g.next()%len(units)])
	}
	return s.String()
}

// size returns a length near one of the limits.
func (g *leastGen) size() int {
	return []int{1, 4, 256, maxKeyName}[g.next()%4]
}

func (g *leastGen) value(depth int) any {
	switch g.next() % 24 {
	case 0:
		return int32(g.uint64())
	case 1:
		return g.text(g.size())
	case 2:
		return bson.JavaScript(g.text(g.size()))
	case 3:
		return bson.Symbol(g.text(g.size()))
	case 4:
		return bson.Regex{Pattern: strings.ReplaceAll(g.text(g.size()), "\x00", ""), Options: strings.ReplaceAll(g.text(4), "\x00", "")}
	case 5:
		return bson.DBPointer{DB: g.text(g.size()), Pointer: bson.ObjectID{byte(g.next())}}
	case 6:
		if depth < 3 {
			return bson.CodeWithScope{Code: bson.JavaScript(g.text(g.size())), Scope: g.doc(depth + 1)}
		}
	case 7:
		return bson.Binary{Subtype: byte(g.next() % 6), Data: make([]byte, 250+g.next()%12)}
	case 8:
		return bson.Binary{Subtype: byte(g.next() % 6), Data: make([]byte, g.next()%8)}
	case 9:
		if depth < 3 {
			a := bson.A{}
			for range g.next() % 4 {
				a = append(a, g.value(depth+1))
			}
			return a
		}
	case 10:
		if depth < 3 {
			return g.doc(depth + 1)
		}
	case 11:
		return int64(1<<53 - 2 + g.next()%5)
	case 12:
		return -int64(1<<53 - 2 + g.next()%5)
	case 13:
		return int64(g.uint64())
	case 14:
		return math.Float64frombits(g.uint64())
	case 15:
		return nil
	case 16:
		return []any{bson.MinKey{}, bson.MaxKey{}, bson.Undefined{}, g.next()%2 == 0}[g.next()%4]
	case 17:
		return bson.ObjectID{byte(g.next()), byte(g.next())}
	case 18:
		return bson.DateTime(int64(g.uint64()) >> (g.next() % 64))
	case 19:
		return bson.Timestamp{T: uint32(g.uint64()), I: uint32(g.uint64())}
	case 20:
		return bson.NewDecimal128(g.uint64(), g.uint64())
	case 21:
		return float64(g.next() - 128)
	case 22:
		return bson.DateTime(g.next() - 128)
	}
	return "text"
}

func (g *leastGen) doc(depth int) bson.D {
	d := bson.D{}
	for range g.next() % 5 {
		d = append(d, bson.E{Key: strings.ReplaceAll(g.text(g.size()), "\x00", ""), Value: g.value(depth)})
	}
	return d
}

// FuzzLeastJSON checks leastJSON against the JSON writer on documents the
// worker decodes, built with every kind of value. A bound above the JSON
// would make a caller leave out a value that fits. go test runs only the
// seeds.
func FuzzLeastJSON(f *testing.F) {
	f.Add([]byte{3, 1, 1, 0, 0, 2, 2, 1, 4, 13, 1, 2, 5, 3})
	f.Add([]byte{4, 0, 1, 7, 1, 2, 15, 3, 1, 9, 2, 4, 0, 6, 0, 10})
	f.Add([]byte{2, 3, 1, 2, 19, 4, 0, 5, 1, 1, 14, 3, 1, 10, 255})
	f.Add([]byte{4, 2, 2, 20, 6, 2, 2, 18, 4, 2, 2, 16, 1, 1, 2, 2, 22, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := bson.Marshal((&leastGen{b: data}).doc(0))
		var doc bson.D
		if err != nil || unmarshal(b, &doc) != nil {
			return
		}
		checkLeastJSON(t, doc)
	})
}

// An approved upsert returns the _id the server gave the new document, whole
// when the result fits the response limit with it, as the host's limiter
// counts the result. One that does not fit has its texts shortened and its
// binary data over 256 bytes replaced by its size, with a warning: a hostile
// server's _id of 8 MiB of control bytes made a 96 MiB result and allocated
// 440 MiB. One that does not fit even so is replaced by its size, with a
// warning.
func TestUpsertedID(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 512 << 10, StatementTimeoutMs: 20000}
	call := gpp.ToolCall{Tool: "mongo_update", Arguments: json.RawMessage(`{"collection":"items","filter":{"x":1},"update":{"$set":{"x":2}},"upsert":true}`)}
	prepared, err := prepare(ctx, (&server{t: t}).session(), gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
	if err != nil || prepared.Preview == nil {
		t.Fatalf("%v %+v", err, prepared)
	}
	// upsert returns the _id shown, the warnings, what the host's limiter
	// counts for the result and the bytes the call allocated.
	upsert := func(kind byte, id []byte) (string, []string, int, uint64) {
		t.Helper()
		upserted := document(element(0x03, "0", document(element(0x10, "index", int32Value(0)), element(kind, "_id", id))))
		reply := document(element(0x10, "n", int32Value(1)), element(0x10, "nModified", int32Value(0)), element(0x04, "upserted", upserted), okElement)
		s := &server{t: t, raw: map[string][]byte{"update": reply}}
		p := gpp.ExecuteParams{CallID: "u", Tool: call.Tool, Connection: config, Arguments: call.Arguments, Limits: limits, Approved: true, ApprovalID: "ok", ApprovedPayload: prepared.Preview.Payload}
		var r gpp.ToolResult
		grown := allocated(func() { r, err = execute(ctx, s.session(), p) })
		var out struct {
			UpsertedID   json.RawMessage
			MatchedCount *int
			Warnings     []string
		}
		if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || out.MatchedCount == nil || *out.MatchedCount != 0 {
			t.Fatalf("%v %.300s", err, r.StructuredContent)
		}
		return string(out.UpsertedID), out.Warnings, int(limit.Size(r)), grown
	}
	note := func(maxChars int) []string {
		return []string{fmt.Sprintf("The upserted _id is longer than GRAI shows: texts in it keep at most their first %d characters, and binary data over 256 bytes is replaced by its size.", maxChars)}
	}
	tooLarge := []string{"The upserted _id does not fit the size limit even with long values shortened, so GRAI shows its size in its place."}
	id := bson.ObjectID{0x65, 0xca, 0x5a, 0x3c, 1, 2, 3, 4, 5, 6, 7, 8}
	if got, warnings, _, _ := upsert(0x07, id[:]); got != `{"$oid":"`+id.Hex()+`"}` || warnings != nil {
		t.Fatal(got, warnings)
	}
	// A string _id of 10,000 characters, as a real server returns for a
	// filter on it, comes back whole: it was cut to 8,192 with no notice.
	long := strings.Repeat("k", 10000)
	if got, warnings, _, _ := upsert(0x02, bsonString(long)); got != `"`+long+`"` || warnings != nil {
		t.Fatalf("%d bytes, %q", len(got), warnings)
	}
	got, warnings, size, grown := upsert(0x02, bsonString(strings.Repeat("\x01", 8<<20)))
	if got != `"`+strings.Repeat(`\u0001`, 8<<10)+`…"` || size > 128<<10 || grown > 96<<20 || !slices.Equal(warnings, note(8<<10)) {
		t.Fatalf("%.100s %q, result of %d bytes, %d bytes allocated", got, warnings, size, grown)
	}
	// The _id is sized with the rest of the result as it is returned, the
	// elapsed time included: one that fills the room the other fields leave
	// is whole, and the result fits; one character more and it is
	// shortened. Should the elapsed time take another digit than in the
	// first call, the room moves by a character, and the result still fits.
	_, _, small, _ := upsert(0x02, bsonString("k"))
	filling := strings.Repeat("k", int(limits.MaxResponseBytes/2)-(small/2-len(`"k"`))-len(`""`))
	for _, text := range []string{filling, filling + "k"} {
		got, warnings, size, _ = upsert(0x02, bsonString(text))
		if warnings == nil && (got != `"`+text+`"` || size > int(limits.MaxResponseBytes)) || warnings != nil && len(got) > 8<<10+len(`"…"`) {
			t.Fatalf("%d of %d bytes shown, %q, result of %d bytes", len(got), len(text), warnings, size)
		}
	}
	// A binary _id over 256 bytes that does not fit shows its size, and the
	// warning says so rather than speak of texts alone; one that fits is
	// whole.
	binaryID := func(n int) []byte {
		return append(append(binary.LittleEndian.AppendUint32(nil, uint32(n)), 0), make([]byte, n)...)
	}
	limits.MaxResponseBytes = 4 << 10
	if got, warnings, _, _ := upsert(0x05, binaryID(3000)); got != `"[binary, 3000 bytes]"` || !slices.Equal(warnings, note(8<<10)) {
		t.Fatal(got, warnings)
	}
	if got, warnings, size, _ := upsert(0x05, binaryID(300)); !strings.HasPrefix(got, `{"$binary":{"base64":"`) || len(got) != 440 || warnings != nil || size > 4<<10 {
		t.Fatal(got, warnings, size)
	}
	// An _id that does not fit even shortened is replaced by its size in
	// BSON bytes, with a warning, and the result fits with acknowledged and
	// matchedCount. A document of 30,000 doubles such as
	// -1.2345678901234567E-300, 24 bytes each as written and 319 in
	// canonical form, was shown whole: the host counted the result at
	// 10.9 MB and cut it to a note, with no structured content.
	limits.MaxResponseBytes = 512 << 10
	fields := make([][]byte, 30000)
	for i := range fields {
		fields[i] = element(0x01, "d"+strconv.Itoa(i), doubleValue(-1.2345678901234567e-300))
	}
	widest := document(fields...)
	if got, warnings, size, grown := upsert(0x03, widest); got != fmt.Sprintf(`"[_id, %d bytes]"`, len(widest)) || !slices.Equal(warnings, tooLarge) || size > 4<<10 || grown > 16<<20 {
		t.Fatalf("%.100s %q, result of %d bytes, %d bytes allocated", got, warnings, size, grown)
	}

	// The _id is whole exactly while the result fits the limit with it, as
	// the host's limiter counts it: as text, where < > & take six bytes, and
	// in canonical form, where they take one, and U+2028 and the U+FFFD of
	// an invalid byte three. One character more and its texts are shortened,
	// to at least 256 characters at any cell limit, while the result with
	// them and the warning fits; past that the _id is replaced by its size.
	// The result never passes the limit.
	limits = gpp.Limits{MaxCellChars: 10, MaxResponseBytes: 8 << 10}
	envelope := func() object {
		return object{"tool": "mongo_update", "database": "store", "collection": "items", "connection": "local", "acknowledged": true,
			"matchedCount": int64(0), "modifiedCount": int64(0), "elapsedMs": int64(3), "upsertedId": nil}
	}
	// whole returns what the host counts for the result with the _id whole.
	whole := func(id any) int64 {
		out := envelope()
		out["upsertedId"] = relaxedValue(id, 0, nil)
		return limit.Size(result(out, ""))
	}
	// check upserts id and returns what it shows, its text, the text of its
	// field s, or the marker in its place, and what the host counts for the
	// result. The _id is whole exactly when the host counts the result with
	// it whole within the limit, else shortened, with a warning, exactly when
	// the host counts the result so within the limit, and else replaced by
	// its size in BSON bytes, with a warning. The result is within the limit.
	check := func(id any) (string, int64) {
		t.Helper()
		maxBytes, maxChars := max(4096, limits.MaxResponseBytes), max(256, limits.MaxCellChars)
		out := envelope()
		upsertedID(out, id, limits)
		short, cut := envelope(), 0
		short["upsertedId"], short["warnings"] = relaxedValue(id, maxChars, &cut), note(maxChars)
		_, b, err := bson.MarshalValue(id)
		if err != nil {
			t.Fatal(err)
		}
		want, warnings := any(fmt.Sprintf("[_id, %d bytes]", len(b))), tooLarge
		switch {
		case whole(id) <= maxBytes:
			want, warnings = relaxedValue(id, 0, nil), nil
		case cut > 0 && limit.Size(result(short, "")) <= maxBytes:
			want, warnings = short["upsertedId"], note(maxChars)
		}
		got, _ := out["warnings"].([]string)
		size := limit.Size(result(out, ""))
		if !bytes.Equal(raw(out["upsertedId"]), raw(want)) || !slices.Equal(got, warnings) || size > maxBytes {
			t.Fatalf("%.100s shown, %q, a result of %d bytes; %d counted for it whole", raw(out["upsertedId"]), got, size, whole(id))
		}
		if marker, ok := out["upsertedId"].(string); ok {
			return marker, size
		}
		var shown struct{ S string }
		if _, ok := id.(bson.D); ok {
			err = json.Unmarshal(out["upsertedId"].(json.RawMessage), &shown)
		} else {
			err = json.Unmarshal(out["upsertedId"].(json.RawMessage), &shown.S)
		}
		if err != nil {
			t.Fatal(err)
		}
		return shown.S, size
	}
	sized := func(got string) bool { return strings.HasPrefix(got, "[_id, ") }
	room := int(limits.MaxResponseBytes - (whole("") - int64(2*len(`""`))))
	for _, tt := range []struct {
		unit, shown string
		cost        int
	}{
		{"x", "x", 2}, {"<", "<", 7}, {"&", "&", 7}, {"\u2028", "\u2028", 9}, {"\xff", "\uFFFD", 9}, {"\x01", "\x01", 12},
	} {
		n := (room - 2*len(`""`)) / tt.cost
		if got, _ := check(strings.Repeat(tt.unit, n)); got != strings.Repeat(tt.shown, n) {
			t.Fatalf("%q x %d: %.100q", tt.unit, n, got)
		}
		if got, _ := check(strings.Repeat(tt.unit, n+1)); got != strings.Repeat(tt.shown, 256)+"…" {
			t.Fatalf("%q x %d: %.100q", tt.unit, n+1, got)
		}
	}
	// Doubles count in canonical form there, 1E+07 as 10000000: an _id of
	// them is whole exactly while the result fits so. With more of them its
	// text of 1,000 characters is shortened while the result fits so, with
	// the warning, and then the _id is replaced by its size.
	doubles := func(n int) bson.D {
		fields := bson.D{{Key: "s", Value: strings.Repeat("x", 1000)}}
		for i := range n {
			fields = append(fields, bson.E{Key: fmt.Sprintf("d%03d", i), Value: float64(i+1) * 1e7})
		}
		return fields
	}
	n := 0
	for whole(doubles(n+1)) <= limits.MaxResponseBytes {
		n++
	}
	if got, _ := check(doubles(n)); got != strings.Repeat("x", 1000) {
		t.Fatalf("%d doubles: %.100q", n, got)
	}
	m := n + 1
	for got, _ := check(doubles(m)); !sized(got); got, _ = check(doubles(m)) {
		if got != strings.Repeat("x", 256)+"…" {
			t.Fatalf("%d doubles: %.100q", m, got)
		}
		m++
	}
	if m < n+10 {
		t.Fatalf("whole up to %d doubles, shortened up to %d", n, m-1)
	}
	// Numbers count their shortest form in the bound. These _ids' bounds
	// fit, but their JSON does not, even with their texts shortened, so they
	// are replaced by their size, as is one whose bound does not fit.
	numbers := func(text string, n int) bson.D {
		fields := bson.D{{Key: "s", Value: text}}
		for i := range n {
			fields = append(fields, bson.E{Key: fmt.Sprintf("d%03d", i), Value: 1.2345678901234567e+300})
		}
		return fields
	}
	for _, id := range []bson.D{numbers(strings.Repeat("x", 300), 300), numbers(strings.Repeat("<", 300), 100), numbers("s", 400)} {
		if got, _ := check(id); !sized(got) {
			t.Fatalf("%.100q", got)
		}
	}
	// A shortened _id is kept when the result with it and its warning takes
	// the limit to the byte, and replaced by its size with one character
	// more. Its field f, of up to 4,000 characters, is never shortened: "q"
	// adds a byte as text and one in canonical form, and "<" six and one.
	limits.MaxCellChars = 4000
	filled := func(fill string) bson.D {
		return bson.D{{Key: "s", Value: strings.Repeat("x", 6000)}, {Key: "f", Value: fill}}
	}
	for _, maxBytes := range []int64{16 << 10, 16<<10 + 1} {
		limits.MaxResponseBytes = maxBytes
		out := envelope()
		out["upsertedId"], out["warnings"] = relaxedValue(filled(""), 4000, nil), note(4000)
		gap := maxBytes - limit.Size(result(out, ""))
		fill := strings.Repeat("q", int(gap/2))
		if gap%2 != 0 {
			fill = strings.Repeat("q", int(gap-7)/2) + "<"
		}
		if got, size := check(filled(fill)); got != strings.Repeat("x", 4000)+"…" || size != maxBytes {
			t.Fatalf("limit %d: %.100q, a result of %d bytes", maxBytes, got, size)
		}
		if got, _ := check(filled(fill + "q")); !sized(got) {
			t.Fatalf("limit %d: %.100q", maxBytes, got)
		}
	}
	// Limits under 4,096 bytes count as 4,096, as reads do: an _id that
	// fits so is whole, and the host's limiter then cuts the result.
	limits = gpp.Limits{MaxCellChars: 10, MaxResponseBytes: 1 << 10}
	n = (4096 - int(whole("")-int64(2*len(`""`))) - 2*len(`""`)) / 2
	if got, _ := check(strings.Repeat("x", n)); got != strings.Repeat("x", n) {
		t.Fatalf("%d characters: %.100q", n, got)
	}
	if got, _ := check(strings.Repeat("x", n+1)); got != strings.Repeat("x", 256)+"…" {
		t.Fatalf("%d characters: %.100q", n+1, got)
	}

	// An _id of < > & that would fit only unescaped is not rendered whole:
	// its bound counts them as the result's text writes them. Rendering
	// this one allocated 1.1 MB, to shorten it after all.
	limits = gpp.Limits{MaxCellChars: 8 << 10, MaxResponseBytes: 512 << 10}
	markup := strings.Repeat("<", 250000)
	out := envelope()
	if spent := allocated(func() { upsertedID(out, markup, limits) }); spent > 512<<10 || !slices.Equal(out["warnings"].([]string), note(8<<10)) {
		t.Fatalf("%d bytes allocated, %q", spent, out["warnings"])
	}
	// Nor is one of control bytes whose text alone would fit: the canonical
	// form writes them in six bytes too.
	limits.MaxCellChars = 256
	controls := strings.Repeat("\x01", 60000)
	out = envelope()
	if spent := allocated(func() { upsertedID(out, controls, limits) }); spent > 512<<10 || !slices.Equal(out["warnings"].([]string), note(256)) {
		t.Fatalf("%d bytes allocated, %q", spent, out["warnings"])
	}
	// An _id with nothing to shorten whose bound fits but whose JSON does
	// not is rendered once, to be measured, and not again to be shortened,
	// which would render the same JSON.
	limits = gpp.Limits{MaxCellChars: 8 << 10, MaxResponseBytes: 64 << 10}
	items := make(bson.A, 10000)
	for i := range items {
		items[i] = -1.2345678901234567e-300
	}
	out = envelope()
	once := allocated(func() { relaxedValue(items, 0, nil) })
	if spent := allocated(func() { upsertedID(out, items, limits) }); !sized(fmt.Sprint(out["upsertedId"])) || spent > 2*once {
		t.Fatalf("%v, %d bytes allocated, %d to render it", out["upsertedId"], spent, once)
	}
	// Nor is a shortened _id rendered when its bound does not fit: ten texts
	// of 9,000 "<" cut to 8,192, which the result's text writes in six bytes
	// and the canonical form in one, count 573,642 bytes for a room of about
	// 523,000.
	limits.MaxResponseBytes = 512 << 10
	markups := bson.D{}
	for i := range 10 {
		markups = append(markups, bson.E{Key: strconv.Itoa(i), Value: strings.Repeat("<", 9000)})
	}
	out = envelope()
	once = allocated(func() { relaxedValue(markups, 8<<10, nil) })
	if spent := allocated(func() { upsertedID(out, markups, limits) }); !sized(fmt.Sprint(out["upsertedId"])) || spent > once {
		t.Fatalf("%v, %d bytes allocated, %d to render it shortened", out["upsertedId"], spent, once)
	}
}
