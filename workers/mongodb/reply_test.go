package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// Raw BSON is built by hand, without recursion, so that hostile documents
// can be made deeper than the encoder or a small test stack would allow.

func element(kind byte, key string, value []byte) []byte {
	return append(append(append([]byte{kind}, key...), 0), value...)
}

func document(elements ...[]byte) []byte {
	n := 5
	for _, e := range elements {
		n += len(e)
	}
	b := binary.LittleEndian.AppendUint32(make([]byte, 0, n), uint32(n))
	for _, e := range elements {
		b = append(b, e...)
	}
	return append(b, 0)
}

func bsonString(s string) []byte {
	return append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(s)+1)), s...), 0)
}

var okElement = element(0x01, "ok", binary.LittleEndian.AppendUint64(nil, math.Float64bits(1)))

// nested returns a document nested depth levels below its top level: each
// level holds the next under key "a", or as item "0" of an array.
func nested(depth int, array bool) []byte {
	kind, key := byte(0x03), byte('a')
	if array {
		kind, key = 0x04, '0'
	}
	b := make([]byte, 0, 8*depth+5)
	for k := range depth {
		b = binary.LittleEndian.AppendUint32(b, uint32(8*(depth-k)+5))
		b = append(b, kind, key, 0)
	}
	b = append(b, 5, 0, 0, 0, 0)
	return append(b, make([]byte, depth)...)
}

// scopes returns a document nested depth levels through code with scope:
// each level's scope holds the next as field "c".
func scopes(depth int) []byte {
	b := make([]byte, 0, 18*depth+5)
	for k := range depth {
		inner := 18*(depth-k-1) + 5
		b = binary.LittleEndian.AppendUint32(b, uint32(inner+18))
		b = append(b, 0x0F, 'c', 0)
		b = binary.LittleEndian.AppendUint32(b, uint32(inner+10))
		b = append(b, bsonString("f")...)
	}
	b = append(b, 5, 0, 0, 0, 0)
	return append(b, make([]byte, depth)...)
}

// wide returns a document of n null fields with empty names, the cheapest
// element BSON has.
func wide(n int) []byte {
	b := make([]byte, 4, 4+2*n+1)
	for range n {
		b = append(b, 0x0A, 0)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

func cursorReply(docs ...[]byte) []byte {
	return cursorBatch(0, "firstBatch", docs...)
}

// cursorBatch returns a cursor reply whose batch is named key, firstBatch or
// nextBatch. A cursor id other than 0 makes the driver send getMore for more.
func cursorBatch(id int64, key string, docs ...[]byte) []byte {
	items := make([][]byte, len(docs))
	for i, doc := range docs {
		items[i] = element(0x03, strconv.Itoa(i), doc)
	}
	cursor := document(element(0x12, "id", binary.LittleEndian.AppendUint64(nil, uint64(id))), element(0x02, "ns", bsonString("store.items")), element(0x04, key, document(items...)))
	return document(element(0x03, "cursor", cursor), okElement)
}

// oldBinary returns an old binary value (subtype 2) whose data starts with
// the given inner length. Drivers write the length of the rest.
func oldBinary(inner uint32, rest []byte) []byte {
	data := append(binary.LittleEndian.AppendUint32(nil, inner), rest...)
	return append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(data))), 2), data...)
}

func TestCheckDocNesting(t *testing.T) {
	if checkDoc(nested(200, false)) != nil || checkDoc(nested(201, false)) != errNested {
		t.Fatal("the nesting limit is not 200 levels")
	}
	for _, array := range []bool{false, true} {
		if err := checkDoc(nested(maxNesting, array)); err != nil {
			t.Fatalf("refused %d levels (array %t): %v", maxNesting, array, err)
		}
		if err := checkDoc(nested(maxNesting+1, array)); err != errNested {
			t.Fatalf("accepted %d levels (array %t): %v", maxNesting+1, array, err)
		}
	}
	// Code with scope nests its scope document.
	code := func(scope []byte) []byte {
		body := append(bsonString("f()"), scope...)
		return element(0x0F, "c", append(binary.LittleEndian.AppendUint32(nil, uint32(4+len(body))), body...))
	}
	if err := checkDoc(document(code(nested(maxNesting-1, false)))); err != nil {
		t.Fatalf("refused a scope at the limit: %v", err)
	}
	if err := checkDoc(document(code(nested(maxNesting, false)))); err != errNested {
		t.Fatalf("accepted a scope beyond the limit: %v", err)
	}
	// Scopes nested in scopes count too, and still decode up to the limit.
	var scoped bson.D
	if err := unmarshal(scopes(maxNesting), &scoped); err != nil {
		t.Fatalf("refused scopes nested to the limit: %v", err)
	}
	if err := checkDoc(scopes(maxNesting + 1)); err != errNested {
		t.Fatalf("accepted scopes beyond the limit: %v", err)
	}
	// A legitimate stored document of MongoDB's 100 levels decodes.
	var doc bson.D
	if err := unmarshal(nested(100, false), &doc); err != nil || len(doc) != 1 {
		t.Fatalf("%v %v", err, doc)
	}
}

func TestCheckDocElements(t *testing.T) {
	if checkDoc(wide(262144)) != nil || checkDoc(wide(262145)) != errWide {
		t.Fatal("the element limit is not 262,144")
	}
	if err := checkDoc(wide(maxElements)); err != nil {
		t.Fatalf("refused %d elements: %v", maxElements, err)
	}
	if err := checkDoc(wide(maxElements + 1)); err != errWide {
		t.Fatalf("accepted %d elements: %v", maxElements+1, err)
	}
	// An unreadable value is malformed even as the last element allowed: the
	// walk stops there rather than reading on from a byte inside it.
	last := document(bytes.Repeat([]byte{0x0A, 0}, maxElements-1), element(0x02, "", []byte{0, 0, 0, 0}))
	if err := checkDoc(last); err != errMalformed {
		t.Fatalf("an empty string as element %d: %v", maxElements, err)
	}
	// Elements of every level count, the embedded documents themselves too.
	half := wide(maxElements / 2)
	if err := checkDoc(document(element(0x03, "x", half), element(0x04, "y", half))); err != errWide {
		t.Fatalf("accepted nested elements beyond the limit: %v", err)
	}
	// Large flat documents still decode: every element up to the limit, and
	// a value of 10 MiB.
	var doc bson.D
	if err := unmarshal(wide(maxElements), &doc); err != nil || len(doc) != maxElements {
		t.Fatalf("%v %d", err, len(doc))
	}
	big := strings.Repeat("x", 10<<20)
	if err := unmarshal(document(element(0x02, "s", bsonString(big))), &doc); err != nil || doc[0].Value != big {
		t.Fatalf("refused a 10 MiB string: %v", err)
	}
}

// Every BSON type passes and still decodes.
func TestCheckDocTypes(t *testing.T) {
	id := bson.NewObjectID()
	all := bson.D{
		{Key: "double", Value: 1.5}, {Key: "string", Value: "é"}, {Key: "doc", Value: bson.D{{Key: "x", Value: int32(1)}}},
		{Key: "array", Value: bson.A{int32(1), "two"}}, {Key: "binary", Value: bson.Binary{Subtype: 4, Data: make([]byte, 16)}},
		{Key: "old binary", Value: bson.Binary{Subtype: 2, Data: []byte{1, 2, 3}}},
		{Key: "undefined", Value: bson.Undefined{}}, {Key: "id", Value: id}, {Key: "bool", Value: true},
		{Key: "date", Value: bson.DateTime(1)}, {Key: "null", Value: nil}, {Key: "regex", Value: bson.Regex{Pattern: "a.*", Options: "i"}},
		{Key: "pointer", Value: bson.DBPointer{DB: "store.items", Pointer: id}}, {Key: "js", Value: bson.JavaScript("f()")},
		{Key: "symbol", Value: bson.Symbol("s")}, {Key: "scope", Value: bson.CodeWithScope{Code: "f()", Scope: bson.D{{Key: "x", Value: int32(1)}}}},
		{Key: "int32", Value: int32(1)}, {Key: "timestamp", Value: bson.Timestamp{T: 1, I: 2}}, {Key: "int64", Value: int64(1)},
		{Key: "decimal", Value: bson.NewDecimal128(1, 2)}, {Key: "min", Value: bson.MinKey{}}, {Key: "max", Value: bson.MaxKey{}},
	}
	b, err := bson.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	var doc bson.D
	if err := unmarshal(b, &doc); err != nil || !reflect.DeepEqual(doc, all) {
		t.Fatalf("%v %v", err, doc)
	}
}

// The decoder reads an old binary value (subtype 2) by the length in its
// first four data bytes. Any other length than the rest of the value would
// make it read, as fields, bytes the check skipped: they could hide any
// nesting and any number of elements.
func TestCheckDocOldBinary(t *testing.T) {
	// Legitimate values decode: the form drivers write, and short values
	// of at most 4 bytes, which have no inner length.
	legitimate := map[string]struct {
		value []byte
		data  []byte
	}{
		"inner length": {oldBinary(3, []byte{1, 2, 3}), []byte{1, 2, 3}},
		"one byte":     {oldBinary(1, []byte{7}), []byte{7}},
		"4 bytes":      {[]byte{4, 0, 0, 0, 2, 9, 8, 7, 6}, []byte{9, 8, 7, 6}},
		"empty":        {[]byte{0, 0, 0, 0, 2}, []byte{}},
	}
	for name, tt := range legitimate {
		var doc bson.D
		err := unmarshal(document(element(0x05, "b", tt.value), okElement), &doc)
		if err != nil || len(doc) != 2 {
			t.Fatalf("%s: %v %v", name, err, doc)
		}
		if bin, ok := doc[0].Value.(bson.Binary); !ok || bin.Subtype != 2 || !bytes.Equal(bin.Data, tt.data) {
			t.Fatalf("%s: %#v", name, doc[0].Value)
		}
	}

	// An inner length of 0 hides the rest of the value from the check: here
	// more null fields than the element cap allows.
	hidden := nulls(maxElements + 1000)
	// An inner length longer than the value reads on into the next element,
	// a string whose content holds the same nulls and a boolean whose value
	// is the string's terminating zero.
	content := append(bytes.Clone(hidden), 0x08, 0)
	hostile := map[string][]byte{
		"hidden nulls":       document(element(0x05, "b", oldBinary(0, hidden)), okElement),
		"inner length short": document(element(0x05, "b", oldBinary(2, []byte{1, 2, 3}))),
		"5 bytes":            document(element(0x05, "b", oldBinary(0, []byte{1}))),
		"inner length long":  document(element(0x05, "b", oldBinary(4, []byte{1, 2, 3}))),
		"inner length < 0":   document(element(0x05, "b", oldBinary(math.MaxUint32, []byte{1, 2, 3}))),
		// One data byte, then the string element's 7-byte header.
		"into a string": document(okElement, element(0x05, "b", oldBinary(8, []byte{0xEE})), element(0x02, "s", bsonString(string(content)))),
	}
	for name, b := range hostile {
		var doc bson.D
		if err := unmarshal(b, &doc); err != errMalformed || len(doc) != 0 {
			t.Fatalf("%s: %v, %d fields decoded", name, err, len(doc))
		}
	}
}

func TestCheckDocMalformed(t *testing.T) {
	str := func(n uint32, text string) []byte {
		return append(binary.LittleEndian.AppendUint32(nil, n), text...)
	}
	// withLength rewrites the length of a document built by document().
	withLength := func(b []byte, n int) []byte {
		b = bytes.Clone(b)
		binary.LittleEndian.PutUint32(b, uint32(n))
		return b
	}
	inner := document(element(0x10, "i", []byte{1, 0, 0, 0}))
	broken := bytes.Clone(inner)
	broken[len(broken)-1] = 7
	scope := func(total int, code, doc []byte) []byte {
		return element(0x0F, "c", append(binary.LittleEndian.AppendUint32(nil, uint32(total)), append(code, doc...)...))
	}
	empty := document()
	cases := map[string][]byte{
		"short":                  {5, 0, 0},
		"length below 5":         {4, 0, 0, 0, 0},
		"length beyond bytes":    withLength(document(), 6),
		"no terminator":          {5, 0, 0, 0, 1},
		"key without end":        append(withLength([]byte{0, 0, 0, 0, 0x0A, 0x0A, 0x0A}, 8), 0),
		"zero type":              withLength(append([]byte{0, 0, 0, 0, 0, 0}, 0), 7),
		"unknown type":           document(element(0x14, "x", nil)),
		"double cut":             withLength(append(document(element(0x01, "d", make([]byte, 8)))[:9], 0), 10),
		"empty string length":    document(element(0x02, "s", str(0, ""))),
		"string beyond":          document(element(0x02, "s", str(9, "abc\x00"))),
		"string without end":     document(element(0x02, "s", str(4, "abcd"))),
		"string length negative": document(element(0x02, "s", str(math.MaxUint32, "a\x00"))),
		"pointer cut":            document(element(0x0C, "p", append(bsonString("x"), make([]byte, 11)...))),
		"pointer bad string":     document(element(0x0C, "p", []byte{0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0x0A, 0})),
		"binary negative":        document(element(0x05, "b", []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x0A, 0})),
		"binary beyond":          document(element(0x05, "b", append(binary.LittleEndian.AppendUint32(nil, 3), 0, 1, 2))),
		"regex without options":  document(element(0x0B, "r", []byte("a\x00"))),
		"regex without end":      document(element(0x0B, "r", []byte("abc"))),
		"document below 5":       document(element(0x03, "x", withLength(empty, 4))),
		"document beyond":        document(element(0x03, "x", []byte{7, 0, 0, 0, 0x0A, 0})),
		"document cut short":     document(element(0x03, "x", withLength(inner, len(inner)-1)), element(0x0A, "n", nil)),
		"document unterminated":  document(element(0x03, "x", broken)),
		"array beyond":           document(element(0x04, "x", withLength(empty, 99))),
		"scope total below 14":   document(scope(13, bsonString("f"), empty)),
		"scope total beyond":     document(scope(17, bsonString("f"), []byte{7, 0, 0, 0, 0x0A, 0})),
		"scope code beyond":      document(scope(14, str(9, "f\x00"), empty)),
		"scope length mismatch":  document(scope(4+6+7, bsonString("f"), []byte{5, 0, 0, 0, 0x0A, 0, 0})),
		"scope code invalid":     document(element(0x0F, "c", scopeWithBadCode())),
		"scope unterminated":     document(scope(4+6+len(empty), bsonString("f"), []byte{5, 0, 0, 0, 1})),
		"scope document short":   document(scope(4+6+4, bsonString("f"), []byte{4, 0, 0, 0})),
	}
	for name, b := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", name, r)
				}
			}()
			if err := checkDoc(b); err != errMalformed {
				t.Errorf("%s: %v", name, err)
			}
		}()
	}
}

// scopeWithBadCode returns code with scope whose code string is invalid but
// whose bytes, read from where the string would start, form a valid scope.
func scopeWithBadCode() []byte {
	b := []byte{3, 1, 0, 0, 1, 0, 0, 0x0A, 0, 0x08, 0, 1}
	for len(b) < 258 {
		b = append(b, 0x0A, 0)
	}
	return append(b, 0)
}

// Corrupting any byte of a valid document never panics the check, and
// whatever the check accepts the decoder reads without panicking either.
func TestCheckDocCorruption(t *testing.T) {
	b, err := bson.Marshal(bson.D{{Key: "s", Value: "text"}, {Key: "d", Value: bson.D{{Key: "a", Value: bson.A{int32(1), 2.5}}}},
		{Key: "c", Value: bson.CodeWithScope{Code: "f()", Scope: bson.D{{Key: "x", Value: int32(1)}}}}, {Key: "r", Value: bson.Regex{Pattern: "a", Options: "i"}},
		{Key: "b", Value: bson.Binary{Data: []byte{1, 2}}}, {Key: "p", Value: bson.DBPointer{DB: "x", Pointer: bson.NewObjectID()}}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		for _, v := range []byte{0, 1, 0x7F, 0x80, 0xFF, b[i] + 1, b[i] - 1} {
			c := bytes.Clone(b)
			c[i] = v
			if checkDoc(c) == nil {
				var doc bson.D
				_ = bson.Unmarshal(c, &doc)
			}
			_ = checkDoc(c[:i])
		}
	}
}

func TestClip(t *testing.T) {
	short := strings.Repeat("v", maxText)
	if clip(short) != short || clip("8.0.1") != "8.0.1" {
		t.Fatal("clipped a short value")
	}
	for _, s := range []string{strings.Repeat("v", maxText+1), strings.Repeat("é", 600), strings.Repeat("€", 400), strings.Repeat("😀", 300)} {
		out := clip(s)
		if len(out) > maxText || !utf8.ValidString(out) || !strings.HasSuffix(out, "…") || !strings.HasPrefix(s, strings.TrimSuffix(out, "…")) || len(out) < maxText-6 {
			t.Fatalf("%d bytes: %q", len(out), out)
		}
		// A clipped value must not keep the long one in memory.
		start, p := uintptr(unsafe.Pointer(unsafe.StringData(s))), uintptr(unsafe.Pointer(unsafe.StringData(out)))
		if p >= start && p < start+uintptr(len(s)) {
			t.Fatal("clip shares memory with the long value")
		}
	}
	if text(int32(1)) != nil || text(nil) != nil || text("rs0") != "rs0" || len(text(strings.Repeat("r", 5000)).(string)) > maxText {
		t.Fatal("text")
	}
}

func TestListing(t *testing.T) {
	var l listing
	for range 3 {
		l.add("find", " on ", "store.items")
	}
	if got := l.list(); len(got) != 1 || got[0] != "find on store.items" {
		t.Fatal(got)
	}
	for i := range maxListed + 5 {
		l.add("find", " on ", strconv.Itoa(i))
	}
	got := l.list()
	if len(got) != 101 || got[100] != "…" {
		t.Fatalf("%d entries, last %q", len(got), got[len(got)-1])
	}
	// Repeating a kept entry once the list is full adds no ellipsis.
	var full listing
	for i := range maxListed {
		full.add(strconv.Itoa(i), "", "")
	}
	full.add("0", "", "")
	if got := full.list(); len(got) != maxListed || got[maxListed-1] == "…" {
		t.Fatalf("%d entries", len(got))
	}
}

func TestPermissionsSummary(t *testing.T) {
	priv := func(db, col string, actions ...any) bson.D {
		return add(d("resource", add(d("db", db), "collection", col)), "actions", bson.A(actions))
	}
	auth := add(add(d("authenticatedUsers", bson.A{add(d("user", "app"), "db", "admin")}),
		"authenticatedUserRoles", bson.A{add(d("role", "readWrite"), "db", "store"), add(d("role", "read"), "db", "admin")}),
		"authenticatedUserPrivileges", bson.A{priv("store", "items", "find", "insert", "update"), priv("store", "", "find"), priv("store", "items", "find")})
	id, perm := permissions(auth, []string{"store"})
	if id != "app@admin" || perm.Level != "WRITE" || perm.Read != "find on store.items, store.*" || perm.Write != "insert on store.items, update on store.items" || len(perm.Admin) != 0 {
		t.Fatalf("%s %+v", id, perm)
	}
	if !strings.Contains(string(perm.Details), `"roles":["readWrite@store","read@admin"]`) {
		t.Fatalf("%s", perm.Details)
	}

	// A hostile connectionStatus: long names and an action list repeated
	// many times. The summary stays small and so do its allocations.
	long := strings.Repeat("n", 64<<10)
	actions := bson.A{}
	for range 30000 {
		actions = append(actions, "find", "insert", "anyAction")
	}
	privileges := bson.A{priv(long, long, actions...)}
	roles := bson.A{}
	for i := range 300 {
		privileges = append(privileges, priv("db"+strconv.Itoa(i), "c", "find", "update"))
		roles = append(roles, add(d("role", strconv.Itoa(i)+long), "db", long))
	}
	auth = add(add(d("authenticatedUsers", bson.A{add(d("user", long), "db", long)}), "authenticatedUserRoles", roles), "authenticatedUserPrivileges", privileges)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	id, perm = permissions(auth, nil)
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 4<<20 {
		t.Fatalf("permissions allocated %d bytes", grown)
	}
	if len(id) > maxText || perm.Level != "ADMIN" || len(perm.Admin) != 1 || perm.Admin[0] != "anyAction" {
		t.Fatalf("%d %s %v", len(id), perm.Level, perm.Admin)
	}
	// Scopes are compared clipped, which keeps the lookup of each repeated
	// action short: two long scopes that differ only past the clip are one.
	users := d("authenticatedUsers", bson.A{add(d("user", "app"), "db", "admin")})
	_, merged := permissions(add(users, "authenticatedUserPrivileges", bson.A{priv(long+"1", "c", "find"), priv(long+"2", "c", "find")}), nil)
	if !strings.HasPrefix(merged.Read, "find on nnn") || strings.Count(merged.Read, ", ") != 0 || len(merged.Read) > len("find on ")+maxText {
		t.Fatalf("%d bytes: %.80s", len(merged.Read), merged.Read)
	}
	for _, list := range []string{strings.TrimPrefix(perm.Read, "find on "), perm.Write} {
		entries := strings.Split(list, ", ")
		if len(entries) != maxListed+1 || entries[maxListed] != "…" {
			t.Fatalf("%d entries", len(entries))
		}
		for _, entry := range entries {
			if len(entry) > maxText {
				t.Fatalf("entry of %d bytes", len(entry))
			}
		}
	}
	var details struct{ Roles []string }
	if json.Unmarshal(perm.Details, &details) != nil || len(details.Roles) != maxListed+1 {
		t.Fatalf("%d roles", len(details.Roles))
	}
	for _, role := range details.Roles {
		if len(role) > maxText {
			t.Fatalf("role of %d bytes", len(role))
		}
	}
}

// Find returns the documents before one too wide to read, as when the size
// limit ends a result, and still returns legitimate deep documents.
func TestReadDocuments(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 256, MaxResponseBytes: 8 << 20, StatementTimeoutMs: 2000}
	find := func(reply []byte) (gpp.ToolResult, error) {
		s := &server{t: t, raw: map[string][]byte{"find": reply}}
		return execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items"}`), Limits: limits})
	}
	small := document(element(0x10, "n", []byte{1, 0, 0, 0}))
	r, err := find(cursorReply(small, wide(maxElements+1), small))
	var out struct {
		Returned        int
		Truncated       bool
		TruncatedReason string
		Warnings        []string
	}
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || out.Returned != 1 || !out.Truncated || out.TruncatedReason != "size_limit" || len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "262,144") {
		t.Fatalf("%v %s", err, r.StructuredContent)
	}
	// Documents nested to the limit, and flat ones of many fields, still read.
	fields := make([][]byte, 100000)
	for i := range fields {
		fields[i] = element(0x10, "f"+strconv.Itoa(i), []byte{byte(i), 0, 0, 0})
	}
	r, err = find(cursorReply(nested(100, false), nested(maxNesting, true), document(fields...)))
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil || out.Returned != 3 || out.Truncated || bytes.Count(r.StructuredContent, []byte(`{"a":`)) != 100 || !bytes.Contains(r.StructuredContent, []byte(`"f99999":`)) {
		t.Fatalf("%v %d %t", err, out.Returned, out.Truncated)
	}
	// A document nested deeper fails the call with its own message.
	if _, err = find(cursorReply(small, nested(maxNesting+1, false))); err != errNested {
		t.Fatal(err)
	}
	if _, err = find(cursorReply(append(bytes.Clone(small[:len(small)-1]), 1))); err != errMalformed {
		t.Fatal(err)
	}
}

// Strings a server reports about itself are clipped wherever a test or a
// description returns them.
func TestServerStrings(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	long := strings.Repeat("9", 1<<19)
	build, err := bson.Marshal(add(d("version", long+".1.2"), "ok", 1.0))
	if err != nil {
		t.Fatal(err)
	}
	status, err := bson.Marshal(add(d("authInfo", add(d("authenticatedUsers", bson.A{add(d("user", long), "db", long)}), "authenticatedUserRoles", bson.A{add(d("role", long), "db", "admin")})), "ok", 1.0))
	if err != nil {
		t.Fatal(err)
	}
	// Hello replies are at most 64 KiB, which the wire guard checks.
	s := &server{t: t, setName: long[:60<<10], raw: map[string][]byte{"buildinfo": build, "connectionstatus": status}}
	res := probe(ctx, s.session(), gpp.TestParams{Connection: config})
	if !res.OK || len(res.ServerVersion) > 1024 || !strings.HasPrefix(res.ServerVersion, "MongoDB 999") || len(res.Identity) > 1024 || len(res.Details) > 16<<10 || len(res.MetadataUpdate) > 4<<10 {
		t.Fatalf("%+v", res.Error)
	}
	var details struct {
		Server struct{ Version, SetName, Topology string }
	}
	if json.Unmarshal(res.Details, &details) != nil || len(details.Server.Version) > 1024 || len(details.Server.SetName) > 1024 || details.Server.SetName == "" || details.Server.Topology != "replicaSet" {
		t.Fatalf("%s", res.Details)
	}
	var metadata struct{ Version, ServerVersion string }
	if json.Unmarshal(res.MetadataUpdate, &metadata) != nil || len(metadata.Version) > 1024 || len(metadata.ServerVersion) > 1024 || !strings.HasPrefix(metadata.ServerVersion, "MongoDB 999") {
		t.Fatalf("%s", res.MetadataUpdate)
	}
	r, err := describe(ctx, s.session(), gpp.DescribeConnectionParams{Connection: config})
	if err != nil || len(r.Value) > 16<<10 {
		t.Fatalf("%v %d", err, len(r.Value))
	}
	// A setName that is not a string is left out rather than echoed.
	names := make(bson.A, 60)
	for i := range names {
		names[i] = strings.Repeat("r", 1<<10)
	}
	hello, err := bson.Marshal(add(d("setName", names), "ok", 1.0))
	if err != nil {
		t.Fatal(err)
	}
	res = probe(ctx, (&server{t: t, raw: map[string][]byte{"hello": hello}}).session(), gpp.TestParams{Connection: config})
	if !res.OK || len(res.Details) > 16<<10 || !bytes.Contains(res.Details, []byte(`"setName":null`)) || !bytes.Contains(res.Details, []byte(`"topology":"replicaSet"`)) {
		t.Fatalf("%+v %.300s", res.Error, res.Details)
	}
	// A longer hello reply is refused, and not retried as isMaster.
	hello, err = bson.Marshal(add(d("setName", strings.Repeat("r", 64<<10)), "ok", 1.0))
	if err != nil {
		t.Fatal(err)
	}
	res = probe(ctx, (&server{t: t, raw: map[string][]byte{"hello": hello, "ismaster": document(okElement)}}).session(), gpp.TestParams{Connection: config})
	if res.OK || res.Error.Message != errReply.Error() {
		t.Fatalf("%+v", res.Error)
	}
	// Legitimate values come back unchanged.
	res = probe(ctx, (&server{t: t, setName: "rs0"}).session(), gpp.TestParams{Connection: config})
	if !res.OK || res.ServerVersion != "MongoDB 8.0.1" || !bytes.Contains(res.Details, []byte(`"setName":"rs0"`)) || !bytes.Contains(res.MetadataUpdate, []byte(`"serverVersion":"MongoDB 8.0"`)) {
		t.Fatalf("%+v %s", res, res.Details)
	}
}

// A refused reply keeps its own message on every path that reads one.
func TestRefusedReplies(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deep := document(element(0x03, "x", nested(201, false)), okElement)
	deepCursor := cursorReply(nested(201, false))
	session := func(raw map[string][]byte) worker.Session { return (&server{t: t, raw: raw}).session() }
	test := gpp.TestParams{Connection: config}
	for _, command := range []string{"buildinfo", "hello", "connectionstatus", "listdatabases"} {
		// A refused hello is not retried as isMaster, which would succeed.
		res := probe(ctx, session(map[string][]byte{command: deep, "ismaster": document(okElement)}), test)
		if res.Error == nil || res.Error.Message != errNested.Error() {
			t.Fatalf("%s: %+v", command, res)
		}
	}
	if _, err := describe(ctx, session(map[string][]byte{"buildinfo": document(element(0x04, "x", wide(maxElements+1)), okElement)}), gpp.DescribeConnectionParams{Connection: config}); err != errWide {
		t.Fatal(err)
	}
	if _, err := describe(ctx, session(map[string][]byte{"listindexes": deepCursor}), gpp.DescribeConnectionParams{Connection: config, Object: "store.items"}); err != errNested {
		t.Fatal(err)
	}
	if _, err := describe(ctx, session(map[string][]byte{"listdatabases": deep}), gpp.DescribeConnectionParams{Connection: config}); err != errNested {
		t.Fatal(err)
	}
	if res := suggest(ctx, session(map[string][]byte{"listdatabases": deep}), gpp.SuggestParams{Scope: gpp.SuggestScopeService, Connection: config}); len(res.Notes) != 1 || res.Notes[0] != errNested.Error() {
		t.Fatalf("%+v", res)
	}
	for _, tt := range []struct{ tool, args, command string }{
		{"mongo_count", `{"collection":"items","estimate":true}`, "count"},
		{"mongo_count", `{"collection":"items","filter":{"x":1}}`, "aggregate"},
		{"mongo_explain", `{"collection":"items","filter":{"x":1}}`, "explain"},
		{"mongo_collection_stats", `{"collection":"items"}`, "aggregate"},
		{"mongo_database_stats", `{}`, "listcollections"},
	} {
		reply := deep
		if tt.command != "count" && tt.command != "explain" {
			reply = deepCursor
		}
		p := gpp.ExecuteParams{Connection: config, Tool: tt.tool, Arguments: json.RawMessage(tt.args), Limits: limits}
		if _, err := execute(ctx, session(map[string][]byte{tt.command: reply}), p); err != errNested {
			t.Fatalf("%s via %s: %v", tt.tool, tt.command, err)
		}
	}
	// Renaming needs the source collection's UUID, so a refused listing ends
	// the preparation with the refusal's own message.
	call := gpp.ToolCall{Tool: "mongo_rename_collection", Arguments: json.RawMessage(`{"collection":"items","destination":"new"}`)}
	prepared, err := prepare(ctx, session(map[string][]byte{"listcollections": deepCursor}), gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
	if err != nil || prepared.Outcome != gpp.PreparedReject || prepared.Message != errNested.Error() {
		t.Fatalf("%v %+v", err, prepared)
	}
}
