package mongodb

import (
	"bytes"
	"encoding/binary"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// FuzzCheckDoc compares checkDoc with the decoder. bsoncore skips every value
// by its outer length, as checkDoc does, so whatever checkDoc accepts and the
// decoder reads must decode to exactly the elements and nesting that a
// bsoncore walk finds. Anything else means the decoder read bytes the check
// never saw, which is how a driver upgrade that changes how a value is read
// would show. The top-level names and types that walk reports must match
// bsoncore too. go test runs only the seeds.
func FuzzCheckDoc(f *testing.F) {
	for _, seed := range checkSeeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if checkDoc(b) != nil {
			return
		}
		var doc bson.D
		if bson.Unmarshal(b, &doc) != nil {
			return
		}
		raw := bsoncore.Document(b[:binary.LittleEndian.Uint32(b)])
		var want, got shape
		if !want.core(raw, 0) {
			t.Fatalf("checkDoc and the decoder accept what bsoncore refuses: %x", b)
		}
		got.decoded(doc, 0)
		if got != want || got.elements > maxElements || got.depth > maxNesting {
			t.Fatalf("bsoncore finds %+v, the decoder %+v: %x", want, got, b)
		}
		top, _ := raw.Elements()
		i := 0
		if _, err := walk(b, maxElements, func(name []byte, kind byte) {
			if i >= len(top) || !bytes.Equal(name, top[i].KeyBytes()) || kind != top[i][0] {
				t.Fatalf("walk reports element %d as %q of type %#x: %x", i, name, kind, b)
			}
			i++
		}); err != nil || i != len(top) {
			t.Fatalf("walk reports %d of %d top-level elements (%v): %x", i, len(top), err, b)
		}
	})
}

// checkSeeds returns documents of every type, legitimate old binary values,
// and old binary values whose inner length would have the decoder read their
// data, or the next element, as fields.
func checkSeeds(f *testing.F) [][]byte {
	id := bson.ObjectID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	docs := []bson.D{
		{
			{Key: "double", Value: 1.5}, {Key: "string", Value: "é"}, {Key: "doc", Value: bson.D{{Key: "x", Value: int32(1)}}},
			{Key: "array", Value: bson.A{int32(1), "two"}}, {Key: "binary", Value: bson.Binary{Subtype: 4, Data: make([]byte, 16)}},
			{Key: "old", Value: bson.Binary{Subtype: 2, Data: []byte{1, 2, 3}}}, {Key: "undefined", Value: bson.Undefined{}},
			{Key: "id", Value: id}, {Key: "bool", Value: true}, {Key: "date", Value: bson.DateTime(1)}, {Key: "null", Value: nil},
			{Key: "regex", Value: bson.Regex{Pattern: "a.*", Options: "i"}}, {Key: "pointer", Value: bson.DBPointer{DB: "store.items", Pointer: id}},
			{Key: "js", Value: bson.JavaScript("f()")}, {Key: "symbol", Value: bson.Symbol("s")},
			{Key: "scope", Value: bson.CodeWithScope{Code: "f()", Scope: bson.D{{Key: "x", Value: int32(1)}}}},
			{Key: "int32", Value: int32(1)}, {Key: "timestamp", Value: bson.Timestamp{T: 1, I: 2}}, {Key: "int64", Value: int64(1)},
			{Key: "decimal", Value: bson.NewDecimal128(1, 2)}, {Key: "min", Value: bson.MinKey{}}, {Key: "max", Value: bson.MaxKey{}},
		},
		{{Key: "a", Value: bson.D{{Key: "b", Value: bson.A{bson.D{{Key: "c", Value: nil}}}}}}},
		{{Key: "o", Value: bson.Binary{Subtype: 2, Data: []byte{0x0A, 0}}}},
		{{Key: "o", Value: bson.Binary{Subtype: 2, Data: []byte{0x10, 0, 1, 0, 0, 0}}}},
	}
	var seeds [][]byte
	for _, doc := range docs {
		b, err := bson.Marshal(doc)
		if err != nil {
			f.Fatal(err)
		}
		seeds = append(seeds, b)
	}
	return append(seeds,
		document(element(0x05, "b", []byte{4, 0, 0, 0, 2, 0x0A, 0, 0x0A, 0})),
		document(element(0x05, "0", oldBinary(0, []byte{0x0A, 0}))),
		document(okElement, element(0x05, "b", oldBinary(8, []byte{0xEE})), element(0x02, "s", bsonString("\x0A\x00\x08"))),
	)
}

// shape counts the elements of a document, all levels, and how deep it nests
// below its top level, the way checkDoc does: code with scope nests its scope.
type shape struct{ elements, depth int }

func (s *shape) core(doc bsoncore.Document, depth int) bool {
	elems, err := doc.Elements()
	if doc.Validate() != nil || err != nil {
		return false
	}
	for _, e := range elems {
		s.elements++
		v := e.Value()
		inner := bsoncore.Document(nil)
		switch v.Type {
		case bsoncore.TypeEmbeddedDocument, bsoncore.TypeArray:
			inner = v.Data
		case bsoncore.TypeCodeWithScope:
			_, scope, ok := v.CodeWithScopeOK()
			if !ok {
				return false
			}
			inner = scope
		default:
			continue
		}
		s.depth = max(s.depth, depth+1)
		if !s.core(inner, depth+1) {
			return false
		}
	}
	return true
}

func (s *shape) decoded(v any, depth int) {
	var values []any
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			values = append(values, e.Value)
		}
	case bson.A:
		values = x
	}
	for _, value := range values {
		s.elements++
		if code, ok := value.(bson.CodeWithScope); ok {
			value = code.Scope
		}
		switch value.(type) {
		case bson.D, bson.A:
			s.depth = max(s.depth, depth+1)
			s.decoded(value, depth+1)
		}
	}
}
