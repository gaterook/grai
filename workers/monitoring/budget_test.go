package monitoring

import (
	"strings"
	"testing"
)

// dense builds prefix + item + "," + item ... + suffix of about size bytes.
func dense(prefix, item, suffix string, size int) []byte {
	var b strings.Builder
	b.Grow(size + len(item) + len(suffix))
	b.WriteString(prefix)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(suffix)
	return []byte(b.String())
}

func TestDecodeBudget(t *testing.T) {
	if decode(dense(`{"silenceID":"a","pad":[`, `{"a":0}`, `]}`, 5<<20)) != nil {
		t.Fatal("decoded an answer over the budget")
	}
	if decode(dense(`{"silenceID":"a","pad":[`, `{"a":0}`, `]}`, 1<<20))["silenceID"] != "a" {
		t.Fatal("refused an answer within the budget")
	}
	if decode([]byte(`{"silenceID":"a","x":`+strings.Repeat("[", 600)+strings.Repeat("]", 600)+`}`)) != nil {
		t.Fatal("decoded an answer nested past the budget")
	}
}

// A payload that does not decode matches nothing, so two different payloads
// over the budget never pass for the approved one.
func TestSameRefusesUndecodable(t *testing.T) {
	a := dense(`{"tool":"a","pad":[`, `{"a":0}`, `]}`, 5<<20)
	b := dense(`{"tool":"b","pad":[`, `{"a":0}`, `]}`, 5<<20)
	if same(a, b) || same(a, a) || same([]byte(`{`), []byte(`{`)) {
		t.Fatal("undecodable payloads matched")
	}
	if !same([]byte(`{"tool":"a","n":1}`), []byte(`{"n":1, "tool":"a"}`)) || same([]byte(`{"n":1}`), []byte(`{"n":2}`)) {
		t.Fatal("decodable payloads compared wrongly")
	}
}
