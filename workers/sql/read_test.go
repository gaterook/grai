package main

import (
	"encoding/json"
	"testing"
)

func TestEscapedLengthMatchesEncodingJSON(t *testing.T) {
	inputs := []string{
		"", "plain", `quote" back\ slash`, "\b\f\n\r\t", "<a & b>", "\u2028\u2029", "héllo wörld", "日本語", "\U0001F600",
		"\xff", "\xe2\x80", "a\xc3", "\xed\xa0\x80", "\xc0\x80", "\x7f", "\x00\x1f ",
	}
	for b := range 256 {
		inputs = append(inputs, string([]byte{byte(b)}), "x"+string([]byte{byte(b)})+"é")
	}
	for _, s := range inputs {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := escapedLength(s); got != len(raw)-2 {
			t.Errorf("%q: want %d, got %d", s, len(raw)-2, got)
		}
	}
}
