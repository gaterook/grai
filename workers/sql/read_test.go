package main

import (
	"encoding/json"
	"math"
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

func TestFloatCell(t *testing.T) {
	for _, tc := range []struct {
		f      float64
		single bool
		want   any
	}{
		{float64(float32(0.1)), true, 0.1},
		{float64(float32(0.1)), false, float64(float32(0.1))},
		{float64(float32(-1e-45)), true, -1e-45},
		// 32 bits cannot hold this number: it keeps every digit.
		{0.123456789012, true, 0.123456789012},
		{math.Inf(1), true, "Infinity"},
		{math.Inf(-1), false, "-Infinity"},
		{math.NaN(), true, "NaN"},
	} {
		if got := floatCell(tc.f, tc.single); got != tc.want {
			t.Errorf("floatCell(%v, %v) = %#v, want %#v", tc.f, tc.single, got, tc.want)
		}
	}
}
