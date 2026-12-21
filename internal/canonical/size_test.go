package canonical

import (
	"fmt"
	"testing"
)

func TestDecodedSizeMatchesCanonicalOutput(t *testing.T) {
	check := func(raw string) {
		t.Helper()
		v, err := DecodeValue([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		b, err := Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if n := DecodedSize(v); n != int64(len(b)) {
			t.Fatalf("%s: got %d want %d", raw, n, len(b))
		}
	}
	check(`{"\u0001\n":"\u001f\t\r\f\b\\\"<&☺️","nested":[1,true,null,false,[],{},{"":-0.0}]}`)
	for _, mantissa := range []string{"0", "-0", "1", "-2", "0.0001230", "-10.0001", "-1230.000", "10100", "120.3400"} {
		check(mantissa)
		for _, exp := range []string{"+0", "-1", "1", "2", "3", "-2", "400", "-400", "401", "-401", "402", "-402", "403", "-403", "-00000405", "123456789012345678901", "-999999999999999999999"} {
			check(fmt.Sprintf("%sE%s", mantissa, exp))
		}
	}
}

func FuzzDecodedSize(f *testing.F) {
	for _, raw := range []string{"0.0", "-1e-300", "12.50e+401", `{"a": [true, "a\tλ"]}`} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		v, err := DecodeValue([]byte(raw))
		if err != nil {
			return
		}
		if b, err := Marshal(v); err == nil && int64(len(b)) != DecodedSize(v) {
			t.Fatalf("%q: %d vs %d", raw, DecodedSize(v), len(b))
		}
	})
}
