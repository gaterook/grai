package canonical

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestMarshalKeyOrderingAndWhitespace(t *testing.T) {
	a := map[string]any{"b": 2, "a": 1, "nested": map[string]any{"z": true, "m": nil}}
	b := map[string]any{"nested": map[string]any{"m": nil, "z": true}, "a": 1.0, "b": json.Number("2.00")}

	ma, err := MarshalString(a)
	if err != nil {
		t.Fatalf("MarshalString(a): %v", err)
	}
	mb, err := MarshalString(b)
	if err != nil {
		t.Fatalf("MarshalString(b): %v", err)
	}
	want := `{"a":1,"b":2,"nested":{"m":null,"z":true}}`
	if ma != want {
		t.Fatalf("got %q, want %q", ma, want)
	}
	if ma != mb {
		t.Fatalf("canonical mismatch: %q != %q", ma, mb)
	}

	ha, err := SHA256Hex(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := SHA256Hex(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb || len(ha) != 64 {
		t.Fatalf("hash mismatch: %q vs %q", ha, hb)
	}
}

func TestMarshalNumbersEdgeCases(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{5.0, "5"},
		{float64(-0.0), "0"},
		{json.Number("5.000"), "5"},
		{json.Number("-0.00"), "0"},
		{json.Number("0.00500"), "0.005"},
		{json.Number("1e5"), "100000"},
		{json.Number("1.50e2"), "150"},
		{json.Number("1e1000000000"), "1E+1000000000"},
		{json.Number("-1.500e2000"), "-1.5E+2000"},
		{json.Number("1e-1000000000"), "1E-1000000000"},
		{json.Number("100e2147483647"), "1E+2147483649"},
		{math.NaN(), `"NaN"`},
		{math.Inf(1), `"Infinity"`},
		{math.Inf(-1), `"-Infinity"`},
	}
	for _, tc := range cases {
		got, err := MarshalString(tc.in)
		if err != nil {
			t.Errorf("MarshalString(%v): unexpected err %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("MarshalString(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDoubleExtremesExpandable(t *testing.T) {
	if !IsExpandable("4.9e-324") {
		t.Fatal("smallest subnormal float64 should be expandable")
	}
	if !IsExpandable("1.7976931348623157e308") {
		t.Fatal("largest float64 should be expandable")
	}
	if IsExpandable("1e500") {
		t.Fatal("1e500 should not be expandable")
	}
	chk, err := CheckableNumber("8.4726193e500")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(chk, "84726193") || len(chk) != 8+MaxPadding {
		t.Fatalf("unexpected checkable form: len=%d prefix=%q", len(chk), chk[:16])
	}
	chkNeg, err := CheckableNumber("8.4726193e-500")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(chkNeg, "0."+strings.Repeat("0", MaxPadding)) || !strings.HasSuffix(chkNeg, "84726193") {
		t.Fatalf("unexpected negative-exponent checkable form: len=%d", len(chkNeg))
	}
}

func TestStringsNoHTMLEscapingAndUTF8(t *testing.T) {
	v := map[string]any{
		"html":    "<tag>&\"'\\/",
		"ctrl":    "\x00\x08\x0c\n\r\t\x1f",
		"unicode": "‹masked› Ёжик 🙂",
	}
	got, err := MarshalString(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ctrl":"\u0000\b\f\n\r\t\u001F","html":"<tag>&\"'\\/","unicode":"‹masked› Ёжик 🙂"}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestGoldenHashMatchesJavaCanonicalJson(t *testing.T) {
	// From gpp golden file connector-execute.request.json:
	// configHash of JSM connection config must match Java Canonical.sha256Hex byte-for-byte!
	raw := []byte(`{
		"baseUrl": "https://acme.atlassian.net",
		"deployment": "cloud",
		"email": "svc-gateway@acme.com",
		"serviceDeskIds": [],
		"timeoutMs": 10000
	}`)
	canon, err := MarshalJSONRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := SHA256Bytes(canon)
	want := "02d3313231bc8c3c3102ca041f30125bb273a3708080d662c548d1424dc7c8b3"
	if got != want {
		t.Fatalf("configHash mismatch:\n  canon=%s\n  got =%s\n  want=%s", canon, got, want)
	}
}

func TestUTF16KeySorting(t *testing.T) {
	// U+1F600 (surrogate pair D83D DE00) sorts BEFORE U+E000 in UTF-16,
	// whereas in UTF-8 bytes F0... > EE...
	m := map[string]any{
		"\uE000": "pua",
		"😀":      "emoji",
	}
	got, err := MarshalString(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"😀":"emoji","` + "\uE000" + `":"pua"}`
	if got != want {
		t.Fatalf("UTF-16 sort order mismatch: got %q, want %q", got, want)
	}
}
