// Package canonical implements GateRook's deterministic CanonicalJson encoding
// and bounded JSON number formatting (matching CanonicalJson.java and JsonNumbers.java).
//
// CanonicalJson guarantees one exact byte representation per JSON value:
//   - object keys sorted deterministically
//   - no insignificant whitespace
//   - strings quoted without HTML escaping (<, >, & stay literal)
//   - integral floats formatted without ".0" (5.0 == 5)
//   - non-finite floats (NaN, +/-Inf) formatted as their JSON string forms
//   - decimal numbers whose exponent adds more than MaxPadding (400) zeros are
//     written in compact scientific notation without trailing zeros (e.g. 1E+1000000000)
package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// MaxPadding is the maximum number of leading or trailing zeros an exponent may
// add to significant digits before switching to scientific notation.
// Matches JsonNumbers.MAX_PADDING (400), covering every IEEE-754 float64.
const MaxPadding = 400

// Marshal encodes v into canonical UTF-8 JSON bytes.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(128)
	if err := writeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalString encodes v into a canonical JSON string.
func MarshalString(v any) (string, error) {
	b, err := Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// MarshalJSONRaw canonicalizes raw JSON bytes directly while preserving arbitrary
// numeric precision (including huge exponents via json.Number).
func MarshalJSONRaw(raw []byte) ([]byte, error) {
	v, err := DecodeValue(raw)
	if err != nil {
		return nil, err
	}
	return Marshal(v)
}

// DecodeValue parses JSON bytes into generic Go values using json.Number for numbers.
func DecodeValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// Ensure no trailing garbage after the root JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("canonical: trailing data after JSON value")
	}
	return v, nil
}

// SHA256Hex returns the lower-case hex SHA-256 of Marshal(v).
func SHA256Hex(v any) (string, error) {
	b, err := Marshal(v)
	if err != nil {
		return "", err
	}
	return SHA256Bytes(b), nil
}

// SHA256Bytes returns the lower-case hex SHA-256 of already-canonical bytes.
func SHA256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SHA256String returns the lower-case hex SHA-256 of UTF-8 string s.
func SHA256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeString(buf, x)
		return nil
	case []byte:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		writeString(buf, base64.StdEncoding.EncodeToString(x))
		return nil
	case json.RawMessage:
		if len(x) == 0 {
			buf.WriteString("null")
			return nil
		}
		val, err := DecodeValue(x)
		if err != nil {
			return err
		}
		return writeValue(buf, val)
	case json.Number:
		return writeNumberString(buf, string(x))
	case int:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int8:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int16:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int32:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
		return nil
	case uint:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint8:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint16:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
		return nil
	case float32:
		return writeFloat(buf, float64(x), 32)
	case float64:
		return writeFloat(buf, x, 64)
	case *big.Int:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		buf.WriteString(x.String())
		return nil
	case map[string]any:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, k)
			buf.WriteByte(':')
			if err := writeValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case map[string]string:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, k)
			buf.WriteByte(':')
			writeString(buf, x[k])
		}
		buf.WriteByte('}')
		return nil
	case []any:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []string:
		if x == nil {
			buf.WriteString("null")
			return nil
		}
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, item)
		}
		buf.WriteByte(']')
		return nil
	default:
		// Marshal structs, custom json.Marshaler types, slices of structs, etc.
		// via encoding/json, then decode with UseNumber() so every nested map
		// gets sorted keys and canonical numbers.
		raw, err := json.Marshal(x)
		if err != nil {
			return fmt.Errorf("canonical: marshal %T: %w", v, err)
		}
		val, err := DecodeValue(raw)
		if err != nil {
			return fmt.Errorf("canonical: decode %T: %w", v, err)
		}
		return writeValue(buf, val)
	}
}

func writeFloat(buf *bytes.Buffer, f float64, bitSize int) error {
	if math.IsNaN(f) {
		writeString(buf, "NaN")
		return nil
	}
	if math.IsInf(f, 1) {
		writeString(buf, "Infinity")
		return nil
	}
	if math.IsInf(f, -1) {
		writeString(buf, "-Infinity")
		return nil
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	s := strconv.FormatFloat(f, 'g', -1, bitSize)
	return writeNumberString(buf, s)
}

type decParts struct {
	neg    bool
	digits string   // non-empty, no leading or trailing zeros (except "0")
	scale  *big.Int // value == digits * 10^(-scale)
}

func parseDecimal(raw string) (decParts, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return decParts{}, errors.New("canonical: empty number")
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return decParts{}, fmt.Errorf("canonical: invalid number %q", raw)
	}

	// Split exponent part if present.
	exp := big.NewInt(0)
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		expStr := s[idx+1:]
		s = s[:idx]
		if expStr == "" {
			return decParts{}, fmt.Errorf("canonical: invalid exponent in %q", raw)
		}
		if _, ok := exp.SetString(expStr, 10); !ok {
			return decParts{}, fmt.Errorf("canonical: invalid exponent in %q", raw)
		}
	}

	// Split integer and fractional parts.
	intPart := s
	fracPart := ""
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		intPart = s[:dot]
		fracPart = s[dot+1:]
		if strings.IndexByte(fracPart, '.') >= 0 {
			return decParts{}, fmt.Errorf("canonical: multiple decimal points in %q", raw)
		}
	}
	if intPart == "" && fracPart == "" {
		return decParts{}, fmt.Errorf("canonical: invalid number %q", raw)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return decParts{}, fmt.Errorf("canonical: invalid digit in %q", raw)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return decParts{}, fmt.Errorf("canonical: invalid digit in %q", raw)
		}
	}

	combined := intPart + fracPart
	// Strip leading zeros.
	start := 0
	for start < len(combined) && combined[start] == '0' {
		start++
	}
	if start == len(combined) {
		return decParts{neg: false, digits: "0", scale: big.NewInt(0)}, nil
	}
	combined = combined[start:]

	// Strip trailing zeros and adjust scale.
	end := len(combined)
	for end > 1 && combined[end-1] == '0' {
		end--
	}
	stripped := int64(len(combined) - end)
	digits := combined[:end]

	// scale = len(fracPart) - exp - stripped
	scale := big.NewInt(int64(len(fracPart)))
	scale.Sub(scale, exp)
	scale.Sub(scale, big.NewInt(stripped))

	return decParts{neg: neg, digits: digits, scale: scale}, nil
}

// padding returns the number of zeros plain notation adds beyond significant digits.
func (p decParts) padding() *big.Int {
	if p.scale.Sign() < 0 {
		return new(big.Int).Neg(p.scale)
	}
	diff := new(big.Int).Sub(p.scale, big.NewInt(int64(len(p.digits))))
	if diff.Sign() < 0 {
		return big.NewInt(0)
	}
	return diff
}

func (p decParts) expandable() bool {
	return p.padding().Cmp(big.NewInt(MaxPadding)) <= 0
}

// FormatNumber formats a JSON number string according to GateRook's CanonicalJson
// and JsonNumbers.plain rules: integral numbers have no decimal point, plain
// notation is used when padding <= MaxPadding, and compact scientific notation
// without trailing zeros (e.g. "1E+1000000000") is used otherwise.
func FormatNumber(raw string) (string, error) {
	switch raw {
	case "NaN", "Infinity", "-Infinity":
		return `"` + raw + `"`, nil
	}
	p, err := parseDecimal(raw)
	if err != nil {
		return "", err
	}
	if p.digits == "0" {
		return "0", nil
	}
	sign := ""
	if p.neg {
		sign = "-"
	}
	if p.expandable() {
		scale := p.scale.Int64()
		switch {
		case scale <= 0:
			return sign + p.digits + strings.Repeat("0", int(-scale)), nil
		case scale < int64(len(p.digits)):
			cut := len(p.digits) - int(scale)
			return sign + p.digits[:cut] + "." + p.digits[cut:], nil
		default:
			zeros := int(scale) - len(p.digits)
			return sign + "0." + strings.Repeat("0", zeros) + p.digits, nil
		}
	}
	// Scientific notation without trailing zeros: d.dddE+exp or dE-exp
	// exponent = (len(digits) - 1) - scale
	exponent := new(big.Int).Sub(big.NewInt(int64(len(p.digits)-1)), p.scale)
	var b strings.Builder
	b.Grow(len(p.digits) + 24)
	b.WriteString(sign)
	b.WriteByte(p.digits[0])
	if len(p.digits) > 1 {
		b.WriteByte('.')
		b.WriteString(p.digits[1:])
	}
	b.WriteByte('E')
	if exponent.Sign() < 0 {
		b.WriteByte('-')
		b.WriteString(new(big.Int).Neg(exponent).String())
	} else {
		b.WriteByte('+')
		b.WriteString(exponent.String())
	}
	return b.String(), nil
}

// CheckableNumber returns the plain notation of a number for secret/PII scanning
// (matching JsonNumbers.checkable): full plain decimal if expandable, otherwise
// significant digits padded with MaxPadding zeros so digit secrets are still caught
// without unbounded allocation.
func CheckableNumber(raw string) (string, error) {
	p, err := parseDecimal(raw)
	if err != nil {
		return "", err
	}
	if p.expandable() {
		return FormatNumber(raw)
	}
	sign := ""
	if p.neg {
		sign = "-"
	}
	zeros := strings.Repeat("0", MaxPadding)
	if p.scale.Sign() < 0 {
		return sign + p.digits + zeros, nil
	}
	return sign + "0." + zeros + p.digits, nil
}

// IsExpandable reports whether a JSON number string fits within MaxPadding zeros.
func IsExpandable(raw string) bool {
	p, err := parseDecimal(raw)
	if err != nil {
		return false
	}
	return p.expandable()
}

func writeNumberString(buf *bytes.Buffer, raw string) error {
	formatted, err := FormatNumber(raw)
	if err != nil {
		return err
	}
	buf.WriteString(formatted)
	return nil
}

const upperHex = "0123456789ABCDEF"

// writeString quotes s as JSON matching Jackson's JsonStringEncoder:
// no HTML escaping of <, >, &; standard short escapes for \b \f \n \r \t \" \\;
// other control characters < 0x20 escaped as \u00XX with uppercase hex.
func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(upperHex[c>>4])
				buf.WriteByte(upperHex[c&0x0f])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

// compareUTF16 compares two UTF-8 strings in UTF-16 code unit order, matching
// Java's String.compareTo and RFC 8785 (JCS) key sorting.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	// Fast path for ASCII prefix.
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		ca, cb := a[i], b[i]
		if ca >= 0x80 || cb >= 0x80 {
			ua := utf16.Encode([]rune(a[i:]))
			ub := utf16.Encode([]rune(b[i:]))
			n := len(ua)
			if len(ub) < n {
				n = len(ub)
			}
			for j := 0; j < n; j++ {
				if ua[j] != ub[j] {
					if ua[j] < ub[j] {
						return -1
					}
					return 1
				}
			}
			if len(ua) < len(ub) {
				return -1
			}
			if len(ua) > len(ub) {
				return 1
			}
			return 0
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	return 1
}
