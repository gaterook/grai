package canonical

import (
	"encoding/json"
	"strconv"
	"strings"
)

// DecodedSize returns the byte length of Marshal(v) for a value returned
// by DecodeValue. Counting needs neither sorted keys nor a copy of the
// output, which can be much larger than the input for decimal numbers.
func DecodedSize(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 4
	case bool:
		if x {
			return 4
		}
		return 5
	case string:
		return quotedSize(x)
	case json.Number:
		return numberSize(string(x))
	case []any:
		n := int64(2 + max(0, len(x)-1))
		for _, item := range x {
			n += DecodedSize(item)
		}
		return n
	case map[string]any:
		n := int64(2 + max(0, len(x)-1))
		for key, value := range x {
			n += quotedSize(key) + 1 + DecodedSize(value)
		}
		return n
	default:
		// Only values outside DecodeValue's output reach this case.
		b, _ := Marshal(v)
		return int64(len(b))
	}
}

func quotedSize(s string) int64 {
	n := int64(2 + len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			n++
		default:
			if s[i] < 0x20 {
				n += 5
			}
		}
	}
	return n
}

// numberSize measures a valid JSON number. Use the decimal point's
// position relative to the significant digits, without allocating
// padding. Unusually large exponents use the canonical formatter itself.
func numberSize(raw string) int64 {
	s, negative := strings.CutPrefix(raw, "-")
	sign := int64(len(raw) - len(s))
	if !strings.ContainsAny(s, "eE.") {
		if negative && s == "0" {
			return 1
		}
		return int64(len(raw))
	}
	var exponent int64
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		var err error
		exponent, err = strconv.ParseInt(s[i+1:], 10, 32)
		if err != nil {
			formatted, _ := FormatNumber(raw)
			return int64(len(formatted))
		}
		s = s[:i]
	}
	// Count positions in the mantissa with the decimal point removed.
	var digits, first, end int64
	point := int64(-1)
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			point = digits
			continue
		}
		if s[i] != '0' {
			if end == 0 {
				first = digits
			}
			end = digits + 1
		}
		digits++
	}
	if end == 0 {
		return 1
	}
	if point < 0 {
		point = digits
	}
	point += exponent
	switch {
	case first-point > MaxPadding || point-end > MaxPadding:
		formatted, _ := FormatNumber(raw)
		return int64(len(formatted))
	case point <= first:
		return sign + 2 + end - point // 0.00...
	case point >= end:
		return sign + point - first
	default:
		return sign + end - first + 1
	}
}
