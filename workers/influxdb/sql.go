package influxdb

import (
	"slices"
	"strings"
)

// Tokenize the common SQL subset understood by InfluxDB and DataFusion.
// Reject ambiguous quoting and comments before considering the statement.
func sqlRead(q, database string) (string, error) {
	type token struct {
		value string
		word  bool
	}
	var t []token
	letter := func(b byte) bool { return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '_' }
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case strings.ContainsRune(" \n\r\t", rune(c)):
			i++
		case strings.HasPrefix(q[i:], "--"):
			end := strings.IndexAny(q[i:], "\r\n")
			if end < 0 {
				i = len(q)
			} else {
				i += end
			}
		case strings.HasPrefix(q[i:], "/*"):
			end := strings.Index(q[i+2:], "*/")
			if end < 0 || strings.Contains(q[i+2:i+end+2], "/*") {
				return "", unsafe
			}
			i += end + 4
		case c == '\'' || c == '"':
			if i > 0 && letter(q[i-1]) || i >= 2 && strings.EqualFold(q[i-2:i], "U&") {
				return "", unsafe
			}
			i++
			var b strings.Builder
			for {
				if i >= len(q) {
					return "", unsafe
				}
				x := q[i]
				i++
				if x == c {
					if q[i-2] == '\\' {
						return "", unsafe
					}
					if i == len(q) || q[i] != c {
						break
					}
					i++
				}
				b.WriteByte(x)
			}
			t = append(t, token{strings.ToUpper(b.String()), false})
		case letter(c):
			start := i
			i++
			for i < len(q) && (letter(q[i]) || digit(q[i])) {
				i++
			}
			t = append(t, token{strings.ToUpper(q[start:i]), true})
		case c == '$':
			if i > 0 && (letter(q[i-1]) || digit(q[i-1])) {
				return "", unsafe
			}
			i++
			start := i
			for i < len(q) && (letter(q[i]) || digit(q[i])) {
				i++
			}
			if i == start || i < len(q) && q[i] == '$' {
				return "", unsafe
			}
			t = append(t, token{"?", false})
		case digit(c) || strings.ContainsRune("+-*/%=!<>|&^~()[]:;.,?", rune(c)):
			t = append(t, token{string(c), false})
			i++
		default:
			return "", unsafe
		}
	}
	if len(t) > 0 && t[len(t)-1].value == ";" {
		t = t[:len(t)-1]
	}
	if len(t) == 0 || !t[0].word {
		return "", unsafe
	}
	first := t[0].value
	reads := strings.Fields("SELECT WITH SHOW VALUES EXPLAIN")
	if !slices.Contains(reads, first) {
		return "", unsafe
	}
	if first == "EXPLAIN" {
		i := 1
		if i < len(t) && t[i].value == "VERBOSE" {
			i++
		}
		if i < len(t) && t[i].value == "FORMAT" {
			i += 2
		}
		if i >= len(t) || !t[i].word || !slices.Contains(reads[:4], t[i].value) {
			return "", unsafe
		}
	}
	deny := strings.Fields("INSERT UPDATE DELETE MERGE UPSERT CREATE DROP ALTER TRUNCATE COPY INTO")
	for i, v := range t {
		if v.value == ";" || v.word && slices.Contains(deny, v.value) || v.value == "SYSTEM" && i+1 < len(t) && t[i+1].value == "." || v.value == "QUERIES" && i > 0 && t[i-1].value == "SHOW" {
			return "", unsafe
		}
		if v.value == "QUERY_LOG" {
			if strings.EqualFold(database, "_internal") {
				return "", unsafe
			}
			for j := i - 2; j >= 0 && i-j <= 4 && t[j+1].value == "."; j -= 2 {
				if t[j].value == "_INTERNAL" {
					return "", unsafe
				}
			}
		}
	}
	return first, nil
}
