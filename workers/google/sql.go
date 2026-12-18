package google

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/gaterook/grai/internal/worker"
	"regexp"
	"strings"
	"unicode"
)

// GoogleSQL permits comments, escaped strings and triple-quoted literals.
// Isolate one statement before inspecting code or passing it to a dry run.
type sqlToken struct{ word, name string }
type sqlTokens []sqlToken

func (t sqlTokens) word(i int) string {
	if i < 0 || i >= len(t) {
		return ""
	}
	return t[i].word
}
func (t sqlTokens) skip(i int, noise string) int {
	for i < len(t) && t[i].word != "" && strings.Contains(" "+noise+" ", " "+t[i].word+" ") {
		i++
	}
	return i
}
func (t sqlTokens) name(i int) string {
	var b strings.Builder
	for i < len(t) && t[i].name != "" {
		b.WriteString(t[i].name)
		i++
		if t.word(i) != "." && t.word(i) != "-" {
			break
		}
		b.WriteString(t.word(i))
		i++
	}
	return b.String()
}
func letter(v byte) bool { return v >= 'a' && v <= 'z' || v >= 'A' && v <= 'Z' || v == '_' }
func scan(sql string) (sqlTokens, error) {
	if len(sql) > 100000 {
		return nil, invalid
	}
	var out sqlTokens
	done := false
	depth := 0
	for i := 0; i < len(sql); {
		c := sql[i]
		if strings.ContainsRune(" \t\r\n", rune(c)) {
			i++
			continue
		}
		if strings.HasPrefix(sql[i:], "--") || c == '#' {
			for i < len(sql) && sql[i] != '\r' && sql[i] != '\n' {
				i++
			}
			continue
		}
		if strings.HasPrefix(sql[i:], "/*") {
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 || strings.Contains(sql[i+2:i+2+j], "/*") {
				return nil, invalid
			}
			i += 4 + j
			continue
		}
		if done {
			return nil, worker.PublicError("Use a single GoogleSQL statement.")
		}
		if c == ';' {
			done = true
			i++
			continue
		}
		j := i
		i++
		tok := sqlToken{}
		switch {
		case c == '\'' || c == '"' || c == 96:
			delimiter := string(c)
			if c != 96 && strings.HasPrefix(sql[j:], strings.Repeat(delimiter, 3)) {
				delimiter = strings.Repeat(delimiter, 3)
				i += 2
			}
			closed := false
			for i < len(sql) {
				if strings.HasPrefix(sql[i:], delimiter) {
					closed = true
					break
				}
				if sql[i] == '\\' {
					if c == 96 {
						return nil, invalid
					}
					i++
				}
				i++
			}
			if !closed || c == 96 && j+1 == i {
				return nil, invalid
			}
			if c == 96 {
				tok.name = sql[j+1 : i]
			}
			i += len(delimiter)
		case letter(c) || c >= '0' && c <= '9':
			for i < len(sql) && (letter(sql[i]) || sql[i] >= '0' && sql[i] <= '9' || sql[i] == '$') {
				i++
			}
			tok.name = sql[j:i]
			tok.word = strings.ToUpper(tok.name)
		case c >= 127 || unicode.IsControl(rune(c)):
			return nil, invalid
		default:
			tok.word = string(c)
			if c == '(' {
				depth++
			}
			if c == ')' {
				depth--
			}
			if depth < 0 || depth > 256 {
				return nil, invalid
			}
		}
		out = append(out, tok)
	}
	if len(out) == 0 || depth != 0 {
		return nil, invalid
	}
	return out, nil
}
func bytesValue(s string) string {
	b, e := base64.StdEncoding.DecodeString(s)
	if e != nil {
		return s
	}
	p := "\\x" + hex.EncodeToString(b[:min(len(b), 256)])
	if len(b) > 256 {
		p += fmt.Sprintf("…‹%d bytes›", len(b))
	}
	return p
}

var paramName = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_]{0,127}$")
