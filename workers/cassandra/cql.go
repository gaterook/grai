// Package cassandra runs individual CQL operations with the Apache Go driver.
package cassandra

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const reserved = "ADD ALLOW ALTER AND APPLY ASC AUTHORIZE BATCH BEGIN BY COLUMNFAMILY CREATE DELETE DESC DESCRIBE DROP ENTRIES EXECUTE FROM FULL GRANT IF IN INDEX INFINITY INSERT INTO KEYSPACE LIMIT MATERIALIZED MODIFY NAN NORECURSIVE NOT NULL OF ON OR ORDER PRIMARY RENAME REPLACE REVOKE SCHEMA SELECT SET TABLE TO TOKEN TRUNCATE UNLOGGED UPDATE USE USING VIEW WHERE WITH"

func in(word, set string) bool { return word != "" && strings.Contains(" "+set+" ", " "+word+" ") }

var plain = regexp.MustCompile("^[a-z][a-z0-9_]*$")

func quote(s string) string {
	if plain.MatchString(s) && !in(strings.ToUpper(s), reserved) {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

type token struct {
	kind  byte
	text  string
	depth int
}

func (t token) word() string {
	if t.kind == 'w' {
		return strings.ToUpper(t.text)
	}
	return ""
}
func (t token) name() string {
	if t.kind == 'n' {
		return t.text
	}
	if t.kind == 'w' && !in(t.word(), reserved) {
		return strings.ToLower(t.text)
	}
	return ""
}
func (t token) is(s string) bool { return t.kind == 'p' && t.text == s }

type tokens []token

func (t tokens) at(i int) token {
	if i < 0 || i >= len(t) {
		return token{}
	}
	return t[i]
}
func (t tokens) find(word string, from int) int {
	found := -1
	for i := from; i < len(t); i++ {
		if t[i].depth == 0 && t[i].word() == word {
			if found != -1 {
				return -1
			}
			found = i
		}
	}
	return found
}

var invalidText = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\x{2028}-\x{202e}\x{2066}-\x{2069}]`)
var wordPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z_0-9]*`)
var numberPattern = regexp.MustCompile(`^(?i:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|0x[0-9a-f]*|[0-9]+(\.[0-9]*)?(e[+-]?[0-9]+)?(mo|ms|us|ns|[ywdhms])?)`)

func lex(s string) (tokens, string) {
	if utf8.RuneCountInString(s) > 20000 || invalidText.MatchString(s) {
		return nil, ""
	}
	var t tokens
	var brackets []byte
	ended := false
	var cleaned strings.Builder
	for s != "" {
		ch := s[0]
		if strings.ContainsRune(" \t\r\n", rune(ch)) {
			s = s[1:]
			continue
		}
		if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "--") {
			i := strings.IndexAny(s, "\r\n")
			if i < 0 {
				return nil, ""
			}
			s = s[i+1:]
			continue
		}
		if strings.HasPrefix(s, "/*") {
			i := strings.Index(s[2:], "*/")
			if i < 0 || strings.Contains(s[2:i+2], "/*") {
				return nil, ""
			}
			s = s[i+4:]
			continue
		}
		if ended {
			return nil, ""
		}
		if ch == ';' {
			if len(brackets) != 0 {
				return nil, ""
			}
			ended = true
			s = s[1:]
			continue
		}
		size := 1
		item := token{kind: 'p', text: s[:1], depth: len(brackets)}
		switch {
		case ch == '\'' || ch == '"':
			for size < len(s) {
				if s[size] == ch {
					if size+1 < len(s) && s[size+1] == ch {
						size += 2
						continue
					}
					break
				}
				size++
			}
			if size == len(s) {
				return nil, ""
			}
			if ch == '"' {
				item.kind = 'n'
				item.text = strings.ReplaceAll(s[1:size], `""`, `"`)
				if item.text == "" || strings.ContainsAny(item.text, "\t\r\n") {
					return nil, ""
				}
			} else {
				item.kind = 'l'
			}
			size++
		case strings.HasPrefix(s, "$$"):
			end := strings.Index(s[2:], "$$")
			if end < 0 {
				return nil, ""
			}
			size = end + 4
			item.kind = 'l'
		case numberPattern.MatchString(s):
			item.kind = 'l'
			size = len(numberPattern.FindString(s))
		case wordPattern.MatchString(s):
			item.kind = 'w'
			item.text = wordPattern.FindString(s)
			size = len(item.text)
		case strings.ContainsRune("([{", rune(ch)):
			brackets = append(brackets, ch)
		case strings.ContainsRune(")]}", rune(ch)):
			if len(brackets) == 0 || strings.IndexByte("([{", brackets[len(brackets)-1]) != strings.IndexByte(")]}", ch) {
				return nil, ""
			}
			brackets = brackets[:len(brackets)-1]
			item.depth--
		case strings.ContainsRune(",.=<>!+-*/%:?", rune(ch)):
		default:
			return nil, ""
		}
		// Normalize only leading comments and the first keyword separator so
		// gocql recognizes DML for PREPARE even for "INSERT/*...*/INTO".
		if len(t) == 0 {
			cleaned.WriteString(s[:size])
			cleaned.WriteByte(' ')
			cleaned.WriteString(s[size:])
		}
		t = append(t, item)
		s = s[size:]
	}
	if len(brackets) > 0 {
		return nil, ""
	}
	return t, cleaned.String()
}

type name struct {
	ks, table  string
	start, end int
}

func (t tokens) name(i int) name {
	if i < 0 || t.at(i).depth != 0 || t.at(i).name() == "" {
		return name{}
	}
	n := name{table: t[i].name(), start: i, end: i + 1}
	if t.at(i + 1).is(".") {
		n.ks = n.table
		n.table = t.at(i + 2).name()
		n.end += 2
	}
	return n
}

type statement struct {
	verb, normalized                            string
	target, base                                name
	ddl, dml, conditional, filtering, timestamp bool
	functions                                   []string
}

func analyze(s string) (statement, string) {
	t, normalized := lex(s)
	first := t.at(0).word()
	st := statement{verb: first, normalized: normalized}
	pos := 1
	switch first {
	case "":
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s)), "BEGIN ") {
			return st, "batch"
		}
		return st, "unparsed"
	case "SELECT", "DELETE":
		pos = t.find("FROM", 1) + 1
		if pos == 0 {
			return st, "unparsed"
		}
		st.dml = first == "DELETE"
	case "INSERT":
		if t.at(1).word() != "INTO" {
			return st, "unparsed"
		}
		pos = 2
		st.dml = true
	case "UPDATE":
		st.dml = true
	case "TRUNCATE":
		if in(t.at(1).word(), "TABLE COLUMNFAMILY") {
			pos++
		}
	case "GRANT", "REVOKE", "LIST", "ADD":
		return st, "access-control"
	case "BEGIN", "APPLY":
		return st, "batch"
	case "USE":
		return st, "use-keyspace"
	case "CREATE", "ALTER", "DROP":
		st.ddl = true
		kind := t.at(1).word()
		pos = 2
		switch kind {
		case "OR", "FUNCTION", "AGGREGATE", "TRIGGER":
			return st, "server-code"
		case "KEYSPACE", "SCHEMA":
			return st, "keyspace-change"
		case "ROLE", "USER", "IDENTITY":
			return st, "access-control"
		case "CUSTOM":
			if first != "CREATE" || t.at(2).word() != "INDEX" {
				return st, "not-supported"
			}
			kind = "INDEX"
			pos++
		case "MATERIALIZED":
			if t.at(2).word() != "VIEW" {
				return st, "unparsed"
			}
			kind = "MATERIALIZED VIEW"
			pos++
		case "TABLE", "TYPE", "INDEX":
		case "COLUMNFAMILY":
			kind = "TABLE"
		default:
			return st, "not-supported"
		}
		st.verb = first + " " + kind
		if t.at(pos).word() == "IF" {
			pos++
			if first == "CREATE" {
				if t.at(pos).word() != "NOT" {
					return st, "unparsed"
				}
				pos++
			}
			if t.at(pos).word() != "EXISTS" {
				return st, "unparsed"
			}
			pos++
		}
		if kind == "INDEX" {
			if first == "ALTER" {
				return st, "not-supported"
			}
			if first == "CREATE" {
				if t.at(pos).word() != "ON" {
					pos++
				}
				if t.at(pos).word() != "ON" {
					return st, "unparsed"
				}
				pos++
			}
		}
	default:
		return st, "not-supported"
	}
	st.target = t.name(pos)
	if st.target.table == "" || (first == "TRUNCATE" || st.verb == "DROP INDEX") && st.target.end != len(t) {
		return st, "unparsed"
	}
	if st.verb == "CREATE MATERIALIZED VIEW" {
		from := t.find("FROM", st.target.end)
		if from < 0 {
			return st, "unparsed"
		}
		st.base = t.name(from + 1)
		if st.base.table == "" {
			return st, "unparsed"
		}
	}
	for i, tok := range t {
		if i != st.target.start && i != st.base.start && tok.name() != "" && tok.name() != "system" && t.at(i+1).is(".") && t.at(i+2).name() != "" && t.at(i+3).is("(") {
			st.functions = append(st.functions, tok.name())
		}
		if tok.depth > 0 {
			continue
		}
		switch tok.word() {
		case "ALLOW":
			st.filtering = st.filtering || t.at(i+1).word() == "FILTERING"
		case "IF":
			st.conditional = st.dml
		case "TIMESTAMP":
			st.timestamp = st.dml
		}
	}
	return st, ""
}
