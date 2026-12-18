package neo4j

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Token inspection is deliberately conservative. EXPLAIN is a second
// independent check inside the same transaction that will perform the read.
type token struct {
	kind  byte
	value string
}

func (t token) name() bool { return t.kind == 'w' || t.kind == 'n' }
func (t token) word() string {
	if t.kind == 'w' {
		return strings.ToUpper(t.value)
	}
	return ""
}
func (t token) is(s string) bool { return t.kind == 's' && t.value == s }

type statement struct {
	rule, changes string
	schema        bool
}

func denied(rule string) statement { return statement{rule: rule} }
func part(r rune) bool             { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

var numeric = regexp.MustCompile(`^[a-zA-Z0-9_]+(\.[0-9][a-zA-Z0-9_]*)?([+-][0-9][a-zA-Z0-9_]*)?`)

func tokenize(s string) []token {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n' || r == '\u2028' || r == '\u2029' {
			return nil
		}
	}
	if strings.Contains(s, "\\u") || strings.Contains(s, "\\U") {
		return nil
	}
	var ts []token
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case strings.ContainsRune(" \n\t\r", r):
			s = s[size:]
		case strings.HasPrefix(s, "//"):
			end := strings.IndexAny(s, "\r\n")
			if end < 0 {
				return ts
			}
			s = s[end:]
		case strings.HasPrefix(s, "/*"):
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return nil
			}
			s = s[end+4:]
		case r == '\'' || r == '"':
			quote := s[0]
			i := 1
			for i < len(s) && s[i] != quote {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(s) {
				return nil
			}
			ts = append(ts, token{kind: 'l'})
			s = s[i+1:]
		case r >= '0' && r <= '9':
			s = s[len(numeric.FindString(s)):]
			ts = append(ts, token{kind: 'l'})
		case r == '$' || r == 96 || r == '_' || unicode.IsLetter(r):
			kind := byte('w')
			if r == '$' {
				kind = 'p'
				s = s[1:]
				if len(s) == 0 {
					return nil
				}
			}
			var name string
			if s[0] == 96 {
				if kind == 'w' {
					kind = 'n'
				}
				i := 1
				for i < len(s) {
					if s[i] == 96 {
						if i+1 < len(s) && s[i+1] == 96 {
							i += 2
							continue
						}
						break
					}
					i++
				}
				if i == len(s) {
					return nil
				}
				name = strings.ReplaceAll(s[1:i], "\x60\x60", "\x60")
				s = s[i+1:]
			} else {
				i := 0
				for _, ch := range s {
					if !part(ch) {
						break
					}
					if kind == 'w' && ch > 127 && (unicode.ToUpper(ch) < 128 || unicode.ToLower(ch) < 128) {
						return nil
					}
					i += utf8.RuneLen(ch)
				}
				if i == 0 {
					return nil
				}
				name = s[:i]
				s = s[i:]
				if kind == 'w' && !norm.NFKC.IsNormalString(name) {
					return nil
				}
			}
			ts = append(ts, token{kind, name})
		case strings.ContainsRune("()[]{},.:;|&!%*+-/^=<>~", r):
			ts = append(ts, token{'s', s[:size]})
			s = s[size:]
		default:
			return nil
		}
	}
	return ts
}
func in(word, words string) bool { return word != "" && strings.Contains(" "+words+" ", " "+word+" ") }
func dotted(ts []token, i int) (string, int) {
	parts := []string{ts[i].value}
	i++
	for i+1 < len(ts) && ts[i].is(".") && ts[i+1].name() {
		parts = append(parts, ts[i+1].value)
		i += 2
	}
	return strings.Join(parts, "."), i
}
func procedure(name string) bool {
	suffix, ok := strings.CutPrefix(name, "db.schema.")
	return name == "db.labels" || name == "db.relationshipTypes" || name == "db.propertyKeys" || ok && suffix != "" && !strings.Contains(suffix, ".")
}
func function(name string) bool {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "apoc.") {
		for _, bad := range []string{"cypher.", "load.", "import.", "export.", "periodic.", "trigger.", "systemdb.", "static.", "config.", "custom.", "log.", "ml.", "util.sleep"} {
			if strings.HasPrefix(name, "apoc."+bad) {
				return false
			}
		}
		return true
	}
	namespace := name[:strings.LastIndex(name, ".")]
	return !strings.Contains(name, " ") && (in(namespace, "date datetime localdatetime localtime time duration point vector vector.similarity coll") || in(name, "db.nameelementid db.namefromelementid graph.names graph.byname graph.byelementid graph.propertiesbyname"))
}
func analyze(s string) statement {
	t := tokenize(s)
	if len(t) == 0 {
		return denied("unparsed")
	}
	for _, v := range t {
		if v.is(";") {
			return denied("multiple-statements")
		}
	}
	first := t[0].word()
	if in(first, "CYPHER PROFILE EXPLAIN") {
		return denied("query-options")
	}
	if in(first, "GRANT DENY REVOKE START STOP TERMINATE ENABLE DEALLOCATE REALLOCATE DRYRUN RENAME ALTER SHOW") {
		return denied("admin")
	}
	schema := false
	if in(first, "CREATE DROP") {
		i := 1
		for i < len(t) && in(t[i].word(), "OR REPLACE") {
			i++
		}
		target := ""
		if i < len(t) {
			target = t[i].word()
		}
		if in(target, "USER USERS ROLE ROLES DATABASE DATABASES COMPOSITE ALIAS ALIASES SERVER SERVERS CURRENT") {
			return denied("admin")
		}
		schema = first == "DROP" || in(target, "INDEX INDEXES CONSTRAINT CONSTRAINTS RANGE TEXT POINT LOOKUP FULLTEXT VECTOR BTREE")
	}
	var writes []string
	for i := 0; i < len(t); i++ {
		v := t[i]
		word := v.word()
		if i > 0 && (t[i-1].is(".") || t[i-1].is(":")) || i+1 < len(t) && (t[i+1].is(".") || t[i+1].is(":")) {
			word = ""
		}
		switch word {
		case "USE":
			return denied("use")
		case "LOAD":
			return denied("load-csv")
		case "PERIODIC", "TRANSACTIONS":
			return denied("in-transactions")
		case "GRANT", "DENY", "REVOKE", "TERMINATE", "SHOW", "ALTER":
			return denied("admin")
		case "CREATE", "MERGE", "SET", "DELETE", "DETACH", "NODETACH", "REMOVE", "FOREACH", "INSERT":
			if word == "NODETACH" {
				word = "DELETE"
			}
			if !slices.Contains(writes, word) {
				writes = append(writes, word)
			}
		case "CALL":
			if i+1 < len(t) && (t[i+1].is("{") || t[i+1].is("(")) {
				continue
			}
			if i+1 == len(t) || !t[i+1].name() {
				return denied("unparsed")
			}
			name, end := dotted(t, i+1)
			if !procedure(name) {
				return denied("procedure")
			}
			i = end - 1
			continue
		}
		if v.name() && (i == 0 || !t[i-1].is(".")) {
			name, end := dotted(t, i)
			if end < len(t) && t[end].is("(") && strings.Contains(name, ".") && !function(name) {
				return denied("function")
			}
		}
	}
	if schema {
		return statement{schema: true, changes: "the schema"}
	}
	return statement{changes: strings.Join(writes, ", ")}
}
