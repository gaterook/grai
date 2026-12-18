package warehouses

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/worker"
)

// Offsets keep the exact SQL submitted for review. Quoted identifiers and
// literals never contribute keywords, separators, or parenthesis depth.
type token struct {
	word, name        string
	start, end, depth int
}
type tokens []token
type statement struct {
	text, kind, target     string
	tokens                 tokens
	write                  bool
	targetStart, targetEnd int
}

func (t tokens) at(i int) token {
	if i >= 0 && i < len(t) {
		return t[i]
	}
	return token{}
}
func (t tokens) word(i int) string { return t.at(i).word }
func (t tokens) skip(i int, words ...string) int {
	for i < len(t) && slices.Contains(words, t.word(i)) {
		i++
	}
	return i
}
func (t tokens) name(i int) ([]string, int) {
	var names []string
	for t.at(i).name != "" {
		names = append(names, t[i].name)
		i++
		if t.word(i) != "." {
			return names, i
		}
		i++
	}
	return nil, i
}
func (t tokens) afterGroup(i int) int {
	if t.word(i) != "(" {
		return i
	}
	for j := i + 1; j < len(t); j++ {
		if t[j].word == ")" && t[j].depth == t[i].depth {
			return j + 1
		}
	}
	return len(t)
}
func letter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

// Engines and these checks could disagree about where a literal or a comment ends
// around a quote or a backslash in a comment (Spark continues a "--" comment after a
// backslash at the end of a line, and a quote in a comment is how such a disagreement
// would hide SQL from the checks), so comments may hold neither.
var (
	quotedComment = worker.PublicError("Remove quotes and backslashes from SQL comments.")
	flowOperator  = worker.PublicError("Use one statement without ->>: Snowflake runs the statement after it as part of the call.")
	substitution  = worker.PublicError("Remove ${…} from the SQL: Spark can replace it with configuration values before it runs the statement.")
	sparkHint     = worker.PublicError("Remove the /*+ … */ hint: Spark reads its contents as SQL.")
)

func scan(sql, dialect string) (tokens, error) {
	var ts tokens
	if len(sql) > 100000 {
		return nil, invalid
	}
	if dialect == "databricks" && strings.Contains(sql, "${") {
		return nil, substitution
	}
	done := false
	depth := 0
	for i := 0; i < len(sql); {
		c := sql[i]
		if strings.ContainsRune(" \t\r\n", rune(c)) {
			i++
			continue
		}
		if strings.HasPrefix(sql[i:], "--") || dialect == "snowflake" && strings.HasPrefix(sql[i:], "//") {
			j := i
			for i < len(sql) && sql[i] != '\n' && sql[i] != '\r' {
				i++
			}
			if strings.ContainsAny(sql[j:i], "'\"`\\") {
				return nil, quotedComment
			}
			continue
		}
		if strings.HasPrefix(sql[i:], "/*") {
			if dialect == "databricks" && strings.HasPrefix(sql[i:], "/*+") {
				return nil, sparkHint
			}
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 || strings.Contains(sql[i+2:i+2+j], "/*") {
				return nil, invalid
			}
			if strings.ContainsAny(sql[i+2:i+2+j], "'\"`\\") {
				return nil, quotedComment
			}
			i += 4 + j
			continue
		}
		if done {
			return nil, worker.PublicError("Use exactly one SQL statement.")
		}
		if c == ';' {
			done = true
			i++
			continue
		}
		tok := token{start: i, depth: depth}
		i++
		switch {
		case dialect == "databricks" && (c == 'r' || c == 'R') && i < len(sql) && (sql[i] == '\'' || sql[i] == '"'):
			// A raw literal such as r'\d+': it has no escapes and ends at the next quote
			// of its kind.
			j := strings.IndexByte(sql[i+1:], sql[i])
			if j < 0 {
				return nil, invalid
			}
			i += j + 2
		case letter(c):
			for i < len(sql) && (letter(sql[i]) || digit(sql[i]) || sql[i] == '$' && dialect != "trino") {
				i++
			}
			tok.name = sql[tok.start:i]
			tok.word = strings.ToUpper(tok.name)
			if dialect == "snowflake" {
				tok.name = tok.word
			}
		case c == '\'' || c == '"' || c == 96:
			if dialect != "databricks" && c == 96 {
				return nil, invalid
			}
			ident := c == 96 || c == '"' && dialect != "databricks"
			closed := false
			for i < len(sql) {
				if sql[i] == c {
					if i+1 < len(sql) && sql[i+1] == c {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				if sql[i] == '\\' {
					if ident {
						return nil, invalid
					}
					if dialect != "trino" {
						i++
					}
				}
				i++
			}
			if !closed {
				return nil, invalid
			}
			if ident {
				tok.name = strings.ReplaceAll(sql[tok.start+1:i-1], strings.Repeat(string(c), 2), string(c))
				if !validName(tok.name) {
					return nil, invalid
				}
			}
		case c == '(':
			tok.word = "("
			depth++
			if depth > 256 {
				return nil, invalid
			}
		case c == ')':
			depth--
			if depth < 0 {
				return nil, invalid
			}
			tok.word = ")"
			tok.depth = depth
		case c < 32 || c >= 127 || c == '$' || c == '@' || c == '\\':
			return nil, denied
		default:
			tok.word = string(c)
		}
		tok.end = i
		ts = append(ts, tok)
	}
	if depth != 0 || len(ts) == 0 {
		return nil, invalid
	}
	for k := 0; k+2 < len(ts); k++ {
		if ts[k].word == "-" && ts[k+1].word == ">" && ts[k+2].word == ">" {
			return nil, flowOperator
		}
	}
	return ts, nil
}

var control = regexp.MustCompile("[[:cntrl:]]")

func validName(name string) bool { return name != "" && len(name) <= 255 && !control.MatchString(name) }
func qualified(s, dialect string) ([]string, error) {
	t, e := scan(s, dialect)
	if e != nil {
		return nil, e
	}
	n, i := t.name(0)
	if len(n) == 0 || len(n) > 3 || i != len(t) || t[len(t)-1].end != len(s) {
		return nil, invalid
	}
	return n, nil
}
func matches(patterns []string, value string) bool {
	for _, g := range patterns {
		if ok, _ := path.Match(strings.ToLower(g), strings.ToLower(value)); ok && value != "" {
			return true
		}
	}
	return len(patterns) == 0
}
func quote(s string) string   { return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\"" }
func literal(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func (r *request) parse(dialect string) error {
	text := get(r.args, "sql")
	t, e := scan(text, dialect)
	if e != nil {
		return e
	}
	text = text[:t[len(t)-1].end]
	i := t.skip(0, "(")
	kind := t.word(i)
	st := statement{text: text, kind: kind, tokens: t}
	j := i + 1
	switch kind {
	case "SELECT", "SHOW", "EXPLAIN", "WITH", "DESCRIBE", "DESC", "VALUES":
	case "TABLE", "FROM":
		if dialect != "databricks" {
			return denied
		}
	case "INSERT", "MERGE", "DELETE", "UPDATE", "TRUNCATE", "ANALYZE", "OPTIMIZE", "VACUUM":
		if kind == "ANALYZE" && dialect == "snowflake" || (kind == "OPTIMIZE" || kind == "VACUUM") && dialect != "databricks" {
			return denied
		}
		st.write = true
		j = t.skip(j, "INTO", "FROM", "TABLE", "OVERWRITE", "ONLY")
	case "RESTORE", "MSCK", "FSCK", "REPAIR", "REORG", "CONVERT":
		if dialect != "databricks" {
			return denied
		}
		st.write = true
		j = t.skip(j, "REPAIR", "TO", "DELTA", "TABLE")
	case "CREATE", "ALTER", "DROP", "COMMENT", "REFRESH", "UNDROP":
		if kind == "REFRESH" && dialect == "snowflake" || kind == "UNDROP" && dialect == "trino" {
			return denied
		}
		st.write = true
		j = t.skip(j, "OR", "REPLACE", "ON", "TEMP", "TEMPORARY", "TRANSIENT", "SECURE", "MATERIALIZED", "DYNAMIC", "EXTERNAL", "ICEBERG")
		switch t.word(j) {
		case "TABLE", "SCHEMA", "VIEW", "COLUMN":
		case "DATABASE":
			if dialect == "trino" {
				return denied
			}
		default:
			return denied
		}
		st.kind = strings.ToUpper(text[t[i].start:t[j].end])
		j = t.skip(j+1, "IF", "NOT", "EXISTS")
	default:
		return denied
	}
	if st.write != (r.op == "execute") {
		return worker.PublicError("Use query for a read and execute for an approved change.")
	}
	if st.write {
		if i != 0 {
			return denied
		}
		n, end := t.name(j)
		if len(n) == 0 || len(n) > 4 {
			return invalid
		}
		st.target = text[t[j].start:t[end-1].end]
		st.targetStart, st.targetEnd = j, end
	}
	for k, v := range t {
		if k != i && !st.write {
			switch v.word {
			case "UPDATE", "DELETE", "MERGE", "INSERT", "CREATE", "DROP", "TRUNCATE", "ALTER", "INTO", "EXECUTE", "GRANT", "REVOKE", "CALL", "COPY", "PUT", "UNLOAD", "REFRESH", "USE", "SET", "ANALYZE",
				"UNDROP", "REMOVE", "RM":
				return denied
			}
		}
		if v.word == "WITH" && t.word(k+1) == "SESSION" {
			return denied
		}
	}
	r.sql = st
	return nil
}
