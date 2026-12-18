package cloudflare

import (
	"encoding/json"
	"strings"
)

type statement struct {
	sql, kind string
	name      []string
	params    int
	count     bool
}
type token struct {
	text, word string
	start, end int
	quoted     bool
}

func (t token) identifier() bool { return t.quoted || t.word != "" }
func wordByte(b byte) bool {
	return b == '_' || b > 127 || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
func digit(b byte) bool { return b >= '0' && b <= '9' }
func tokenAt(tokens []token, i int) token {
	if i < 0 || i >= len(tokens) {
		return token{}
	}
	return tokens[i]
}

// Keep byte offsets so a batch submits the original SQL, including quoted
// literals. Only a trigger body may contain internal statement separators.
func d1Tokens(sql string) ([][]token, error) {
	if strings.ContainsRune(sql, 0) || !clean(sql) {
		return nil, invalid
	}
	var all [][]token
	var current []token
	trigger, body := false, false
	depth := 0
	flush := func() {
		if len(current) > 0 {
			all = append(all, current)
		}
		current = nil
		trigger = false
	}
	for i := 0; i < len(sql); {
		b := sql[i]
		if b == ' ' || b == '\n' || b == '\r' || b == '\t' {
			i++
			continue
		}
		if strings.HasPrefix(sql[i:], "--") {
			i += 2
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			continue
		}
		if strings.HasPrefix(sql[i:], "/*") {
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 || strings.Contains(sql[i+2:i+2+end], "/*") {
				return nil, invalid
			}
			i += end + 4
			continue
		}
		if b == ';' && !body {
			if depth != 0 {
				return nil, invalid
			}
			flush()
			i++
			continue
		}
		start := i
		i++
		tok := token{start: start}
		switch {
		case b == '\'' || b == '"' || b == 96 || b == '[':
			end := b
			if end == '[' {
				end = ']'
			}
			var str strings.Builder
			for {
				if i >= len(sql) {
					return nil, invalid
				}
				ch := sql[i]
				i++
				if ch == end {
					if end == ']' || i >= len(sql) || sql[i] != end {
						break
					}
					i++
				}
				str.WriteByte(ch)
			}
			tok.quoted = b != '\''
			tok.text = str.String()
		case wordByte(b):
			for i < len(sql) && (wordByte(sql[i]) || digit(sql[i]) || sql[i] == '$') {
				i++
			}
			tok.text = sql[start:i]
			tok.word = strings.ToUpper(tok.text)
		case b == '?':
			for i < len(sql) && digit(sql[i]) {
				i++
			}
			tok.text = sql[start:i]
		case b == ':' || b == '@' || b == '$' || b == '\\':
			return nil, invalid
		default:
			tok.text = sql[start:i]
			if b == '(' {
				depth++
			}
			if b == ')' {
				depth--
				if depth < 0 {
					return nil, invalid
				}
			}
		}
		tok.end = i
		if tok.word == "TRIGGER" && tokenAt(current, 0).word == "CREATE" && (len(current) == 1 || len(current) == 2 && oneOf(current[1].word, "TEMP TEMPORARY")) {
			trigger = true
		}
		if trigger && tok.word == "BEGIN" {
			if body {
				return nil, invalid
			}
			body = true
		}
		if body && tok.word == "END" && tokenAt(current, len(current)-1).text == ";" {
			body = false
		}
		current = append(current, tok)
	}
	if body || depth != 0 {
		return nil, invalid
	}
	flush()
	if len(all) == 0 || len(all) > 20 {
		return nil, invalid
	}
	return all, nil
}
func d1Statement(sql string, t []token, write bool) (statement, error) {
	st := statement{kind: t[0].word, sql: sql[t[0].start:t[len(t)-1].end]}
	key := func(i int) string { return tokenAt(t, i).word }
	if !write && st.kind == "PRAGMA" {
		if len(t) != 5 || !oneOf(key(1), "TABLE_INFO TABLE_XINFO TABLE_LIST INDEX_LIST INDEX_INFO INDEX_XINFO FOREIGN_KEY_LIST") || t[2].text != "(" || t[4].text != ")" || !(t[3].identifier() || sql[t[3].start] == '\'') {
			return st, denied
		}
		return st, nil
	}
	where, depth := false, 0
	for i, v := range t {
		next := tokenAt(t, i+1).text
		if next == "(" && oneOf(strings.ToUpper(v.text), "LOAD_EXTENSION WRITEFILE READFILE EDIT FTS3_TOKENIZER") {
			return st, denied
		}
		if oneOf(v.word, "ATTACH DETACH VACUUM PRAGMA") {
			return st, denied
		}
		if !write && oneOf(v.word, "INSERT UPDATE DELETE REPLACE CREATE DROP ALTER REINDEX ANALYZE BEGIN COMMIT ROLLBACK SAVEPOINT RELEASE") && !(v.word == "REPLACE" && next == "(") {
			return st, denied
		}
		if sql[v.start] == '?' {
			n := st.params + 1
			if len(v.text) > 1 {
				if len(v.text) > 4 {
					return st, invalid
				}
				n = num(v.text[1:], 0)
			}
			if n < 1 || n > 100 {
				return st, invalid
			}
			st.params = max(st.params, n)
		}
		if depth == 0 && v.word == "WHERE" {
			where = true
		}
		switch sql[v.start] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	if !write {
		k := 0
		if st.kind == "EXPLAIN" {
			k = 1
			if key(1) == "QUERY" && key(2) == "PLAN" {
				k = 3
			}
		}
		if !oneOf(key(k), "SELECT WITH VALUES") {
			return st, denied
		}
		return st, nil
	}
	k := 1
	switch st.kind {
	case "INSERT", "UPDATE", "DELETE", "REPLACE":
		if key(k) == "OR" {
			k += 2
		}
		if oneOf(key(k), "INTO FROM") {
			k++
		}
		st.count = oneOf(st.kind, "UPDATE DELETE") && !where
	case "ALTER":
		if key(k) != "TABLE" {
			return st, invalid
		}
		st.kind = "ALTER TABLE"
		k++
	case "CREATE", "DROP":
		if st.kind == "CREATE" && oneOf(key(k), "TEMP TEMPORARY") {
			k++
		}
		if st.kind == "CREATE" && key(k) == "UNIQUE" {
			k++
		}
		if st.kind == "CREATE" && key(k) == "VIRTUAL" {
			if key(k+1) != "TABLE" {
				return st, invalid
			}
			ok := false
			for i, v := range t {
				if v.word == "USING" {
					ok = strings.EqualFold(tokenAt(t, i+1).text, "fts5")
					break
				}
			}
			if !ok {
				return st, denied
			}
			st.kind += " VIRTUAL"
			k++
		}
		if !oneOf(key(k), "TABLE INDEX VIEW TRIGGER") {
			return st, denied
		}
		st.kind += " " + key(k)
		k++
		st.count = st.kind == "DROP TABLE"
		if key(k) == "IF" {
			k++
			if key(k) == "NOT" {
				k++
			}
			if key(k) != "EXISTS" {
				return st, invalid
			}
			k++
		}
	default:
		return st, denied
	}
	if t := tokenAt(t, k); t.identifier() {
		st.name = append(st.name, t.text)
	}
	if tokenAt(t, k+1).text == "." && tokenAt(t, k+2).identifier() {
		st.name = append(st.name, t[k+2].text)
	}
	return st, nil
}
func (c *call) validateSQL() error {
	if !c.write {
		if c.view == "databases" {
			if c.has("database", "sql", "params") {
				return invalid
			}
			return nil
		}
		if c.has("page", "perPage") || !c.has("database") {
			return invalid
		}
		if c.view != "query" {
			if c.has("sql", "params") {
				return invalid
			}
			return nil
		}
	}
	sql := c.arg("sql")
	all, e := d1Tokens(sql)
	if e != nil {
		return e
	}
	if !c.write && len(all) != 1 {
		return denied
	}
	for _, tokens := range all {
		st, e := d1Statement(sql, tokens, c.write)
		if e != nil {
			return e
		}
		if len(all) > 1 && st.params != 0 {
			return invalid
		}
		c.sql = append(c.sql, st)
	}
	params := array(c.args["params"])
	if len(params) != c.sql[0].params {
		return invalid
	}
	for _, v := range params {
		switch v.(type) {
		case nil, string, json.Number, bool:
		default:
			return invalid
		}
	}
	return nil
}
