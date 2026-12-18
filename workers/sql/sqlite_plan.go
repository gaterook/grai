package main

import (
	"regexp"
	"strings"
)

type token struct {
	text          string
	ident, quoted bool
	start, end    int
}

func (t token) keyword() string {
	if !t.ident || t.quoted {
		return ""
	}
	return strings.ToUpper(t.text)
}
func word(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || c >= 128 }

// SQLite does not treat backslashes as string escapes, nor nest block
// comments. Preserve byte offsets to run the exact approved statements.
func lexSQLite(s string) ([]token, error) {
	if len(s) > 1<<20 || strings.IndexByte(s, 0) >= 0 {
		return nil, errStatement
	}
	var out []token
	for i := 0; i < len(s); {
		if len(out) > 50000 {
			return nil, errStatement
		}
		ch := s[i]
		t := token{start: i}
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f':
			i++
			continue
		case strings.HasPrefix(s[i:], "--"):
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				return out, nil
			}
			i += end + 1
			continue
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, errStatement
			}
			i += end + 4
			continue
		case ch == '\'' || ch == '"' || ch == 96 || ch == '[':
			t.quoted = true
			t.ident = ch != '\''
			close := ch
			if ch == '[' {
				close = ']'
			}
			i++
			for {
				if i >= len(s) {
					return nil, errStatement
				}
				i++
				if s[i-1] != close {
					continue
				}
				if ch != '[' && i < len(s) && s[i] == close {
					i++
					continue
				}
				break
			}
			t.text = strings.ReplaceAll(s[t.start+1:i-1], strings.Repeat(string(close), 2), string(close))
		case word(ch):
			t.ident = true
			i++
			for i < len(s) && (word(s[i]) || s[i] >= '0' && s[i] <= '9' || s[i] == '$') {
				i++
			}
			t.text = s[t.start:i]
		default:
			i++
			t.text = s[t.start:i]
		}
		t.end = i
		out = append(out, t)
	}
	return out, nil
}

var dml = regexp.MustCompile("^(INSERT|UPDATE|DELETE)$")
var sqlSyntax = regexp.MustCompile("^(VALUES|IN|NOT|EXISTS|AS|ON|CHECK|KEY|UNIQUE|OVER|WHERE|AND|OR|USING|SELECT|FROM|CONFLICT|WHEN)$")

func (q *query) analyzeSQLite() error {
	tokens, err := lexSQLite(q.statement)
	if err != nil {
		return err
	}
	for len(tokens) > 0 {
		i := 0
		for i < len(tokens) && (tokens[i].quoted || tokens[i].text != ";") {
			i++
		}
		if i == 0 || len(q.statements) >= 20 {
			return errStatement
		}
		if err := q.sqliteStatement(tokens[:i]); err != nil {
			return err
		}
		tokens = tokens[min(i+1, len(tokens)):]
	}
	if len(q.statements) == 0 || len(q.statements) > 1 && q.tool != "sql_execute" {
		return errStatement
	}
	q.human = q.args.Rehearse || len(q.statements) > 1
	q.mutation = q.tool == "sql_execute"
	if q.human {
		for _, s := range q.statements {
			if !dml.MatchString(s.verb) || s.functions {
				return errBatch
			}
		}
	}
	return nil
}

func (q *query) sqliteStatement(ts []token) error {
	st := statement{verb: ts[0].keyword(), text: q.statement[ts[0].start:ts[len(ts)-1].end]}
	depth := 0
	for i, t := range ts {
		if !t.quoted {
			switch t.text {
			case "(":
				depth++
			case ")":
				depth--
			}
			if depth < 0 || depth > 128 {
				return errStatement
			}
		}
		k := t.keyword()
		if depth == 0 && st.verb == "WITH" && (k == "SELECT" || dml.MatchString(k) || k == "REPLACE" || k == "VALUES") {
			st.verb = k
		}
		if depth == 0 && k == "RETURNING" {
			st.returning = true
		}
		if k == "TEMP" || k == "TEMPORARY" || k == "ATTACH" || k == "DETACH" || k == "PRAGMA" || k == "VACUUM" || k == "INTO" && st.verb == "SELECT" {
			return errStatement
		}
		if k == "FOR" && i+1 < len(ts) && ts[i+1].keyword() == "UPDATE" {
			return errStatement
		}
		if depth > 0 && dml.MatchString(k) {
			return errStatement
		}
		if !t.ident {
			continue
		}
		if i+1 < len(ts) && !ts[i+1].quoted && ts[i+1].text == "(" && !sqlSyntax.MatchString(k) {
			if q.denied(t.text) {
				return errPolicy
			}
			if !(i > 0 && ts[i-1].keyword() == "INTO") {
				st.functions = true
			}
		}
		if k != "FROM" && k != "JOIN" && k != "INTO" && k != "UPDATE" && k != "TABLE" && k != "REFERENCES" {
			continue
		}
		if i+1 >= len(ts) || !ts[i+1].ident {
			continue
		}
		schema, name := q.schema, ts[i+1].text
		if i+3 < len(ts) && ts[i+2].text == "." && ts[i+3].ident {
			schema, name = name, ts[i+3].text
		}
		if !strings.EqualFold(schema, "main") || !q.allowed(schema, name) || q.denied(name) {
			return errPolicy
		}
	}
	if depth != 0 {
		return errStatement
	}
	switch st.verb {
	case "SELECT", "VALUES":
		if q.tool == "sql_execute" {
			return errStatement
		}
	case "INSERT", "UPDATE", "DELETE", "REPLACE":
		if q.tool != "sql_execute" {
			return errStatement
		}
	case "CREATE", "ALTER", "DROP", "REINDEX", "ANALYZE":
		if q.tool != "sql_execute" || q.policy.DenyDDL {
			return errPolicy
		}
		st.ddl = true
	default:
		return errStatement
	}
	q.statements = append(q.statements, st)
	return nil
}
