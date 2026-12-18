// Package clickhouse uses the ClickHouse HTTP protocol and JSONCompact rows.
package clickhouse

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/worker"
)

const (
	bad           = worker.PublicError("Invalid ClickHouse arguments or database selection.")
	unsafeSQL     = worker.PublicError("A single read-only query on permitted tables is required.")
	quotedComment = worker.PublicError("Remove quotes and backslashes from SQL comments.")
	dollarSQL     = worker.PublicError("Use '…' strings and names without $: GRAI refuses $ outside strings in ClickHouse SQL.")
)

type obj = map[string]any

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func decode(b []byte, v any) error {
	if !json.Valid(b) {
		return bad
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}
func text(v any) string { s, _ := v.(string); return s }

var ident = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]{0,127}$`)
var suffix = regexp.MustCompile(`_[0-9]+$`)

func history(s string) bool {
	s = suffix.ReplaceAllString(strings.ToLower(s), "")
	return privateTables[s] || strings.HasPrefix(s, "query_") && strings.Contains(s, "log") || strings.HasPrefix(s, "user_query_log") || strings.HasPrefix(s, "zookeeper_log")
}

type token struct {
	s      string
	quoted bool
}

func (t token) word() string {
	if t.quoted {
		return ""
	}
	return strings.ToLower(t.s)
}
func (t token) identifier() bool { return t.quoted || ident.MatchString(t.s) }
func letter(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// Never remove comments and then reassemble a query. Send exactly the
// validated source up to the single optional statement terminator.
//
// The scan follows ClickHouse's lexer: --, # and // comments end at a newline only.
// What ClickHouse versions read differently, or differently from this scan, is
// refused: a block comment inside another (nesting depends on the version), any $
// outside literals (a $tag$…$tag$ string in newer versions, part of a word in older
// ones and after a word), control and non-ASCII characters outside literals and
// comments, and quotes or backslashes inside comments.
func tokens(sql string) ([]token, string, error) {
	var out []token
	end := -1
	for i := 0; i < len(sql); {
		c := sql[i]
		switch {
		case strings.ContainsRune(" \r\n\t\f\v", rune(c)):
			i++
			continue
		case strings.HasPrefix(sql[i:], "--") || c == '#' || strings.HasPrefix(sql[i:], "//"):
			j := i
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			if strings.ContainsAny(sql[j:i], "'\"`\\") {
				return nil, "", quotedComment
			}
			continue
		case strings.HasPrefix(sql[i:], "/*"):
			d := strings.Index(sql[i+2:], "*/")
			if d < 0 || strings.Contains(sql[i+2:i+2+d], "/*") {
				return nil, "", unsafeSQL
			}
			if strings.ContainsAny(sql[i+2:i+2+d], "'\"`\\") {
				return nil, "", quotedComment
			}
			i += d + 4
			continue
		case end >= 0:
			return nil, "", unsafeSQL
		case c == ';':
			end = i
			i++
		case c == 39 || c == 34 || c == 96:
			i++
			var b strings.Builder
			for {
				if i == len(sql) {
					return nil, "", unsafeSQL
				}
				ch := sql[i]
				i++
				if ch == c {
					if i == len(sql) || sql[i] != c {
						break
					}
					i++
				} else if ch == 92 {
					if c != 39 || i >= len(sql) {
						return nil, "", unsafeSQL
					}
					ch = sql[i]
					i++
				}
				b.WriteByte(ch)
			}
			if c == 39 {
				out = append(out, token{s: "'"})
			} else {
				out = append(out, token{s: b.String(), quoted: true})
			}
		case c == '$':
			return nil, "", dollarSQL
		case letter(c):
			start := i
			for i < len(sql) && letter(sql[i]) {
				i++
			}
			out = append(out, token{s: sql[start:i]})
		case c < 0x20 || c >= 0x7f:
			return nil, "", unsafeSQL
		default:
			out = append(out, token{s: string(c)})
			i++
		}
	}
	if end >= 0 {
		sql = sql[:end]
	}
	return out, strings.TrimSpace(sql), nil
}

func checked(sql string, explain bool, selected []string) (string, error) {
	ts, statement, err := tokens(sql)
	if err != nil || len(ts) == 0 {
		return "", unsafeSQL
	}
	word := ts[0].word()
	if word != "select" && word != "with" && (explain || !slices.Contains([]string{"show", "describe", "desc", "explain", "exists"}, word)) {
		return "", unsafeSQL
	}
	if len(selected) > 0 && word != "select" && word != "with" && word != "explain" {
		return "", bad
	}
	tok := func(i int) token {
		if i >= 0 && i < len(ts) {
			return ts[i]
		}
		return token{}
	}
	depth := 0
	from := map[int]bool{}
	for i, t := range ts {
		kw := t.word()
		name := strings.ToLower(t.s)
		call := tok(i+1).word() == "("
		if kw == "outfile" || name == "processlist" || history(name) && (tok(i-1).word() != "." || strings.EqualFold(tok(i-2).s, "system")) || name == "identifier" && tok(i-1).word() == ":" {
			return "", unsafeSQL
		}
		if call && (external[name] || name == "eval" || name == "loop" || name == "merge") {
			return "", unsafeSQL
		}
		if len(selected) == 0 {
			continue
		}
		if call && (strings.HasPrefix(name, "dict") || strings.HasPrefix(name, "joinget")) {
			return "", bad
		}
		switch kw {
		case "(":
			depth++
		case ")":
			delete(from, depth)
			depth--
			if depth < 0 {
				return "", bad
			}
		case "where", "prewhere", "group", "having", "order", "limit", "union", "settings", "format", "qualify", "window":
			if tok(i-1).word() != "as" && tok(i+1).word() != "," {
				delete(from, depth)
			}
		case "from":
			from[depth] = true
		}
		if kw == "join" || kw == "from" || kw == "," && from[depth] || kw == "in" {
			at := i + 1
			if kw == "in" && tok(at).word() == "(" {
				at++
				if tok(at+1).word() != "." {
					continue
				}
			}
			if tok(at).word() == "(" && (tok(at+1).word() == "select" || tok(at+1).word() == "with") {
				continue
			}
			if !tok(at).identifier() {
				return "", bad
			}
			if tok(at+1).word() == "." {
				if !slices.Contains(selected, tok(at).s) || !tok(at+2).identifier() || tok(at+3).word() == "." || tok(at+3).word() == "(" {
					return "", bad
				}
			} else if tok(at+1).word() == "(" && !slices.Contains([]string{"numbers", "numbers_mt", "zeros", "zeros_mt", "generateseries"}, tok(at).word()) {
				return "", bad
			}
		}
	}
	return statement, nil
}
func columns(v any, where bool) (string, error) {
	m, _ := v.(obj)
	if len(m) == 0 || len(m) > 64 {
		return "", bad
	}
	parts := []string{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if !ident.MatchString(k) {
			return "", bad
		}
		field := "`" + k + "`"
		var literal string
		switch x := m[k].(type) {
		case nil:
			if where {
				parts = append(parts, "isNull("+field+")")
				continue
			}
			literal = "NULL"
		case string:
			literal = "unhex('" + hex.EncodeToString([]byte(x)) + "')"
		case bool, json.Number:
			literal = string(raw(x))
		default:
			return "", bad
		}
		parts = append(parts, field+" = "+literal)
	}
	if where {
		return strings.Join(parts, " AND "), nil
	}
	return strings.Join(parts, ", "), nil
}
func change(a obj, db string) (string, error) {
	name := text(a["table"])
	if !ident.MatchString(name) || strings.EqualFold(db, "system") && history(name) || len(raw(a)) > 32768 {
		return "", bad
	}
	table := "`" + name + "`"
	op := text(a["operation"])
	for k := range a {
		if k == "connection" || k == "database" || k == "table" || k == "operation" || k == "rows" && op == "insert" || k == "where" && op != "insert" || k == "set" && op == "update" {
			continue
		}
		return "", bad
	}
	if op == "insert" {
		rows, _ := a["rows"].([]any)
		if len(rows) == 0 || len(rows) > 100 {
			return "", bad
		}
		var b strings.Builder
		b.WriteString("INSERT INTO " + table + " FORMAT JSONEachRow")
		for _, row := range rows {
			if _, err := columns(row, false); err != nil {
				return "", bad
			}
			b.WriteByte('\n')
			b.Write(raw(row))
		}
		return b.String(), nil
	}
	where, err := columns(a["where"], true)
	if err != nil {
		return "", err
	}
	prefix := "ALTER TABLE " + table
	if op == "delete" {
		return prefix + " DELETE WHERE " + where, nil
	}
	if op != "update" {
		return "", bad
	}
	set, err := columns(a["set"], false)
	if err != nil {
		return "", err
	}
	return prefix + " UPDATE " + set + " WHERE " + where, nil
}
