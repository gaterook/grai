package duckdb

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	driver "github.com/duckdb/duckdb-go/v2"
	"github.com/gaterook/grai/internal/gpp"
)

const (
	query    = "duckdb_query"
	list     = "duckdb_list_tables"
	describe = "duckdb_describe_table"
	execute  = "duckdb_execute"
)

type args struct {
	SQL, Table, Schema, Like, Note string
	Limit                          int
}
type plan struct {
	config
	args
	verb, target string
	returning    bool
}
type token struct {
	value string
	quote byte
	depth int
}

func (t token) word() string {
	if t.quote != 0 {
		return ""
	}
	return strings.ToLower(t.value)
}
func ident(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 128
}

// This pass is for policy and previews. The database also parses the original
// string as one statement and checks its type before executing it.
func scan(s string) ([]token, error) {
	var out []token
	depth := 0
	end := false
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case strings.ContainsRune(" \n\r\t", rune(c)):
			i++
		case strings.HasPrefix(s[i:], "--"):
			for i < len(s) && s[i] != 10 {
				i++
			}
		case strings.HasPrefix(s[i:], "/*"):
			n := 1
			i += 2
			for n > 0 {
				if i >= len(s) {
					return nil, unsafeSQL
				}
				switch {
				case strings.HasPrefix(s[i:], "/*"):
					i += 2
					n++
				case strings.HasPrefix(s[i:], "*/"):
					i += 2
					n--
				default:
					i++
				}
			}
		case end || c == 0 || c == '$':
			return nil, unsafeSQL
		case c == ';':
			end = true
			i++
		case c == 39 || c == 34:
			var b strings.Builder
			i++
			for {
				if i >= len(s) {
					return nil, unsafeSQL
				}
				v := s[i]
				i++
				if v == c {
					if i == len(s) || s[i] != c {
						break
					}
					i++
				}
				if v == 0 {
					return nil, unsafeSQL
				}
				b.WriteByte(v)
			}
			out = append(out, token{b.String(), c, depth})
		case ident(c):
			start := i
			for i < len(s) && ident(s[i]) {
				i++
			}
			out = append(out, token{s[start:i], 0, depth})
		default:
			if c == ')' {
				depth--
				if depth < 0 {
					return nil, unsafeSQL
				}
			}
			out = append(out, token{string(c), 0, depth})
			i++
			if c == '(' {
				depth++
			}
		}
	}
	if len(out) == 0 || depth != 0 {
		return nil, unsafeSQL
	}
	return out, nil
}

var fileName = regexp.MustCompile(`(?i)[/\\*?~]|\.(csv|tsv|txt|jsonl?|ndjson|parquet|arrow|feather|ipc|avro|orc|xlsx?|xml|gz|gzip|zst|zstd|bz2|xz|lz4|snappy|db|duckdb|ddb|sqlite[0-9]?)$`)

func (c config) fileAllowed(name string, live bool) bool {
	if !filepath.IsAbs(name) || strings.Contains(name, "://") || filepath.Clean(name) != name {
		return false
	}
	for _, folder := range c.DataFolders {
		if !contains(folder, name) {
			continue
		}
		if !live {
			return true
		}
		root, err := filepath.EvalSymlinks(folder)
		if err != nil {
			return false
		}
		paths, err := filepath.Glob(name)
		if err != nil || len(paths) == 0 {
			return false
		}
		for _, file := range paths {
			target, err := filepath.EvalSymlinks(file)
			if err != nil || !contains(root, target) {
				return false
			}
			fi, err := os.Stat(target)
			if err != nil || !fi.Mode().IsRegular() {
				return false
			}
		}
		return true
	}
	return false
}
func (p *plan) validate(write, live bool) error {
	ts, err := scan(p.SQL)
	if err != nil {
		return err
	}
	at := func(i int) token {
		if i < 0 || i >= len(ts) {
			return token{}
		}
		return ts[i]
	}
	word := func(i int) string { return at(i).word() }
	pos := 0
	for word(pos) == "(" {
		pos++
	}
	if word(pos) == "with" {
		pos++
		for pos < len(ts) && !(at(pos).depth == 0 && (queries[word(pos)] || slices.Contains([]string{"insert", "update", "delete", "merge"}, word(pos)))) {
			pos++
		}
	}
	first := word(pos)
	p.verb = strings.ToUpper(first)
	if !write {
		if !queries[first] && !slices.Contains([]string{"show", "describe", "desc", "summarize", "explain"}, first) {
			return unsafeSQL
		}
	} else {
		j := pos + 1
		switch first {
		case "insert":
			if word(j) == "or" {
				j += 2
			}
			if word(j) != "into" {
				return unsafeSQL
			}
			j++
		case "delete":
			if word(j) != "from" {
				return unsafeSQL
			}
			j++
		case "update":
			if word(j) == "extensions" {
				return unsafeSQL
			}
		case "truncate":
			if word(j) == "table" {
				j++
			}
		case "comment", "create", "drop", "alter":
			if first == "comment" && word(j) == "on" {
				j++
			}
			if word(j) == "or" && word(j+1) == "replace" {
				j += 2
			}
			if word(j) == "unique" {
				j++
			}
			if !slices.Contains([]string{"table", "schema", "sequence", "view", "index", "type", "macro", "column"}, word(j)) {
				return unsafeSQL
			}
			p.verb += " " + strings.ToUpper(word(j))
			j++
			if word(j) == "if" {
				j++
				if word(j) == "not" {
					j++
				}
				if word(j) != "exists" {
					return unsafeSQL
				}
				j++
			}
		default:
			return unsafeSQL
		}
		p.target = at(j).value
		if p.target == "" {
			return unsafeSQL
		}
		for word(j+1) == "." {
			p.target += "." + at(j+2).value
			j += 2
		}
	}
	for i, t := range ts {
		name := strings.ToLower(t.value)
		if word(i) == "returning" && t.depth == 0 {
			p.returning = true
		}
		if word(i-1) == "(" && slices.Contains([]string{"insert", "update", "delete", "merge"}, word(i)) {
			return unsafeSQL
		}
		if word(i+1) == "(" && t.quote != 39 {
			if dynamic[name] || external[name] {
				return unsafeSQL
			}
			if readers[name] {
				j := i + 2
				list := word(j) == "["
				if list {
					j++
				}
				for {
					if at(j).quote != 39 || !p.fileAllowed(at(j).value, live) {
						return unsafeSQL
					}
					j++
					if !list || word(j) == "]" {
						break
					}
					if word(j) != "," {
						return unsafeSQL
					}
					j++
				}
				if list {
					j++
				}
				if word(j) != ")" && word(j) != "," {
					return unsafeSQL
				}
			}
		}
		if t.quote != 0 && fileName.MatchString(name) && slices.Contains([]string{"from", "join", "table", "describe", "desc", "summarize", "pivot", "unpivot"}, word(i-1)) && !p.fileAllowed(t.value, live) {
			return unsafeSQL
		}
		if word(i) == "copy" || word(i) == "attach" || word(i) == "detach" || word(i) == "install" || word(i) == "load" || word(i) == "pragma" {
			return unsafeSQL
		}
	}
	return nil
}
func build(c gpp.ConnectionConfig, tool string, data json.RawMessage, live bool) (plan, error) {
	cfg, err := settings(c)
	p := plan{config: cfg}
	if err != nil {
		return p, err
	}
	p.Limit = 100
	if tool == list {
		p.Limit = 200
	}
	if json.Unmarshal(data, &p.args) != nil {
		return p, invalid
	}
	p.Limit = min(max(1, p.Limit), 1000, p.Options.MaxRows)
	switch tool {
	case query, execute:
		err = p.validate(tool == execute, live)
	case list:
	case describe:
		if p.Table == "" {
			return p, invalid
		}
	default:
		err = invalid
	}
	return p, err
}

// Conn.Prepare rejects multiple statements. PrepareContext in the driver
// permits batches, so it is never used for this validation.
func verify(ctx context.Context, db *sql.DB, sqlText string, write bool) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(raw any) error {
		stmt, err := raw.(*driver.Conn).Prepare(sqlText)
		if err != nil {
			return invalid
		}
		defer stmt.Close()
		kind, err := stmt.(*driver.Stmt).StatementType()
		if err != nil {
			return unsafeSQL
		}
		switch kind {
		case driver.STATEMENT_TYPE_SELECT, driver.STATEMENT_TYPE_EXPLAIN, driver.STATEMENT_TYPE_RELATION:
			if !write {
				return nil
			}
		case driver.STATEMENT_TYPE_INSERT, driver.STATEMENT_TYPE_UPDATE, driver.STATEMENT_TYPE_DELETE, driver.STATEMENT_TYPE_CREATE, driver.STATEMENT_TYPE_DROP, driver.STATEMENT_TYPE_ALTER:
			if write {
				return nil
			}
		}
		return unsafeSQL
	})
}
