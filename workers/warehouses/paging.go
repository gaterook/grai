package warehouses

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// A cursor stores a provider page or chunk position, never a continuation URL
// or SQL. The host authenticates its purpose, connection and expiration.
type position struct {
	Hash          string
	ID            string
	Chunk, Offset int
}

const invalidCursor = worker.PublicError("Use a current cursor for this statement and connection.")

func (r *request) cursorPurpose() string { return strings.ReplaceAll(r.cfg.Type+"."+r.op, "_", "-") }
func (r *request) hash() string {
	args := obj{}
	for k, v := range r.args {
		if k != "limit" && k != "cursor" && k != "connection" {
			args[k] = v
		}
	}
	sum := sha256.Sum256(raw([]any{r.cfg.Version, r.scope(), args}))
	return hex.EncodeToString(sum[:])
}
func (r *request) position() (position, error) {
	cursor := get(r.args, "cursor")
	var pos position
	if cursor == "" {
		return pos, nil
	}
	if r.session.Open == nil {
		return pos, invalidCursor
	}
	data, e := r.session.Open(r.ctx, r.cursorPurpose(), cursor)
	if e != nil || decode(data, &pos) != nil || pos.Hash != r.hash() || pos.ID == "" || pos.Chunk < 0 || pos.Offset < 0 {
		return pos, invalidCursor
	}
	return pos, nil
}
func (r *request) seal(pos position) (string, error) {
	if r.session.Seal == nil {
		return "", invalidCursor
	}
	pos.Hash = r.hash()
	return r.session.Seal(r.ctx, r.cursorPurpose(), raw(pos), 3600)
}
func number(v any, def int) int {
	n, e := strconv.Atoi(fmt.Sprint(v))
	if e != nil {
		return def
	}
	return n
}

type chunk struct {
	data []any
	next int
}
type fetchChunk func(int) (chunk, error)
type convert func([]any) ([]any, error)

func (r *request) page(pos position, columns []gpp.Column, facts obj, maxChunks int, fetch fetchChunk, convertRow convert) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	table := &gpp.Table{Columns: columns, Rows: []any{}}
	budget := int(r.limits.MaxResponseBytes*3/4) - 2048
	if r.limits.MaxResponseBytes <= 0 {
		budget = 16 << 20
	}
	used, limit := 0, r.limit(100, 100000)
	cut := ""
	for n := 0; ; n++ {
		if len(table.Rows) >= limit || n >= maxChunks {
			break
		}
		page, e := fetch(pos.Chunk)
		if e != nil {
			return empty, e
		}
		if pos.Offset > len(page.data) {
			return empty, invalidCursor
		}
		for ; pos.Offset < len(page.data) && len(table.Rows) < limit; pos.Offset++ {
			row := array(page.data[pos.Offset])
			if len(row) != len(columns) {
				return empty, malformed
			}
			cells, e := convertRow(row)
			if e != nil {
				return empty, e
			}
			used += len(raw(cells))
			if used > max(4096, budget) && len(table.Rows) > 0 {
				cut = "response_limit"
				break
			}
			table.Rows = append(table.Rows, cells)
		}
		if pos.Offset < len(page.data) {
			break
		}
		if page.next < 0 {
			pos.ID = ""
			break
		}
		if page.next <= pos.Chunk {
			return empty, malformed
		}
		pos.Chunk = page.next
		pos.Offset = 0
	}
	if pos.ID != "" {
		token, e := r.seal(pos)
		if e != nil {
			return empty, e
		}
		table.NextCursor = token
	}
	return truncated(gpp.ToolResult{Table: table, StructuredContent: raw(facts)}, cut), nil
}
func jsonHeaders(token string) map[string][]string {
	return map[string][]string{"Authorization": {"Bearer " + token}, "Content-Type": {"application/json"}}
}
func numeric(s string) any {
	if json.Valid([]byte(s)) && s != "" && (digit(s[0]) || s[0] == '-') {
		return json.Number(s)
	}
	return s
}
