package cassandra

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type page struct {
	columns  []gpp.Column
	rows     [][]any
	state    []byte
	trace    []byte
	warnings []string
	agreed   bool
}

func (p *page) Trace(id []byte) { p.trace = slices.Clone(id) }
func (p page) records() []object {
	out := make([]object, len(p.rows))
	for i, row := range p.rows {
		m := object{}
		for j, k := range p.columns {
			m[k.Name] = row[j]
		}
		out[i] = m
	}
	return out
}

var checked = errors.New("prepared without executing")
var queryError = worker.PublicError("Cassandra refused this statement or it timed out.")
var unknown = worker.PublicError("Cassandra did not confirm the change. Verify its outcome before retrying.")

func (c *client) send(a action, state []byte, size int, check bool) (page, error) {
	if check && !a.dml {
		return page{}, badValue
	}
	queryText := a.normalized
	var q *gocql.Query
	if a.dml || a.verb == "SELECT" {
		// Fail closed before handing a change to Bind. The driver only invokes
		// the binding callback for a DML keyword followed by whitespace.
		if !strings.HasPrefix(strings.ToUpper(queryText), a.verb+" ") {
			return page{}, badValue
		}
		q = c.session.Bind(queryText, func(info *gocql.QueryInfo) ([]any, error) {
			values, err := bind(info.Args, a.args["values"])
			if err != nil {
				return nil, err
			}
			if check {
				return nil, checked
			}
			return values, nil
		})
	} else {
		if values := a.args["values"]; len(obj(values))+len(arr(values)) != 0 {
			return page{}, badValue
		}
		q = c.session.Query(queryText)
	}
	var p page
	q.NoSkipMetadata().PageSize(size).PageState(state).Idempotent(false).RetryPolicy(&gocql.SimpleRetryPolicy{NumRetries: 0})
	if a.tool == execute {
		q.Consistency(gocql.LocalQuorum).SerialConsistency(gocql.LocalSerial)
	} else if c.Consistency == "LOCAL_QUORUM" {
		q.Consistency(gocql.LocalQuorum)
	} else {
		q.Consistency(gocql.LocalOne)
	}
	if a.trace {
		q.Trace(&p)
	}
	iter := q.IterContext(c.ctx)
	if check {
		err := iter.Close()
		if errors.Is(err, checked) {
			return p, nil
		}
		if errors.Is(err, badValue) {
			return p, badValue
		}
		return p, queryError
	}
	if err := c.collect(iter, &p, size); err != nil {
		if errors.Is(err, badValue) {
			return p, badValue
		}
		if a.tool == execute {
			return p, unknown
		}
		return p, queryError
	}
	if a.ddl {
		ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
		defer cancel()
		p.agreed = c.session.AwaitSchemaAgreement(ctx) == nil
	}
	return p, nil
}
func (c *client) collect(iter *gocql.Iter, p *page, limit int) error {
	p.warnings = slices.Clone(iter.Warnings())
	if len(p.warnings) > 5 {
		p.warnings = p.warnings[:5]
	}
	for i, w := range p.warnings {
		p.warnings[i] = short(w, 500)
	}
	p.columns = []gpp.Column{}
	for _, column := range iter.Columns() {
		p.columns = append(p.columns, gpp.Column{Name: column.Name, Type: typeName(column.TypeInfo), SourceSchema: column.Keyspace, SourceTable: column.Table, SourceColumn: column.Name})
	}
	for len(p.rows) < limit {
		var cells []*cell
		var targets []any
		for _, column := range iter.Columns() {
			n := 1
			if tuple, ok := column.TypeInfo.(gocql.TupleTypeInfo); ok {
				n = len(tuple.Elems)
			}
			for range n {
				item := &cell{max: c.limits.MaxCellChars}
				if item.max <= 0 {
					item.max = 65536
				}
				cells = append(cells, item)
				targets = append(targets, item)
			}
		}
		if !iter.Scan(targets...) {
			break
		}
		row := make([]any, len(p.columns))
		pos := 0
		for i, column := range iter.Columns() {
			if tuple, ok := column.TypeInfo.(gocql.TupleTypeInfo); ok {
				values := []any{}
				for range tuple.Elems {
					values = append(values, cells[pos].value)
					pos++
				}
				row[i] = values
			} else {
				row[i] = cells[pos].value
				pos++
			}
		}
		p.rows = append(p.rows, row)
	}
	p.state = slices.Clone(iter.PageState())
	return iter.Close()
}
func (c *client) read(q string, limit int, values ...any) ([]object, error) {
	iter := c.session.Query(q, values...).Consistency(gocql.LocalOne).PageSize(min(limit, 1000)).NoSkipMetadata().IterContext(c.ctx)
	var p page
	if err := c.collect(iter, &p, limit); err != nil {
		return nil, queryError
	}
	return p.records(), nil
}

type cursor struct {
	Hash  string `json:"hash"`
	State []byte `json:"s,omitempty"`
	Skip  int    `json:"k,omitempty"`
}

const purpose = "cassandra.query"

func (c *client) openCursor(a action) (cursor, error) {
	position := cursor{Hash: fmt.Sprintf("%x", sha256.Sum256(raw([]any{c.cfg.ID, c.cfg.Version, c.Keyspace, c.Consistency, a.text, a.args["values"], a.trace})))}
	if id, exists := a.args["cursor"]; exists {
		invalid := worker.PublicError("Invalid or expired cursor. Start again without a cursor.")
		if c.w.Open == nil || !strings.HasPrefix(str(id), "cs1.") {
			return cursor{}, invalid
		}
		data, err := c.w.Open(c.ctx, purpose, strings.TrimPrefix(str(id), "cs1."))
		var saved cursor
		if err != nil || json.Unmarshal(data, &saved) != nil || saved.Hash != position.Hash || saved.Skip < 0 || saved.Skip >= 20000 {
			return cursor{}, invalid
		}
		position = saved
	}
	return position, nil
}
func (c *client) run(a action) (gpp.ToolResult, error) {
	switch a.tool {
	case list:
		return c.keyspaces(a)
	case describe:
		return c.describeTable(a)
	case cluster:
		return c.cluster(a)
	case execute:
		p, err := c.send(a, nil, 1, false)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		return changeResult(a, p)
	}
	pos, err := c.openCursor(a)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	limit := max(1, min(20000-pos.Skip, c.limits.MaxRows, integer(a.args["limit"], 100)))
	p, err := c.send(a, pos.State, limit+pos.Skip, false)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	return c.tableResult(a, p, pos, limit)
}
func (c *client) tableResult(a action, p page, pos cursor, limit int) (gpp.ToolResult, error) {
	table := &gpp.Table{Columns: p.columns, Rows: []any{}}
	remaining := max(4096, c.limits.MaxResponseBytes*3/4-2048)
	cut := false
	for i, row := range p.rows {
		if i < pos.Skip {
			continue
		}
		remaining -= int64(len(raw(row)))
		if len(table.Rows) >= limit || remaining < 0 && len(table.Rows) > 0 {
			cut = true
			break
		}
		table.Rows = append(table.Rows, row)
	}
	if cut || len(p.state) > 0 {
		if cut {
			pos.Skip += len(table.Rows)
		} else {
			pos.Skip = max(0, pos.Skip-len(p.rows))
			pos.State = p.state
		}
		if c.w.Seal == nil {
			return gpp.ToolResult{}, worker.PublicError("Could not issue a cursor.")
		}
		id, err := c.w.Seal(c.ctx, purpose, raw(pos), 86400)
		if err != nil {
			return gpp.ToolResult{}, worker.PublicError("Could not issue a cursor.")
		}
		table.NextCursor = "cs1." + id
	}
	facts := object{"rows": len(table.Rows), "consistency": c.Consistency}
	if len(p.warnings) > 0 {
		facts["warnings"] = p.warnings
	}
	if a.trace {
		facts["trace"] = c.traceSummary(p.trace)
	}
	out := gpp.ToolResult{Table: table, StructuredContent: raw(facts), Truncated: cut}
	if cut {
		out.TruncatedReason = "size_limit"
	}
	return out, nil
}
func (c *client) traceSummary(data []byte) object {
	if len(data) != 16 {
		return object{"recorded": false}
	}
	id := gocql.UUID(data)
	out := object{"recorded": true, "available": false}
	copy := *c
	ctx, cancel := context.WithTimeout(c.ctx, time.Second)
	defer cancel()
	copy.ctx = ctx
	rows, err := copy.read("SELECT duration FROM system_traces.sessions WHERE session_id = ?", 1, id)
	if err != nil {
		return out
	}
	if len(rows) > 0 && rows[0]["duration"] != nil {
		out["durationUs"] = rows[0]["duration"]
	}
	n := max(1, min(32, c.limits.MaxRows))
	events, err := copy.read("SELECT source_elapsed FROM system_traces.events WHERE session_id = ? LIMIT ?", n+1, id, n+1)
	if err != nil {
		return out
	}
	times := []any{}
	for _, e := range events[:min(n, len(events))] {
		if e["source_elapsed"] != nil {
			times = append(times, e["source_elapsed"])
		}
	}
	out["eventElapsedUs"] = times
	out["available"] = out["durationUs"] != nil || len(times) > 0
	out["truncated"] = len(events) > n
	return out
}
func changeResult(a action, p page) (gpp.ToolResult, error) {
	out := object{"statement": a.verb, "target": a.qualified()}
	message := a.verb + " on " + a.qualified()
	if a.conditional {
		records := p.records()
		if len(records) == 0 {
			return gpp.ToolResult{}, unknown
		}
		applied, ok := records[0]["[applied]"].(bool)
		if !ok {
			return gpp.ToolResult{}, unknown
		}
		out["applied"] = applied
		if !applied {
			delete(records[0], "[applied]")
			out["current"] = records[0]
			message = "Condition did not hold for " + message
		}
	} else {
		out["committed"] = true
	}
	if a.ddl {
		out["schemaInAgreement"] = p.agreed
	}
	if len(p.warnings) > 0 {
		out["warnings"] = p.warnings
	}
	return result(out, message), nil
}
func result(out object, message string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: raw(out), Content: []gpp.Content{gpp.TextContent(message)}}
}
