package cassandra

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/worker"
)

type page struct {
	columns  []gpp.Column
	rows     [][]any
	trace    []byte
	warnings []string
	agreed   bool
	// bytes is what rows take in the answer, as add measures them, frame what
	// they take in the frame to the core, and full reports that the room of
	// the call cut the rows: the next row did not fit, or the first did not
	// fit whole.
	bytes, frame int64
	full         bool
	// first is what the rows of a table or a record may take in the answer
	// with their columns, all of it for the first row, and rest what the
	// answer takes besides the rows, their columns and the warnings, as the
	// caller knows it; collect sets first from rest before each page.
	first, rest int64
	// decoding is what the cells of the row being read may still spend.
	decoding decoding
	// shown says how the core shows the rows, which decides what it adds to
	// their JSON. For a table, widths holds the width in characters of each
	// column of its text, and runes those of the cells of the row being
	// measured.
	shown         view
	widths, runes []int
	// secrets says which columns of a table the core masks whole, by their
	// names, and pairs holds the secret names that the name/value pair
	// columns of a record hold, by which the core masks its value columns:
	// cost counts what masking adds to them.
	secrets []bool
	pairs   []string
	// sizes and frames hold what the first row takes up to each of its cells
	// that fit, in case it must be cut.
	sizes, frames []int64
}

// view is how the core shows the rows of a page.
type view int

const (
	// lookup rows are read by GRAI itself.
	lookup view = iota
	// table rows are shown as a table, in JSON and as aligned text.
	table
	// record rows are shown as JSON objects keyed by column name, as the
	// current row of a conditional change is.
	record
)

const (
	// valueMemory is about what a decoded value takes in memory: its
	// interface, what it points to, and its slot in the list, map or object
	// that holds it. A null field of a UDT, which counts as two values with
	// its name, takes 110 to 176 bytes as it is decoded, a number in a list
	// 51 to 61.
	valueMemory = 64
	// shownMemory is the most memory that a legitimate value takes for each
	// byte of the answer that shows it: a number of one digit takes 2 bytes
	// of a list, with its comma, and about 56 bytes in memory.
	shownMemory = 32
	// frameRoom is what the columns and rows of a call may take in the frame
	// that carries the result to the core, in JSON: encoding/json writes <, >
	// and & in six bytes, which the core writes in one, so the frame can pass
	// gpp.MaxFrameBytes long before a large response limit does. The rest
	// holds the cursor, below 11.2 KiB as a sealed payload is at most 8 KiB,
	// five warnings of at most 3.1 KiB, the trace and the envelope.
	frameRoom = gpp.MaxFrameBytes - 64<<10
)

// decoding is what the cells of a row may still spend as they decode: left in
// the answer, or for a lookup in JSON, and frame in the frame. A cell spends
// what its value takes there, and at least valueMemory/shownMemory for each
// value it decodes, or for a lookup, which keeps its rows in memory,
// valueMemory: so values that the answer does not show, such as the entries of
// a map that repeat a key, spend the room too, and memory stays in proportion
// to the room, whatever the frame holds. A cell of a row shown spends no more
// than add counts for it, so a row that fits is decoded whole. Once the room
// is spent, the row can only be cut or refused, and its cells left are not
// decoded: a UDT of null fields takes 50 times its bytes in memory.
type decoding struct {
	left, frame int64
	lookup      bool
}

func (d *decoding) spent() bool { return d != nil && (d.left < 0 || d.frame < 0) }

func (d *decoding) spend(v any, values int) {
	if d == nil {
		return
	}
	m := unbounded()
	least, view := int64(valueMemory)/shownMemory, int64(0)
	if d.lookup {
		m.maxJSON = d.left
		m.value(v)
		least, view = valueMemory, m.json
	} else {
		m.maxCore, m.maxJSON = d.left, d.frame
		m.value(v)
		view = m.runes + m.extra
		d.frame -= m.json
	}
	d.left -= max(view, least*int64(max(1, values)))
}

// leftOut stands for cells that a record leaves out with their keys, when the
// keys alone pass the room: the first counts them, under the key "…".
type leftOut int

func (p *page) Trace(id []byte) { p.trace = slices.Clone(id) }
func (p page) records() []object {
	out := make([]object, len(p.rows))
	for i, row := range p.rows {
		m := object{}
		count := 0
		for j, k := range p.columns {
			if n, ok := row[j].(leftOut); ok {
				count += int(n)
				continue
			}
			m[k.Name] = row[j]
		}
		if count > 0 {
			key := "…"
			for _, taken := m[key]; taken; _, taken = m[key] {
				key += "…"
			}
			m[key] = more(count, "cell", "cells")
		}
		out[i] = m
	}
	return out
}

// add keeps row, the values of columns, unless it does not fit the room of
// the call, which budget and first set, as room says. The first row is kept
// even so, so that a call returns at least one row however large it is: whole
// if it fits, as any other row, and otherwise cut, as cut says, to markers
// alone when the rest of the answer leaves it no room. A cut row ends the
// call, and so does a row whose cells were left undecoded, which is cut
// before them, or refused. A record keeps its first cell, which says whether
// a conditional change applied, whatever the room.
//
// A row takes its JSON as the core writes it once masked and what the core
// adds to show it, as cost says, and the first row of a table also the names
// and types of its columns, which the core shows once. In the frame, the row
// and the columns take their JSON as encoding/json writes them, against
// frameRoom. Cells are measured one at a time, and the measure stops once the
// row passes what it may take: a row can hold thousands of cells, and JSON
// writes a control character in six bytes. The markers of a cut row are
// counted as cells, and in a record with the key of each cell left out,
// before the cut is chosen, so that they fit the room with the cells kept
// when any cut does: a marker can take more than the cell it stands for, in
// a table padded as wide as its column.
func (p *page) add(row []any, columns []gocql.ColumnInfo, budget int64) bool {
	if p.full {
		return false
	}
	if p.shown == table && len(p.rows) == 0 {
		// The core pads each column of the text to its widest cell, its
		// header included, and masks every value under a column whose name
		// marks it secret.
		p.widths, p.runes = make([]int, len(columns)), make([]int, len(columns))
		p.secrets = make([]bool, len(columns))
		for i, column := range columns {
			p.widths[i], _ = tableText(column.Name)
			p.secrets[i] = mask.IsSensitiveKey(column.Name)
		}
		p.bytes, p.frame = p.head()
	}
	if p.shown == record {
		// The core reads a record as an object, which can be a name/value
		// pair.
		current := object{}
		for i, column := range columns {
			current[column.Name] = row[i]
		}
		p.pairs = pairNames(current)
	}
	room, frame := p.room(budget), p.frameLeft()
	// size and json are what the row takes in the answer and in the frame up
	// to the cell measured last: its brackets and the comma before it, and in
	// a table the line break before its text.
	size, json := int64(2), int64(2)
	if len(p.rows) > 0 {
		size++
		json++
	}
	if p.shown == table {
		size++
	}
	first := len(p.rows) == 0
	if first {
		p.sizes, p.frames = append(p.sizes[:0], size), append(p.frames[:0], json)
	}
	fit := len(columns)
	for i := range columns {
		if _, ok := row[i].(skipped); ok {
			fit = i
			break
		}
		// The first cell of a record is kept whatever the room, so it is
		// measured whole.
		kept := p.shown == record && i == 0
		left, leftJSON := room-size, frame-json
		if kept {
			left, leftJSON = math.MaxInt64, math.MaxInt64
		}
		cell, cellJSON, runes := p.cost(i, row[i], columns, left, leftJSON)
		if !kept && (size+cell > room || json+cellJSON > frame) {
			fit = i
			break
		}
		size, json = size+cell, json+cellJSON
		if p.shown == table {
			p.runes[i] = runes
		}
		if first {
			p.sizes, p.frames = append(p.sizes, size), append(p.frames, json)
		}
	}
	if fit < len(columns) {
		p.full = true
		if !first {
			return false
		}
		size, json = p.cut(row, columns, fit, room, frame)
	}
	if p.shown == table {
		for i := range len(columns) - 1 {
			p.widths[i] = max(p.widths[i], p.runes[i])
		}
	}
	p.bytes += size
	p.frame += json
	p.rows = append(p.rows, row)
	return true
}

// cut cuts the first row, whose cell fit does not fit. It keeps the cells
// before the last cell that leaves room for a marker in its place and in the
// place of every cell after it: the first marker counts the cells left out,
// and the others show as …. A record keeps its first cell, which says whether
// a conditional change applied, even past the room, and when the keys of the
// cells left out pass the room even then, it leaves them out with their keys,
// counted under one key. A table that has no room for its markers is cut at
// its first cell all the same, and the core shows that row only if the rest
// of the answer takes less than first reserves for it. cut returns what the
// row takes in the answer and in the frame.
func (p *page) cut(row []any, columns []gocql.ColumnInfo, fit int, room, frame int64) (int64, int64) {
	n := len(columns)
	// after and afterJSON hold what the markers … from each cell on take.
	after, afterJSON := make([]int64, n+1), make([]int64, n+1)
	for i := n - 1; i > 0; i-- {
		cell, cellJSON, _ := p.cost(i, "…", columns, math.MaxInt64, math.MaxInt64)
		after[i], afterJSON[i] = after[i+1]+cell, afterJSON[i+1]+cellJSON
	}
	keep := 0
	if p.shown == record {
		keep = min(1, fit)
	}
	for j := fit; j >= keep; j-- {
		marker := "…" + more(n-j, "cell", "cells")
		cell, cellJSON, runes := p.cost(j, marker, columns, math.MaxInt64, math.MaxInt64)
		answer, json := p.sizes[j]+cell+after[j+1], p.frames[j]+cellJSON+afterJSON[j+1]
		if answer <= room && json <= frame || j == keep && p.shown != record {
			row[j] = marker
			for i := j + 1; i < n; i++ {
				row[i] = "…"
			}
			if p.shown == table {
				p.runes[j] = runes
				for i := j + 1; i < n; i++ {
					p.runes[i] = 1
				}
			}
			return answer, json
		}
	}
	for j := fit; ; j-- {
		// The key "…" and the count, after the comma before them.
		count := more(n-j, "cell", "cells")
		answer := p.sizes[j] + int64(len(`,"…":`)) + written(count, math.MaxInt64)
		json := p.frames[j] + int64(len(`,"…":`)) + size(count, math.MaxInt64)
		if answer <= room && json <= frame || j == keep {
			row[j] = leftOut(n - j)
			for i := j + 1; i < n; i++ {
				row[i] = leftOut(0)
			}
			return answer, json
		}
	}
}

// cost returns what cell i of a row, v, takes in the answer and in the frame,
// or sizes past limit and frame once it is sure to pass them, and in a table
// the characters of its text. In the answer, the cell takes its JSON as the
// core writes it, which spells a number out in full, 5e-324 in 326
// characters, and escapes no HTML, and the comma before it. The core masks
// the cell before it shows it: a value that a key marks secret counts as
// ‹masked› where that takes more, as measure.walk says, since the core would
// drop a row that masking takes past the limit while the cursor passes it.
// In a table, the core also shows the cell as text, padded to the width of
// its column, which the last column is not, and a wider cell pads the header
// and the rows above it as well. In a record, the cell is keyed by the name
// of its column. A lookup takes its JSON as encoding/json writes it.
func (p *page) cost(i int, v any, columns []gocql.ColumnInfo, limit, frame int64) (int64, int64, int) {
	m := unbounded()
	if p.shown == lookup {
		m.maxJSON = limit
	} else {
		m.maxCore, m.maxJSON, m.masks = limit, frame, true
	}
	secret := p.secret(i, v, columns)
	m.walk(v, secret)
	n, json := m.runes+m.extra, m.json
	if p.shown == lookup {
		n = m.json
	}
	if i > 0 {
		n++
		json++
	}
	switch p.shown {
	case record:
		n += written(columns[i].Name, limit) + int64(len(":"))
		json += size(columns[i].Name, frame) + int64(len(":"))
	case table:
		runes, bytes := shownText(m.runes, m.extra)
		if s, ok := v.(string); ok {
			runes, bytes = tableText(s)
		}
		if secret && hidden(v) {
			runes, bytes = tableText(mask.Mask)
		}
		if i == len(columns)-1 {
			return n + int64(bytes), json, runes
		}
		w := p.widths[i]
		n += int64(bytes - runes + max(w, runes) + 2 + (len(p.rows)+1)*max(0, runes-w))
		return n, json, runes
	}
	return n, json, 0
}

// secret reports whether the core masks v, cell i of a row, whole, by the key
// that holds it: in a table, the name of its column; in a record, the name of
// its column or, for the value of a name/value pair, the name the pair holds.
// The core shows a table cell so masked as ‹masked› in its text too.
func (p *page) secret(i int, v any, columns []gocql.ColumnInfo) bool {
	switch p.shown {
	case table:
		return i < len(p.secrets) && p.secrets[i]
	case record:
		return secretEntry(columns[i].Name, v, p.pairs)
	}
	return false
}

// head returns what the core adds to a table for its columns, and what they
// take in the frame. The core writes their names and types in JSON, with a
// comma between two, and the line of their names in the text, two spaces
// after each but the last; a wider cell pads a name further, which cost
// counts. The frame carries each column as gpp.Column writes it. The rest of
// the answer takes the same bytes whatever the columns, and first and budget
// leave room for it.
func (p *page) head() (int64, int64) {
	n, json := int64(len("\n")), int64(0)
	for i, column := range p.columns {
		_, bytes := tableText(column.Name)
		n += written(column.Name, math.MaxInt64) + written(column.Type, math.MaxInt64) + int64(bytes)
		json += int64(len(`{"name":}`)) + size(column.Name, math.MaxInt64)
		for _, field := range [...]struct{ key, value string }{{"type", column.Type}, {"sourceSchema", column.SourceSchema}, {"sourceTable", column.SourceTable}, {"sourceColumn", column.SourceColumn}} {
			if field.value != "" {
				json += int64(len(`,"":`)+len(field.key)) + size(field.value, math.MaxInt64)
			}
		}
		if i > 0 {
			n += 2 * int64(len(","))
			json += int64(len(","))
		}
		if i < len(p.columns)-1 {
			n += int64(len("  "))
		}
	}
	return n, json
}

// room returns what the next row may take in the answer: for the first row
// what first leaves, and for a later row what budget leaves, or first when
// that is less, as a long cursor or long warnings make it. When the rest of
// the answer leaves the rows nothing, first and the room are 0 or less, and
// the first row is cut to its markers: sized to the budget, it would pass
// the limit, and the core would drop it. A lookup, for which collect leaves
// first unset, has what budget leaves.
func (p *page) room(budget int64) int64 {
	if p.shown != lookup && (len(p.rows) == 0 || p.first < budget) {
		budget = p.first
	}
	return budget - p.bytes
}

// frameLeft returns what the next row may take in the frame. The rows of a
// lookup stay in the worker.
func (p *page) frameLeft() int64 {
	if p.shown == lookup {
		return math.MaxInt64
	}
	return frameRoom - p.frame
}

// adopt takes the columns of the next page, which holds n rows. It reports
// false when rows already kept have other columns: the table changed between
// two requests, and the rows of this page must not be shown under the names
// of the earlier ones. A page without rows has nothing to mislabel; that also
// covers a failed request, which has no columns.
func (p *page) adopt(columns []gocql.ColumnInfo, n int) bool {
	if len(p.rows) == 0 {
		p.columns = describeColumns(columns)
		return true
	}
	return n == 0 || slices.Equal(describeColumns(columns), p.columns)
}

func describeColumns(columns []gocql.ColumnInfo) []gpp.Column {
	out := []gpp.Column{}
	for _, column := range columns {
		// The driver hands each element of a tuple column to readValue as a
		// cell of its own, at depth 0, so the elements are named from depth 0
		// too: the name stops where the values stop.
		depth := 0
		if _, ok := column.TypeInfo.(gocql.TupleTypeInfo); ok {
			depth = -1
		}
		out = append(out, gpp.Column{Name: column.Name, Type: typeName(column.TypeInfo, depth), SourceSchema: column.Keyspace, SourceTable: column.Table, SourceColumn: column.Name})
	}
	return out
}

var checked = errors.New("prepared without executing")
var queryError = worker.PublicError("Cassandra refused this statement or it timed out.")
var unknown = worker.PublicError("Cassandra did not confirm the change. Verify its outcome before retrying.")
var tooMuch = worker.PublicError("Cassandra sent rows for a lookup that take more than 16 MiB, more than GRAI reads.")
var tooManyPages = worker.PublicError(fmt.Sprintf("Cassandra kept announcing more pages for a lookup. GRAI stopped after %d requests.", maxPages))

const (
	// maxPages bounds the requests of one call. Full pages need at most 40,
	// for the deepest cursor and the largest limit, and a lookup at most 20.
	// When pages come back short, a query returns what it has with a cursor,
	// so no row is lost.
	maxPages = 64
	// maxLookup bounds the JSON of the rows that one lookup, such as a
	// catalog read, keeps. Real catalogs take a few MiB.
	maxLookup = 16 << 20
)

// failure maps the error of a statement to what the caller is told. A bind
// error means nothing was sent; once a change was sent, any failure leaves its
// outcome unknown, a refusal of the guard included. Otherwise a refusal says
// what the server did.
func (c *client) failure(a action, err error) error {
	switch {
	case errors.Is(err, badValue):
		return badValue
	case a.tool == execute:
		return unknown
	case errors.Is(err, badCell):
		return badCell
	}
	return c.refused(queryError)
}

// statement builds one request of a with the consistency of its tool. With
// check, the request prepares and binds its values without executing.
func (c *client) statement(a action, check bool) (*gocql.Query, error) {
	queryText := a.normalized
	var q *gocql.Query
	if a.dml || a.verb == "SELECT" {
		// Fail closed before handing a change to Bind. The driver only invokes
		// the binding callback for a DML keyword followed by whitespace.
		if !strings.HasPrefix(strings.ToUpper(queryText), a.verb+" ") {
			return nil, badValue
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
			return nil, badValue
		}
		q = c.session.Query(queryText)
	}
	q.NoSkipMetadata().Idempotent(false).RetryPolicy(&gocql.SimpleRetryPolicy{NumRetries: 0})
	if a.tool == execute {
		q.Consistency(gocql.LocalQuorum).SerialConsistency(gocql.LocalSerial)
	} else if c.Consistency == "LOCAL_QUORUM" {
		q.Consistency(gocql.LocalQuorum)
	} else {
		q.Consistency(gocql.LocalOne)
	}
	return q, nil
}

// send runs a change, or with check only prepares it and binds its values.
func (c *client) send(a action, check bool) (page, error) {
	if check && !a.dml {
		return page{}, badValue
	}
	q, err := c.statement(a, check)
	if err != nil {
		return page{}, err
	}
	// The current row of a conditional change comes with the statement and
	// its target, twice: in the result and in the sentence that says the
	// condition did not hold.
	p := page{shown: record, rest: restOfRecord + 2*written(a.qualified(), math.MaxInt64)}
	iter := q.PageSize(1).PageState(nil).IterContext(c.ctx)
	if check {
		err := iter.Close()
		if errors.Is(err, checked) {
			return p, nil
		}
		if errors.Is(err, badValue) {
			return p, badValue
		}
		return p, c.refused(queryError)
	}
	if _, err := c.collect(iter, &p, 0, 1, c.budget()); err != nil {
		return p, c.failure(a, err)
	}
	if a.ddl {
		ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
		defer cancel()
		p.agreed = c.session.AwaitSchemaAgreement(ctx) == nil
	}
	return p, nil
}

// rows runs a SELECT from the cursor position and keeps up to limit rows. Each
// request asks for the rows still to skip and keep, but at most 1000, whatever
// the depth of the cursor: rows before the position are read and dropped as
// they arrive, so paging deep into large rows never needs a large page. It
// returns the position of the first row it did not keep, or nil at the end of
// the result.
func (c *client) rows(a action, pos cursor, limit int) (page, *cursor, error) {
	p := page{shown: table}
	state, skip := pos.State, pos.Skip
	for i := range maxPages {
		q, err := c.statement(a, false)
		if err != nil {
			return p, nil, err
		}
		if a.trace && i == 0 {
			q.Trace(&p)
		}
		iter := q.PageSize(min(1000, limit-len(p.rows)+skip)).PageState(state).IterContext(c.ctx)
		n, next := iter.NumRows(), slices.Clone(iter.PageState())
		if !p.adopt(iter.Columns(), n) {
			// The rows kept so far end the call, and the next call starts
			// at this page with its own columns.
			iter.Close()
			return p, &cursor{Hash: pos.Hash, State: state, Skip: skip}, nil
		}
		// The cursor that ends the call holds the state of this page or of
		// the next.
		p.rest = restOfTable + c.cursorRoom(max(len(state), len(next)))
		if a.trace {
			p.rest += traceRoom
		}
		used, err := c.collect(iter, &p, skip, limit, c.budget())
		if err != nil {
			return p, nil, c.failure(a, err)
		}
		if used < n {
			// The next row is in this page: a later call fetches it again
			// and skips the rows before it.
			return p, &cursor{Hash: pos.Hash, State: state, Skip: used}, nil
		}
		if len(next) == 0 {
			return p, nil, nil
		}
		if p.full || p.room(c.budget()) <= 0 {
			// Rows that the room cut, or that took it, leave none for the
			// rows of the next page, whose warnings would add to an answer
			// measured without them.
			return p, &cursor{Hash: pos.Hash, State: next}, nil
		}
		state, skip = next, max(0, skip-used)
		if len(p.rows) == limit {
			return p, &cursor{Hash: pos.Hash, State: state}, nil
		}
	}
	return p, &cursor{Hash: pos.Hash, State: state, Skip: skip}, nil
}

// budget is what the rows of a call may take in the answer, as add measures
// them: the share of the response limit that leaves room for the rest of the
// answer, and at least 4,096 bytes.
func (c *client) budget() int64 { return max(4096, c.limits.MaxResponseBytes*3/4-2048) }

const (
	// restOfTable bounds what the answer of a table takes besides its
	// columns, rows, warnings, trace and cursor: the keys and values of its
	// structured content and the line that counts its rows, with room for
	// numbers of 20 digits, about 250 bytes.
	restOfTable = 512
	// restOfRecord bounds what the answer of a conditional change takes
	// besides its current row, warnings, statement and target: the keys of
	// its result and the sentences of its text, about 200 bytes.
	restOfRecord = 512
	// traceRoom bounds the summary of a trace: its keys and up to 32 times.
	traceRoom = 1 << 10
	// maskRoom is the share of the response limit, its 32nd, that a first row
	// leaves for what masking adds to it beyond what cost counts: the values
	// that the core masks by what they hold, as its secret, entropy and PII
	// rules match them, or by the fields of a policy, which the worker is not
	// told. The core shows such a value as ‹masked›, and a value of one
	// character grows by 31 bytes at most: 13 in its JSON, 11 in its text and
	// 7 of padding. The share covers one such value for each 992 bytes of the
	// answer.
	maskRoom = 32
)

// first returns what the rows of p may take in the answer, with the names
// and types of their columns: the response limit less the rest of the
// answer, as p.rest and the warnings tell it, and less maskRoom of the limit
// for what masking adds beyond what cost counts. The first row of a call may
// take all of it, and nothing when it is not above 0. Later rows keep the
// budget, whose larger reserve covers what masking may add to many rows,
// unless first is less.
func (c *client) first(p *page) int64 {
	n := c.limits.MaxResponseBytes - c.limits.MaxResponseBytes/maskRoom - p.rest
	if len(p.warnings) > 0 {
		n -= int64(len(`,"warnings":[]`))
		for _, w := range p.warnings {
			n -= written(w, math.MaxInt64) + int64(len(","))
		}
	}
	return n
}

// cursorRoom bounds what a cursor that holds a page state of n bytes takes in
// the answer, which shows it twice: as nextCursor and in the line that says
// to call again with it. The cursor is cs1., the header of the sealed handle
// in base64, a dot, and in base64 a nonce of 24 bytes, the payload and a tag
// of 16 bytes. The header holds the purpose, the connection and the expiry,
// and the payload the hash of the query, the state in base64 and the rows to
// skip.
func (c *client) cursorRoom(n int) int64 {
	base64 := func(n int64) int64 { return (4*n + 2) / 3 }
	header := int64(len(`{"p":"","c":"","x":}`)+len(purpose)+20) + size(c.cfg.ID, math.MaxInt64)
	payload := int64(len(`{"hash":"","s":"","k":}`)+64+20) + 4*int64((n+2)/3)
	cursor := int64(len("cs1.")) + base64(header) + int64(len(".")) + base64(24+payload+16)
	return 2*cursor + int64(len(`,"nextCursor":""`)+len("\nMore rows: call again with cursor "))
}

// collect converts the rows of iter into p, after reading and dropping skip of
// them. It stops once p holds limit rows, or at a row that does not fit the
// room that budget and first leave, as room says; that row is left for a
// later call. A first row that does not fit is cut instead, as add says. It returns how many rows of iter it skipped or
// kept. iter holds a single page, since every caller turns the driver's
// automatic paging off, so its columns stay the same from row to row.
func (c *client) collect(iter *gocql.Iter, p *page, skip, limit int, budget int64) (int, error) {
	columns := iter.Columns()
	if p.columns == nil {
		p.columns = describeColumns(columns)
	}
	for _, w := range iter.Warnings() {
		if w = short(w, 500); len(p.warnings) < 5 && !slices.Contains(p.warnings, w) {
			p.warnings = append(p.warnings, w)
		}
	}
	if p.shown != lookup {
		p.first = c.first(p)
	}
	used := 0
	if skip > 0 {
		// The driver skips a column scanned into nil without decoding it.
		n := 0
		for _, column := range columns {
			n += width(column)
		}
		dropped := make([]any, n)
		for used < skip && iter.Scan(dropped...) {
			used++
		}
	}
	for used >= skip && len(p.rows) < limit {
		if p.shown != lookup {
			// The cells of the row may spend the room left in the call. A
			// lookup spends one room for all its rows instead, since it
			// keeps them in memory.
			p.decoding = decoding{left: p.room(budget), frame: p.frameLeft()}
			if p.shown == table && len(p.rows) == 0 {
				head, headJSON := p.head()
				p.decoding.left, p.decoding.frame = p.decoding.left-head, p.decoding.frame-headJSON
			}
			if p.shown == record {
				// A record keeps its first cell whatever the room, so
				// that cell is decoded whatever the room.
				p.decoding.left = max(0, p.decoding.left)
			}
		}
		var cells []*cell
		var targets []any
		for _, column := range columns {
			for range width(column) {
				item := &cell{max: c.limits.MaxCellChars, row: &p.decoding}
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
		row := make([]any, len(columns))
		pos := 0
		for i, column := range columns {
			if _, ok := column.TypeInfo.(gocql.TupleTypeInfo); ok {
				// The driver hands each element to a cell of its own: once
				// one is left undecoded, so is the tuple, and the row is
				// cut before it.
				values := []any{}
				for range width(column) {
					values = append(values, cells[pos].value)
					pos++
				}
				row[i] = values
				if slices.ContainsFunc(values, func(v any) bool { _, ok := v.(skipped); return ok }) {
					row[i] = skipped{}
				}
			} else {
				row[i] = cells[pos].value
				pos++
			}
		}
		if !p.add(row, columns, budget) {
			break
		}
		used++
	}
	return used, iter.Close()
}

// width is the number of scan targets of a column: the driver expands a tuple
// into one per element.
func width(column gocql.ColumnInfo) int {
	if tuple, ok := column.TypeInfo.(gocql.TupleTypeInfo); ok {
		return len(tuple.Elems)
	}
	return 1
}

// read runs a lookup and keeps up to limit rows. It pages by hand, as rows
// does: with automatic paging the driver fetches each next page from inside
// Scan and calls Scan again, one stack frame per page, for as long as the
// server announces pages, even empty ones. A server that keeps announcing
// pages ends the lookup after maxPages requests.
func (c *client) read(q string, limit int, values ...any) ([]object, error) {
	p := page{decoding: decoding{left: maxLookup, frame: math.MaxInt64, lookup: true}}
	out := []object{}
	var state []byte
	for range maxPages {
		iter := c.session.Query(q, values...).Consistency(gocql.LocalOne).PageSize(min(limit-len(p.rows), 1000)).PageState(state).NoSkipMetadata().IterContext(c.ctx)
		next := slices.Clone(iter.PageState())
		// A lookup has no cursor to end at a change of columns, so the rows
		// of every page are named after that page's own columns.
		p.columns = describeColumns(iter.Columns())
		from := len(p.rows)
		if _, err := c.collect(iter, &p, 0, limit, maxLookup); err != nil {
			if errors.Is(err, badCell) {
				return nil, badCell
			}
			return nil, c.refused(queryError)
		}
		if p.full {
			return nil, tooMuch
		}
		out = append(out, page{columns: p.columns, rows: p.rows[from:]}.records()...)
		if len(next) == 0 || len(p.rows) >= limit {
			return out, nil
		}
		state = next
	}
	return nil, tooManyPages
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
		p, err := c.send(a, false)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		return changeResult(a, p)
	}
	pos, err := c.openCursor(a)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	limit := max(1, min(20000, c.limits.MaxRows, integer(a.args["limit"], 100)))
	p, next, err := c.rows(a, pos, limit)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	return c.tableResult(a, p, next)
}
func (c *client) tableResult(a action, p page, next *cursor) (gpp.ToolResult, error) {
	rows := make([]any, len(p.rows))
	for i, row := range p.rows {
		rows[i] = row
	}
	table := &gpp.Table{Columns: p.columns, Rows: rows}
	if next != nil {
		if c.w.Seal == nil {
			return gpp.ToolResult{}, worker.PublicError("Could not issue a cursor.")
		}
		id, err := c.w.Seal(c.ctx, purpose, raw(next), 86400)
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
	out := gpp.ToolResult{Table: table, StructuredContent: raw(facts), Truncated: p.full}
	if p.full {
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
			if p.full {
				message += ". The current row is cut to fit the size limit: select fewer of its columns to see the rest."
			}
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
	r := result(out, message)
	if p.full {
		r.Truncated, r.TruncatedReason = true, "size_limit"
	}
	return r, nil
}
func result(out object, message string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: raw(out), Content: []gpp.Content{gpp.TextContent(message)}}
}
