package google

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// spElement caps the raw bytes of one streamed message, so the decoder stops
// buffering and each message is priced before it is built. Spanner splits
// large values into chunked messages far below it.
const spElement = 32 << 20

const spTooLarge = worker.PublicError("A Spanner result message is larger than 32 MiB. Narrow the query or select fewer columns.")

// spValue caps the raw bytes of the messages that carry one chunked value.
// Spanner keeps a cell under 10 MiB, so a value spread over more is not a real
// answer, and joining it would copy it again with every message.
const spValue = 64 << 20

const spValueTooLarge = worker.PublicError("A Spanner value is larger than 64 MiB. Narrow the query or select fewer columns.")

// window lets a decoder read its input only up to an absolute offset. It
// remembers a refusal, which Decoder.More may report as the end of the array.
type window struct {
	r           io.Reader
	read, until int64
	full        bool
}

func (w *window) Read(p []byte) (int, error) {
	if w.read >= w.until {
		w.full = true
		return 0, spTooLarge
	}
	p = p[:min(int64(len(p)), w.until-w.read)]
	n, e := w.r.Read(p)
	w.read += int64(n)
	return n, e
}

// Spanner returns arrays of PartialResultSet messages. The emulator encodes
// one object per line, wrapped in {"result": ...}.
func joinValue(a, b any, depth int) (any, error) {
	if depth > 32 {
		return nil, malformed
	}
	if l, ok := a.(string); ok {
		if right, ok := b.(string); ok {
			return l + right, nil
		}
		return nil, malformed
	}
	l, right := array(a), array(b)
	if l == nil || right == nil {
		return nil, malformed
	}
	if len(l) > 0 && len(right) > 0 {
		_, u := l[len(l)-1].(string)
		_, v := right[0].(string)
		if u && v || array(l[len(l)-1]) != nil && array(right[0]) != nil {
			value, e := joinValue(l[len(l)-1], right[0], depth+1)
			if e != nil {
				return nil, e
			}
			l[len(l)-1] = value
			right = right[1:]
		}
	}
	return append(l, right...), nil
}

type streamResult struct {
	metadata, stats obj
	fields          []any
	table           *gpp.Table
	count           int64
	cut             string
}

func (s *spanner) stream(r *request, body obj, skip int64, profile bool) (streamResult, error) {
	out := streamResult{table: &gpp.Table{Rows: []any{}, Columns: []gpp.Column{}}}
	resp, e := r.do("POST", s.session+":executeStreamingSql", body)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out, worker.PublicError("Spanner could not stream the query. Check the SQL and snapshot age.")
	}
	reader := bufio.NewReader(io.LimitReader(resp.Body, 512<<20))
	for {
		p, e := reader.Peek(1)
		if e != nil {
			return out, malformed
		}
		if !strings.ContainsRune(" \r\n\t", rune(p[0])) {
			break
		}
		_, _ = reader.ReadByte()
	}
	p, _ := reader.Peek(1)
	list := p[0] == '['
	input := &window{r: reader, until: spElement}
	d := json.NewDecoder(input)
	if list {
		if _, e = d.Token(); e != nil {
			return out, malformed
		}
	}
	limit := r.limit(100, 10000)
	used := 0
	var pending []any
	chunked := false
	joined := 0
	for {
		// The next message may take spElement bytes from where the last ended.
		input.until = d.InputOffset() + spElement
		if !d.More() {
			break
		}
		var item json.RawMessage
		if d.Decode(&item) != nil {
			if input.full {
				return out, spTooLarge
			}
			return out, malformed
		}
		var envelope obj
		if e := decode(item, &envelope); e != nil {
			return out, e
		}
		if envelope["error"] != nil {
			return out, failed
		}
		message := envelope
		if object(envelope["result"]) != nil {
			message = object(envelope["result"])
		}
		if out.metadata == nil && message["metadata"] != nil {
			out.metadata = object(message["metadata"])
			out.fields = array(at(out.metadata, "rowType", "fields"))
			out.table.Columns = spColumns(out.fields)
		}
		if message["stats"] != nil {
			out.stats = object(message["stats"])
		}
		values := array(message["values"])
		if len(values) == 0 {
			continue
		}
		width := len(out.fields)
		if width == 0 {
			return out, malformed
		}
		fresh := !chunked
		if chunked {
			if len(pending) == 0 {
				return out, malformed
			}
			if joined += len(item); joined > spValue {
				return out, spValueTooLarge
			}
			v, e := joinValue(pending[len(pending)-1], values[0], 0)
			if e != nil {
				return out, e
			}
			pending[len(pending)-1] = v
			values = values[1:]
		}
		// A message that ends in a chunk starts a new value unless the chunk is the
		// value it continued.
		fresh = fresh || len(values) > 0
		pending = append(pending, values...)
		if chunked = message["chunkedValue"] == true; chunked && fresh {
			joined = len(item)
		}
		complete := len(pending)
		if chunked {
			complete--
		}
		for complete >= width {
			row := pending[:width]
			pending = pending[width:]
			complete -= width
			out.count++
			if profile || out.count <= skip {
				continue
			}
			if len(out.table.Rows) >= limit {
				out.cut = "row_limit"
				return out, nil
			}
			cells := make([]any, width)
			for i, v := range row {
				cells[i] = spCell(v, object(at(out.fields[i], "type")), 0, r.limits.MaxCellChars)
			}
			used += len(raw(cells))
			if used > r.budget() && len(out.table.Rows) > 0 {
				out.cut = "size_limit"
				return out, nil
			}
			out.table.Rows = append(out.table.Rows, cells)
		}
	}
	// Without this, a refusal met while looking for the next message would end
	// a stream of separate objects early as if it were complete.
	if input.full {
		return out, spTooLarge
	}
	if list {
		if _, e = d.Token(); e != nil {
			return out, malformed
		}
	}
	if len(pending) > 0 || chunked || out.metadata == nil {
		return out, malformed
	}
	return out, nil
}
func spColumns(fields []any) []gpp.Column {
	cols := []gpp.Column{}
	for _, v := range fields {
		kind := text(v, "type", "code")
		if kind == "ARRAY" {
			kind = "ARRAY<" + text(v, "type", "arrayElementType", "code") + ">"
		}
		cols = append(cols, gpp.Column{Name: text(v, "name"), Type: kind})
	}
	return cols
}
func spCell(value any, typ obj, depth, limit int) any {
	if value == nil || depth > 15 {
		return nil
	}
	switch str(typ["code"]) {
	case "ARRAY":
		a := array(value)
		for i, v := range a {
			a[i] = spCell(v, object(typ["arrayElementType"]), depth+1, limit)
		}
		return a
	case "STRUCT":
		a := array(value)
		o := obj{}
		for i, field := range array(at(typ, "structType", "fields")) {
			if i >= len(a) {
				break
			}
			a[i] = spCell(a[i], object(at(field, "type")), depth+1, limit)
			if n := text(field, "name"); n != "" {
				o[n] = a[i]
			}
		}
		if len(o) == len(a) {
			return o
		}
		return a
	case "INT64", "ENUM":
		return integer(value)
	case "BOOL":
		return value == true || str(value) == "true"
	case "BYTES", "PROTO":
		return bytesValue(str(value))
	case "FLOAT64", "FLOAT32":
		return value
	}
	if s, ok := value.(string); ok {
		return clip(s, limit)
	}
	return value
}
func (s *spanner) read(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pos, e := r.open()
	if e != nil {
		return empty, e
	}
	skip := num(pos["index"], 0)
	snapshot := str(pos["ts"])
	if skip < 0 || skip > 100000 || pos != nil && snapshot == "" {
		return empty, badCursor
	}
	ro := obj{"strong": true, "returnReadTimestamp": true}
	if snapshot != "" {
		delete(ro, "strong")
		ro["readTimestamp"] = snapshot
	}
	body := obj{"sql": r.args["sql"], "transaction": obj{"singleUse": obj{"readOnly": ro}}, "requestOptions": obj{"requestTag": "gaterook-read"}}
	if e = s.bind(body, r.args["parameters"]); e != nil {
		return empty, e
	}
	if r.op == "explain" {
		mode := str(r.args["mode"])
		if mode == "" {
			mode = "plan"
		}
		body["queryMode"] = strings.ToUpper(mode)
		body["requestOptions"] = obj{"requestTag": "gaterook-" + mode}
		var res streamResult
		if mode == "plan" {
			delete(ro, "returnReadTimestamp")
			data, e := r.api("POST", s.session+":executeSql", body)
			if e != nil {
				return empty, e
			}
			res.metadata = object(data["metadata"])
			res.fields = array(at(data, "metadata", "rowType", "fields"))
			res.stats = object(data["stats"])
		} else {
			res, e = s.stream(r, body, 0, true)
			if e != nil {
				return empty, e
			}
		}
		return s.explain(r, res, mode), nil
	}
	data, e := s.stream(r, body, skip, false)
	if e != nil {
		return empty, e
	}
	if ts := text(data.metadata, "transaction", "readTimestamp"); ts != "" {
		snapshot = ts
	}
	facts := obj{}
	if snapshot != "" {
		facts["readTimestamp"] = snapshot
		if data.cut != "" && skip+int64(len(data.table.Rows)) <= 100000 {
			data.table.NextCursor, e = r.seal(obj{"index": skip + int64(len(data.table.Rows)), "ts": snapshot})
			if e != nil {
				return empty, e
			}
		}
	}
	return gpp.ToolResult{Table: data.table, StructuredContent: raw(facts), Truncated: data.cut != "", TruncatedReason: data.cut}, nil
}
func (s *spanner) explain(r *request, res streamResult, mode string) gpp.ToolResult {
	cols := spColumns(res.fields)
	out := obj{"mode": mode, "dialect": s.dialectName(), "columns": cols[:min(len(cols), 200)]}
	if mode == "profile" {
		out["stats"] = res.stats["queryStats"]
		out["rowsReturned"] = res.count
		out["readTimestamp"] = at(res.metadata, "transaction", "readTimestamp")
	}
	plan := object(res.stats["queryPlan"])
	ops := []obj{}
	scans := []obj{}
	counts := map[string]int{}
	unions := 0
	nodes := array(plan["planNodes"])
	for i, v := range nodes {
		n := object(v)
		name := str(n["displayName"])
		counts[name]++
		if strings.Contains(name, "Distributed Union") {
			unions++
		}
		if len(ops) >= 200 {
			continue
		}
		op := obj{"index": num(n["index"], int64(i)), "operator": name, "children": n["childLinks"]}
		if m := object(n["metadata"]); m != nil {
			op["properties"] = m
			if v := m["estimated_rows"]; v != nil {
				op["estimatedRows"] = v
			}
			if strings.Contains(name, "Scan") {
				scan := obj{"type": m["scan_type"], "target": m["scan_target"], "fullScan": m["full_scan"] == true || m["full_scan"] == "true"}
				op["scan"] = scan
				scans = append(scans, scan)
			}
		}
		ops = append(ops, op)
	}
	out["nodes"] = len(nodes)
	out["operators"] = ops
	out["scans"] = scans
	out["operatorCounts"] = counts
	out["distributedUnions"] = unions
	if len(nodes) > len(ops) {
		out["moreOperators"] = len(nodes) - len(ops)
	}
	if v := plan["indexAdvice"]; v != nil {
		out["indexAdvice"] = v
	}
	fits := len(raw(plan))+len(raw(out)) < r.budget()
	if fits {
		out["plan"] = plan
	}
	out["truncated"] = !fits || len(nodes) > len(ops)
	return result(out, "Spanner query "+mode+".")
}
