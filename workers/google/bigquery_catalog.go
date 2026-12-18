package google

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

func (r *request) projectSuggestions(scope gpp.SuggestScope) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if r.emulator != "" {
		return out
	}
	if scope != gpp.SuggestScopeService {
		if project, _, ok := r.auth.Local(r.ctx, r.s); ok && project != "" {
			f := options([]string{project}, "Google credentials")
			f.Value = project
			out.Fields["/project"] = f
		}
		return out
	}
	req := *r
	req.scope = "https://www.googleapis.com/auth/cloud-platform"
	p, e := req.api("GET", "https://cloudresourcemanager.googleapis.com/v3/projects:search?pageSize=200", nil)
	if e != nil {
		return out
	}
	var projects []string
	for _, v := range array(p["projects"]) {
		if n := text(v, "projectId"); n != "" {
			projects = append(projects, n)
		}
	}
	out.Fields["/project"] = options(projects, "Google Cloud")
	return out
}
func bqKind(v any) string {
	if str(v) == "" {
		return "table"
	}
	return strings.ToLower(strings.ReplaceAll(str(v), "_", " "))
}
func (b *bigquery) list(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pos, e := r.open()
	if e != nil {
		return empty, e
	}
	collection := strings.TrimPrefix(r.op, "list_")
	endpoint := b.base + "/datasets"
	o := obj{"project": b.project}
	if collection != "datasets" {
		endpoint = bqAPI + url.PathEscape(b.target[0]) + "/datasets/" + b.target[1] + "/" + collection
		o = obj{"dataset": strings.Join(b.target, ".")}
	}
	v := url.Values{"maxResults": {strconv.Itoa(r.limit(100, 1000))}}
	if token := str(pos["page"]); token != "" {
		v.Set("pageToken", token)
	}
	p, e := r.api("GET", endpoint+"?"+v.Encode(), nil)
	if e != nil {
		return empty, e
	}
	rows := []obj{}
	for _, item := range array(p[collection]) {
		switch collection {
		case "datasets":
			id := text(item, "datasetReference", "datasetId")
			project := text(item, "datasetReference", "projectId")
			if project == "" {
				project = b.project
			}
			if !b.allowed(project, id) {
				continue
			}
			row := obj{"dataset": id}
			if location := text(item, "location"); location != "" {
				row["location"] = location
			}
			rows = append(rows, row)
		case "tables":
			rows = append(rows, obj{"table": text(item, "tableReference", "tableId"), "kind": bqKind(at(item, "type"))})
		case "routines", "models":
			k := strings.TrimSuffix(collection, "s")
			typ := text(item, k+"Type")
			if typ == "" {
				typ = "UNKNOWN"
			}
			row := obj{"name": text(item, k+"Reference", k+"Id"), "type": typ}
			if lang := text(item, "language"); lang != "" {
				row["language"] = lang
			}
			rows = append(rows, row)
		}
	}
	if page := str(p["nextPageToken"]); page != "" {
		o["nextCursor"], e = r.seal(obj{"page": page})
		if e != nil {
			return empty, e
		}
	}
	o[collection] = rows
	return result(o, fmt.Sprintf("%d %s.", len(rows), collection)), nil
}
func bqColumn(v any) gpp.Column {
	kind := text(v, "type")
	if text(v, "mode") == "REPEATED" {
		kind = "ARRAY<" + kind + ">"
	}
	return gpp.Column{Name: text(v, "name"), Type: kind}
}
func bqColumns(fields []any) []gpp.Column {
	cols := []gpp.Column{}
	for _, v := range fields {
		cols = append(cols, bqColumn(v))
	}
	return cols
}
func bqFields(fields []any, depth int) []obj {
	out := []obj{}
	for _, v := range fields {
		col := bqColumn(v)
		o := obj{"name": col.Name, "type": col.Type, "nullable": text(v, "mode") != "REQUIRED"}
		if d := text(v, "description"); d != "" {
			o["description"] = clip(d, 500)
		}
		if nested := array(at(v, "fields")); nested != nil && depth < 16 {
			o["fields"] = bqFields(nested, depth+1)
		}
		out = append(out, o)
	}
	return out
}
func bqCell(value any, field obj, depth, limit int, repeated bool) any {
	if value == nil {
		return nil
	}
	if depth > 16 {
		return "…"
	}
	if !repeated && str(field["mode"]) == "REPEATED" {
		out := []any{}
		for _, v := range array(value) {
			out = append(out, bqCell(at(v, "v"), field, depth+1, limit, true))
		}
		return out
	}
	s := fmt.Sprint(value)
	switch str(field["type"]) {
	case "RECORD", "STRUCT":
		cells := array(at(value, "f"))
		out := obj{}
		for i, f := range array(field["fields"]) {
			if i >= len(cells) {
				break
			}
			out[text(f, "name")] = bqCell(at(cells[i], "v"), object(f), depth+1, limit, false)
		}
		return out
	case "INT64", "INTEGER":
		return integer(s)
	case "FLOAT", "FLOAT64":
		if json.Valid([]byte(s)) && s != "" && strings.ContainsRune("-0123456789", rune(s[0])) {
			return json.Number(s)
		}
	case "BOOLEAN", "BOOL":
		return strings.EqualFold(s, "true")
	case "TIMESTAMP":
		if n, e := strconv.ParseInt(s, 10, 64); e == nil {
			return time.UnixMicro(n).UTC().Format(time.RFC3339Nano)
		}
	case "BYTES":
		return bytesValue(s)
	}
	return clip(s, limit)
}
func bqPage(r *request, p obj, fields []any, skip, limit int) (*gpp.Table, bool, error) {
	table := &gpp.Table{Columns: bqColumns(fields), Rows: []any{}}
	used := 0
	for i, v := range array(p["rows"]) {
		if i < skip {
			continue
		}
		if len(table.Rows) >= limit {
			return table, false, nil
		}
		cells := array(at(v, "f"))
		if len(cells) != len(fields) {
			return nil, false, malformed
		}
		row := []any{}
		for j, cell := range cells {
			row = append(row, bqCell(at(cell, "v"), object(fields[j]), 0, r.limits.MaxCellChars, false))
		}
		used += len(raw(row))
		if used > r.budget() && len(table.Rows) > 0 {
			return table, true, nil
		}
		table.Rows = append(table.Rows, row)
	}
	return table, false, nil
}
func (b *bigquery) table(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pos, e := r.open()
	if e != nil {
		return empty, e
	}
	n := b.target
	endpoint := bqAPI + url.PathEscape(n[0]) + "/datasets/" + n[1] + "/tables/" + url.PathEscape(n[2])
	meta, e := r.api("GET", endpoint, nil)
	if e != nil {
		return empty, e
	}
	o := obj{"table": strings.Join(n, "."), "kind": bqKind(meta["type"])}
	fields := array(at(meta, "schema", "fields"))
	if r.op == "describe_table" {
		o["columns"] = bqFields(fields, 0)
		if d := str(meta["description"]); d != "" {
			o["description"] = clip(d, 2000)
		}
		for k, name := range map[string]string{"numRows": "rows", "numBytes": "bytes"} {
			if v := meta[k]; v != nil {
				o[name] = integer(v)
			}
		}
		if p := object(meta["timePartitioning"]); p != nil {
			f := str(p["field"])
			if f == "" {
				f = "_PARTITIONTIME"
			}
			o["partitioning"] = str(p["type"]) + " on " + f
		} else if p := object(meta["rangePartitioning"]); p != nil {
			o["partitioning"] = "RANGE on " + str(p["field"])
		}
		if meta["requirePartitionFilter"] == true || at(meta, "timePartitioning", "requirePartitionFilter") == true {
			o["requiresPartitionFilter"] = true
		}
		if cluster := array(at(meta, "clustering", "fields")); cluster != nil {
			o["clustering"] = cluster
		}
		if view := text(meta, "view", "query"); view != "" {
			o["viewQuery"] = clip(view, 8000)
		}
		return result(o, str(o["table"])), nil
	}
	if o["kind"] != "table" && o["kind"] != "snapshot" && o["kind"] != "clone" {
		return empty, denied
	}
	limit := r.limit(100, 100000)
	skip := int(num(pos["skip"], 0))
	v := url.Values{"maxResults": {strconv.Itoa(min(skip+limit, 100000))}, "formatOptions.useInt64Timestamp": {"true"}}
	if requested := array(r.args["fields"]); len(requested) > 0 {
		wanted := map[string]bool{}
		for _, f := range requested {
			wanted[strings.ToLower(str(f))] = true
		}
		var selected []any
		var names []string
		for _, f := range fields {
			name := text(f, "name")
			if key := strings.ToLower(name); wanted[key] {
				selected = append(selected, f)
				names = append(names, name)
				delete(wanted, key)
			}
		}
		if len(wanted) > 0 || len(strings.Join(names, ",")) > 8000 {
			return empty, invalid
		}
		fields = selected
		v.Set("selectedFields", strings.Join(names, ","))
	}
	token := str(pos["page"])
	if token != "" {
		v.Set("pageToken", token)
	}
	page, e := r.api("GET", endpoint+"/data?"+v.Encode(), nil)
	if e != nil {
		return empty, e
	}
	table, cut, e := bqPage(r, page, fields, skip, limit)
	if e != nil {
		return empty, e
	}
	o["totalRows"] = num(page["totalRows"], 0)
	if skip+len(table.Rows) < len(array(page["rows"])) {
		table.NextCursor, e = r.seal(obj{"page": token, "skip": skip + len(table.Rows)})
	} else if next := str(page["pageToken"]); next != "" {
		table.NextCursor, e = r.seal(obj{"page": next})
	}
	if e != nil {
		return empty, e
	}
	out := gpp.ToolResult{Table: table, StructuredContent: raw(o)}
	if cut {
		out.Truncated = true
		out.TruncatedReason = "size_limit"
	}
	return out, nil
}
