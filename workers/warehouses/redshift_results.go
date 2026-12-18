package warehouses

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (c *redshift) list(r *request, p awsPosition) (gpp.ToolResult, error) {
	req := c.target()
	req["MaxResults"] = min(1000, max(1, number(r.args["limit"], 100)))
	op, key, filter := "ListSchemas", "Schemas", "SchemaPattern"
	out := obj{"database": c.database}
	if r.op == "list_tables" {
		op, key, filter = "ListTables", "Tables", "TablePattern"
		out = obj{"schema": c.schema}
		req["SchemaPattern"] = c.schema
	}
	if pattern, ok := r.args["pattern"].(string); ok {
		req[filter] = pattern
	}
	if p.Token != "" {
		req["NextToken"] = p.Token
	}
	data, e := c.rpc(r, op, c.policy("read"), req, false)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	rows := []any{}
	for _, x := range array(data[key]) {
		if key == "Schemas" {
			rows = append(rows, str(x))
			continue
		}
		v := object(x)
		if get(v, "schema") == c.schema {
			rows = append(rows, obj{"table": v["name"], "kind": strings.ToLower(cmp.Or(str(v["type"]), "TABLE"))})
		}
	}
	out[strings.ToLower(key)] = rows
	if p.Token = get(data, "NextToken"); p.Token != "" {
		out["nextCursor"], e = r.awsSeal(rsCursor, p)
		if e != nil {
			return gpp.ToolResult{}, e
		}
	}
	return result(out, fmt.Sprintf("%d %s.", len(rows), strings.ToLower(key))), nil
}
func (c *redshift) columns(r *request) (gpp.ToolResult, error) {
	req := c.target()
	req["Schema"] = c.schema
	req["Table"] = c.table
	req["MaxResults"] = 1000
	name := c.schema + "." + c.table
	var columns []obj
	for page := 0; page < 5; page++ {
		data, e := c.rpc(r, "DescribeTable", c.policy("read"), req, false)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		for _, x := range array(data["ColumnList"]) {
			v := object(x)
			if cmp.Or(get(v, "schemaName"), c.schema) != c.schema || cmp.Or(get(v, "tableName"), c.table) != c.table {
				continue
			}
			typ := get(v, "typeName")
			switch typ {
			case "varchar", "bpchar", "char", "character varying", "character", "varbyte":
				if n := number(v["length"], 0); n > 0 {
					typ += fmt.Sprintf("(%d)", n)
				}
			case "numeric", "decimal":
				if n := number(v["precision"], 0); n > 0 {
					typ += fmt.Sprintf("(%d,%d)", n, number(v["scale"], 0))
				}
			}
			col := obj{"name": v["name"], "type": typ, "nullable": number(v["nullable"], 1) != 0}
			if s := get(v, "columnDefault"); s != "" {
				col["default"] = clip(s, 500)
			}
			columns = append(columns, col)
		}
		if get(data, "NextToken") == "" {
			break
		}
		req["NextToken"] = data["NextToken"]
	}
	if len(columns) == 0 {
		return gpp.ToolResult{}, worker.PublicError("The selected table is not visible to this database user.")
	}
	return result(obj{"table": name, "columns": columns}, fmt.Sprintf("%s has %d columns.", name, len(columns))), nil
}
func (c *redshift) rows(r *request, p awsPosition, facts obj) (gpp.ToolResult, error) {
	var cols []gpp.Column
	return r.awsRows(rsCursor, p, facts, false, func(at awsPosition, _ int) ([]gpp.Column, []any, string, error) {
		req := obj{"Id": at.ID}
		if at.Token != "" {
			req["NextToken"] = at.Token
		}
		data, e := c.rpc(r, "GetStatementResult", c.policy("read"), req, false)
		if e != nil {
			return nil, nil, "", e
		}
		if cols == nil {
			for _, v := range array(data["ColumnMetadata"]) {
				m := object(v)
				cols = append(cols, gpp.Column{Name: cmp.Or(get(m, "label"), str(m["name"])), Type: get(m, "typeName"), SourceSchema: str(m["schemaName"]), SourceTable: str(m["tableName"])})
			}
			if n := awsNumber(data["TotalNumRows"]); n != nil {
				facts["totalRows"] = n
			}
		}
		return cols, array(data["Records"]), get(data, "NextToken"), nil
	}, func(v any, cols []gpp.Column) ([]any, error) {
		row := array(v)
		if len(row) != len(cols) {
			return nil, malformed
		}
		for i, f := range row {
			row[i] = rsCell(object(f), cols[i].Type, r.limits.MaxCellChars)
		}
		return row, nil
	})
}
func rsCell(field obj, typ string, limit int) any {
	if field["isNull"] == true {
		return nil
	}
	if b, ok := field["booleanValue"].(bool); ok {
		return b
	}
	if n, ok := field["longValue"].(json.Number); ok {
		return integer(n.String())
	}
	if n := field["doubleValue"]; n != nil {
		return n
	}
	if b, ok := field["blobValue"].(string); ok {
		if data, e := base64.StdEncoding.DecodeString(b); e == nil {
			return binaryPreview(data)
		}
		return "‹binary›"
	}
	s, ok := field["stringValue"].(string)
	if !ok {
		return nil
	}
	switch strings.ToLower(typ) {
	case "int2", "int4", "int8":
		return integer(s)
	case "timestamp":
		s = timestamp(s)
	case "timestamptz":
		for _, layout := range []string{"2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z07"} {
			if t, e := time.Parse(layout, s); e == nil {
				return t.UTC().Format(time.RFC3339Nano)
			}
		}
	case "super":
		var v any
		if (limit <= 0 || len(s) <= limit) && decode([]byte(s), &v) == nil {
			return rsNested(v, 0)
		}
	}
	return clip(s, limit)
}
func rsNested(v any, depth int) any {
	if depth > 16 {
		return "…"
	}
	switch x := v.(type) {
	case obj:
		for k, y := range x {
			x[k] = rsNested(y, depth+1)
		}
	case []any:
		for i, y := range x {
			x[i] = rsNested(y, depth+1)
		}
	case json.Number:
		if !strings.ContainsAny(x.String(), ".eE") {
			return integer(x.String())
		}
	}
	return v
}
