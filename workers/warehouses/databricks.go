package warehouses

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (s *databricks) auth(r *request) error {
	if s.token != "" {
		return nil
	}
	if s.Auth.Method == "token" {
		v, e := r.secret("/auth/token")
		s.token = v
		return e
	}
	secret, e := r.secret("/auth/clientSecret")
	if e != nil {
		return e
	}
	basic := base64.StdEncoding.EncodeToString([]byte(s.Auth.ClientID + ":" + secret))
	if r.session.Taint != nil && r.session.Taint(basic) != nil {
		return failed
	}
	h := http.Header{"Authorization": {"Basic " + basic}, "Content-Type": {"application/x-www-form-urlencoded"}}
	p, _, e := r.send(r.ctx, "POST", s.Host+"/oidc/v1/token", "grant_type=client_credentials&scope=all-apis", h)
	if e != nil {
		return e
	}
	token := str(p["access_token"])
	if token == "" || r.session.Taint != nil && r.session.Taint(token) != nil {
		return failed
	}
	s.token = token
	return nil
}
func (s *databricks) api(r *request, path string, body obj) (obj, error) {
	if e := s.auth(r); e != nil {
		return nil, e
	}
	method, data := "GET", ""
	if body != nil {
		method = "POST"
		data = string(raw(body))
	}
	p, _, e := r.send(r.ctx, method, s.Host+path, data, jsonHeaders(s.token))
	return p, e
}
func (s *databricks) warehouseAction(r *request) error {
	data, e := s.api(r, warehouseAPI+"/"+s.WarehouseID, nil)
	if e != nil {
		return e
	}
	state := "STOPPED"
	if get(r.args, "action") == "stop" {
		state = "RUNNING"
	}
	if str(data["id"]) != s.WarehouseID || str(data["state"]) != state {
		return worker.PublicError("The SQL warehouse is no longer in the required state.")
	}
	return nil
}
func (s *databricks) prepare(r *request, v *gpp.ActionPreview) error {
	v.Fields = append(v.Fields, gpp.ActionField{Label: "Warehouse", Value: s.WarehouseID})
	if r.op == "warehouse_action" {
		return s.warehouseAction(r)
	}
	return nil
}
func (s *databricks) run(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	switch r.op {
	case "list_catalogs", "list_schemas", "list_tables":
		return s.list(r)
	case "describe_table":
		return s.describeTable(r)
	case "warehouse_action":
		if e := s.warehouseAction(r); e != nil {
			return empty, e
		}
		action := get(r.args, "action")
		if _, e := s.api(r, warehouseAPI+"/"+s.WarehouseID+"/"+action, obj{}); e != nil {
			return empty, e
		}
		return result(obj{"warehouse": s.WarehouseID, "requested": action}, "Requested warehouse "+action+"."), nil
	}
	pos, e := r.position()
	if e != nil {
		return empty, e
	}
	data, e := s.statement(r, pos.ID, r.sql.text, r.sql.write, true)
	if e != nil {
		return empty, e
	}
	pos.ID = str(data["statement_id"])
	if r.sql.write {
		out := obj{"committed": true, "statement": r.sql.kind, "statementId": pos.ID, "target": r.sql.target}
		cols := array(object(object(data["manifest"])["schema"])["columns"])
		rows := array(object(data["result"])["data_array"])
		if len(rows) > 0 {
			row := array(rows[0])
			for i, v := range cols {
				if i >= len(row) {
					break
				}
				key := map[string]string{"num_affected_rows": "rowsAffected", "num_inserted_rows": "rowsInserted", "num_deleted_rows": "rowsDeleted", "num_updated_rows": "rowsUpdated"}[str(object(v)["name"])]
				if key != "" {
					out[key] = integer(fmt.Sprint(row[i]))
				}
			}
		}
		return result(out, "The change was committed."), nil
	}
	return s.page(r, pos, data)
}
func (s *databricks) get(r *request, id string) (obj, error) {
	if !dbxID.MatchString(id) {
		return nil, invalidCursor
	}
	p, e := s.api(r, statementAPI+"/"+id, nil)
	if e == nil && str(p["statement_id"]) != id {
		return nil, malformed
	}
	return p, e
}
func (s *databricks) status(r *request, id string) (obj, error) {
	p, e := s.get(r, id)
	if e != nil {
		return nil, e
	}
	state := str(object(p["status"])["state"])
	switch state {
	case "PENDING":
		state = "QUEUED"
	case "RUNNING", "SUCCEEDED", "FAILED":
	case "CANCELED":
		state = "CANCELLED"
	default:
		state = "UNKNOWN"
	}
	return obj{"state": state}, nil
}
func (s *databricks) cancel(r *request, id string) error {
	if !dbxID.MatchString(id) {
		return invalid
	}
	_, e := s.api(r, statementAPI+"/"+id+"/cancel", obj{})
	return e
}
func (s *databricks) statement(r *request, id, sql string, write, track bool) (obj, error) {
	var data obj
	var e error
	if id != "" {
		data, e = s.get(r, id)
	} else {
		wait := int64(0)
		if d, ok := r.ctx.Deadline(); ok {
			wait = min(50, (time.Until(d).Milliseconds()-2000)/1000)
		}
		if wait < 5 {
			wait = 0
		}
		body := obj{"warehouse_id": s.WarehouseID, "statement": sql, "disposition": "INLINE", "format": "JSON_ARRAY", "wait_timeout": fmt.Sprintf("%ds", wait), "on_wait_timeout": "CONTINUE"}
		if s.Catalog != "" {
			body["catalog"] = s.Catalog
		}
		if s.Schema != "" {
			body["schema"] = s.Schema
		}
		if len(s.parameters) > 0 {
			body["parameters"] = s.parameters
		}
		if !write {
			n := r.limits.MaxRows
			if n <= 0 {
				n = 100
			}
			body["row_limit"] = int64(n) * 10
			body["byte_limit"] = 8 << 20
			if wait > 0 {
				body["on_wait_timeout"] = "CANCEL"
			}
		}
		data, e = s.api(r, statementAPI, body)
		if e == nil {
			id = str(data["statement_id"])
			if !dbxID.MatchString(id) {
				return nil, malformed
			}
			if track {
				r.submitted(id)
			}
		}
	}
	for e == nil {
		switch str(object(data["status"])["state"]) {
		case "SUCCEEDED":
			return data, nil
		case "PENDING", "RUNNING":
			if e = pause(r.ctx, 200*time.Millisecond); e == nil {
				data, e = s.get(r, id)
			}
		case "CANCELED", "FAILED", "CLOSED":
			return nil, worker.PublicError("The Databricks SQL statement did not succeed.")
		default:
			return nil, malformed
		}
	}
	if write {
		return nil, worker.PublicError("The change could not be confirmed. Check job status before retrying.")
	}
	if id != "" && r.ctx.Err() != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
		defer cancel()
		cleanup := *r
		cleanup.ctx = ctx
		_ = s.cancel(&cleanup, id)
	}
	return nil, e
}
func (s *databricks) page(r *request, pos position, data obj) (gpp.ToolResult, error) {
	manifest := object(data["manifest"])
	facts := obj{"statement": pos.ID}
	if n := manifest["total_row_count"]; n != nil {
		facts["totalRows"] = n
	}
	if n := manifest["total_byte_count"]; n != nil {
		facts["resultBytes"] = n
	}
	if manifest["truncated"] == true {
		facts["cut"] = "Databricks kept only the first rows within its row or byte limit."
	}
	columns := []gpp.Column{}
	var types []string
	for _, v := range array(object(manifest["schema"])["columns"]) {
		c := object(v)
		typ := str(c["type_text"])
		if typ == "" {
			typ = str(c["type_name"])
		}
		columns = append(columns, gpp.Column{Name: str(c["name"]), Type: typ})
		types = append(types, str(c["type_name"]))
	}
	fetch := func(index int) (chunk, error) {
		p := object(data["result"])
		if number(manifest["total_row_count"], -1) == 0 || number(manifest["total_chunk_count"], -1) == 0 {
			return chunk{next: -1}, nil
		}
		if array(p["data_array"]) == nil || number(p["chunk_index"], 0) != index {
			var e error
			p, e = s.api(r, statementAPI+"/"+pos.ID+"/result/chunks/"+strconv.Itoa(index), nil)
			if e != nil {
				return chunk{}, e
			}
		}
		if array(p["data_array"]) == nil || number(p["chunk_index"], index) != index {
			return chunk{}, malformed
		}
		return chunk{data: array(p["data_array"]), next: number(p["next_chunk_index"], -1)}, nil
	}
	convert := func(row []any) ([]any, error) {
		for i, v := range row {
			if v == nil {
				continue
			}
			text := fmt.Sprint(v)
			switch types[i] {
			case "BYTE", "SHORT", "INT", "LONG", "BIGINT", "TINYINT", "SMALLINT", "INTEGER":
				row[i] = integer(text)
			case "FLOAT", "REAL", "DOUBLE":
				row[i] = numeric(text)
			case "BOOLEAN":
				row[i] = strings.EqualFold(text, "true")
			case "TIMESTAMP", "TIMESTAMP_NTZ":
				row[i] = timestamp(text)
			case "BINARY":
				if b, e := base64.StdEncoding.DecodeString(text); e == nil {
					row[i] = binaryPreview(b)
				}
			case "ARRAY", "MAP", "STRUCT", "VARIANT":
				var structured any
				if (r.limits.MaxCellChars <= 0 || len(text) <= r.limits.MaxCellChars) && decode([]byte(text), &structured) == nil {
					row[i] = structured
				} else {
					row[i] = clip(text, r.limits.MaxCellChars)
				}
			default:
				row[i] = clip(text, r.limits.MaxCellChars)
			}
		}
		return row, nil
	}
	return r.page(pos, columns, facts, 5, fetch, convert)
}

func dbxInfo(data obj, field, name string) obj {
	o := obj{field: name}
	kind := ""
	if field == "catalog" {
		kind = str(data["catalog_type"])
	}
	if field == "table" {
		kind = str(data["table_type"])
		if kind == "" {
			kind = "TABLE"
		}
	}
	if kind != "" {
		o["kind"] = strings.ToLower(strings.ReplaceAll(kind, "_", " "))
	}
	if format := str(data["data_source_format"]); format != "" {
		o["format"] = strings.ToLower(format)
	}
	if comment := str(data["comment"]); comment != "" {
		o["comment"] = clip(comment, 2000)
	}
	return o
}
func (s *databricks) list(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	pos, e := r.position()
	if e != nil {
		return empty, e
	}
	field := strings.TrimPrefix(r.op, "list_")
	catalog, schema := s.location(r)
	o := obj{}
	values := url.Values{"max_results": {strconv.Itoa(r.limit(50, 50))}}
	if field != "catalogs" {
		values.Set("catalog_name", catalog)
		o["catalog"] = catalog
	}
	if field == "tables" {
		values.Set("schema_name", schema)
		o = obj{"schema": catalog + "." + schema}
	}
	rows := []obj{}
	for page := 0; page < 5; page++ {
		if pos.ID != "" {
			values.Set("page_token", pos.ID)
		}
		p, e := s.api(r, unityAPI+field+"?"+values.Encode(), nil)
		if e != nil {
			return empty, e
		}
		for _, v := range array(p[field]) {
			data := object(v)
			name := str(data["name"])
			if name == "" {
				continue
			}
			if field == "catalogs" && !matches(s.Catalogs, name) || field == "schemas" && !s.allowed(catalog, name) {
				continue
			}
			rows = append(rows, dbxInfo(data, strings.TrimSuffix(field, "s"), name))
		}
		pos.ID = get(p, "next_page_token")
		if len(rows) > 0 || pos.ID == "" {
			break
		}
	}
	if pos.ID != "" {
		o["nextCursor"], e = r.seal(pos)
		if e != nil {
			return empty, e
		}
	}
	o[field] = rows
	return result(o, fmt.Sprintf("%d %s.", len(rows), field)), nil
}
func (s *databricks) describeTable(r *request) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	name, e := s.describeName(get(r.args, "table"))
	if e != nil {
		return empty, e
	}
	p, e := s.api(r, unityAPI+"tables/"+url.PathEscape(name), nil)
	if e != nil {
		return empty, e
	}
	o := dbxInfo(p, "table", name)
	cols := []obj{}
	var partitions []string
	for _, v := range array(p["columns"]) {
		col := object(v)
		n := str(col["name"])
		typ := str(col["type_text"])
		if typ == "" {
			typ = str(col["type_name"])
		}
		info := dbxInfo(col, "name", n)
		info["type"] = typ
		info["nullable"] = col["nullable"] != false
		if col["partition_index"] != nil {
			partitions = append(partitions, n)
		}
		cols = append(cols, info)
	}
	o["columns"] = cols
	if len(partitions) > 0 {
		o["partitionedBy"] = partitions
	}
	if text := str(p["view_definition"]); text != "" {
		o["viewQuery"] = clip(text, 8000)
	}
	return result(o, name), nil
}
