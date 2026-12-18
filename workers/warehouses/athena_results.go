package warehouses

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/google/uuid"
)

const athenaCursor = "at1."

var athenaWrite = regexp.MustCompile(`(?i)^(INSERT|UPDATE|DELETE|MERGE|UNLOAD|OPTIMIZE|VACUUM|CREATE|DROP|ALTER|MSCK|REPAIR)`)

func (c *athena) run(r *request) (gpp.ToolResult, error) {
	policy, e := c.policy(r, false)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	switch r.op {
	case "list_catalogs", "list_databases", "list_tables":
		return c.list(r, policy)
	case "describe_table":
		return c.describeTable(r, policy)
	}
	pos, e := r.awsPosition(athenaCursor)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if pos.ID != "" {
		if r.sql.write {
			return gpp.ToolResult{}, denied
		}
		return c.rows(r, policy, pos, obj{"queryExecutionId": pos.ID})
	}
	facts := obj{}
	if c.planned != "" {
		inputs, e := c.plan(r, policy)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if len(inputs) > 0 {
			facts["tablesRead"] = inputs[:min(50, len(inputs))]
		}
	}
	if r.sql.write {
		policy, e = c.policy(r, true)
		if e != nil {
			return gpp.ToolResult{}, e
		}
	}
	id, execution, e := c.submit(r, r.sql.text, policy, r.sql.write, true)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	facts["queryExecutionId"] = id
	stats := object(execution["Statistics"])
	if n := awsNumber(stats["DataScannedInBytes"]); n != nil {
		facts["dataScannedBytes"] = n
	}
	if r.sql.write {
		delete(facts, "tablesRead")
		facts["committed"] = true
		facts["statement"] = r.sql.kind
		facts["target"] = r.sql.target
		if resultPage, err := c.page(r, policy, awsPosition{ID: id}, 1); err == nil && number(resultPage["UpdateCount"], 0) > 0 {
			facts["rowsAffected"] = resultPage["UpdateCount"]
		}
		return result(facts, r.sql.kind+" on "+r.sql.target+" completed."), nil
	}
	t, sub := get(execution, "StatementType"), get(execution, "SubstatementType")
	if t == "DDL" && !c.hive || athenaWrite.MatchString(sub) {
		return gpp.ToolResult{}, denied
	}
	if n := awsNumber(stats["EngineExecutionTimeInMillis"]); n != nil {
		facts["engineMs"] = n
	}
	if object(stats["ResultReuseInformation"])["ReusedPreviousResult"] == true {
		facts["reusedResult"] = true
	}
	facts["statementType"] = strings.TrimSpace(t + " " + sub)
	return c.rows(r, policy, awsPosition{ID: id, DML: t == "DML" || !c.hive}, facts)
}

func (c *athena) submit(r *request, sql, policy string, change, record bool) (string, obj, error) {
	token := uuid.NewString()
	if change {
		if r.approvalID == "" {
			return "", nil, denied
		}
		token = approvalToken("gaterook-athena|", r.approvalID)
	}
	scope := obj{"Catalog": c.catalog}
	if c.db != "" {
		scope["Database"] = c.db
	}
	body := obj{"QueryString": sql, "ClientRequestToken": token, "WorkGroup": c.group, "QueryExecutionContext": scope}
	if c.output != "" {
		body["ResultConfiguration"] = obj{"OutputLocation": c.output}
	}
	m, e := c.rpc(r, "StartQueryExecution", policy, body, change)
	if e != nil {
		return "", nil, e
	}
	id := get(m, "QueryExecutionId")
	if id == "" {
		if change {
			return "", nil, awsauth.Unknown
		}
		return "", nil, malformed
	}
	if record {
		r.submitted(id)
	}
	running := true
	defer func() {
		if running {
			r.cancelAWS(func(r *request, id string) error {
				_, e := c.rpc(r, "StopQueryExecution", policy, obj{"QueryExecutionId": id}, true)
				return e
			}, id)
		}
	}()
	for delay := 100 * time.Millisecond; ; delay = min(time.Second, delay*2) {
		if r.ctx.Err() != nil || awsTimeLeft(r.ctx) <= time.Second {
			return "", nil, awsWaitError(change)
		}
		ctx, cancel := context.WithTimeout(r.ctx, awsTimeLeft(r.ctx)-time.Second)
		res, e := c.Call(ctx, r.session, "GetQueryExecution", policy, obj{"QueryExecutionId": id}, false)
		cancel()
		if e != nil {
			if change {
				return "", nil, awsauth.Unknown
			}
			return "", nil, e
		}
		exec := object(res["QueryExecution"])
		if other := get(exec, "QueryExecutionId"); other != "" && other != id {
			return "", nil, denied
		}
		if group := get(exec, "WorkGroup"); group != "" && group != c.group {
			return "", nil, denied
		}
		status := athenaSnapshot(exec)
		if record {
			r.observeAWS(id, status)
		}
		switch status["state"] {
		case "SUCCEEDED":
			running = false
			return id, exec, nil
		case "CANCELLED":
			running = false
			return "", nil, awsWaitError(change)
		case "FAILED":
			running = false
			return "", nil, worker.PublicError("Athena rejected or failed this statement. Check its details in the workgroup.")
		case "RUNNING", "QUEUED":
		default:
			return "", nil, awsWaitError(change)
		}
		if awsTimeLeft(r.ctx) <= delay+time.Second || pause(r.ctx, delay) != nil {
			return "", nil, awsWaitError(change)
		}
	}
}
func athenaSnapshot(exec obj) obj {
	status := object(exec["Status"])
	state := get(status, "State")
	if !slices.Contains([]string{"RUNNING", "QUEUED", "SUCCEEDED", "CANCELLED", "FAILED"}, state) {
		state = "UNKNOWN"
	}
	m := obj{"state": state}
	if n := awsNumber(object(exec["Statistics"])["DataScannedInBytes"]); n != nil {
		m["bytesScanned"] = n
	}
	details := object(status["AthenaError"])
	if n := number(details["ErrorType"], -1); n >= 0 && n <= math.MaxInt32 {
		m["errorCode"] = strconv.Itoa(n)
	}
	if cat := number(details["ErrorCategory"], 0); cat >= 1 && cat <= 3 {
		m["errorCategory"] = cat
	}
	return m
}
func (c *athena) status(r *request, id string) (obj, error) {
	data, e := c.rpc(r, "GetQueryExecution", c.groupPolicy("athena:GetQueryExecution"), obj{"QueryExecutionId": id}, false)
	if e != nil {
		return nil, e
	}
	query := object(data["QueryExecution"])
	if query["QueryExecutionId"] != id || query["WorkGroup"] != c.group {
		return nil, denied
	}
	return athenaSnapshot(query), nil
}
func (c *athena) cancel(r *request, id string) error {
	_, e := c.rpc(r, "StopQueryExecution", c.groupPolicy("athena:StopQueryExecution"), obj{"QueryExecutionId": id}, true)
	return e
}

func (c *athena) page(r *request, policy string, p awsPosition, want int) (obj, error) {
	req := obj{"QueryExecutionId": p.ID, "MaxResults": max(1, min(1000, want))}
	if p.Token != "" {
		req["NextToken"] = p.Token
	}
	return c.rpc(r, "GetQueryResults", policy, req, false)
}
func athenaRows(page obj, header bool) ([]gpp.Column, []any) {
	rs := object(page["ResultSet"])
	info := array(object(rs["ResultSetMetadata"])["ColumnInfo"])
	rows := array(rs["Rows"])
	columns := []gpp.Column{}
	labels := []string{}
	for _, v := range info {
		m := object(v)
		columns = append(columns, gpp.Column{Name: cmp.Or(str(m["Name"]), str(m["Label"])), Type: str(m["Type"])})
		labels = append(labels, cmp.Or(str(m["Label"]), str(m["Name"])))
	}
	if header && len(rows) > 0 && len(labels) > 0 {
		cells := array(object(rows[0])["Data"])
		if len(cells) == len(labels) {
			match := true
			for i, v := range cells {
				if object(v)["VarCharValue"] != labels[i] {
					match = false
					break
				}
			}
			if match {
				rows = rows[1:]
			}
		}
	}
	return columns, rows
}
func (c *athena) plan(r *request, policy string) ([]string, error) {
	id, _, e := c.submit(r, "EXPLAIN (TYPE IO, FORMAT JSON) "+c.planned, policy, false, false)
	if e != nil {
		return nil, e
	}
	p := awsPosition{ID: id}
	var b strings.Builder
	for i := 0; i < 10; i++ {
		m, e := c.page(r, policy, p, 1000)
		if e != nil {
			return nil, e
		}
		_, rows := athenaRows(m, i == 0)
		for _, v := range rows {
			cells := array(object(v)["Data"])
			if len(cells) == 0 {
				return nil, denied
			}
			b.WriteString(str(object(cells[0])["VarCharValue"]))
			b.WriteByte('\n')
			if b.Len() > 4<<20 {
				return nil, denied
			}
		}
		p.Token = get(m, "NextToken")
		if p.Token == "" {
			break
		}
	}
	var plan obj
	if p.Token != "" || decode([]byte(b.String()), &plan) != nil || array(plan["inputTableColumnInfos"]) == nil || plan["outputTable"] != nil {
		return nil, worker.PublicError("A verified read-only Athena IO plan is required.")
	}
	var inputs []string
	for _, v := range array(plan["inputTableColumnInfos"]) {
		table := object(object(v)["table"])
		schema := object(table["schemaTable"])
		parts := []string{get(table, "catalog"), get(schema, "schema"), get(schema, "table")}
		if slices.Contains(parts, "") {
			return nil, denied
		}
		if _, _, _, e := c.table(parts); e != nil {
			return nil, e
		}
		name := strings.Join(parts, ".")
		if !slices.Contains(inputs, name) {
			inputs = append(inputs, name)
		}
	}
	return inputs, nil
}

func (c *athena) rows(r *request, policy string, p awsPosition, facts obj) (gpp.ToolResult, error) {
	return r.awsRows(athenaCursor, p, facts, p.DML, func(at awsPosition, want int) ([]gpp.Column, []any, string, error) {
		page, e := c.page(r, policy, at, want)
		if e != nil {
			return nil, nil, "", e
		}
		columns, rows := athenaRows(page, at.DML && at.Token == "")
		return columns, rows, get(page, "NextToken"), nil
	}, func(row any, columns []gpp.Column) ([]any, error) {
		values := array(object(row)["Data"])
		cells := make([]any, max(len(values), len(columns)))
		for i, item := range values {
			v, ok := object(item)["VarCharValue"].(string)
			if !ok {
				continue
			}
			typ := ""
			if i < len(columns) {
				typ = columns[i].Type
			}
			cells[i] = athenaValue(v, typ, r.limits.MaxCellChars)
		}
		return cells, nil
	})
}
func athenaValue(v, typ string, limit int) any {
	base, _, _ := strings.Cut(strings.ToLower(typ), "(")
	switch strings.TrimSpace(base) {
	case "bigint", "integer", "int", "smallint", "tinyint":
		return integer(strings.TrimSpace(v))
	case "double", "float", "real":
		if n, e := strconv.ParseFloat(strings.TrimSpace(v), 64); e == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n
		}
	case "boolean":
		if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
			return strings.EqualFold(v, "true")
		}
	case "timestamp", "timestamp with time zone":
		return timestamp(v)
	case "varbinary":
		if b, e := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(v), " ", "")); e == nil {
			return binaryPreview(b)
		}
	}
	return clip(v, limit)
}
func athenaKind(t string) string {
	switch t {
	case "VIRTUAL_VIEW":
		return "view"
	case "", "EXTERNAL_TABLE", "MANAGED_TABLE":
		return "table"
	}
	return strings.ToLower(strings.ReplaceAll(t, "_", " "))
}
func (c *athena) list(r *request, policy string) (gpp.ToolResult, error) {
	pos, e := r.awsPosition(athenaCursor)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	key := strings.TrimPrefix(r.op, "list_")
	out := obj{}
	req := obj{"WorkGroup": c.group}
	op, items := "ListDataCatalogs", "DataCatalogsSummary"
	if key != "catalogs" {
		req["CatalogName"] = c.catalog
		out["catalog"] = c.catalog
		op, items = "ListDatabases", "DatabaseList"
	}
	if key == "tables" {
		req["DatabaseName"] = c.db
		out["database"] = c.db
		op, items = "ListTableMetadata", "TableMetadataList"
	}
	limit := min(500, max(1, number(r.args["limit"], 100)))
	rows := []obj{}
	more := false
	for page := 0; page < 10; page++ {
		req["MaxResults"] = min(50, limit-len(rows))
		if pos.Token != "" {
			req["NextToken"] = pos.Token
		}
		data, e := c.rpc(r, op, policy, req, false)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		for _, v := range array(data[items]) {
			x := object(v)
			switch key {
			case "catalogs":
				n := get(x, "CatalogName")
				if c.allows(n, "") {
					rows = append(rows, obj{"catalog": n, "type": str(x["Type"])})
				}
			case "databases":
				n := get(x, "Name")
				if c.allows(c.catalog, n) {
					row := obj{"database": n}
					if get(x, "Description") != "" {
						row["description"] = clip(str(x["Description"]), 500)
					}
					rows = append(rows, row)
				}
			case "tables":
				rows = append(rows, obj{"table": get(x, "Name"), "kind": athenaKind(str(x["TableType"]))})
			}
		}
		next := get(data, "NextToken")
		if next != "" && next == pos.Token {
			return gpp.ToolResult{}, malformed
		}
		pos.Token = next
		if next == "" || len(rows) >= limit || awsTimeLeft(r.ctx) < time.Second {
			break
		}
	}
	if len(rows) > limit {
		rows = rows[:limit]
		more = true
	}
	out[key] = rows
	if pos.Token != "" {
		if key == "catalogs" {
			more = true
		} else {
			cursor, e := r.awsSeal(athenaCursor, pos)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			out["nextCursor"] = cursor
		}
	}
	got := result(out, fmt.Sprintf("%d %s.", len(rows), key))
	if more {
		got = truncated(got, "row_limit")
	}
	return got, nil
}
func athenaColumns(v any) []obj {
	rows := []obj{}
	for _, x := range array(v) {
		col := object(x)
		item := obj{"name": str(col["Name"]), "type": str(col["Type"])}
		if get(col, "Comment") != "" {
			item["comment"] = clip(str(col["Comment"]), 500)
		}
		rows = append(rows, item)
	}
	return rows
}
func (c *athena) describeTable(r *request, policy string) (gpp.ToolResult, error) {
	data, e := c.rpc(r, "GetTableMetadata", policy, obj{"WorkGroup": c.group, "CatalogName": c.catalog, "DatabaseName": c.db, "TableName": c.tableName}, false)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	m := object(data["TableMetadata"])
	if m == nil {
		return gpp.ToolResult{}, malformed
	}
	name := c.catalog + "." + c.db + "." + cmp.Or(get(m, "Name"), c.tableName)
	out := obj{"table": name, "kind": athenaKind(get(m, "TableType")), "columns": athenaColumns(m["Columns"])}
	if keys := athenaColumns(m["PartitionKeys"]); len(keys) > 0 {
		out["partitionKeys"] = keys
	}
	params := object(m["Parameters"])
	for _, k := range []string{"location", "table_type", "classification", "comment"} {
		if v, ok := params[k].(string); ok {
			if k == "table_type" {
				k = "format"
			}
			out[k] = clip(v, 1000)
		}
	}
	return result(out, name), nil
}
