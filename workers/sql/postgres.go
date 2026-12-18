//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/jackc/pgx/v5/stdlib"
	"strings"
)

// Resolve PostgreSQL's RowDescription before producing a result. An alias
// must not discard the table and source column used by the core masker.
func (q *query) pgOrigins(ctx context.Context, conn *sql.Conn) error {
	return conn.Raw(func(c any) error {
		pg, ok := c.(*stdlib.Conn)
		if !ok {
			return errObject
		}
		handle := pg.Conn()
		desc, err := handle.PgConn().Prepare(ctx, "", q.statement, nil)
		if err != nil {
			return err
		}
		type key struct {
			oid uint32
			num uint16
		}
		ids := []uint32{}
		for _, field := range desc.Fields {
			if field.TableOID != 0 {
				ids = append(ids, field.TableOID)
			}
		}
		names := map[key]gpp.Column{}
		if len(ids) > 0 {
			rows, err := handle.Query(ctx, `SELECT a.attrelid,a.attnum,n.nspname,c.relname,a.attname FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE a.attrelid=ANY($1::oid[]) AND a.attnum>0 AND NOT a.attisdropped`, ids)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var k key
				var col gpp.Column
				if err := rows.Scan(&k.oid, &k.num, &col.SourceSchema, &col.SourceTable, &col.SourceColumn); err != nil {
					return err
				}
				names[k] = col
			}
			if rows.Err() != nil {
				return rows.Err()
			}
		}
		for _, f := range desc.Fields {
			col := names[key{f.TableOID, f.TableAttributeNumber}]
			col.Name = f.Name
			q.origin = append(q.origin, col)
		}
		return nil
	})
}

func (q query) pgExplain(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	e := explainResult{command: "EXPLAIN (FORMAT JSON)", format: "json", analyze: q.args.Analyze, summary: object{}}
	if q.args.Analyze {
		e.command = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)"
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, e.command+" "+q.statement, q.values...).Scan(&raw); err != nil {
		return gpp.ToolResult{}, err
	}
	var plans []object
	if json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		return gpp.ToolResult{}, errObject
	}
	e.lines = strings.Split(string(raw), "\n")
	var visit func(object, int)
	visit = func(node object, depth int) {
		if len(e.operators) > 1000 || depth > 128 {
			e.cut = true
			return
		}
		op := object{"depth": depth, "operator": node["Node Type"]}
		for input, key := range map[string]string{"Plan Rows": "estimatedRows", "Total Cost": "estimatedCost", "Actual Rows": "actualRows", "Actual Total Time": "actualTimeMs", "Actual Loops": "loops"} {
			if v, ok := node[input]; ok {
				op[key] = v
				if depth == 0 {
					e.summary[key] = v
				}
			}
		}
		if node["Relation Name"] != nil {
			op["object"] = node["Relation Name"]
		}
		if node["Index Name"] != nil {
			op["index"] = node["Index Name"]
		}
		if node["Node Type"] == "Seq Scan" {
			op["fullScan"] = true
		}
		e.operators = append(e.operators, op)
		children, _ := node["Plans"].([]any)
		for _, v := range children {
			if child, ok := v.(object); ok {
				visit(child, depth+1)
			}
		}
	}
	root, ok := plans[0]["Plan"].(object)
	if !ok {
		return gpp.ToolResult{}, errObject
	}
	visit(root, 0)
	if e.analyze {
		e.summary["planningTimeMs"] = plans[0]["Planning Time"]
		e.summary["actualTimeMs"] = plans[0]["Execution Time"]
	}
	return e.result()
}
