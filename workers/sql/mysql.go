//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"regexp"
	"slices"
	"strings"
)

// disabled reports whether a boolean setting is off. driver.Bool quotes text
// it cannot read into its error, and no text longer than "false" is a
// boolean, so such text is refused first.
func disabled(value any) bool {
	switch v := value.(type) {
	case string:
		if len(v) > 5 {
			return false
		}
	case []byte:
		if len(v) > 5 {
			return false
		}
	}
	on, err := driver.Bool.ConvertValue(value)
	return err == nil && on == false
}

// Check transactional storage under held metadata locks, including permission
// to see every trigger. A hidden trigger must never look like no triggers.
func (q query) mysqlBatch(ctx context.Context, tx *sql.Tx, maria bool) error {
	if len(q.tables) == 0 {
		return errBatch
	}
	if !maria {
		var partial any
		if err := tx.QueryRowContext(ctx, "SELECT @@GLOBAL.partial_revokes").Scan(&partial); err != nil || !disabled(partial) {
			return errBatch
		}
	}
	keys := make([]tableName, 0, len(q.tables))
	for key := range q.tables {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b tableName) int {
		if a.schema == b.schema {
			return strings.Compare(a.name, b.name)
		}
		return strings.Compare(a.schema, b.schema)
	})
	for _, key := range keys {
		table := q.quote(key.schema) + "." + q.quote(key.name)
		rows, err := tx.QueryContext(ctx, "SELECT 1 FROM "+table+" LIMIT 0")
		if err != nil {
			return errBatch
		}
		if rows.Close() != nil {
			return errBatch
		}
		var created [2]any // table name, statement
		err = tx.QueryRowContext(ctx, "SHOW CREATE TABLE "+table).Scan(&created[0], &created[1])
		if def, _ := asText(created[1]); err != nil || !strings.HasPrefix(def, "CREATE TABLE ") {
			return errBatch
		}
		const account = `CONCAT(QUOTE(LEFT(CURRENT_USER(),CHAR_LENGTH(CURRENT_USER())-CHAR_LENGTH(SUBSTRING_INDEX(CURRENT_USER(),'@',-1))-1)),'@',QUOTE(SUBSTRING_INDEX(CURRENT_USER(),'@',-1)))`
		const visible = `SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE BINARY GRANTEE=BINARY ` + account + ` AND PRIVILEGE_TYPE='TRIGGER' UNION ALL SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE BINARY GRANTEE=BINARY ` + account + ` AND PRIVILEGE_TYPE='TRIGGER' AND BINARY TABLE_SCHEMA=BINARY ? UNION ALL SELECT 1 FROM information_schema.TABLE_PRIVILEGES WHERE BINARY GRANTEE=BINARY ` + account + ` AND PRIVILEGE_TYPE='TRIGGER' AND BINARY TABLE_SCHEMA=BINARY ? AND BINARY TABLE_NAME=BINARY ?`
		const safe = `SELECT 1 FROM information_schema.TABLES t WHERE BINARY t.TABLE_SCHEMA=BINARY ? AND BINARY t.TABLE_NAME=BINARY ? AND t.TABLE_TYPE='BASE TABLE' AND t.ENGINE='InnoDB' AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS g WHERE g.EVENT_OBJECT_SCHEMA=t.TABLE_SCHEMA AND g.EVENT_OBJECT_TABLE=t.TABLE_NAME)`
		// Each check holds when the server returns a row.
		var one any
		if tx.QueryRowContext(ctx, visible, key.schema, key.schema, key.name).Scan(&one) != nil || tx.QueryRowContext(ctx, safe, key.schema, key.name).Scan(&one) != nil {
			return errBatch
		}
	}
	return nil
}

var mysqlTreeOp = regexp.MustCompile(`(?i)(?:scan|lookup) on (\S+)(?: using (\S+))?`)

func (q query) mysqlExplain(ctx context.Context, tx *sql.Tx, maria bool) (gpp.ToolResult, error) {
	e := explainResult{command: "EXPLAIN FORMAT=JSON", format: "json", analyze: q.args.Analyze, summary: object{"estimatedRows": nil, "estimatedCost": nil}, operators: []object{}}
	if q.args.Analyze {
		if maria {
			e.command = "ANALYZE FORMAT=JSON"
		} else {
			e.command = "EXPLAIN ANALYZE"
			e.format = "text"
		}
	}
	var data []byte
	if err := tx.QueryRowContext(ctx, e.command+" "+q.statement, q.values...).Scan(&data); err != nil {
		return gpp.ToolResult{}, err
	}
	// The plan text is part of the result, which structured caps at this
	// size. Refuse a larger plan before splitting or decoding it.
	if len(data) > gpp.MaxFrameBytes/2 {
		return gpp.ToolResult{}, errObject
	}
	e.lines = strings.Split(string(data), "\n")
	if e.format == "text" {
		for _, line := range e.lines {
			text := strings.TrimSpace(line)
			if text == "" {
				continue
			}
			// Keep at most 1000 operators, as for a JSON plan below.
			if len(e.operators) >= 1000 {
				e.cut = true
				break
			}
			op := object{"depth": (len(line) - len(strings.TrimLeft(line, " "))) / 4, "operator": strings.TrimPrefix(text, "-> ")}
			if m := mysqlTreeOp.FindStringSubmatch(text); m != nil {
				op["object"] = m[1]
				if m[2] != "" {
					op["index"] = m[2]
				}
				if strings.Contains(text, "Table scan") {
					op["fullScan"] = true
				}
			}
			e.operators = append(e.operators, op)
		}
	} else {
		if err := jsonbudget.Check(data); err != nil {
			return gpp.ToolResult{}, err
		}
		var raw object
		if json.Unmarshal(data, &raw) != nil {
			return gpp.ToolResult{}, errObject
		}
		var visit func(any, int)
		visit = func(value any, d int) {
			if d > 128 || len(e.operators) >= 1000 {
				e.cut = true
				return
			}
			switch node := value.(type) {
			case []any:
				for _, child := range node {
					visit(child, d)
				}
			case object:
				if cost, ok := node["cost_info"].(object); ok && cost["query_cost"] != nil {
					e.summary["estimatedCost"] = cost["query_cost"]
				}
				if node["r_total_time_ms"] != nil && e.summary["actualTimeMs"] == nil {
					e.summary["actualTimeMs"] = node["r_total_time_ms"]
				}
				if node["table_name"] != nil {
					op := object{"object": node["table_name"], "operator": node["access_type"]}
					op["depth"] = d
					if node["access_type"] == "ALL" {
						op["fullScan"] = true
					}
					if node["key"] != nil {
						op["index"] = node["key"]
					}
					for field, name := range map[string]string{"rows": "estimatedRows", "rows_examined_per_scan": "estimatedRows", "r_rows": "actualRows", "r_loops": "loops"} {
						if node[field] != nil {
							op[name] = node[field]
							if e.summary[name] == nil {
								e.summary[name] = node[field]
							}
						}
					}
					e.operators = append(e.operators, op)
				}
				for _, child := range node {
					visit(child, d+1)
				}
			}
		}
		visit(raw, 0)
	}
	return e.result()
}
