package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
	"regexp"
	"slices"
	"strings"
)

func scan(ctx context.Context, tx *sql.Tx, stmt string, consume func(*sql.Rows) error, args ...any) error {
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	// The server names the columns, and database/sql quotes the name of a
	// column into the error of a value it fails to scan.
	if err := measureNames(rows); err != nil {
		return err
	}
	for rows.Next() {
		if err := consume(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func sqliteEstimates(ctx context.Context, tx *sql.Tx) (map[string]int64, error) {
	result := map[string]int64{}
	var analyzed bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='sqlite_stat1' AND type='table')").Scan(&analyzed); err != nil || !analyzed {
		return result, err
	}
	err := scan(ctx, tx, "SELECT lower(tbl),max(CAST(stat AS INTEGER)) FROM main.sqlite_stat1 GROUP BY lower(tbl) LIMIT 20000", func(rows *sql.Rows) error {
		var name string
		var n int64
		if err := rows.Scan(&name, &n); err != nil {
			return err
		}
		result[name] = n
		return nil
	})
	return result, err
}

func (q query) sqliteList(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	items, schemas := []object{}, []object{}
	counts := object{"name": "main", "tables": 0, "views": 0}
	cut := false
	if strings.EqualFold(q.schema, "main") && q.allowed("main", "") {
		schemas = append(schemas, counts)
		estimates, err := sqliteEstimates(ctx, tx)
		if err != nil {
			return empty, err
		}
		pattern := q.pattern
		if pattern == "" {
			pattern = "%"
		}
		scanned := 0
		err = scan(ctx, tx, `SELECT name,type,sql LIKE 'CREATE VIRTUAL TABLE %' FROM main.sqlite_schema WHERE type IN ('table','view') AND name NOT GLOB 'sqlite_*' AND name LIKE ? ORDER BY name LIMIT 20001`, func(rows *sql.Rows) error {
			scanned++
			if scanned > 20000 {
				cut = true
				return nil
			}
			var name, kind string
			var virtual bool
			if err := rows.Scan(&name, &kind, &virtual); err != nil {
				return err
			}
			if !q.allowed("main", name) {
				return nil
			}
			counts[kind+"s"] = counts[kind+"s"].(int) + 1
			if len(items) >= q.limit {
				cut = true
				return nil
			}
			if virtual {
				kind = "virtual table"
			}
			item := object{"schema": "main", "name": name, "kind": kind, "estimatedRows": nil, "comment": nil}
			if n, ok := estimates[strings.ToLower(name)]; ok {
				item["estimatedRows"] = n
			}
			items = append(items, item)
			return nil
		}, pattern)
		if err != nil {
			return empty, err
		}
	}
	return structured(object{"schemas": schemas, "tables": items, "truncated": cut}, cut)
}

func (q query) sqliteTable(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	var name, kind, definition string
	if !strings.EqualFold(q.schema, "main") || tx.QueryRowContext(ctx, "SELECT name,type,sql FROM main.sqlite_schema WHERE type IN ('table','view') AND name NOT GLOB 'sqlite_*' AND name=? COLLATE NOCASE", q.table).Scan(&name, &kind, &definition) != nil {
		return empty, errObject
	}
	if strings.HasPrefix(strings.ToUpper(definition), "CREATE VIRTUAL TABLE ") {
		kind = "virtual table"
	}
	estimates, err := sqliteEstimates(ctx, tx)
	if err != nil {
		return empty, err
	}
	if chars := []rune(definition); len(chars) > 8000 {
		definition = string(chars[:8000]) + "…"
	}
	out := object{"name": name, "kind": kind, "schema": "main", "definition": definition, "checks": []object{}, "comment": nil, "estimatedRows": nil}
	if n, ok := estimates[strings.ToLower(name)]; ok {
		out["estimatedRows"] = n
	}
	columns := []object{}
	primary := []string{}
	err = scan(ctx, tx, `SELECT name,type,"notnull"=0,dflt_value,pk,hidden FROM pragma_table_xinfo(?,'main') WHERE hidden<>1 ORDER BY cid`, func(rs *sql.Rows) error {
		var column, typ string
		var nullable bool
		var def *string
		var pk, hidden int
		if err := rs.Scan(&column, &typ, &nullable, &def, &pk, &hidden); err != nil {
			return err
		}
		if typ == "" {
			typ = "ANY"
		}
		col := object{"name": column, "type": typ, "nullable": nullable, "default": def, "comment": nil}
		if hidden == 2 {
			col["generated"] = "virtual"
		} else if hidden == 3 {
			col["generated"] = "stored"
		}
		if pk > 0 && pk <= 2000 {
			for len(primary) < pk {
				primary = append(primary, "")
			}
			primary[pk-1] = column
		}
		columns = append(columns, col)
		return nil
	}, name)
	if err != nil {
		return empty, err
	}
	out["columns"], out["primaryKey"] = columns, primary
	indexes := []object{}
	err = scan(ctx, tx, `SELECT i.name,i."unique",i.origin='pk',COALESCE(s.sql,(CASE WHEN i.origin='pk' THEN 'PRIMARY KEY' WHEN i."unique" THEN 'UNIQUE' ELSE 'INDEX' END)||' ('||(SELECT group_concat(COALESCE(name,'<expression>')||CASE WHEN "desc" THEN ' DESC' ELSE '' END,', ' ORDER BY seqno) FROM pragma_index_xinfo(i.name,'main') WHERE key=1)||')') FROM pragma_index_list(?,'main') i LEFT JOIN main.sqlite_schema s ON s.name=i.name ORDER BY i.seq LIMIT 2000`, func(rs *sql.Rows) error {
		var index, def string
		var unique, pk bool
		if err := rs.Scan(&index, &unique, &pk, &def); err != nil {
			return err
		}
		indexes = append(indexes, object{"name": index, "definition": def, "unique": unique, "primary": pk})
		return nil
	}, name)
	if err != nil {
		return empty, err
	}
	out["indexes"] = indexes
	keys := []object{}
	previous := -1
	err = scan(ctx, tx, `SELECT id,"table","from","to",on_update,on_delete FROM pragma_foreign_key_list(?,'main') ORDER BY id,seq`, func(rs *sql.Rows) error {
		var id int
		var table, from, update, del string
		var to *string
		if err := rs.Scan(&id, &table, &from, &to, &update, &del); err != nil {
			return err
		}
		if !q.allowed("main", table) {
			return nil
		}
		if id != previous {
			key := object{"refSchema": "main", "refTable": table, "columns": []string{}, "refColumns": []string{}}
			var actions []string
			if del != "NO ACTION" {
				actions = append(actions, "ON DELETE "+del)
			}
			if update != "NO ACTION" {
				actions = append(actions, "ON UPDATE "+update)
			}
			if len(actions) > 0 {
				key["definition"] = strings.Join(actions, " ")
			}
			keys = append(keys, key)
			previous = id
		}
		key := keys[len(keys)-1]
		key["columns"] = append(key["columns"].([]string), from)
		if to != nil {
			key["refColumns"] = append(key["refColumns"].([]string), *to)
		}
		return nil
	}, name)
	if err != nil {
		return empty, err
	}
	refs := []object{}
	err = scan(ctx, tx, `SELECT DISTINCT m.name FROM main.sqlite_schema m,pragma_foreign_key_list(m.name,'main') f WHERE m.type='table' AND m.name NOT GLOB 'sqlite_*' AND f."table"=? COLLATE NOCASE ORDER BY m.name LIMIT 1000`, func(rs *sql.Rows) error {
		var table string
		if err := rs.Scan(&table); err != nil {
			return err
		}
		if q.allowed("main", table) {
			refs = append(refs, object{"schema": "main", "table": table})
		}
		return nil
	}, name)
	if err != nil {
		return empty, err
	}
	out["referencedBy"], out["foreignKeys"] = refs, keys
	if q.args.IndexHealth {
		health := indexHealth(len(indexes), len(primary))
		out["indexHealth"] = health
		var pages int
		if kind == "table" && tx.QueryRowContext(ctx, "PRAGMA main.page_count").Scan(&pages) == nil && pages <= 256 {
			var present bool
			if tx.QueryRowContext(ctx, "SELECT sqlite_compileoption_used('ENABLE_DBSTAT_VTAB') AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='dbstat' COLLATE NOCASE)").Scan(&present) == nil && present {
				var num, unused, total int
				if tx.QueryRowContext(ctx, "SELECT count(*),sum(unused),sum(pgsize) FROM (SELECT unused, pgsize FROM main.dbstat('main') WHERE name=? LIMIT ?)", name, min(256, q.limit)).Scan(&num, &unused, &total) == nil {
					health["tablePageSample"] = object{"pages": num, "unusedBytes": unused, "pageBytes": total, "complete": num < q.limit}
				}
			}
		}
	}
	return structured(out, false)
}

func indexHealth(indexes, primary int) object {
	issues := []object{}
	if indexes == 0 && primary == 0 {
		issues = append(issues, object{"state": "no_declared_index"})
	}
	return object{"declaredIndexes": indexes, "hasPrimaryKey": primary > 0, "issues": issues, "checkedIndexStatus": false, "truncated": false}
}

var timing = regexp.MustCompile(`(?i)\b((?:BEFORE|AFTER|INSTEAD\s+OF)\s+)?(INSERT|DELETE|UPDATE(?:\s+OF\s+[^\s(,]+(?:\s*,\s*[^\s(,]+)*)?)\s+ON\b`)

func (q query) sqliteObjects(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	describe := q.tool == "sql_describe_object"
	pattern := q.pattern
	if pattern == "" {
		pattern = "%"
	}
	kinds := q.args.Kinds
	if len(kinds) == 0 {
		kinds = objectKinds
	}
	if describe && q.args.Kind != "" {
		kinds = []string{q.args.Kind}
	}
	skipped, items := []object{}, []object{}
	for _, k := range kinds {
		if k != "view" && k != "trigger" {
			skipped = append(skipped, object{"kind": k, "reason": "SQLite does not store objects of this kind."})
		}
	}
	cut := false
	budget := min(int(limits.MaxResponseBytes/3), gpp.MaxFrameBytes/4)
	err := scan(ctx, tx, `SELECT name,type,tbl_name,sql FROM main.sqlite_schema WHERE type IN ('view','trigger') AND name NOT GLOB 'sqlite_*' AND name LIKE ? AND (?='' OR name=? COLLATE NOCASE) ORDER BY name,type LIMIT 20001`, func(rs *sql.Rows) error {
		var name, kind, table, def string
		if err := rs.Scan(&name, &kind, &table, &def); err != nil {
			return err
		}
		if !strings.EqualFold(q.schema, "main") || !slices.Contains(kinds, kind) || !q.allowed("main", table) {
			return nil
		}
		if len(items) >= q.limit {
			cut = true
			return nil
		}
		entry := object{"name": name, "schema": "main", "kind": kind, "comment": nil}
		if kind == "trigger" {
			entry["table"] = "main." + table
			if m := timing.FindStringSubmatch(def); m != nil {
				if m[1] == "" {
					m[1] = "BEFORE "
				}
				entry["timing"] = strings.ToUpper(strings.Join(strings.Fields(m[1]+m[2]), " ")) + " FOR EACH ROW"
			}
		}
		if describe {
			chars := []rune(def)
			if len(chars) > budget {
				chars = chars[:budget]
				cut = true
				entry["definitionTruncated"] = true
			} else {
				entry["definitionTruncated"] = false
			}
			entry["definition"] = string(chars)
			budget -= len(chars)
		}
		items = append(items, entry)
		return nil
	}, pattern, q.table, q.table)
	if err != nil {
		return empty, err
	}
	out := object{"objects": items, "truncated": cut}
	if describe {
		if len(items) == 0 {
			return empty, errObject
		}
	} else {
		out["skipped"] = skipped
	}
	return structured(out, cut)
}
