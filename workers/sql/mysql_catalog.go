package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
)

const mysqlTables = `SELECT table_schema,table_name,CASE WHEN table_type='VIEW' THEN 'view' ELSE 'table' END,table_rows,NULLIF(table_comment,'')
 FROM information_schema.TABLES WHERE table_schema=? AND table_name LIKE ? AND table_type IN ('BASE TABLE','VIEW') ORDER BY table_name LIMIT 20001`

func mysqlTableQueries(maria bool) map[string]string {
	hidden := "IS_VISIBLE='NO'"
	checkJoin := " AND tc.TABLE_NAME=?"
	if maria {
		hidden = "IGNORED='YES'"
		checkJoin = " AND cc.TABLE_NAME=tc.TABLE_NAME AND tc.TABLE_NAME=?"
	}
	return map[string]string{
		"table":        `SELECT JSON_OBJECT('schema',table_schema,'name',table_name,'kind',IF(table_type='VIEW','view','table'),'comment',NULLIF(table_comment,''),'estimatedRows',table_rows) FROM information_schema.TABLES WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND TABLE_TYPE IN ('BASE TABLE','VIEW')`,
		"columns":      `SELECT JSON_OBJECT('name',column_name,'type',column_type,'nullable',is_nullable='YES','default',column_default,'comment',NULLIF(column_comment,''),'extra',extra) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY ORDINAL_POSITION`,
		"primaryKey":   `SELECT JSON_OBJECT('name',column_name) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND CONSTRAINT_NAME='PRIMARY' ORDER BY ORDINAL_POSITION`,
		"indexes":      `SELECT JSON_OBJECT('name',INDEX_NAME,'unique',NON_UNIQUE=0,'primary',INDEX_NAME='PRIMARY','definition',CONCAT(IF(INDEX_NAME='PRIMARY','PRIMARY KEY',IF(NON_UNIQUE=0,'UNIQUE','INDEX')),' (',GROUP_CONCAT(CONCAT(COALESCE(COLUMN_NAME,'<expression>'),IF(COLLATION='D',' DESC','')) ORDER BY SEQ_IN_INDEX SEPARATOR ', '),')')) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? GROUP BY INDEX_NAME,NON_UNIQUE ORDER BY INDEX_NAME`,
		"checks":       `SELECT JSON_OBJECT('name',tc.CONSTRAINT_NAME,'definition',cc.CHECK_CLAUSE) FROM information_schema.TABLE_CONSTRAINTS tc JOIN information_schema.CHECK_CONSTRAINTS cc ON cc.CONSTRAINT_SCHEMA=tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME=tc.CONSTRAINT_NAME WHERE tc.CONSTRAINT_TYPE='CHECK' AND tc.TABLE_SCHEMA=?` + checkJoin,
		"foreignKeys":  `SELECT JSON_OBJECT('name',k.CONSTRAINT_NAME,'refSchema',k.REFERENCED_TABLE_SCHEMA,'refTable',k.REFERENCED_TABLE_NAME,'columns',JSON_EXTRACT(CONCAT('[',GROUP_CONCAT(JSON_QUOTE(k.COLUMN_NAME) ORDER BY k.ORDINAL_POSITION),']'),'$'),'refColumns',JSON_EXTRACT(CONCAT('[',GROUP_CONCAT(JSON_QUOTE(k.REFERENCED_COLUMN_NAME) ORDER BY k.ORDINAL_POSITION),']'),'$'),'definition',CONCAT('ON UPDATE ',r.UPDATE_RULE,' ON DELETE ',r.DELETE_RULE)) FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME AND r.TABLE_NAME=k.TABLE_NAME WHERE k.TABLE_SCHEMA=? AND k.TABLE_NAME=? AND k.REFERENCED_TABLE_NAME IS NOT NULL GROUP BY k.CONSTRAINT_NAME,k.REFERENCED_TABLE_SCHEMA,k.REFERENCED_TABLE_NAME,r.UPDATE_RULE,r.DELETE_RULE ORDER BY k.CONSTRAINT_NAME`,
		"referencedBy": `SELECT DISTINCT JSON_OBJECT('schema',TABLE_SCHEMA,'table',TABLE_NAME,'name',CONSTRAINT_NAME) FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA=? AND REFERENCED_TABLE_NAME=?`,
		"issues":       `SELECT DISTINCT JSON_OBJECT('index',INDEX_NAME,'state','invisible') FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND ` + hidden,
	}
}

func mysqlObjects(maria bool) map[string]string {
	queries := map[string]string{}
	add := func(kind, sch, name, fields, source, filter string) {
		queries[kind] = "SELECT JSON_OBJECT('schema'," + sch + ",'name'," + name + "," + fields + ") FROM information_schema." + source + " CROSS JOIN (SELECT ? AS sch, ? AS pat, ? AS item, ? AS detail) f WHERE " + sch + "=f.sch AND " + name + " LIKE f.pat AND (f.item='' OR " + name + "=f.item) " + filter + " ORDER BY " + name + " LIMIT 20001"
	}
	add("view", "TABLE_SCHEMA", "TABLE_NAME", "'comment',NULL,'definition',IF(f.detail,VIEW_DEFINITION,NULL)", "VIEWS", "")
	for _, kind := range []string{"function", "procedure"} {
		add(kind, "ROUTINE_SCHEMA", "ROUTINE_NAME", "'signature',SPECIFIC_NAME,'returns',NULLIF(DTD_IDENTIFIER,''),'language',ROUTINE_BODY,'comment',NULLIF(ROUTINE_COMMENT,''),'definition',IF(f.detail,ROUTINE_DEFINITION,NULL)", "ROUTINES", "AND ROUTINE_TYPE='"+strings.ToUpper(kind)+"'")
	}
	add("trigger", "TRIGGER_SCHEMA", "TRIGGER_NAME", "'comment',NULL,'table',EVENT_OBJECT_TABLE,'timing',CONCAT(ACTION_TIMING,' ',EVENT_MANIPULATION,' FOR EACH ROW'),'definition',IF(f.detail,ACTION_STATEMENT,NULL)", "TRIGGERS", "")
	if maria {
		add("sequence", "TABLE_SCHEMA", "TABLE_NAME", "'comment',NULL,'definition',NULL", "TABLES", "AND TABLE_TYPE='SEQUENCE'")
	}
	return queries
}

func (q query) mysqlCatalog(ctx context.Context, tx *sql.Tx, limits gpp.Limits, maria bool) (gpp.ToolResult, error) {
	if q.args.Schema == "" {
		q.args.Schema = q.schema
	}
	if !q.allowed(q.schema, "") {
		return gpp.ToolResult{}, errPolicy
	}
	switch q.tool {
	case "sql_list_schemas":
		if q.pattern == "" {
			q.pattern = "%"
		}
		return q.remoteList(ctx, tx, mysqlTables, q.schema, q.pattern)
	case "sql_describe_table":
		return q.remoteTable(ctx, tx, mysqlTableQueries(maria))
	default:
		return q.remoteObjects(ctx, tx, limits, mysqlObjects(maria))
	}
}

// Get the actual source declaration, including the routine body and
// parameters. A login may see a catalog entry but lack SHOW CREATE rights.
func (q query) mysqlDefinition(ctx context.Context, tx *sql.Tx, kind, schema, name string) (string, error) {
	switch kind {
	case "view", "function", "procedure", "trigger", "sequence":
	default:
		return "", errObject
	}
	rows, err := tx.QueryContext(ctx, "SHOW CREATE "+strings.ToUpper(kind)+" "+q.quote(schema)+"."+q.quote(name))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return "", err
	}
	if !rows.Next() {
		return "", errObject
	}
	values := make([]sql.NullString, len(names))
	dest := make([]any, len(names))
	for i := range dest {
		dest[i] = &values[i]
	}
	if err := rows.Scan(dest...); err != nil {
		return "", err
	}
	for i, col := range names {
		if strings.HasPrefix(strings.ToLower(col), "create ") || strings.EqualFold(col, "SQL Original Statement") {
			return values[i].String, nil
		}
	}
	return "", errObject
}
