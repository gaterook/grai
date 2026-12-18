//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
)

const pgKind = `CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned table' WHEN 'm' THEN 'materialized view' WHEN 'v' THEN 'view' WHEN 'f' THEN 'foreign table' END`
const pgVisible = `n.nspname NOT IN ('pg_catalog','information_schema','crdb_internal','pg_extension') AND n.nspname NOT LIKE 'pg\_%' AND has_schema_privilege(n.oid,'USAGE')`
const pgTables = `SELECT n.nspname,c.relname,` + pgKind + `,CASE WHEN c.reltuples>=0 THEN c.reltuples::bigint END,obj_description(c.oid,'pg_class')
 FROM pg_namespace n LEFT JOIN pg_class c ON c.relnamespace=n.oid AND c.relkind IN ('r','p','m','v','f') AND NOT coalesce(c.relispartition,false)
 AND has_table_privilege(c.oid,'SELECT') AND ($2::text='' OR c.relname LIKE $2)
 WHERE ` + pgVisible + ` AND ($1::text='' OR n.nspname=$1) ORDER BY 1,2 LIMIT 20001`
const pgRelation = ` WITH target AS (SELECT c.*,n.nspname FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
 WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p','v','m','f') AND has_schema_privilege(n.oid,'USAGE') AND has_table_privilege(c.oid,'SELECT')) `

var pgTableQueries = map[string]string{
	"table": pgRelation + `SELECT json_build_object('schema',c.nspname,'name',c.relname,'kind',` + pgKind + `,'estimatedRows',CASE WHEN c.reltuples>=0 THEN c.reltuples::bigint END,'comment',obj_description(c.oid,'pg_class')) FROM target c`,
	"columns": pgRelation + `SELECT json_build_object('name',a.attname,'type',format_type(a.atttypid,a.atttypmod),'nullable',NOT a.attnotnull,'default',pg_get_expr(d.adbin,d.adrelid),'comment',col_description(a.attrelid,a.attnum))
 FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attrelid=(SELECT oid FROM target) AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum`,
	"primaryKey": pgRelation + `SELECT json_build_object('name',a.attname) FROM pg_constraint co CROSS JOIN LATERAL unnest(co.conkey) WITH ORDINALITY k(n,i)
 JOIN pg_attribute a ON a.attrelid=co.conrelid AND a.attnum=k.n WHERE co.contype='p' AND co.conrelid=(SELECT oid FROM target) ORDER BY k.i`,
	"foreignKeys": pgRelation + `SELECT json_build_object('name',co.conname,'refSchema',rn.nspname,'refTable',rc.relname,'definition',pg_get_constraintdef(co.oid,true),
 'columns',ARRAY(SELECT a.attname FROM unnest(co.conkey) WITH ORDINALITY k(n,i) JOIN pg_attribute a ON a.attrelid=co.conrelid AND a.attnum=k.n ORDER BY k.i),
 'refColumns',ARRAY(SELECT a.attname FROM unnest(co.confkey) WITH ORDINALITY k(n,i) JOIN pg_attribute a ON a.attrelid=co.confrelid AND a.attnum=k.n ORDER BY k.i))
 FROM pg_constraint co JOIN pg_class rc ON rc.oid=co.confrelid JOIN pg_namespace rn ON rn.oid=rc.relnamespace WHERE co.contype='f' AND co.conrelid=(SELECT oid FROM target) ORDER BY co.conname`,
	"referencedBy": pgRelation + `SELECT json_build_object('schema',n.nspname,'table',c.relname,'name',co.conname) FROM pg_constraint co JOIN pg_class c ON c.oid=co.conrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace WHERE co.confrelid=(SELECT oid FROM target) AND co.contype='f' ORDER BY c.relname`,
	"indexes":           pgRelation + `SELECT json_build_object('name',c.relname,'unique',i.indisunique,'primary',i.indisprimary,'definition',pg_get_indexdef(i.indexrelid)) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE i.indrelid=(SELECT oid FROM target) ORDER BY c.relname`,
	"checks":            pgRelation + `SELECT json_build_object('name',co.conname,'definition',pg_get_constraintdef(co.oid,true)) FROM pg_constraint co WHERE co.conrelid=(SELECT oid FROM target) AND co.contype='c' ORDER BY co.conname`,
	"issues":            pgRelation + `SELECT json_build_object('index',c.relname,'state',CASE WHEN NOT i.indisvalid THEN 'invalid' WHEN NOT i.indisready THEN 'not_ready' ELSE 'being_dropped' END) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE i.indrelid=(SELECT oid FROM target) AND NOT(i.indisvalid AND i.indisready AND i.indislive) ORDER BY c.relname`,
	"usage":             `SELECT json_build_object('index',indexrelname,'index_scans',idx_scan::text) FROM pg_stat_all_indexes WHERE schemaname=$1 AND relname=$2 ORDER BY indexrelname LIMIT 100`,
	"heapTupleEstimate": `SELECT json_build_object('live',n_live_tup::text,'dead',n_dead_tup::text) FROM pg_stat_all_tables WHERE schemaname=$1 AND relname=$2 AND current_setting('track_counts')='on'`,
}

func pgObjects() map[string]string {
	out := map[string]string{}
	add := func(kind, name, query string) {
		out[kind] = query + " AND " + pgVisible + fmt.Sprintf(" AND ($1::text='' OR n.nspname=$1) AND %s LIKE $2 AND ($3::text='' OR %s=$3) ORDER BY n.nspname,%s LIMIT 20001", name, name, name)
	}
	for kind, code := range map[string]string{"view": "v", "materialized_view": "m"} {
		add(kind, "c.relname", `SELECT json_build_object('schema',n.nspname,'name',c.relname,'comment',obj_description(c.oid,'pg_class'),'definition',CASE WHEN $4::boolean THEN pg_get_viewdef(c.oid,true) END)
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE has_table_privilege(c.oid,'SELECT') AND c.relkind='`+code+"'")
	}
	for kind, code := range map[string]string{"function": "f", "procedure": "p"} {
		add(kind, "p.proname", `SELECT json_build_object('schema',n.nspname,'name',p.proname,'signature',p.proname||'('||pg_get_function_identity_arguments(p.oid)||')','returns',pg_get_function_result(p.oid),'language',l.lanname,'comment',obj_description(p.oid,'pg_proc'),'definition',CASE WHEN $4::boolean THEN pg_get_functiondef(p.oid) END)
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang WHERE has_function_privilege(p.oid,'EXECUTE') AND p.prokind='`+code+"'")
	}
	add("trigger", "t.tgname", `SELECT json_build_object('schema',n.nspname,'name',t.tgname,'table',c.relname,'comment',obj_description(t.oid,'pg_trigger'),'timing',split_part(split_part(pg_get_triggerdef(t.oid,true),' ON ',1),' '||quote_ident(t.tgname)||' ',2),'definition',CASE WHEN $4::boolean THEN pg_get_triggerdef(t.oid,true) END)
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal AND has_table_privilege(c.oid,'SELECT')`)
	add("sequence", "c.relname", `SELECT json_build_object('schema',n.nspname,'name',c.relname,'comment',obj_description(c.oid,'pg_class'),'parameters',json_build_object('start',s.seqstart,'increment',s.seqincrement,'min',s.seqmin,'max',s.seqmax,'cycle',s.seqcycle,'cache',s.seqcache),'definition',CASE WHEN $4::boolean THEN format('CREATE SEQUENCE %I.%I START %s INCREMENT %s',n.nspname,c.relname,s.seqstart,s.seqincrement) END)
 FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE CASE WHEN c.relkind='S' THEN has_sequence_privilege(c.oid,'USAGE,SELECT') ELSE false END`)
	add("type", "t.typname", `SELECT json_build_object('schema',n.nspname,'name',t.typname,'comment',obj_description(t.oid,'pg_type'),'definition',CASE WHEN $4::boolean THEN
 CASE t.typtype WHEN 'e' THEN format('CREATE TYPE %I.%I AS ENUM (%s)',n.nspname,t.typname,(SELECT string_agg(quote_literal(enumlabel),', ' ORDER BY enumsortorder) FROM pg_enum WHERE enumtypid=t.oid))
 WHEN 'd' THEN format('CREATE DOMAIN %I.%I AS %s',n.nspname,t.typname,format_type(t.typbasetype,t.typtypmod))
 ELSE format('CREATE TYPE %I.%I AS (%s)',n.nspname,t.typname,(SELECT string_agg(quote_ident(attname)||' '||format_type(atttypid,atttypmod),', ' ORDER BY attnum) FROM pg_attribute WHERE attrelid=t.typrelid AND attnum>0 AND NOT attisdropped)) END END)
 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace LEFT JOIN pg_class c ON c.oid=t.typrelid WHERE (t.typtype IN ('e','d') OR (t.typtype='c' AND c.relkind='c')) AND has_type_privilege(t.oid,'USAGE')`)
	return out
}

func (q query) postgresCatalog(ctx context.Context, tx *sql.Tx, limits gpp.Limits) (gpp.ToolResult, error) {
	switch q.tool {
	case "sql_list_schemas":
		return q.remoteList(ctx, tx, pgTables, q.args.Schema, q.pattern)
	case "sql_describe_table":
		return q.remoteTable(ctx, tx, pgTableQueries)
	default:
		return q.remoteObjects(ctx, tx, limits, pgObjects())
	}
}
