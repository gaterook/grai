//go:build sqlserver

package main

const tsqlVisible = `o.is_ms_shipped=0 AND o.type IN ('U','V') AND HAS_PERMS_BY_NAME(QUOTENAME(s.name)+'.'+QUOTENAME(o.name),'OBJECT','SELECT')=1`
const tsqlList = `SELECT TOP(20001) s.name,o.name,CASE WHEN o.type='V' THEN 'view' ELSE 'table' END,
 (SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id=o.object_id AND p.index_id IN (0,1)), CONVERT(nvarchar(max),e.value)
 FROM sys.objects o JOIN sys.schemas s ON o.schema_id=s.schema_id LEFT JOIN sys.extended_properties e ON e.major_id=o.object_id AND e.minor_id=0 AND e.class=1 AND e.name='MS_Description'
 WHERE ` + tsqlVisible + ` AND (@p1='' OR s.name=@p1) AND o.name LIKE @p2 ORDER BY s.name,o.name`
const tsqlTarget = `WITH target AS (SELECT o.object_id,o.name,o.type,s.name AS sch FROM sys.objects o JOIN sys.schemas s ON o.schema_id=s.schema_id WHERE s.name=@p1 AND o.name=@p2 AND ` + tsqlVisible + `) `
const tsqlJSON = ` FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER) `

var tsqlTables = map[string]string{
	"table":      tsqlTarget + `SELECT (SELECT sch AS [schema],name,CASE WHEN type='V' THEN 'view' ELSE 'table' END AS kind,(SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id=t.object_id AND p.index_id IN (0,1)) AS estimatedRows,(SELECT CONVERT(nvarchar(max),e.value) FROM sys.extended_properties e WHERE e.major_id=t.object_id AND e.minor_id=0 AND e.class=1 AND e.name='MS_Description') AS comment` + tsqlJSON + `FROM target t`,
	"columns":    tsqlTarget + `SELECT (SELECT c.name,TYPE_NAME(c.user_type_id) AS [type],c.is_nullable AS nullable,OBJECT_DEFINITION(c.default_object_id) AS [default],CONVERT(nvarchar(max),e.value) AS comment` + tsqlJSON + `FROM sys.columns c JOIN target t ON t.object_id=c.object_id LEFT JOIN sys.extended_properties e ON e.major_id=c.object_id AND e.minor_id=c.column_id AND e.class=1 AND e.name='MS_Description' ORDER BY c.column_id`,
	"primaryKey": tsqlTarget + `SELECT (SELECT c.name` + tsqlJSON + `FROM target t JOIN sys.indexes i ON t.object_id=i.object_id JOIN sys.index_columns ic ON i.object_id=ic.object_id AND i.index_id=ic.index_id JOIN sys.columns c ON c.object_id=i.object_id AND c.column_id=ic.column_id WHERE i.is_primary_key=1 ORDER BY ic.key_ordinal`,
	"indexes":    tsqlTarget + `SELECT (SELECT i.name,i.is_unique AS [unique],i.is_primary_key AS [primary],CONCAT(i.type_desc,' (',(SELECT STRING_AGG(CAST(QUOTENAME(c.name) AS nvarchar(max)),', ') WITHIN GROUP (ORDER BY ic.key_ordinal) FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id AND ic.key_ordinal>0),')') AS definition` + tsqlJSON + `FROM sys.indexes i JOIN target t ON t.object_id=i.object_id WHERE i.name IS NOT NULL ORDER BY i.name`,
	"checks":     tsqlTarget + `SELECT (SELECT c.name,c.definition` + tsqlJSON + `FROM target t JOIN sys.check_constraints c ON c.parent_object_id=t.object_id ORDER BY c.name`,
	"foreignKeys": tsqlTarget + `SELECT (SELECT fk.name,OBJECT_SCHEMA_NAME(fk.referenced_object_id) AS refSchema,OBJECT_NAME(fk.referenced_object_id) AS refTable,
 JSON_QUERY((SELECT CONCAT('[',STRING_AGG(CONCAT('"',STRING_ESCAPE(COL_NAME(f.parent_object_id,f.parent_column_id),'json'),'"'),',') WITHIN GROUP(ORDER BY f.constraint_column_id),']') FROM sys.foreign_key_columns f WHERE f.constraint_object_id=fk.object_id)) AS [columns],
 JSON_QUERY((SELECT CONCAT('[',STRING_AGG(CONCAT('"',STRING_ESCAPE(COL_NAME(f.referenced_object_id,f.referenced_column_id),'json'),'"'),',') WITHIN GROUP(ORDER BY f.constraint_column_id),']') FROM sys.foreign_key_columns f WHERE f.constraint_object_id=fk.object_id)) AS refColumns,
 CONCAT('ON DELETE ',fk.delete_referential_action_desc,' ON UPDATE ',fk.update_referential_action_desc) AS definition` + tsqlJSON + `FROM target t JOIN sys.foreign_keys fk ON fk.parent_object_id=t.object_id ORDER BY fk.name`,
	"referencedBy": tsqlTarget + `SELECT (SELECT fk.name,OBJECT_SCHEMA_NAME(fk.parent_object_id) AS [schema],OBJECT_NAME(fk.parent_object_id) AS [table]` + tsqlJSON + `FROM target t JOIN sys.foreign_keys fk ON fk.referenced_object_id=t.object_id ORDER BY fk.name`,
	"issues":       tsqlTarget + `SELECT (SELECT i.name AS [index],CASE WHEN i.is_disabled=1 THEN 'disabled' ELSE 'hypothetical' END AS state` + tsqlJSON + `FROM target t JOIN sys.indexes i ON i.object_id=t.object_id WHERE i.is_disabled=1 OR i.is_hypothetical=1`,
}

func tsqlObjects() map[string]string {
	queries := map[string]string{}
	for kind, types := range map[string]string{"view": "'V'", "function": "'FN','IF','TF'", "procedure": "'P'", "trigger": "'TR'", "sequence": "'SO'"} {
		queries[kind] = `SELECT TOP(20001) (SELECT s.name AS [schema], o.name,CONVERT(nvarchar(max),e.value) AS comment,CASE WHEN o.type='TR' THEN OBJECT_NAME(o.parent_object_id) END AS [table],
  CASE WHEN @p4=1 THEN OBJECT_DEFINITION(o.object_id) END AS definition,
  CASE WHEN o.type='SO' THEN JSON_QUERY((SELECT CONVERT(nvarchar(128),seq.start_value) AS startValue,CONVERT(nvarchar(128),seq.increment) AS incrementValue,seq.is_cycling AS cycling FROM sys.sequences seq WHERE seq.object_id=o.object_id FOR JSON PATH,WITHOUT_ARRAY_WRAPPER)) END AS parameters` + tsqlJSON + `
  FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id LEFT JOIN sys.extended_properties e ON e.major_id=o.object_id AND e.minor_id=0 AND e.class=1 AND e.name='MS_Description'
  WHERE o.is_ms_shipped=0 AND o.type IN (` + types + `) AND (@p1='' OR s.name=@p1) AND o.name LIKE @p2 AND (@p3='' OR o.name=@p3) ORDER BY s.name,o.name`
	}
	queries["type"] = `SELECT (SELECT s.name AS [schema], t.name,NULL AS comment, CASE WHEN @p4=1 THEN TYPE_NAME(t.system_type_id) END AS definition` + tsqlJSON + `FROM sys.types t JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE t.is_user_defined=1 AND (@p1='' OR s.name=@p1) AND t.name LIKE @p2 AND (@p3='' OR t.name=@p3) ORDER BY s.name,t.name`
	return queries
}
