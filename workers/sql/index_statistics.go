package main

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The table has already passed catalog visibility and policy checks. Keep
// engine statistics optional when the login cannot read monitoring views.
func (q query) indexStatistics(ctx context.Context, tx *sql.Tx, h object) error {
	switch q.kind {
	case "postgres":
		if q.cockroach {
			return q.readUsage(ctx, tx, h, "recorded_index_reads",
				"SELECT index_id::STRING,total_reads::STRING FROM crdb_internal.index_usage_statistics WHERE table_id="+
					"(SELECT t.oid::INT8 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace s ON s.oid=t.relnamespace WHERE s.nspname=$1 AND t.relname=$2) ORDER BY index_id LIMIT 101")
		}
		var row [3]any // live tuples, dead tuples, statistics reset
		err := queryRow(ctx, tx, "SELECT n_live_tup::text,n_dead_tup::text,"+
			"(SELECT stats_reset FROM pg_catalog.pg_stat_database WHERE datname=pg_catalog.current_database()) "+
			"FROM pg_catalog.pg_stat_all_tables WHERE schemaname=$1 AND relname=$2 AND pg_catalog.current_setting('track_counts')='on'",
			q.schema, q.table).Scan(&row[0], &row[1], &row[2])
		if errors.Is(err, sql.ErrNoRows) || unavailableStats(err) {
			return nil
		}
		if err != nil {
			return err
		}
		live, okLive := asText(row[0])
		dead, okDead := asText(row[1])
		if okLive && okDead {
			h["heapTupleEstimate"] = object{"live": live, "dead": dead}
		}
		if reset, ok := row[2].(time.Time); ok {
			h["databaseStatisticsResetAt"] = reset.UTC().Format(time.RFC3339Nano)
		} else if row[2] != nil {
			return errAnswer
		}
		return q.readUsage(ctx, tx, h, "index_scans", "SELECT indexrelname,idx_scan::text FROM pg_catalog.pg_stat_all_indexes WHERE schemaname=$1 AND relname=$2 ORDER BY indexrelname LIMIT 101")
	case "mysql":
		var enabled any
		err := tx.QueryRowContext(ctx, "SELECT ENABLED FROM performance_schema.setup_instruments WHERE NAME='wait/io/table/sql/handler'").Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) || unavailableStats(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if text, _ := asText(enabled); text != "YES" {
			return nil
		}
		return q.readUsage(ctx, tx, h, "recorded_fetches", "SELECT INDEX_NAME,COUNT_FETCH FROM performance_schema.table_io_waits_summary_by_index_usage "+
			"WHERE BINARY OBJECT_SCHEMA=BINARY ? AND BINARY OBJECT_NAME=BINARY ? AND INDEX_NAME IS NOT NULL ORDER BY INDEX_NAME LIMIT 101")
	case "sqlserver":
		const tables = " FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id "
		const filter = " WHERE s.name=@p1 AND t.name=@p2"
		var value any
		err := tx.QueryRowContext(ctx, "SELECT COUNT_BIG(*)"+tables+"JOIN sys.dm_db_missing_index_details d ON d.database_id=DB_ID() AND d.object_id=t.object_id"+filter, q.schema, q.table).Scan(&value)
		if err == nil {
			n, ok := counter(value)
			if !ok {
				return errAnswer
			}
			h["missingIndexSuggestions"] = n
		} else if !unavailableStats(err) {
			return err
		}
		return q.readUsage(ctx, tx, h, "seeks_scans_lookups", "SELECT TOP(101) i.name,CONVERT(varchar(40),CONVERT(decimal(38,0),u.user_seeks)+u.user_scans+u.user_lookups)"+
			tables+"JOIN sys.indexes i ON i.object_id=t.object_id JOIN sys.dm_db_index_usage_stats u ON u.database_id=DB_ID() AND u.object_id=t.object_id AND u.index_id=i.index_id"+
			filter+" AND i.name IS NOT NULL ORDER BY i.name")
	case "oracle":
		return q.readUsage(ctx, tx, h, "recorded_accesses", "SELECT i.INDEX_NAME,TO_CHAR(u.TOTAL_ACCESS_COUNT,'TM9') FROM SYS.ALL_INDEXES i "+
			"JOIN SYS.DBA_INDEX_USAGE u ON u.OWNER=i.OWNER AND u.NAME=i.INDEX_NAME JOIN SYS.ALL_OBJECTS o ON o.OBJECT_ID=u.OBJECT_ID AND o.OWNER=i.OWNER AND o.OBJECT_NAME=i.INDEX_NAME "+
			"WHERE i.TABLE_OWNER=:1 AND i.TABLE_NAME=:2 ORDER BY i.INDEX_NAME FETCH FIRST 101 ROWS ONLY")
	}
	return nil
}

// Keep counters as exact decimal strings. A missing observation is different
// from zero recorded reads and must not be converted to zero.
func (q query) readUsage(ctx context.Context, tx *sql.Tx, h object, metric, stmt string) error {
	key := "index"
	if metric == "recorded_index_reads" {
		key = "indexId"
	}
	limit := min(100, max(1, q.limit))
	result := []object{}
	truncated := false
	err := scan(ctx, tx, stmt, func(rows *sql.Rows) error {
		if len(result) >= limit {
			truncated = true
			return nil
		}
		var row [2]any // index, counter
		if err := rows.Scan(&row[0], &row[1]); err != nil {
			return err
		}
		name, ok := asText(row[0])
		if !ok {
			return errAnswer
		}
		if row[1] != nil {
			count, ok := counter(row[1])
			if !ok {
				return errObject
			}
			result = append(result, object{key: name, "observedReads": count})
		}
		return nil
	}, q.schema, q.table)
	if unavailableStats(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if truncated {
		h["truncated"] = true
	}
	h["indexUsage"] = result
	h["usageMetric"] = metric
	return nil
}

// counter returns a counter as exact decimal text: an integer the driver
// decoded, as MySQL's and SQL Server's drivers decode counters, or text of
// digits only.
func counter(value any) (string, bool) {
	if n, ok := value.(int64); ok {
		return strconv.FormatInt(n, 10), n >= 0
	}
	// NULL and values of other types give empty text, which is refused.
	text, _ := asText(value)
	return text, text != "" && strings.Trim(text, "0123456789") == ""
}
