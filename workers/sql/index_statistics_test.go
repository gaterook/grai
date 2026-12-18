//go:build !sqlserver && !oracle

package main

import (
	"database/sql"
	"testing"
)

func TestScopedIndexStatistics(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := query{schema: "s", table: "t", limit: 2}
	const stmt = "SELECT 'first', NULL WHERE ?='s' AND ?='t' UNION ALL SELECT 'second',0 UNION ALL SELECT 'third','18446744073709551616' UNION ALL SELECT 'fourth',10"
	h := indexHealth(4, 1)
	if err = q.readUsage(t.Context(), tx, h, "recorded_accesses", stmt); err != nil {
		t.Fatal(err)
	}
	rows := h["indexUsage"].([]object)
	if len(rows) != 2 || rows[0]["index"] != "second" || rows[0]["observedReads"] != "0" || rows[1]["observedReads"] != "18446744073709551616" || h["truncated"] != true {
		t.Fatal(h)
	}
	h = indexHealth(1, 1)
	if err = q.readUsage(t.Context(), tx, h, "recorded_index_reads", "SELECT '42',5 WHERE ?='s' AND ?='t'"); err != nil {
		t.Fatal(err)
	}
	rows = h["indexUsage"].([]object)
	if len(rows) != 1 || rows[0]["indexId"] != "42" || rows[0]["observedReads"] != "5" || h["usageMetric"] != "recorded_index_reads" {
		t.Fatal(h)
	}
	if err = q.readUsage(t.Context(), tx, h, "recorded_fetches", "SELECT ?,?"); err == nil {
		t.Fatal("accepted non-numeric counter")
	}
}
