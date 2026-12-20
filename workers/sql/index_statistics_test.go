//go:build !sqlserver && !oracle

package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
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

func TestIndexStatisticsCheckValuesThemselves(t *testing.T) {
	// Statistics are scanned as they came. database/sql would quote a value
	// it fails to convert, and the column name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	// The longest column name the worker's own PostgreSQL queries accept.
	name := strings.Repeat("\x01", maxColumnName)
	stats := func(t *testing.T, kind string, expect func(sqlmock.Sqlmock)) (object, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		expect(mock)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		h := indexHealth(1, 1)
		err = query{kind: kind, schema: "s", table: "t", limit: 10}.indexStatistics(t.Context(), tx, h)
		return h, err
	}
	usage := func(pattern string, rows *sqlmock.Rows) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) { mock.ExpectQuery(pattern).WithArgs("s", "t").WillReturnRows(rows) }
	}
	tuples := func(live, dead, reset any) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) {
			mock.ExpectQuery("n_live_tup").WithArgs("s", "t").WillReturnRows(sqlmock.NewRows([]string{"live", "dead", name}).AddRow(live, dead, reset))
		}
	}
	both := func(first, second func(sqlmock.Sqlmock)) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) { first(mock); second(mock) }
	}
	reset := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	h, err := stats(t, "postgres", both(tuples("10", "2", reset), usage("pg_stat_all_indexes", sqlmock.NewRows([]string{"name", "n"}).AddRow("t_pkey", "5").AddRow("t_idx", nil))))
	if err != nil || fmt.Sprint(h["heapTupleEstimate"]) != "map[dead:2 live:10]" || h["databaseStatisticsResetAt"] != "2026-12-01T08:00:00Z" || fmt.Sprint(h["indexUsage"]) != "[map[index:t_pkey observedReads:5]]" {
		t.Fatalf("PostgreSQL statistics: %v %v", h, err)
	}
	// A missing estimate or reset time is left out.
	for _, tc := range [][2]any{{nil, "2"}, {"10", nil}} {
		h, err = stats(t, "postgres", both(tuples(tc[0], tc[1], nil), usage("pg_stat_all_indexes", sqlmock.NewRows([]string{"name", "n"}))))
		if _, ok := h["heapTupleEstimate"]; err != nil || ok || h["databaseStatisticsResetAt"] != nil {
			t.Fatalf("live %v, dead %v: want no estimate and no reset time, got %v %v", tc[0], tc[1], h, err)
		}
	}
	h, err = stats(t, "mysql", both(func(mock sqlmock.Sqlmock) {
		mock.ExpectQuery("setup_instruments").WillReturnRows(sqlmock.NewRows([]string{"ENABLED"}).AddRow([]byte("YES")))
	}, usage("table_io_waits", sqlmock.NewRows([]string{"name", "n"}).AddRow([]byte("PRIMARY"), int64(7)))))
	if err != nil || fmt.Sprint(h["indexUsage"]) != "[map[index:PRIMARY observedReads:7]]" {
		t.Fatalf("MySQL statistics: %v %v", h, err)
	}
	for _, enabled := range []any{[]byte("NO"), nil} {
		h, err = stats(t, "mysql", func(mock sqlmock.Sqlmock) {
			mock.ExpectQuery("setup_instruments").WillReturnRows(sqlmock.NewRows([]string{"ENABLED"}).AddRow(enabled))
		})
		if _, ok := h["indexUsage"]; err != nil || ok {
			t.Fatalf("want no counters while the instrument is %v, got %v %v", enabled, h, err)
		}
	}
	missing := func(n any) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) {
			mock.ExpectQuery("COUNT_BIG").WithArgs("s", "t").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(n))
		}
	}
	h, err = stats(t, "sqlserver", both(missing(int64(3)), usage("TOP", sqlmock.NewRows([]string{"name", "n"}).AddRow("ix", "12"))))
	if err != nil || h["missingIndexSuggestions"] != "3" || fmt.Sprint(h["indexUsage"]) != "[map[index:ix observedReads:12]]" {
		t.Fatalf("SQL Server statistics: %v %v", h, err)
	}
	for name, expect := range map[string]func(sqlmock.Sqlmock){
		"reset time that is no time":            tuples("10", "2", "yesterday"),
		"NULL index name":                       both(tuples("10", "2", nil), usage("pg_stat_all_indexes", sqlmock.NewRows([]string{name, "n"}).AddRow(nil, "5"))),
		"missing index count that is no number": missing(long),
	} {
		t.Run(name, func(t *testing.T) {
			kind := "postgres"
			if strings.HasPrefix(name, "missing") {
				kind = "sqlserver"
			}
			var err error
			grown := allocated(func() { _, err = stats(t, kind, expect) })
			if err != errAnswer {
				t.Fatalf("want errAnswer, got %v", err)
			}
			if grown > 1<<20 {
				t.Fatalf("refusing the statistics allocated %d MiB", grown>>20)
			}
		})
	}
}
