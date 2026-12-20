//go:build oracle

package main

import (
	"database/sql"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
)

func TestOracleGPP(t *testing.T) {
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1521"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	c := enterpriseClient(t, oracleConfig(1521), grant, "test")
	next := databaseFixture(t, &oracleOpen)
	begin := func(write bool) sqlmock.Sqlmock {
		mock := next()
		mode := "READ ONLY"
		if write {
			mode = "READ WRITE"
		}
		mock.ExpectExec("SET TRANSACTION " + mode).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery("SELECT SYS_CONTEXT").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("APPUSER"))
		mock.ExpectExec("ALTER SESSION SET CURRENT_SCHEMA = \"APPUSER\"").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec("ALTER SESSION SET TIME_ZONE").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec("ALTER SESSION SET DDL_LOCK_TIMEOUT").WillReturnResult(sqlmock.NewResult(0, 0))
		return mock
	}

	mock := begin(false)
	mock.ExpectQuery("SELECT id FROM notes").WillReturnRows(sqlmock.NewRows([]string{"ID"}).AddRow(42))
	mock.ExpectRollback()
	c.check(t, "sql_query", object{"sql": "SELECT id FROM notes"}, "42")

	mock = begin(true)
	mock.ExpectExec("UPDATE notes SET id=2").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	c.check(t, "sql_execute", object{"sql": "UPDATE notes SET id=2"}, "\"committed\":true", "\"rowsAffected\":1")

	mock = begin(false)
	mock.ExpectQuery("SELECT o.OWNER,o.OBJECT_NAME").WithArgs("", "%").WillReturnRows(sqlmock.NewRows(strings.Fields("schema name kind rows comment")).AddRow("APPUSER", "NOTES", "table", 1, nil))
	mock.ExpectRollback()
	c.check(t, "sql_list_schemas", object{}, "NOTES", "APPUSER")

	mock = begin(false)
	for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks"} {
		rows := sqlmock.NewRows([]string{"detail"})
		switch key {
		case "table":
			rows.AddRow(string(js(object{"name": "NOTES", "schema": "APPUSER", "kind": "table"})))
		case "columns", "primaryKey":
			rows.AddRow(string(js(object{"name": "ID"})))
		}
		mock.ExpectQuery(regexp.QuoteMeta(oraTables[key])).WithArgs("APPUSER", "NOTES").WillReturnRows(rows)
	}
	mock.ExpectQuery("SELECT COLUMN_NAME, DATA_DEFAULT").WithArgs("APPUSER", "NOTES").WillReturnRows(sqlmock.NewRows([]string{"name", "default"}).AddRow("ID", nil))
	mock.ExpectRollback()
	c.check(t, "sql_describe_table", object{"table": "notes"}, "NOTES", "\"primaryKey\":[\"ID\"]")

	for _, tool := range []string{"sql_list_objects", "sql_describe_object"} {
		mock = begin(false)
		mock.ExpectQuery(regexp.QuoteMeta(oraObjects()["view"])).WillReturnRows(sqlmock.NewRows([]string{"json"}).AddRow(string(js(object{"name": "NOTES_VIEW", "schema": "APPUSER"}))))
		args := object{"kinds": []string{"view"}}
		expect := []string{"NOTES_VIEW"}
		if tool == "sql_describe_object" {
			args = object{"object": "notes_view", "kind": "view"}
			mock.ExpectQuery("SELECT DBMS_METADATA.GET_DDL").WithArgs("VIEW", "NOTES_VIEW", "APPUSER").WillReturnRows(sqlmock.NewRows([]string{"ddl"}).AddRow("CREATE VIEW NOTES_VIEW AS SELECT id FROM notes"))
			expect = append(expect, "CREATE VIEW")
		}
		mock.ExpectRollback()
		c.check(t, tool, args, expect...)
	}
	mock = begin(true)
	mock.ExpectExec("EXPLAIN PLAN SET STATEMENT_ID = 'G[A-Z2-7]+' INTO SYS.PLAN_TABLE\\$ FOR SELECT id FROM notes").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("SELECT DEPTH,OPERATION").WithArgs(sqlmock.AnyArg()).WillReturnRows(sqlmock.NewRows(strings.Fields("depth operation options object rows cost")).AddRow(0, "TABLE ACCESS", "FULL", "NOTES", 1, 3))
	mock.ExpectQuery("SELECT PLAN_TABLE_OUTPUT").WithArgs(sqlmock.AnyArg()).WillReturnRows(sqlmock.NewRows([]string{"line"}).AddRow("TABLE ACCESS FULL NOTES"))
	mock.ExpectRollback()
	c.check(t, "sql_explain", object{"sql": "SELECT id FROM notes"}, "PLAN_TABLE", "\"fullScans\":[\"NOTES\"]")

	mock = begin(false)
	mock.ExpectQuery("SELECT COUNT").WillDelayFor(10 * time.Second).WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(1))
	c.checkCancellation(t, "SELECT COUNT(*) FROM notes")
}

func TestOracleDriverRunsBehindTheGuard(t *testing.T) {
	checkGuarded(t, &oracleOpen, 0, func(dial dialFunc) (*sql.DB, error) {
		return query{kind: "oracle", database: "FREEPDB1"}.connect("127.0.0.1", 1521, "reader", "secret", time.Second, nil, dial)
	})
}
