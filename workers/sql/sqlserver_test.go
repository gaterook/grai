//go:build sqlserver

package main

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
)

func serverConfig() gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "sqlserver", Name: "sqlserver", Type: "sqlserver", Config: js(object{"connection": object{"host": "127.0.0.1", "port": 1433, "database": "shop", "sslMode": "disable"}, "credentials": object{"user": "reader"}})}
}

func TestSQLServerSafety(t *testing.T) {
	for _, stmt := range []string{
		"SELECT TOP (10) [Order Id], COUNT(*) OVER () AS total FROM [dbo].[Orders] ORDER BY [Order Id]",
		"WITH recent AS (SELECT id FROM dbo.orders) SELECT id FROM recent",
		"SELECT CAST(1 AS varchar(10)), CONVERT(nvarchar(10),1), TRY_CAST('1' AS int)",
		"SELECT GETDATE(), DATEADD(day, 1, GETDATE()), ISNULL(NULL, 1), LEN(N'hello')",
		"SELECT @@VERSION",
		"SELECT * FROM (VALUES (1, N'a')) AS v(id, name)",
	} {
		if _, err := plan(serverConfig(), "sql_query", js(object{"sql": stmt}), nil); err != nil {
			t.Errorf("rejected %s: %v", stmt, err)
		}
	}
	for _, stmt := range []string{
		"SELECT 1 DELETE FROM dbo.orders", "SELECT 1 FROM dbo.orders COMMIT", "SELECT * INTO dbo.stolen FROM dbo.orders",
		"SELECT * FROM dbo.orders WITH (UPDLOCK)", "SELECT * FROM other.dbo.orders", "SELECT * FROM [other].[dbo].[orders]",
		"SELECT @name = name FROM dbo.orders", "SELECT * FROM OPENROWSET('provider','connection','query')",
		"SELECT dbo.CustomType::Run()", "SELECT NEXT /* comment */ VALUE FOR dbo.seq",
		"SELECT CONVERT(dbo.CustomType,'value')", "UPDATE dbo.orders SET status=1 OUTPUT inserted.id INTO stolen",
		"EXECUTE('SELECT 1')", "SELECT dbo.custom()", "SELECT * FROM [#scratch]", "SELECT 1;SELECT 2",
	} {
		for _, tool := range []string{"sql_query", "sql_execute"} {
			if _, err := plan(serverConfig(), tool, js(object{"sql": stmt}), nil); err == nil {
				t.Errorf("accepted %s as %s", stmt, tool)
			}
		}
	}
	for _, stmt := range []string{"SELECT id FROM dbo.orders WHERE id IN (SELECT id FROM dbo.secrets)", "SELECT * FROM dbo.orders JOIN dbo.secrets ON 1=1"} {
		if _, err := plan(serverConfig(), "sql_query", js(object{"sql": stmt}), js(object{"allowlist": []string{"dbo.orders"}})); err == nil {
			t.Fatal(stmt)
		}
	}
}

func TestSQLServerGPP(t *testing.T) {
	grant := gpp.EgressGrant{TCP: []string{"127.0.0.1:1433"}, Hosts: []string{"127.0.0.1"}, AllowPrivate: []string{"127.0.0.0/8"}}
	c := enterpriseClient(t, serverConfig(), grant, "test")
	next := databaseFixture(t, &sqlServerOpen)
	mockDB := func() sqlmock.Sqlmock {
		mock := next()
		mock.ExpectExec("SET QUOTED_IDENTIFIER ON").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery("SELECT SCHEMA_NAME").WillReturnRows(sqlmock.NewRows([]string{"schema"}).AddRow("dbo"))
		return mock
	}
	mock := mockDB()
	mock.ExpectQuery("SELECT id FROM dbo.notes").WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(42))
	mock.ExpectRollback()
	c.check(t, "sql_query", object{"sql": "SELECT id FROM dbo.notes"}, "42")
	mock = mockDB()
	mock.ExpectExec("UPDATE dbo.notes SET id=2").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	c.check(t, "sql_execute", object{"sql": "UPDATE dbo.notes SET id=2"}, "committed")
	mock = mockDB()
	mock.ExpectQuery("SELECT TOP").WillReturnRows(sqlmock.NewRows(strings.Fields("schema name kind rows comment")).AddRow("dbo", "notes", "table", 1, nil))
	mock.ExpectRollback()
	c.check(t, "sql_list_schemas", object{}, "notes")
	mock = mockDB()
	for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks"} {
		rows := sqlmock.NewRows([]string{"detail"})
		if key == "columns" || key == "primaryKey" {
			rows.AddRow(string(js(object{"name": "id"})))
		}
		if key == "table" {
			rows.AddRow(string(js(object{"name": "notes", "schema": "dbo", "kind": "table"})))
		}
		mock.ExpectQuery("WITH target").WillReturnRows(rows)
	}
	mock.ExpectRollback()
	c.check(t, "sql_describe_table", object{"table": "dbo.notes"}, "notes", "\"primaryKey\":[\"id\"]")
	for _, tool := range []string{"sql_list_objects", "sql_describe_object"} {
		mock = mockDB()
		mock.ExpectQuery("SELECT TOP").WillReturnRows(sqlmock.NewRows([]string{"json"}).AddRow(string(js(object{"name": "all_notes", "schema": "dbo", "definition": "SELECT 1"}))))
		mock.ExpectRollback()
		args := object{"kinds": []string{"view"}}
		if tool == "sql_describe_object" {
			args = object{"object": "all_notes", "kind": "view"}
		}
		c.check(t, tool, args, "all_notes")
	}
	mock = mockDB()
	mock.ExpectExec("SET SHOWPLAN_XML ON").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("SELECT id FROM dbo.notes").WillReturnRows(sqlmock.NewRows([]string{"Microsoft SQL Server 2005 XML Showplan"}).AddRow(`<ShowPlanXML><RelOp PhysicalOp="Table Scan"><Object Table="notes"/></RelOp></ShowPlanXML>`))
	mock.ExpectExec("SET SHOWPLAN_XML OFF").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectRollback()
	c.check(t, "sql_explain", object{"sql": "SELECT id FROM dbo.notes"}, "Table Scan")
	mock = mockDB()
	mock.ExpectQuery("SELECT COUNT").WillDelayFor(10 * time.Second).WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(1))
	c.checkCancellation(t, "SELECT COUNT(*) FROM dbo.notes")
}

func TestSQLServerDriverRunsBehindTheGuard(t *testing.T) {
	// go-mssqldb reads each reply in a goroutine of its own (see closeBroken).
	checkGuarded(t, &sqlServerOpen, drainsResults, func(dial dialFunc) (*sql.DB, error) {
		return query{kind: "sqlserver", database: "app"}.connect("127.0.0.1", 1433, "reader", "secret", time.Second, nil, dial)
	})
}
