package cloudflare

import (
	"database/sql"
	"net/http"
	"testing"

	_ "modernc.org/sqlite"
)

// Execute the worker's generated requests with a real SQLite backend. The
// fixture speaks D1's raw and query response formats on the two endpoints.
func TestD1SQLite(t *testing.T) {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	const root = accountPath + "/d1/database"
	details := obj{"name": "inventory", "uuid": id}
	f := setup(t, func(path string, r *http.Request) *http.Response {
		switch path {
		case root:
			return success([]obj{details})
		case root + "/" + id:
			return success(details)
		case root + "/" + id + "/raw":
			q := body(t, r)
			rows, e := db.Query(str(q["sql"]), array(q["params"])...)
			if e != nil {
				t.Fatal(e, q)
			}
			defer rows.Close()
			names, e := rows.Columns()
			if e != nil {
				t.Fatal(e)
			}
			var all [][]any
			for rows.Next() {
				values := make([]any, len(names))
				ptrs := make([]any, len(names))
				for i := range ptrs {
					ptrs[i] = &values[i]
				}
				if e := rows.Scan(ptrs...); e != nil {
					t.Fatal(e)
				}
				all = append(all, values)
			}
			if e := rows.Err(); e != nil {
				t.Fatal(e)
			}
			return success([]obj{{"results": obj{"columns": names, "rows": all}, "meta": obj{"rows_read": len(all), "rows_written": 0}}})
		case root + "/" + id + "/query":
			q := body(t, r)
			batch := array(q["batch"])
			if batch == nil {
				batch = []any{q}
			}
			tx, e := db.Begin()
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			results := []obj{}
			for _, v := range batch {
				res, e := tx.Exec(text(v, "sql"), array(at(v, "params"))...)
				if e != nil {
					t.Fatal(e, v)
				}
				n, _ := res.RowsAffected()
				results = append(results, obj{"success": true, "meta": obj{"rows_written": n}})
			}
			if e := tx.Commit(); e != nil {
				t.Fatal(e)
			}
			return success(results)
		}
		t.Fatal(path)
		return nil
	})
	f.run("d1", nil)
	f.run("d1", obj{"view": "database", "database": "inventory"})
	data := f.json("d1_execute", obj{"database": "inventory", "sql": "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items(name) VALUES('a;b'); CREATE TRIGGER rename AFTER INSERT ON items BEGIN UPDATE items SET name = upper(name) WHERE id = NEW.id; END;"})
	if data["count"] != 3.0 {
		t.Fatal(data)
	}
	f.run("d1_execute", obj{"database": id, "sql": "INSERT INTO items(name) VALUES (?1)", "params": []any{"abc"}})
	if v := f.json("d1", obj{"view": "tables", "database": id}); v["count"] != 2.0 {
		t.Fatal(v)
	}
	rows := f.run("d1", obj{"view": "query", "database": "inventory", "sql": "WITH wanted AS (SELECT * FROM items WHERE id = ?) SELECT id,name,9223372036854775807 FROM wanted", "params": []any{2}}).Table
	if rows == nil || len(rows.Rows) != 1 || array(rows.Rows[0])[1] != "ABC" || array(rows.Rows[0])[2] != "9223372036854775807" {
		t.Fatal(rows)
	}
	f.run("d1", obj{"view": "query", "database": id, "sql": "PRAGMA table_info(items)"})
	args := obj{"database": id, "sql": "DELETE FROM items"}
	p := f.approval(f.params("d1_execute", args))
	if _, e := db.Exec("INSERT INTO items(name) VALUES('later')"); e != nil {
		t.Fatal(e)
	}
	if _, e := f.d.Execute(t.Context(), f.s, p); e == nil {
		t.Fatal("row count drift accepted")
	}
	f.run("d1_execute", args)
	if e := db.QueryRow("SELECT name FROM items").Scan(new(string)); e != sql.ErrNoRows {
		t.Fatal(e)
	}
}
func TestD1Safety(t *testing.T) {
	f := setup(t, nil)
	for _, sql := range []string{"SELECT 1; DELETE FROM items", "WITH a AS (SELECT 1) UPDATE items SET name='x'", "EXPLAIN DROP TABLE x", "PRAGMA journal_mode(WAL)", "SELECT readfile('a')", "SELECT \"load_extension\"('a')", "SELECT ?0", "SELECT 'unfinished", "SELECT 1 /* unclosed"} {
		f.reject("d1", obj{"database": id, "view": "query", "sql": sql})
	}
	for _, sql := range []string{"SELECT 1", "ATTACH DATABASE 'x' AS a", "PRAGMA writable_schema = ON", "UPDATE items SET value=1; COMMIT", "CREATE VIRTUAL TABLE x USING arbitrary", "DROP TABLE t; UPDATE t SET x=?", "DELETE FROM items WHERE name=?1", "UPDATE items SET x = writefile('a','b')"} {
		f.reject("d1_execute", obj{"database": id, "sql": sql})
	}
	if f.calls != 0 {
		t.Fatal(f.calls)
	}
}
