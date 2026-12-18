//go:build !sqlserver && !oracle

package main

import (
	"github.com/gaterook/grai/internal/gpp"
	"testing"
)

func TestMySQLPolicy(t *testing.T) {
	c := gpp.ConnectionConfig{Type: "mysql", Name: "app", Config: js(object{"connection": object{"host": "localhost", "databases": []string{"app", "analytics"}}})}
	section := js(object{"allowlist": []string{"app.notes"}, "deniedFunctions": []string{"upper"}, "denyDdl": true})
	for _, stmt := range []string{
		"SELECT * FROM notes JOIN app.secret s USING(id)",
		"SELECT * FROM app.notes WHERE EXISTS (SELECT 1 FROM secret)",
		"SELECT 1 /*!50000 INTO OUTFILE 'x' */",
		"SELECT 1 /*M!100100 INTO OUTFILE 'x' */",
		"SELECT LOAD_FILE('x')",
		"SELECT upper(body) FROM notes",
		"SELECT id INTO OUTFILE 'x' FROM notes",
		"SELECT 1; SELECT 2",
		"SELECT id FROM notes FOR UPDATE",
		"SELECT @x:=id FROM notes",
		"SELECT * FROM other.notes",
	} {
		if _, err := plan(c, "sql_query", js(object{"sql": stmt, "database": "app"}), section); err == nil {
			t.Errorf("accepted %s", stmt)
		}
	}
	for _, stmt := range []string{"DROP TABLE notes", "UPDATE secret SET id=1", "COMMIT", "CREATE TEMPORARY TABLE notes(id int)", "INSERT INTO notes VALUES(1);DELETE FROM app.secret", "INSERT INTO notes SELECT id FROM secret"} {
		if _, err := plan(c, "sql_execute", js(object{"sql": stmt, "database": "app"}), section); err == nil {
			t.Errorf("accepted %s", stmt)
		}
	}
	q, err := plan(c, "sql_query", js(object{"sql": "SELECT app.unknown_fn()", "database": "app"}), section)
	if err != nil || !q.mutation {
		t.Fatal("unknown function skipped approval")
	}
}
