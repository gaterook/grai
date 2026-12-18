//go:build !sqlserver && !oracle

package main

import (
	"crypto/tls"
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

func TestPublicKeyRetrievalPolicy(t *testing.T) {
	for _, tc := range []struct {
		name             string
		advanced         object
		encrypted, allow bool
	}{
		{"schema default", object{}, false, true},
		{"allowed", object{"allowPublicKeyRetrieval": true}, false, true},
		{"opt out", object{"allowPublicKeyRetrieval": false}, false, false},
		{"protected", object{"allowPublicKeyRetrieval": false}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, e := newQuery(gpp.ConnectionConfig{Type: "mysql", Config: js(object{"connection": object{"host": "localhost", "database": "app"}, "advanced": tc.advanced})}, "")
			if e != nil {
				t.Fatal(e)
			}
			var enc *tls.Config
			if tc.encrypted {
				enc = &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}
			}
			db, e := q.connect("127.0.0.1", 3306, "reader", "example", 0, enc, nil)
			if db != nil {
				defer db.Close()
			}
			if tc.allow && (e != nil || db == nil) || !tc.allow && (e != errKeyRetrieval || db != nil) {
				t.Fatal("unexpected connection decision", e)
			}
		})
	}
}
