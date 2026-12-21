//go:build !sqlserver && !oracle

package main

import (
	"crypto/tls"
	"database/sql/driver"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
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

func TestMySQLAutoDirectUsesPinnedIP(t *testing.T) {
	saved := mysqlConnector
	t.Cleanup(func() { mysqlConnector = saved })
	for _, tc := range []struct {
		ip, mode string
		prefer   bool
	}{
		{"127.0.0.1", "", true},
		{"::1", "auto", true},
		{"10.0.0.1", "auto", false},
		{"192.0.2.10", "", false},
		{"2001:db8::1", "auto", false},
		{"127.0.0.1", "verify-full", false},
	} {
		t.Run(tc.ip+"/"+tc.mode, func(t *testing.T) {
			q := query{kind: "mysql"}
			q.cfg.Connection.Host = "localhost"
			q.cfg.Connection.SSLMode = tc.mode
			enc, err := q.tlsConfig()
			if err != nil {
				t.Fatal(err)
			}
			mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
				if cfg.TLS == nil || cfg.TLS.InsecureSkipVerify != tc.prefer || cfg.AllowFallbackToPlaintext != tc.prefer {
					t.Errorf("expected preferred TLS = %v", tc.prefer)
				}
				return saved(cfg)
			}
			db, err := q.connect(tc.ip, 3306, "", "", 0, enc, nil)
			if err != nil {
				t.Fatal(err)
			}
			db.Close()
			if enc.InsecureSkipVerify {
				t.Error("modified shared TLS configuration")
			}
		})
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

func TestMySQLBatchReadsPartialRevokesAsTheyCame(t *testing.T) {
	// driver.Bool quotes text it cannot read into its error, and no text
	// longer than "false" is a boolean.
	for _, tc := range []struct {
		value any
		off   bool
	}{
		{int64(0), true}, {[]byte("0"), true}, {"false", true}, {[]byte("FALSE"), true},
		{int64(1), false}, {[]byte("ON"), false}, {nil, false}, {"falsey", false}, {[]byte("FALSE!"), false},
	} {
		if disabled(tc.value) != tc.off {
			t.Fatalf("disabled(%T %v) = %v", tc.value, tc.value, !tc.off)
		}
	}
	long := strings.Repeat("\x01", 4<<20)
	for _, value := range []any{long, []byte(long)} {
		var off bool
		if grown := allocated(func() { off = disabled(value) }); off || grown > 1<<20 {
			t.Fatalf("refusing %d MiB of %T as a boolean allocated %d KiB", len(long)>>20, value, grown>>10)
		}
	}
	// The batch goes on to the tables only when partial revokes are off.
	for _, tc := range []struct {
		value   any
		reached bool
	}{{int64(0), true}, {int64(1), false}, {long, false}} {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		mock.ExpectBegin()
		mock.ExpectQuery("partial_revokes").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(tc.value))
		mock.ExpectQuery("SELECT 1 FROM").WillReturnError(errors.New("no such table"))
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		q := query{kind: "mysql", tables: map[tableName]bool{{"app", "notes"}: true}}
		grown := allocated(func() { err = q.mysqlBatch(t.Context(), tx, false) })
		if reached := mock.ExpectationsWereMet() == nil; err != errBatch || reached != tc.reached {
			t.Fatalf("partial revokes %.20v: want the tables checked %v, got %v and %v", tc.value, tc.reached, reached, err)
		}
		if grown > 1<<20 {
			t.Fatalf("reading partial revokes allocated %d MiB", grown>>20)
		}
		tx.Rollback()
		db.Close()
	}
}

func TestMySQLBatchChecksReadValuesItself(t *testing.T) {
	// The checks before an approved batch scan what the server sends as it
	// came: database/sql would quote the column name of a value it cannot
	// convert into its error, at about 30 times its size.
	long := strings.Repeat("\x01", 8<<20)
	batch := func(t *testing.T, created *sqlmock.Rows, found driver.Value) error {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectQuery(regexp.QuoteMeta("SELECT 1 FROM `app`.`notes` LIMIT 0")).WillReturnRows(sqlmock.NewRows([]string{"1"}))
		mock.ExpectQuery(regexp.QuoteMeta("SHOW CREATE TABLE `app`.`notes`")).WillReturnRows(created)
		mock.ExpectQuery("USER_PRIVILEGES").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(found))
		mock.ExpectQuery("information_schema.TABLES t").WillReturnRows(sqlmock.NewRows([]string{long}).AddRow(found))
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		q := query{kind: "mysql", tables: map[tableName]bool{{"app", "notes"}: true}}
		grown := allocated(func() { err = q.mysqlBatch(t.Context(), tx, true) })
		if grown > 16<<20 {
			t.Fatalf("checking the batch allocated %d MiB", grown>>20)
		}
		return err
	}
	created := func(definition driver.Value) *sqlmock.Rows {
		return sqlmock.NewRows([]string{long, long}).AddRow([]byte("notes"), definition)
	}
	table := []byte("CREATE TABLE `notes` (`id` int NOT NULL) ENGINE=InnoDB")
	// Each check holds when the server returns a row, whatever its value.
	for _, found := range []driver.Value{int64(1), nil} {
		if err := batch(t, created(table), found); err != nil {
			t.Fatalf("want rows of %v to pass the checks, got %v", found, err)
		}
	}
	for _, definition := range []driver.Value{nil, int64(1), []byte("CREATE VIEW `notes` AS SELECT 1")} {
		if err := batch(t, created(definition), int64(1)); err != errBatch {
			t.Fatalf("want a definition of %.20v refused, got %v", definition, err)
		}
	}
	// A definition from a statement that ended in an error is no answer.
	if err := batch(t, created(table).CloseError(errors.New("lost connection")), int64(1)); err != errBatch {
		t.Fatalf("want the definition of a failed statement refused, got %v", err)
	}
}
