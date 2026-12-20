package main

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestAnswerValuesAreReadAsDriversSendThem(t *testing.T) {
	// Drivers send text as string or []byte. Anything else is no text.
	for _, value := range []any{"public", []byte("public")} {
		if text, ok := asText(value); !ok || text != "public" {
			t.Fatalf("asText(%T) = %q, %v", value, text, ok)
		}
	}
	for _, value := range []any{nil, int64(1), time.Time{}} {
		if _, ok := asText(value); ok {
			t.Fatalf("asText(%T) read a value that is not text", value)
		}
	}
	// Counts come decoded, or from Oracle as decimal text. MySQL sends an
	// unsigned value above MaxInt64 as text, and it is refused: no count
	// reaches it.
	for _, tc := range []struct {
		value any
		want  int64
	}{
		{int64(-3), -3},
		{"12", 12},
		{[]byte("12"), 12},
		{"-9223372036854775808", -9223372036854775808},
	} {
		if n, ok := asCount(tc.value); !ok || n != tc.want {
			t.Fatalf("asCount(%T %v) = %d, %v; want %d", tc.value, tc.value, n, ok, tc.want)
		}
	}
	for _, value := range []any{nil, 12.0, "", "12a", "9223372036854775808", strings.Repeat("1", 21), "+" + strings.Repeat("0", 20)} {
		if n, ok := asCount(value); ok {
			t.Fatalf("asCount(%T %v) = %d, want it refused", value, value, n)
		}
	}
	// Text longer than any count is refused before it is copied.
	long := strings.Repeat("\x01", 4<<20)
	for _, value := range []any{long, []byte(long)} {
		var ok bool
		if grown := allocated(func() { _, ok = asCount(value) }); ok || grown > 1<<20 {
			t.Fatalf("refusing %d MiB of %T as a count allocated %d KiB", len(long)>>20, value, grown>>10)
		}
	}
	// NULL is no value; any other value is read as given.
	if v, ok := optional(nil, asText); v != nil || !ok {
		t.Fatal("NULL must be read as no value")
	}
	if v, ok := optional(any("t"), asText); v == nil || *v != "t" || !ok {
		t.Fatal("a value must be read")
	}
	if v, ok := optional(any(int64(1)), asText); v == nil || ok {
		t.Fatal("a value of the wrong type must be refused")
	}
	// Counters stay exact decimal text, however large.
	for _, tc := range []struct {
		value any
		want  string
	}{
		{int64(0), "0"},
		{int64(42), "42"},
		{"18446744073709551616", "18446744073709551616"},
		{[]byte("7"), "7"},
	} {
		if text, ok := counter(tc.value); !ok || text != tc.want {
			t.Fatalf("counter(%T %v) = %q, %v; want %q", tc.value, tc.value, text, ok, tc.want)
		}
	}
	for _, value := range []any{nil, int64(-1), "", "-1", "1.5", 3.0} {
		if text, ok := counter(value); ok {
			t.Fatalf("counter(%T %v) = %q, want it refused", value, value, text)
		}
	}
}

func TestNumbersAndObjectsAreReadAsDriversSendThem(t *testing.T) {
	// Numbers come decoded, or from Oracle as the decimal text of a NUMBER,
	// which go-ora writes out in full: at most 172 characters, for 40 digits
	// after the smallest exponent.
	for _, tc := range []struct {
		value any
		want  float64
	}{
		{1.5, 1.5},
		{int64(-3), -3},
		{"12.25", 12.25},
		{[]byte("12"), 12},
		{"1" + strings.Repeat("0", 125), 1e125},
		{"1" + strings.Repeat("0", 255), 1e255},
	} {
		if n, ok := asNumber(tc.value); !ok || n != tc.want {
			t.Fatalf("asNumber(%T %.20v) = %g, %v; want %g", tc.value, tc.value, n, ok, tc.want)
		}
	}
	smallest := "-0." + strings.Repeat("0", 129) + strings.Repeat("9", 40)
	if n, ok := asNumber(smallest); !ok || n >= 0 || n < -1e-129 {
		t.Fatalf("asNumber(%d characters) = %g, %v", len(smallest), n, ok)
	}
	for _, value := range []any{nil, "", "cheap", true, time.Time{}, "1" + strings.Repeat("0", 256)} {
		if n, ok := asNumber(value); ok {
			t.Fatalf("asNumber(%T %.20v) = %g, want it refused", value, value, n)
		}
	}
	// Text longer than any number is refused before it is copied.
	long := strings.Repeat("\x01", 4<<20)
	for _, value := range []any{long, []byte(long)} {
		var ok bool
		if grown := allocated(func() { _, ok = asNumber(value) }); ok || grown > 1<<20 {
			t.Fatalf("refusing %d MiB of %T as a number allocated %d KiB", len(long)>>20, value, grown>>10)
		}
	}
	// Catalog objects come as text, as string or []byte.
	for _, value := range []any{`{}`, []byte(`{}`)} {
		if raw, ok := asBytes(value); !ok || string(raw) != `{}` {
			t.Fatalf("asBytes(%T) = %q, %v", value, raw, ok)
		}
	}
	for _, value := range []any{nil, int64(1), struct{ dir, name string }{}} {
		if _, ok := asBytes(value); ok {
			t.Fatalf("asBytes(%T) read a value that is not text", value)
		}
	}
	for value, size := range map[any]int{"abc": 3, "": 0, nil: 0, int64(12345): 0} {
		if n := textSize(value); n != size {
			t.Fatalf("textSize(%T %v) = %d, want %d", value, value, n, size)
		}
	}
	if n := textSize([]byte("abcd")); n != 4 {
		t.Fatalf("textSize([]byte) = %d, want 4", n)
	}
	// NULL reads as the zero value.
	if s, n := "t", int64(7); deref[string](nil) != "" || deref(&s) != "t" || deref(&n) != 7 {
		t.Fatal("deref must read NULL as the zero value and a value as itself")
	}
}

func TestShortAnswersAreCheckedBeforeTheyAreCopied(t *testing.T) {
	// scanShort scans values as they came. database/sql would quote the
	// column name of a value it fails to convert into its error.
	long := strings.Repeat("\x01", 4<<20)
	scanned := func(t *testing.T, first, second driver.Value) (string, string, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery("SELECT").WillReturnRows(sqlmock.NewRows([]string{long, long}).AddRow(first, second))
		var version, login string
		grown := allocated(func() { err = scanShort(db.QueryRowContext(t.Context(), "SELECT"), &version, &login) })
		if grown > 1<<20 {
			t.Fatalf("scanning %.20v and %.20v allocated %d KiB", first, second, grown>>10)
		}
		return version, login, err
	}
	edge := strings.Repeat("v", maxIdentity)
	for _, values := range [][2]driver.Value{{"8.0.36", []byte("reader@%")}, {edge, []byte(edge)}, {"", []byte{}}} {
		want, _ := asText(values[0])
		wantLogin, _ := asText(values[1])
		if version, login, err := scanned(t, values[0], values[1]); err != nil || version != want || login != wantLogin {
			t.Fatalf("want %.20q and %.20q, got %.20q, %.20q, %v", want, wantLogin, version, login, err)
		}
	}
	for _, tc := range []struct {
		values [2]driver.Value
		want   error
	}{
		{[2]driver.Value{"8.0.36", nil}, errAnswer},
		{[2]driver.Value{int64(8), "reader"}, errAnswer},
		{[2]driver.Value{edge + "v", "reader"}, errLongSetting},
		{[2]driver.Value{"8.0.36", []byte(edge + "v")}, errLongSetting},
		// A value that is no text refuses the row before a long one does.
		{[2]driver.Value{long, nil}, errAnswer},
	} {
		if _, _, err := scanned(t, tc.values[0], tc.values[1]); err != tc.want {
			t.Fatalf("scanning %.20v and %.20v: want %v, got %v", tc.values[0], tc.values[1], tc.want, err)
		}
	}
}

func TestQueryRowMeasuresNamesAndActsLikeQueryRow(t *testing.T) {
	// queryRow answers like QueryRowContext, after measuring the column names
	// a value's scan error would quote.
	row := func(t *testing.T, rows *sqlmock.Rows) (any, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT").WillReturnRows(rows)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var value any
		err = queryRow(t.Context(), tx, "SELECT 1").Scan(&value)
		return value, err
	}
	if value, err := row(t, sqlmock.NewRows([]string{strings.Repeat("n", maxColumnName)}).AddRow("12").AddRow("13")); err != nil || value != "12" {
		t.Fatalf("want the first row, got %v %v", value, err)
	}
	if _, err := row(t, sqlmock.NewRows([]string{"n"})); err != sql.ErrNoRows {
		t.Fatalf("want sql.ErrNoRows, got %v", err)
	}
	failed := errors.New("reading failed")
	if _, err := row(t, sqlmock.NewRows([]string{"n"}).AddRow("12").RowError(0, failed)); err != failed {
		t.Fatalf("want the read's error, got %v", err)
	}
	if value, err := row(t, sqlmock.NewRows([]string{strings.Repeat("n", maxColumnName+1)}).AddRow("12")); err != errAnswer || value != nil {
		t.Fatalf("want a name over %d bytes refused before scanning, got %v %v", maxColumnName, value, err)
	}
	db, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := queryRow(t.Context(), db, "SELECT 1").Scan(new(any)); err == nil {
		t.Fatal("want the query's error")
	}
}
