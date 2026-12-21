//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// sqliteFixture makes a database at path in the given journal mode with the
// given tables, and closes it. A WAL database is then at rest: closing it
// folded the -wal file into the database and removed it.
func sqliteFixture(t *testing.T, path, mode string, tables ...string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var got string
	if err := db.QueryRow("PRAGMA journal_mode=" + mode).Scan(&got); err != nil || !strings.EqualFold(got, mode) {
		t.Fatalf("journal mode %q: %v", got, err)
	}
	for _, table := range tables {
		if _, err := db.Exec("CREATE TABLE " + table + "(x)"); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// sqliteError returns the error of a read of the file at path in mode=ro.
func sqliteError(t *testing.T, path string) error {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	err = db.QueryRow("SELECT count(*) FROM sqlite_schema").Scan(&n)
	if err == nil {
		t.Fatalf("%s: expected an error", path)
	}
	return err
}

// readOnly makes dir a folder this user cannot write, until the test ends.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that this user cannot write")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
}

// TestSQLiteImmutableRule checks every combination of the three conditions
// under which a read-only probe reads a file again with immutable=1: a WAL
// header, no -wal file, and SQLITE_CANTOPEN. No condition, and no two of
// them, may trigger it alone.
func TestSQLiteImmutableRule(t *testing.T) {
	wal := sqliteFixture(t, filepath.Join(t.TempDir(), "wal.db"), "WAL", "a")
	walWithFile := sqliteFixture(t, filepath.Join(t.TempDir(), "wal.db"), "WAL", "a")
	rollback := sqliteFixture(t, filepath.Join(t.TempDir(), "rollback.db"), "DELETE", "a")
	rollbackWithFile := sqliteFixture(t, filepath.Join(t.TempDir(), "rollback.db"), "DELETE", "a")
	for _, p := range []string{wal, rollback} {
		if _, err := os.Lstat(p + "-wal"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: expected no -wal file, got %v", p, err)
		}
	}
	writeFile(t, walWithFile+"-wal", "")
	writeFile(t, rollbackWithFile+"-wal", "")
	cantOpenErr := sqliteError(t, filepath.Join(t.TempDir(), "missing", "x.db"))
	if !cantOpen(cantOpenErr) {
		t.Fatalf("expected SQLITE_CANTOPEN, got %v", cantOpenErr)
	}
	notADatabase := sqliteError(t, writeFile(t, filepath.Join(t.TempDir(), "text.db"), "not a database, and long enough to read it"))
	if cantOpen(notADatabase) {
		t.Fatalf("expected another SQLite error, got %v", notADatabase)
	}
	for _, c := range []struct {
		name string
		path string
		err  error
		want bool
	}{
		{"WAL, no -wal, CANTOPEN", wal, cantOpenErr, true},
		{"WAL, no -wal, another SQLite error", wal, notADatabase, false},
		{"WAL, no -wal, another error", wal, errFile, false},
		{"WAL, -wal, CANTOPEN", walWithFile, cantOpenErr, false},
		{"WAL, -wal, another error", walWithFile, notADatabase, false},
		{"rollback, no -wal, CANTOPEN", rollback, cantOpenErr, false},
		{"rollback, no -wal, another error", rollback, notADatabase, false},
		{"rollback, -wal, CANTOPEN", rollbackWithFile, cantOpenErr, false},
		{"rollback, -wal, another error", rollbackWithFile, notADatabase, false},
		{"no file, CANTOPEN", filepath.Join(t.TempDir(), "missing.db"), cantOpenErr, false},
		{"no error", wal, nil, false},
	} {
		if got := readImmutable(c.path, c.err); got != c.want {
			t.Errorf("%s: got %t, want %t", c.name, got, c.want)
		}
	}
	// A -wal link, even one that leads nowhere, is a -wal file.
	linked := sqliteFixture(t, filepath.Join(t.TempDir(), "wal.db"), "WAL", "a")
	symlink(t, filepath.Join(t.TempDir(), "nowhere"), linked+"-wal")
	if readImmutable(linked, cantOpenErr) {
		t.Error("a -wal link did not count as a -wal file")
	}
}

// sandboxedProbe runs a connection test of file in a child process that
// macOS's sandbox keeps from creating anything in dir, as GRAI's sandbox
// keeps a worker without write grants. It also reports whether a read-only
// open alone failed with SQLITE_CANTOPEN.
func sandboxedProbe(t *testing.T, dir, file string) (gpp.TestResult, bool) {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	profile := `(version 1)(allow default)(deny file-write-create (subpath "` + real + `"))`
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", profile, os.Args[0], "-test.run=^TestSQLiteSandboxedProbeChild$")
	cmd.Env = append(os.Environ(), "GRAI_SQL_TEST_SANDBOXED_FILE="+file)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sandboxed probe: %v %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "RESULT "); ok {
			var v struct {
				Result   gpp.TestResult
				CantOpen bool
			}
			if err := json.Unmarshal([]byte(rest), &v); err != nil {
				t.Fatal(err)
			}
			return v.Result, v.CantOpen
		}
	}
	t.Fatalf("no result from the sandboxed probe: %s", out)
	return gpp.TestResult{}, false
}

// TestSQLiteSandboxedProbeChild is sandboxedProbe's child.
func TestSQLiteSandboxedProbeChild(t *testing.T) {
	file := os.Getenv("GRAI_SQL_TEST_SANDBOXED_FILE")
	if file == "" {
		t.Skip("runs as the child of sandboxedProbe")
	}
	q, err := newQuery(fileConnection(file), "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, readOnlyErr := q.sqliteCatalog(t.Context(), file, false)
	w := &worker{files: testFiles(t, t.TempDir())}
	out, _ := json.Marshal(struct {
		Result   gpp.TestResult
		CantOpen bool
	}{w.sqliteProbe(t.Context(), q), cantOpen(readOnlyErr)})
	fmt.Println("RESULT " + string(out))
}

// onlyFiles fails the test unless dir holds exactly names.
func onlyFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if err != nil || !slices.Equal(got, names) {
		t.Fatalf("the probe changed the folder: %v %v", got, err)
	}
}

// In GRAI's macOS sandbox, a worker without write grants cannot create the
// -shm file of a WAL database at rest, and the read-only open fails with
// SQLITE_CANTOPEN. The probe reads the file again with immutable=1 and
// writes nothing beside it.
func TestSQLiteProbeReadsWALAtRestInTheSandbox(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("sandbox-exec is macOS's")
	}
	dir := t.TempDir()
	path := sqliteFixture(t, filepath.Join(dir, "wal.db"), "WAL", "a", "b")
	res, cantOpenAlone := sandboxedProbe(t, dir, path)
	if !cantOpenAlone {
		t.Fatal("expected a read-only open alone to fail with SQLITE_CANTOPEN in the sandbox")
	}
	if !res.OK || res.Permissions == nil || res.Permissions.Read != "2 tables and 0 views" {
		t.Fatalf("got %+v %+v %+v", res, res.Error, res.Permissions)
	}
	onlyFiles(t, dir, "wal.db")
}

// Outside a sandbox, a folder this user may not write makes the read-only
// open of a WAL database at rest fail with SQLITE_READONLY_DIRECTORY, not
// SQLITE_CANTOPEN: the probe does not read it with immutable=1.
func TestSQLiteProbeInReadOnlyFolder(t *testing.T) {
	dir := t.TempDir()
	path := sqliteFixture(t, filepath.Join(dir, "wal.db"), "WAL", "a", "b")
	readOnly(t, dir)
	q, err := newQuery(fileConnection(path), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := q.sqliteCatalog(t.Context(), path, false); err == nil || cantOpen(err) {
		t.Fatalf("expected a read-only open to fail without SQLITE_CANTOPEN, got %v", err)
	}
	w := &worker{files: testFiles(t, t.TempDir())}
	if res := w.sqliteProbe(t.Context(), q); res.OK {
		t.Fatalf("read with immutable=1: %+v", res.Permissions)
	}
	onlyFiles(t, dir, "wal.db")
	// immutable=1 is for reads only.
	q.tool = "sql_execute"
	if _, err := q.sqliteDB(path, true); !errors.Is(err, errConfig) {
		t.Fatalf("an immutable write: %v", err)
	}
}

// A WAL database whose -wal file holds committed pages is never read with
// immutable=1, which would miss them.
func TestSQLiteProbeKeepsWALPages(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := filepath.Join(src, "app.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{"PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", "CREATE TABLE a(x)", "PRAGMA wal_checkpoint(TRUNCATE)", "CREATE TABLE b(x)"} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	// Copy the database and its -wal file, but not the -shm file, while the
	// writer still holds them.
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dst, "app.db"+suffix), string(b))
	}
	db.Close()
	copied := filepath.Join(dst, "app.db")
	q, err := newQuery(fileConnection(copied), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, tables, _, err := q.sqliteCatalog(t.Context(), copied, true); err != nil || tables != 1 {
		t.Fatalf("expected an immutable read to miss the table in the -wal file: %d %v", tables, err)
	}
	if runtime.GOOS == "darwin" {
		res, cantOpenAlone := sandboxedProbe(t, dst, copied)
		if !cantOpenAlone || res.OK && res.Permissions.Read != "2 tables and 0 views" {
			t.Fatalf("the sandboxed probe missed the -wal file's pages: %t %+v %+v", cantOpenAlone, res.Error, res.Permissions)
		}
		onlyFiles(t, dst, "app.db", "app.db-wal")
	}
	readOnly(t, dst)
	w := &worker{files: testFiles(t, t.TempDir())}
	if res := w.sqliteProbe(t.Context(), q); res.OK && res.Permissions.Read != "2 tables and 0 views" {
		t.Fatalf("the probe missed the -wal file's pages: %+v", res.Permissions)
	}
	onlyFiles(t, dst, "app.db", "app.db-wal")
}
