package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	shared "github.com/gaterook/grai/internal/worker"
)

func (w *worker) sqliteProbe(ctx context.Context, q query) gpp.TestResult {
	started := time.Now()
	var version string
	var tables, views int
	path, err := sqliteFile(q.cfg.Connection.File, w.files)
	if err == nil {
		version, tables, views, err = q.sqliteCatalog(ctx, path, false)
		if err != nil && readImmutable(path, err) {
			version, tables, views, err = q.sqliteCatalog(ctx, path, true)
		}
	}
	res := gpp.TestResult{OK: err == nil, LatencyMs: time.Since(started).Milliseconds()}
	if err != nil {
		res.Error = &gpp.TestError{Code: "SQL_TEST_FAILED", Message: publicError(err)}
		return res
	}
	res.ServerVersion = "SQLite " + version
	res.Permissions = &gpp.TestPermissions{Level: "READ_ONLY", Read: fmt.Sprintf("%d tables and %d views", tables, views)}
	// The mode bits say whether approved changes could write the file and
	// its journal: a probe may run in a worker that may not write them.
	file, ferr := os.Stat(path)
	dir, derr := os.Stat(filepath.Dir(path))
	if ferr == nil && derr == nil && file.Mode().Perm()&0222 != 0 && dir.Mode().Perm()&0222 != 0 {
		res.Permissions.Level = "READ_WRITE"
		res.Permissions.Write = "Changes require approval and write access to the file and journal directory."
	}
	res.MetadataUpdate = encode(object{"serverVersion": res.ServerVersion, "replica": false})
	res.Checks = []gpp.TestCheck{{Name: "Read SQLite catalog", OK: true, Ms: res.LatencyMs}}
	return res
}

// sqliteCatalog reads the SQLite version and counts the tables and views of
// the database at path.
func (q query) sqliteCatalog(ctx context.Context, path string, immutable bool) (version string, tables, views int, err error) {
	db, err := q.sqliteDB(path, immutable)
	if err != nil {
		return "", 0, 0, err
	}
	defer db.Close()
	err = db.QueryRowContext(ctx, "SELECT sqlite_version(), count(*) FILTER (WHERE type='table'), count(*) FILTER (WHERE type='view') FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*'").Scan(&version, &tables, &views)
	return version, tables, views, err
}

// readImmutable reports whether a read-only probe of path that failed with
// err may read the file again with immutable=1. Only a WAL database at rest
// qualifies: its header says WAL (bytes 18 and 19 are 2), no -wal file
// exists, and the read-only open failed with SQLITE_CANTOPEN, because the
// worker may not create the -shm file beside it. Such a database has no
// other reader or writer, so its main file holds every committed page. With
// a -wal file the pages in it would be missed, and any other failure is not
// one that immutable=1 answers.
func readImmutable(path string, err error) bool {
	if !cantOpen(err) {
		return false
	}
	if _, err := os.Lstat(path + "-wal"); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 20)
	if _, err := io.ReadFull(f, head); err != nil {
		return false
	}
	return string(head[:16]) == "SQLite format 3\x00" && head[18] == 2 && head[19] == 2
}

// sqliteExtensions are the file name extensions a local suggestion lists.
var sqliteExtensions = []string{".db", ".sqlite", ".sqlite3", ".db3", ".s3db", ".sl3"}

func (w *worker) sqliteSuggest(ctx context.Context, p gpp.SuggestParams) gpp.Suggestions {
	var out gpp.Suggestions
	var cfg options
	if json.Unmarshal(p.Connection.Config, &cfg) != nil || cfg.Connection.File == "" {
		return out
	}
	if p.Scope == gpp.SuggestScopeService {
		res := w.test(ctx, gpp.TestParams{CallToken: p.CallToken, Connection: p.Connection, Limits: p.Limits, TimeoutMs: p.TimeoutMs})
		if !res.OK {
			out.Notes = []string{res.Error.Message}
		} else {
			out.Notes = []string{filepath.Base(cfg.Connection.File) + " holds " + res.Permissions.Read + "."}
		}
		return out
	}
	shown, real, typed, ok := w.suggestFolder(cfg.Connection.File)
	if !ok {
		return out
	}
	dir, err := os.Open(real)
	if err != nil {
		return out
	}
	defer dir.Close()
	entries, _ := dir.ReadDir(5001)
	field := gpp.SuggestedField{Source: "this computer", Complete: len(entries) <= 5000}
	for _, entry := range entries {
		if ctx.Err() != nil || len(field.Options) >= 50 {
			field.Complete = false
			break
		}
		// Hidden files, links, folders, devices and FIFOs are not offered.
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !entry.Type().IsRegular() || !slices.Contains(sqliteExtensions, strings.ToLower(filepath.Ext(name))) {
			continue
		}
		candidate := filepath.Join(shown, name)
		if _, err := sqliteFile(candidate, w.files); err != nil {
			continue
		}
		option := gpp.SuggestedOption{Value: candidate}
		if candidate == typed {
			option.Detail = "chosen"
		}
		field.Options = append(field.Options, option)
	}
	if len(field.Options) > 0 {
		out.Fields = map[string]gpp.SuggestedField{"/connection/file": field}
	}
	return out
}

// suggestFolder returns the folder a local suggestion lists: the typed path
// when it is a folder, otherwise the folder it names a file in. It returns
// that folder as typed (with "~" expanded), its real path, and the typed
// path. The listing is not recursive, so the user's home may be listed, but
// not GRAI's home or a folder in or at a sensitive root.
func (w *worker) suggestFolder(file string) (shown, real, typed string, ok bool) {
	typed, err := shared.CheckPath(file, w.files.userHome)
	if err != nil {
		return "", "", "", false
	}
	shown = filepath.Dir(typed)
	if r, err := localpath.Resolve(typed, localpath.FollowLocalLinks); err == nil {
		if info, err := os.Stat(r); err == nil && info.IsDir() {
			shown = typed
		}
	}
	real, err = localpath.Resolve(shown, localpath.FollowLocalLinks)
	if err != nil {
		return "", "", "", false
	}
	if info, err := os.Lstat(real); err != nil || !info.IsDir() {
		return "", "", "", false
	}
	if localpath.Contains(w.files.home, real) || w.files.roots.CheckListing(real) != nil {
		return "", "", "", false
	}
	return shown, real, typed, true
}
