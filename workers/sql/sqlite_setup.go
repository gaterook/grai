package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func (w *worker) sqliteProbe(ctx context.Context, q query) gpp.TestResult {
	started := time.Now()
	var version string
	var tables, views int
	db, err := q.sqlite(w.home)
	if err == nil {
		defer db.Close()
		err = db.QueryRowContext(ctx, "SELECT sqlite_version(), count(*) FILTER (WHERE type='table'), count(*) FILTER (WHERE type='view') FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*'").Scan(&version, &tables, &views)
	}
	res := gpp.TestResult{OK: err == nil, LatencyMs: time.Since(started).Milliseconds()}
	if err != nil {
		res.Error = &gpp.TestError{Code: "SQL_TEST_FAILED", Message: publicError(err)}
		return res
	}
	res.ServerVersion = "SQLite " + version
	res.Permissions = &gpp.TestPermissions{Level: "READ_ONLY", Read: fmt.Sprintf("%d tables and %d views", tables, views)}
	path, err := sqliteFile(q.cfg.Connection.File, w.home)
	if err == nil {
		file, ferr := os.Stat(path)
		dir, derr := os.Stat(filepath.Dir(path))
		if ferr == nil && derr == nil && file.Mode().Perm()&0222 != 0 && dir.Mode().Perm()&0222 != 0 {
			res.Permissions.Level = "READ_WRITE"
			res.Permissions.Write = "Changes require approval and write access to the file and journal directory."
		}
	}
	res.MetadataUpdate = encode(object{"serverVersion": res.ServerVersion, "replica": false})
	res.Checks = []gpp.TestCheck{{Name: "Read SQLite catalog", OK: true, Ms: res.LatencyMs}}
	return res
}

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
	path := cfg.Connection.File
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return out
		}
		path = filepath.Join(home, path[2:])
	}
	if !filepath.IsAbs(path) || strings.HasPrefix(path, "//") || strings.HasPrefix(path, "\\\\") {
		return out
	}
	folder := filepath.Dir(path)
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		folder = path
	}
	dir, err := os.Open(folder)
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
		if !slices.Contains([]string{".db", ".sqlite", ".sqlite3", ".db3", ".s3db", ".sl3"}, strings.ToLower(filepath.Ext(entry.Name()))) {
			continue
		}
		candidate := filepath.Join(folder, entry.Name())
		if _, err := sqliteFile(candidate, w.home); err != nil {
			continue
		}
		option := gpp.SuggestedOption{Value: candidate}
		if candidate == path {
			option.Detail = "chosen"
		}
		field.Options = append(field.Options, option)
	}
	if len(field.Options) > 0 {
		out.Fields = map[string]gpp.SuggestedField{"/connection/file": field}
	}
	return out
}
