// Package duckdb runs local analytics in a dedicated, CGO-enabled Go worker.
package duckdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	duck "github.com/duckdb/duckdb-go/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type config struct {
	File        string
	DataFolders []string
	Options     struct {
		MaxRows, StatementTimeoutMs, MemoryLimitMB, Threads int
	}
}

const (
	fileDenied = worker.PublicError("Choose an existing local DuckDB database outside the GRAI directory. Keep the database separate from data folders.")
	invalid    = worker.PublicError("Invalid DuckDB operation.")
	unsafeSQL  = worker.PublicError("The statement is outside this connection's allowed SQL and data folders.")
)

func settings(c gpp.ConnectionConfig) (config, error) {
	var v config
	v.Options.MemoryLimitMB = 512
	v.Options.MaxRows = 1000
	v.Options.Threads = 2
	v.Options.StatementTimeoutMs = 30000
	if json.Unmarshal(c.Config, &v) != nil || len(v.DataFolders) > 16 {
		return v, fileDenied
	}
	v.File = strings.TrimSpace(v.File)
	if !filepath.IsAbs(v.File) || strings.ContainsAny(v.File, "?#\x00") || strings.Contains(v.File, "://") {
		return v, fileDenied
	}
	v.Options.MaxRows = max(1, min(10000, v.Options.MaxRows))
	v.Options.MemoryLimitMB = max(64, min(16384, v.Options.MemoryLimitMB))
	v.Options.Threads = max(1, min(16, v.Options.Threads))
	v.Options.StatementTimeoutMs = max(100, min(600000, v.Options.StatementTimeoutMs))
	for i, dir := range v.DataFolders {
		dir = strings.TrimSpace(dir)
		if !filepath.IsAbs(dir) || filepath.Dir(dir) == dir {
			return v, fileDenied
		}
		v.DataFolders[i] = filepath.Clean(dir)
	}
	return v, nil
}
func contains(parent, child string) bool {
	if parent == "" || child == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func (v config) open(ctx context.Context, home string, write bool) (*sql.DB, error) {
	file, err := filepath.EvalSymlinks(v.File)
	if err != nil || !filepath.IsAbs(file) || strings.ContainsAny(file, "?#") {
		return nil, fileDenied
	}
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fileDenied
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fileDenied
	}
	var magic [4]byte
	_, err = f.ReadAt(magic[:], 8)
	f.Close()
	if err != nil || string(magic[:]) != "DUCK" {
		return nil, fileDenied
	}
	root, err := filepath.EvalSymlinks(home)
	if err != nil || contains(root, file) {
		return nil, fileDenied
	}
	for _, suffix := range []string{".wal", ".tmp"} {
		if fi, err := os.Lstat(file + suffix); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fileDenied
		}
	}
	q := url.Values{
		"access_mode":                  {"READ_ONLY"},
		"autoinstall_known_extensions": {"false"}, "autoload_known_extensions": {"false"},
		"allow_community_extensions": {"false"}, "allow_persistent_secrets": {"false"},
		"memory_limit": {strconv.Itoa(v.Options.MemoryLimitMB) + "MB"},
		"threads":      {strconv.Itoa(v.Options.Threads)},
	}
	if write {
		q.Set("access_mode", "READ_WRITE")
	}
	var paths []string
	for _, folder := range v.DataFolders {
		real, err := filepath.EvalSymlinks(folder)
		if err != nil || contains(real, file) || contains(real, root) || contains(root, real) || filepath.Dir(real) == real {
			return nil, fileDenied
		}
		if userHome, err := os.UserHomeDir(); err == nil && contains(real, userHome) {
			return nil, fileDenied
		}
		fi, err := os.Stat(real)
		if err != nil || !fi.IsDir() {
			return nil, fileDenied
		}
		for _, s := range []string{folder, real} {
			paths = append(paths, "'"+strings.ReplaceAll(s+string(filepath.Separator), "'", "''")+"'")
		}
	}

	connector, err := duck.NewConnector(file+"?"+q.Encode(), func(conn driver.ExecerContext) error {
		// Settings that depend on each other cannot go through the driver's
		// unordered DSN map. Lock the instance before accepting user SQL.
		statements := []string{"SET temp_directory = ''"}
		if len(paths) > 0 {
			statements = append(statements, "SET allowed_directories = ["+strings.Join(paths, ", ")+"]")
		}
		statements = append(statements, "SET enable_external_access = false", "SET lock_configuration = true")
		for _, stmt := range statements {
			if _, err := conn.ExecContext(ctx, stmt, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fileDenied
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	var locked bool
	err = db.QueryRowContext(ctx, `SELECT current_setting('lock_configuration') AND NOT current_setting('enable_external_access')
 AND NOT current_setting('autoinstall_known_extensions') AND NOT current_setting('autoload_known_extensions')
 AND NOT current_setting('allow_community_extensions') AND NOT current_setting('allow_persistent_secrets')
 AND current_setting('temp_directory')='' AND current_setting('access_mode')=?`, strings.ToLower(q.Get("access_mode"))).Scan(&locked)
	if err != nil || !locked {
		db.Close()
		return nil, worker.PublicError("Could not verify the DuckDB instance settings.")
	}
	return db, nil
}
func (v config) deadline(ctx context.Context, lim gpp.Limits) (context.Context, context.CancelFunc) {
	d := int64(v.Options.StatementTimeoutMs)
	if lim.StatementTimeoutMs > 0 {
		d = min(d, lim.StatementTimeoutMs)
	}
	return context.WithTimeout(ctx, time.Duration(d)*time.Millisecond)
}
func (c config) target() string { return fmt.Sprintf("DuckDB · %s", filepath.Base(c.File)) }
