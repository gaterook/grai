// Package duckdb runs local analytics in a dedicated, CGO-enabled Go worker.
package duckdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	duck "github.com/duckdb/duckdb-go/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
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
	if strings.ContainsAny(v.File, "?#") || strings.Contains(v.File, "://") {
		return v, fileDenied
	}
	// Every operation reads the settings first: the paths are checked here
	// before any file-system call on them, and resolved in open.
	file, err := worker.CheckPath(v.File, worker.UserHome())
	if err != nil {
		return v, err
	}
	v.File = file
	v.Options.MaxRows = max(1, min(10000, v.Options.MaxRows))
	v.Options.MemoryLimitMB = max(64, min(16384, v.Options.MemoryLimitMB))
	v.Options.Threads = max(1, min(16, v.Options.Threads))
	v.Options.StatementTimeoutMs = max(100, min(600000, v.Options.StatementTimeoutMs))
	for i, dir := range v.DataFolders {
		dir, err := worker.CheckPath(strings.TrimSpace(dir), worker.UserHome())
		if err != nil {
			return v, err
		}
		if filepath.Dir(dir) == dir {
			return v, fileDenied
		}
		v.DataFolders[i] = dir
	}
	return v, nil
}

// contains compares names only. fileAllowed uses it for names in SQL, which
// it checks before any file-system call; open compares by identity.
func contains(parent, child string) bool {
	if parent == "" || child == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// refusedOr keeps a refused local path, whose message says what to choose
// instead, and replaces any other error with fallback.
func refusedOr(err, fallback error) error {
	if errors.Is(err, localpath.ErrRefused) {
		return worker.PathRefusal(err)
	}
	return fallback
}

// walFiles are the files DuckDB writes beside a database. Each must be
// absent or a regular file of its own: a link, folder or FIFO there, or a
// second name of another file, would take DuckDB's writes elsewhere.
var walFiles = []string{".wal", ".wal.checkpoint", ".wal.recovery"}

// spillFolder is DuckDB's default folder for spilled data, the database's
// name with ".tmp". DuckDB never writes there, because open sets
// temp_directory to empty before any statement; a link, junction or other
// special file there is still refused, while a folder or file is allowed.
const spillFolder = ".tmp"

// open checks the database file and the data folders and opens the
// database. It returns the database file's real path.
func (v config) open(ctx context.Context, s worker.Session, write bool) (*sql.DB, string, error) {
	file, err := localpath.Resolve(v.File, localpath.FollowLocalLinks)
	if err != nil || strings.ContainsAny(file, "?#") {
		return nil, "", refusedOr(err, fileDenied)
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "", fileDenied
	}
	// By identity, so that another spelling of GRAI's home, a link to it or
	// a second name of one of its folders is found too.
	root, err := localpath.Resolve(s.Home, localpath.FollowLocalLinks)
	if err != nil || localpath.Contains(root, file) {
		return nil, "", fileDenied
	}
	// Before the file is read: nothing of a protected file is told.
	if err := s.Protected.CheckFile(file); err != nil {
		return nil, "", refusedOr(err, fileDenied)
	}
	for _, suffix := range walFiles {
		sibling, err := os.Lstat(file + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !sibling.Mode().IsRegular() || s.Protected.CheckFile(file+suffix) != nil {
			return nil, "", fileDenied
		}
	}
	if fi, err := os.Lstat(file + spillFolder); err == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, "", fileDenied
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, "", fileDenied
	}
	var magic [4]byte
	_, err = f.ReadAt(magic[:], 8)
	f.Close()
	if err != nil || string(magic[:]) != "DUCK" {
		return nil, "", fileDenied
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
		real, err := localpath.Resolve(folder, localpath.FollowLocalLinks)
		if err != nil {
			return nil, "", refusedOr(err, fileDenied)
		}
		if localpath.Contains(real, file) || localpath.Contains(real, root) || localpath.Contains(root, real) || filepath.Dir(real) == real {
			return nil, "", fileDenied
		}
		if s.UserHome != "" && localpath.Contains(real, s.UserHome) {
			return nil, "", fileDenied
		}
		if err := s.Protected.CheckFolder(real); err != nil {
			return nil, "", refusedOr(err, fileDenied)
		}
		fi, err := os.Stat(real)
		if err != nil || !fi.IsDir() {
			return nil, "", fileDenied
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
		return nil, "", fileDenied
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
		return nil, "", worker.PublicError("Could not verify the DuckDB instance settings.")
	}
	return db, file, nil
}
func (v config) deadline(ctx context.Context, lim gpp.Limits) (context.Context, context.CancelFunc) {
	d := int64(v.Options.StatementTimeoutMs)
	if lim.StatementTimeoutMs > 0 {
		d = min(d, lim.StatementTimeoutMs)
	}
	return context.WithTimeout(ctx, time.Duration(d)*time.Millisecond)
}
func (c config) target() string { return fmt.Sprintf("DuckDB · %s", filepath.Base(c.File)) }
