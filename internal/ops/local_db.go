package ops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/store"
)

// Check before cleaning: cleaning //server/share silently turns it into
// a local name on Unix.
func checkedLocalPath(path, home string) (string, error) {
	p, err := localpath.ExpandHome(path, home)
	if err != nil {
		return "", err
	}
	if err := localpath.CheckLocal(p); err != nil {
		return "", err
	}
	return filepath.Clean(p), nil
}

// checkLocalPathSettings also covers incomplete forms: a database need not
// exist yet, and local suggestions may name just a folder. Never inspect
// the contents of a key or kubeconfig here.
func (e *Engine) checkLocalPathSettings(kind string, cfg map[string]any) error {
	env := localpath.EnvFromOS(e.homeDir)
	var roots localpath.Roots
	var err error
	walkConfigObjects(cfg, nil, func(path []string, m map[string]any) {
		for k, v := range m {
			if err != nil {
				return
			}
			key := foldKey(k)
			switch {
			case key == foldKey("privateKeyPath"), kind == "kubernetes" && key == foldKey("kubeconfigPath"):
				if raw, ok := v.(string); ok && raw != "" {
					_, err = checkedLocalPath(raw, env.UserHome)
				}
			case kind == "duckdb" && len(path) == 0 && key == foldKey("dataFolders"):
				var dirs []string
				raw, marshalErr := json.Marshal(v)
				if marshalErr != nil || json.Unmarshal(raw, &dirs) != nil || len(dirs) > 16 {
					err = errDuckDBFile
					return
				}
				roots = localpath.SensitiveRoots(env)
				for _, dir := range dirs {
					var p string
					p, err = checkedLocalPath(strings.TrimSpace(dir), env.UserHome)
					if err == nil {
						err = roots.CheckFolder(p)
					}
					if err != nil {
						return
					}
				}
			case key == foldKey("file") && ((kind == "duckdb" || kind == "msaccess") && len(path) == 0 ||
				kind == "sqlite" && len(path) == 1 && foldKey(path[0]) == foldKey("connection")):
				if raw, ok := v.(string); ok && raw != "" {
					if kind != "sqlite" {
						raw = strings.TrimSpace(raw)
					}
					var p string
					p, err = checkedLocalPath(raw, env.UserHome)
					if err == nil {
						roots = localpath.SensitiveRoots(env)
						err = roots.CheckFile(p)
					}
				}
			}
		}
	})
	if err != nil && !errors.Is(err, localpath.ErrRefused) && err != errDuckDBFile {
		return localpath.ErrPathForm
	}
	return err
}

func (e *Engine) checkLocalPathJSON(kind string, raw json.RawMessage) error {
	var cfg map[string]any
	if len(raw) != 0 && json.Unmarshal(raw, &cfg) != nil {
		return ErrInvalidInput
	}
	return e.checkLocalPathSettings(kind, cfg)
}

// A call on a saved connection, an edit test or a draft test can open a
// database. Recheck even previously saved settings and links on each call.
func (e *Engine) checkDispatchPaths(kind string, raw json.RawMessage) error {
	if err := e.checkLocalPathJSON(kind, raw); err != nil {
		return err
	}
	_, err := e.localDBFiles(gpp.ConnectionConfig{Type: kind, Config: raw})
	return err
}

var (
	errSQLiteFile = errors.New("Choose an existing local SQLite file outside GRAI's private directory.")
	errDuckDBFile = errors.New("Choose an existing local DuckDB database outside the GRAI directory. Keep the database separate from data folders.")
	errAccessFile = errors.New("Choose an existing local Access database outside the GRAI directory.")
)

// localDBFiles returns only the real file and the literal companion names
// the engine writes. A path alias, guessed setting or folder is never a grant.
func (e *Engine) localDBFiles(c gpp.ConnectionConfig) ([]string, error) {
	kind := strings.ToLower(strings.TrimSpace(c.Type))
	var file string
	var denied error
	var siblings []string
	switch kind {
	case "sqlite":
		var cfg struct{ Connection struct{ File string } }
		if json.Unmarshal(c.Config, &cfg) != nil {
			return nil, errSQLiteFile
		}
		file, denied = cfg.Connection.File, errSQLiteFile
		siblings = []string{"-journal", "-wal", "-shm"}
	case "duckdb", "msaccess":
		denied = errAccessFile
		if kind == "duckdb" {
			denied = errDuckDBFile
			siblings = []string{".wal", ".wal.checkpoint", ".wal.recovery"}
		}
		var cfg struct{ File string }
		if json.Unmarshal(c.Config, &cfg) != nil {
			return nil, denied
		}
		file = strings.TrimSpace(cfg.File)
	default:
		return nil, nil
	}
	env := localpath.EnvFromOS(e.homeDir)
	p, err := checkedLocalPath(file, env.UserHome)
	if err != nil {
		return nil, err
	}
	real, err := localpath.Resolve(p, localpath.FollowLocalLinks)
	if err != nil {
		if errors.Is(err, localpath.ErrRefused) {
			return nil, err
		}
		return nil, denied
	}
	info, err := os.Lstat(real)
	if err != nil || !info.Mode().IsRegular() {
		return nil, denied
	}
	home, err := localpath.Resolve(e.homeDir, localpath.FollowLocalLinks)
	if err != nil || localpath.Contains(home, real) {
		return nil, denied
	}
	// CheckFile checks every sensitive root by identity and refuses files
	// with a second name, including aliases of grai.db and gateway.db.
	roots := localpath.SensitiveRoots(env)
	if err := roots.CheckFile(real); err != nil {
		if errors.Is(err, localpath.ErrRefused) {
			return nil, err
		}
		return nil, denied
	}
	if !matchesDatabase(kind, real, info) {
		return nil, denied
	}
	files := []string{real}
	for _, suffix := range siblings {
		path := real + suffix
		fi, err := os.Lstat(path)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !fi.Mode().IsRegular() || roots.CheckFile(path) != nil) {
			return nil, denied
		}
		files = append(files, path)
	}
	return files, nil
}

func matchesDatabase(kind, path string, before os.FileInfo) bool {
	if kind == "msaccess" && (strings.ContainsAny(path, "?;") || before.Size() > 1<<30) ||
		kind != "msaccess" && strings.ContainsAny(path, "?#") {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return false
	}
	var head [16]byte
	switch kind {
	case "sqlite":
		// An empty database is valid. An arbitrary empty file is not.
		if info.Size() == 0 {
			switch strings.ToLower(filepath.Ext(path)) {
			case ".db", ".sqlite", ".sqlite3", ".db3", ".s3db", ".sl3":
				return true
			}
			return false
		}
		_, err = f.ReadAt(head[:], 0)
		return err == nil && string(head[:]) == "SQLite format 3\x00"
	case "duckdb":
		_, err = f.ReadAt(head[:4], 8)
		return err == nil && string(head[:4]) == "DUCK"
	case "msaccess":
		sig := head[:len("Standard Jet DB")]
		_, err = f.ReadAt(sig, 4)
		return err == nil && (string(sig) == "Standard Jet DB" || string(sig) == "Standard ACE DB")
	}
	return false
}

// committedFilesFor returns a live source, including for other types sharing
// the same worker (e.g. Postgres and SQLite). One invalid connection loses
// its own grants without taking down unrelated databases in the module.
func (e *Engine) committedFilesFor(moduleID string) func(context.Context) ([]string, error) {
	var kinds []string
	for _, kind := range []string{"sqlite", "duckdb", "msaccess"} {
		if mod, ok := e.runtime.ByType[kind]; ok && mod.ModuleID == moduleID {
			kinds = append(kinds, kind)
		}
	}
	if len(kinds) == 0 {
		return nil
	}
	return func(ctx context.Context) ([]string, error) {
		rows, err := e.store.ListConnections(ctx)
		if err != nil {
			return nil, err
		}
		var files []string
		for _, c := range rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !c.Enabled || !slices.Contains(kinds, c.Type) || !store.VerifyConnection(e.vault, c) ||
				e.checkLocalPathJSON(c.Type, c.ConfigJSON) != nil {
				continue
			}
			valid, err := e.localDBFiles(gpp.ConnectionConfig{Type: c.Type, Config: c.ConfigJSON})
			if err == nil {
				files = append(files, valid...)
			}
		}
		slices.Sort(files)
		return slices.Compact(files), nil
	}
}
