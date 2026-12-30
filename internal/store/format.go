package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DataFormat identifies the layout of the data in homeDir: the tables of
// grai.db with the recorded migrations, how its secrets are bound, and the
// format of the integrity head and of the vault's keyring. It changes when a
// release migrates the data and stays the same while GRAI only uses it.
//
// An automatic update compares it before and after a start that failed. The
// previous release goes back to work only on data of the same format. A change
// that an earlier release cannot read therefore needs a new number in
// schema_migrations, even if no table changes.
//
// The caller holds the engine lock.
func DataFormat(ctx context.Context, homeDir string) (string, error) {
	h := sha256.New()
	add := func(parts ...any) {
		b, _ := json.Marshal(parts)
		h.Write(append(b, '\n'))
	}

	// keyring.json is rewritten only by an upgrade of the vault. The other
	// files say where the key is.
	keyring, err := os.ReadFile(filepath.Join(homeDir, "vault", "keyring.json"))
	if err != nil {
		return "", fmt.Errorf("store: read keyring.json: %w", err)
	}
	add("keyring", keyring)
	for _, name := range []string{"keyring.pending", "master.key", "master.key.dpapi"} {
		_, err := os.Lstat(filepath.Join(homeDir, "vault", name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		add(name, err == nil)
	}

	dbPath := filepath.Join(homeDir, "grai.db")
	if _, err := os.Lstat(dbPath); err != nil {
		return "", fmt.Errorf("store: open grai.db: %w", err)
	}
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)", filepath.ToSlash(dbPath)))
	if err != nil {
		return "", err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	for _, query := range []string{
		`SELECT type, name, coalesce(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`,
		`SELECT 'user_version', user_version, '' FROM pragma_user_version`,
		`SELECT 'migration', version, '' FROM schema_migrations ORDER BY version`,
		`SELECT 'secrets', value, '' FROM meta WHERE key = '` + secretsAADMetaKey + `'`,
		`SELECT 'head', coalesce(json_extract(value, '$.head.v'), 'unknown'), '' FROM meta WHERE key = '` + integrityHeadMetaKey + `'`,
	} {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return "", fmt.Errorf("store: read the layout of grai.db: %w", err)
		}
		for rows.Next() {
			var a, b, c string
			if err := rows.Scan(&a, &b, &c); err != nil {
				rows.Close()
				return "", err
			}
			add(a, b, c)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return "", fmt.Errorf("store: read the layout of grai.db: %w", err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
