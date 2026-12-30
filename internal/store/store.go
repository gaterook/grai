// Package store implements GRAI's pure-Go SQLite persistence layer (modernc.org/sqlite)
// at <home>/grai.db with WAL mode, 0600 file permissions, Row MAC integrity,
// vault-encrypted secrets, keyring rollback detection, and append-only hash-chained audit logs.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/vault"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound        = errors.New("store: not found")
	ErrConflict        = errors.New("store: conflict")
	ErrKeyringRollback = errors.New("store: vault keyring generation MAC mismatch (possible rollback or wrong master.key)")
	ErrTicketInvalid   = errors.New("store: form ticket invalid, expired, or already consumed")
	ErrAuditTampered   = errors.New("store: audit chain verification failed")
	// ErrNewerData refuses a grai.db that a later release converted. This one
	// would misread it.
	ErrNewerData = errors.New("store: a newer GRAI has converted the data in this home. Update this copy of GRAI")
)

// Store wraps the SQLite database and local Vault.
type Store struct {
	db        *sql.DB
	dbPath    string
	vault     *vault.Vault
	now       func() time.Time
	integ     *integrity
	closeOnce sync.Once
	closeErr  error
}

// OpenOptions adjust Open.
type OpenOptions struct {
	// ReadOnly opens an existing grai.db without writing anything, for a second
	// program on a home whose GRAI may be running (doctor when the daemon
	// doesn't answer). It runs the startup checks and keeps what they find in
	// memory; every write fails with ErrReadOnly.
	ReadOnly bool
	// Records overrides the outside record store (tests); nil means the vault's.
	Records vault.RecordStore
	// Registry overrides where the recorded registry is kept (tests); nil means
	// the vault's file next to the record.
	Registry vault.RecordStore
	// Clock overrides time.Now.
	Clock func() time.Time
	// RecordReadTries and RecordReadGap set how often an outside record read that
	// fails is tried at startup before GRAI holds (default 3 tries, 500 ms apart).
	RecordReadTries int
	RecordReadGap   time.Duration
	// RecordGap is the least time between background record writes (default 1 s).
	RecordGap time.Duration
}

// Open opens or initializes <homeDir>/grai.db using modernc.org/sqlite (CGO_ENABLED=0),
// enables WAL mode and foreign keys, enforces 0600 file permissions, runs migrations,
// verifies/records the vault keyring generation MAC, establishes GRAI's integrity head
// against its outside record, and ensures the unified default endpoint exists.
func Open(homeDir string, v *vault.Vault) (*Store, error) {
	return OpenWithOptions(homeDir, v, OpenOptions{})
}

func openWithClock(homeDir string, v *vault.Vault, clock func() time.Time) (*Store, error) {
	return OpenWithOptions(homeDir, v, OpenOptions{Clock: clock})
}

// OpenWithOptions is Open with options.
func OpenWithOptions(homeDir string, v *vault.Vault, opts OpenOptions) (*Store, error) {
	if v == nil {
		return nil, errors.New("store: vault is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	if opts.ReadOnly {
		return openReadOnly(homeDir, v, opts, clock)
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create home dir: %w", err)
	}
	dbPath := filepath.Join(homeDir, "grai.db")

	// Pre-create with 0600 (Unix) or owner-only NTFS DACL (Windows) so the file is never world-readable.
	if _, err := os.Lstat(dbPath); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("store: create db file: %w", err)
		}
		_ = f.Close()
		if runtime.GOOS == "windows" {
			if err := platform.SetOwnerOnlyACL(dbPath, false); err != nil {
				return nil, fmt.Errorf("store: set owner-only ACL on db file: %w", err)
			}
		}
	} else if err == nil {
		if runtime.GOOS != "windows" {
			if err := os.Chmod(dbPath, 0o600); err != nil {
				return nil, fmt.Errorf("store: chmod db file: %w", err)
			}
		} else {
			if err := platform.SetOwnerOnlyACL(dbPath, false); err != nil {
				return nil, fmt.Errorf("store: set owner-only ACL on db file: %w", err)
			}
		}
	}

	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// Single-writer connection pool prevents SQLITE_BUSY under concurrent Go goroutines.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := newStore(db, dbPath, v, opts, clock, false)
	if err := s.init(opts); err != nil {
		s.integ.rec.close(0)
		_ = db.Close()
		return nil, err
	}
	s.integ.rec.start()
	return s, nil
}

func newStore(db *sql.DB, dbPath string, v *vault.Vault, opts OpenOptions, clock func() time.Time, readOnly bool) *Store {
	rs := opts.Records
	if rs == nil {
		rs = v.IntegrityRecord()
	}
	regs := opts.Registry
	if regs == nil {
		regs = v.IntegrityRegistry()
	}
	gap := opts.RecordGap
	if gap <= 0 {
		gap = time.Second
	}
	s := &Store{db: db, dbPath: dbPath, vault: v, now: clock}
	s.integ = &integrity{v: v, readOnly: readOnly, rec: newRecorder(rs, regs, gap), now: clock}
	s.integ.rec.onWritten = s.seal
	return s
}

// openReadOnly opens an existing grai.db with SQLite's read-only mode and
// query_only, and runs no DDL, migration or other write (S4).
func openReadOnly(homeDir string, v *vault.Vault, opts OpenOptions, clock func() time.Time) (*Store, error) {
	dbPath := filepath.Join(homeDir, "grai.db")
	if _, err := os.Lstat(dbPath); err != nil {
		return nil, fmt.Errorf("store: open grai.db read-only: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=query_only(1)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := newStore(db, dbPath, v, opts, clock, true)
	if err := s.initReadOnly(opts); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// initReadOnly checks what init would write, without writing.
func (s *Store) initReadOnly(opts OpenOptions) error {
	ctx := context.Background()
	if err := s.checkSchema(ctx); err != nil {
		return err
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'integrity_rows'`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		// A database of an earlier release: GRAI must start once to protect it.
		s.integ.notProtected = true
		s.integ.head = integrityHead{V: integrityHeadVersion}
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: read schema: %w", err)
	}
	for _, c := range schemaV4Columns {
		ok, err := hasColumn(ctx, s.db, c.table, c.column)
		if err != nil {
			return fmt.Errorf("store: read schema: %w", err)
		}
		if !ok {
			// A database of an earlier release: GRAI must start once to protect it.
			s.integ.notProtected = true
			s.integ.head = integrityHead{V: integrityHeadVersion}
			return nil
		}
	}
	storedMAC, err := s.GetMeta(ctx, KeyringGenerationMetaKey)
	if err == nil && !s.vault.VerifyGenerationMAC(storedMAC) {
		return ErrKeyringRollback
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return s.openIntegrity(ctx, recordTries(opts), recordGap(opts))
}

func recordTries(opts OpenOptions) int {
	if opts.RecordReadTries > 0 {
		return opts.RecordReadTries
	}
	return 3
}

func recordGap(opts OpenOptions) time.Duration {
	if opts.RecordReadTries > 0 || opts.RecordReadGap > 0 {
		return opts.RecordReadGap
	}
	return 500 * time.Millisecond
}

func hasColumn(ctx context.Context, q queryer, table, column string) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// checkSchema refuses data with a migration that this release does not know,
// before anything is written.
func (s *Store) checkSchema(ctx context.Context) error {
	var known, newest int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&known)
	if err == nil && known > 0 {
		err = s.db.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&newest)
	}
	if err != nil {
		return fmt.Errorf("store: read schema: %w", err)
	}
	if newest > schemaVersion {
		return ErrNewerData
	}
	return nil
}

func (s *Store) init(opts OpenOptions) error {
	ctx := context.Background()
	if err := s.checkSchema(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, schemaV1SQL); err != nil {
		return fmt.Errorf("store: apply schema: %w", err)
	}
	for _, c := range schemaV4Columns {
		ok, err := hasColumn(ctx, s.db, c.table, c.column)
		if err != nil {
			return fmt.Errorf("store: read schema: %w", err)
		}
		if !ok {
			if _, err := s.db.ExecContext(ctx, `ALTER TABLE `+c.table+` ADD COLUMN `+c.column+` `+c.decl); err != nil {
				return fmt.Errorf("store: apply schema v4: %w", err)
			}
		}
	}
	nowMs := s.now().UnixMilli()
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?)`, nowMs); err != nil {
		return fmt.Errorf("store: record migration: %w", err)
	}

	// Verify or initialize keyring generation MAC to detect vault rollback.
	storedMAC, err := s.GetMeta(ctx, KeyringGenerationMetaKey)
	if errors.Is(err, ErrNotFound) {
		genMAC, err := s.vault.GenerationMAC()
		if err != nil {
			return err
		}
		if err := s.SetMeta(ctx, KeyringGenerationMetaKey, genMAC); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if !s.vault.VerifyGenerationMAC(storedMAC) {
		return ErrKeyringRollback
	}

	// Apply schema v3 (non-breaking companion audit detail tables) and the
	// registry of protected rows.
	if _, err := s.db.ExecContext(ctx, schemaV3SQL); err != nil {
		return fmt.Errorf("store: apply schema v3: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, schemaV4SQL); err != nil {
		return fmt.Errorf("store: apply schema v4: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, ?), (4, ?)`, nowMs, nowMs); err != nil {
		return fmt.Errorf("store: record migration v3 and v4: %w", err)
	}

	// Establish the integrity head against the outside record before any
	// protected write (a database of an earlier release is protected now).
	if err := s.openIntegrity(ctx, recordTries(opts), recordGap(opts)); err != nil {
		return fmt.Errorf("store: check integrity: %w", err)
	}

	// The default endpoint is created with its defaults with the first head
	// (upgradeIntegrity). Missing later, it was removed outside GRAI: GRAI
	// creates it again turned off and read-only (M7).
	ep, err := s.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	switch {
	case errors.Is(err, ErrNotFound):
		if err := startupWrite(s.recreateDefaultEndpoint(ctx)); err != nil {
			return fmt.Errorf("store: create default endpoint: %w", err)
		}
	case err != nil:
		return err
	case ep.ID == DefaultEndpointID && strings.EqualFold(strings.TrimSpace(ep.Env), "dev") && VerifyEndpoint(s.vault, ep):
		// Upgrade the pre-unified default endpoint ('dev' -> '').
		ep.Env = ""
		if err := startupWrite(s.UpdateEndpoint(ctx, &ep)); err != nil {
			return fmt.Errorf("store: migrate default endpoint to unified: %w", err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?)`, nowMs); err != nil {
		return fmt.Errorf("store: record migration v2: %w", err)
	}
	return nil
}

// Close writes the integrity head to the outside record a last time (waiting
// at most 3 seconds) and closes the SQLite connection. The vault must still be
// open.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		if !s.integ.readOnly {
			s.integ.rec.close(3 * time.Second)
		}
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// DB returns the underlying *sql.DB for advanced queries.
func (s *Store) DB() *sql.DB { return s.db }

// DBPath returns the filesystem path of grai.db.
func (s *Store) DBPath() string { return s.dbPath }

// Vault returns the associated Vault.
func (s *Store) Vault() *vault.Vault { return s.vault }

// Now returns the current time from the store's clock.
func (s *Store) Now() time.Time { return s.now() }

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// ── Meta ────────────────────────────────────────────────────────────────────────────────────────

func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO meta(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, s.now().UnixMilli())
	return err
}

// ── Protected rows ──────────────────────────────────────────────────────────────────────────────

// view runs fn on a connection of its own while it holds the integrity state
// for reading, so that what fn reads in grai.db and what it looks up in the
// registry belong to the same commit (WithTx commits and publishes the new
// registry under the write lock).
func (s *Store) view(ctx context.Context, fn func(q queryer, v regView) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	s.integ.stateMu.RLock()
	defer s.integ.stateMu.RUnlock()
	return fn(conn, trustedView{s.integ})
}

// checkWrite decides whether a writer may write over cur, the row in grai.db
// (M2): cur must be the row GRAI wrote last (its MAC verifies and it isn't
// stale), and a caller that read the row (callerMAC set) must have read cur:
// another MAC means the row changed since (ErrConflict). Callers build only on
// rows they verified.
func checkWrite(curOK bool, curMAC, callerMAC, what string) error {
	if !curOK {
		return rowChanged(what, "")
	}
	if callerMAC != "" && callerMAC != curMAC {
		return ErrConflict
	}
	return nil
}

// ── Endpoints ───────────────────────────────────────────────────────────────────────────────────

const endpointCols = `id, slug, name, env, read_only, enabled, limits_json, created_at, updated_at, row_mac`

func (e *Endpoint) mark(v regView) {
	e.Stale = stale(v, endpointKey(e.ID), e.RowMAC, "")
}

func getEndpoint(ctx context.Context, q queryer, v regView, where string, arg any) (Endpoint, error) {
	e, err := scanEndpoint(q.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE `+where, arg))
	if err != nil {
		return Endpoint{}, err
	}
	e.mark(v)
	return e, nil
}

// CreateEndpoint inserts a new endpoint. An id GRAI remembers was removed
// outside GRAI: it isn't created again with new settings (ErrRowChanged).
func (s *Store) CreateEndpoint(ctx context.Context, e *Endpoint) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error { return s.createEndpointTx(ctx, tx, s.integ.cur, e) })
}

func (s *Store) createEndpointTx(ctx context.Context, tx *sql.Tx, st *integStage, e *Endpoint) error {
	nowMs := s.now().UnixMilli()
	if e.CreatedAt == 0 {
		e.CreatedAt = nowMs
	}
	if e.UpdatedAt == 0 {
		e.UpdatedAt = nowMs
	}
	if len(e.LimitsJSON) == 0 {
		e.LimitsJSON = json.RawMessage(`{}`)
	}
	if err := SignEndpoint(s.vault, e); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO endpoints(id, slug, name, env, read_only, enabled, limits_json, created_at, updated_at, row_mac)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.Slug, e.Name, e.Env, boolInt(e.ReadOnly), boolInt(e.Enabled), string(e.LimitsJSON),
		e.CreatedAt, e.UpdatedAt, e.RowMAC); err != nil {
		return mapSQLiteErr(err)
	}
	if _, remembered := st.entry(endpointKey(e.ID)); remembered {
		return rowChanged("endpoint", e.Slug)
	}
	st.put(endpointKey(e.ID), e.RowMAC, "")
	e.Stale = false
	return nil
}

// UpdateEndpoint saves e over the endpoint row GRAI wrote last (M2): the row
// in grai.db must verify (MAC and registry), and when e was read through the
// store it must still be that row. The slug doesn't change.
func (s *Store) UpdateEndpoint(ctx context.Context, e *Endpoint) error {
	return s.UpdateEndpointWithAudit(ctx, e, nil)
}

// UpdateEndpointWithAudit commits the signed endpoint and its setup change
// together. Console edits must still match the revision the person reviewed,
// even if another tab changed a setting and then changed it back.
func (s *Store) UpdateEndpointWithAudit(ctx context.Context, e *Endpoint, change *audit.SetupChangeRow) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := getEndpoint(ctx, tx, st, `id=?`, e.ID)
		if err != nil {
			return err
		}
		if err := checkWrite(VerifyEndpoint(s.vault, cur), cur.RowMAC, e.RowMAC, "endpoint "+cur.Slug); err != nil {
			return err
		}
		if change != nil && (e.RowMAC == "" || cur.UpdatedAt != e.UpdatedAt) {
			return ErrConflict
		}
		e.Slug, e.CreatedAt = cur.Slug, cur.CreatedAt
		e.UpdatedAt = max(s.now().UnixMilli(), cur.UpdatedAt+1)
		if len(e.LimitsJSON) == 0 {
			e.LimitsJSON = json.RawMessage(`{}`)
		}
		if err := SignEndpoint(s.vault, e); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE endpoints SET name=?, env=?, read_only=?, enabled=?, limits_json=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=?`,
			e.Name, e.Env, boolInt(e.ReadOnly), boolInt(e.Enabled), string(e.LimitsJSON), e.UpdatedAt, e.RowMAC, e.ID, cur.RowMAC)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrConflict
		}
		st.put(endpointKey(e.ID), e.RowMAC, "")
		e.Stale = false
		if change != nil {
			return s.AppendSetupChangeTx(ctx, tx, change)
		}
		return nil
	})
}

func (s *Store) GetEndpoint(ctx context.Context, id string) (Endpoint, error) {
	var e Endpoint
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		e, err = getEndpoint(ctx, q, v, `id=?`, id)
		return err
	})
	return e, err
}

func (s *Store) GetEndpointBySlug(ctx context.Context, slug string) (Endpoint, error) {
	var e Endpoint
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		e, err = getEndpoint(ctx, q, v, `slug=?`, slug)
		return err
	})
	return e, err
}

func (s *Store) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	var out []Endpoint
	err := s.view(ctx, func(q queryer, v regView) error {
		rows, err := q.QueryContext(ctx, `SELECT `+endpointCols+` FROM endpoints ORDER BY created_at ASC, id ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEndpoint(rows)
			if err != nil {
				return err
			}
			e.mark(v)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteEndpoint removes an endpoint with its tool pairs and client grants.
func (s *Store) DeleteEndpoint(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM endpoints WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		s.integ.cur.delEndpointRows(id)
		return nil
	})
}

func scanEndpoint(row interface{ Scan(...any) error }) (Endpoint, error) {
	var e Endpoint
	var ro, en int
	var lim string
	err := row.Scan(&e.ID, &e.Slug, &e.Name, &e.Env, &ro, &en, &lim, &e.CreatedAt, &e.UpdatedAt, &e.RowMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return Endpoint{}, ErrNotFound
	}
	if err != nil {
		return Endpoint{}, err
	}
	e.ReadOnly = ro != 0
	e.Enabled = en != 0
	e.LimitsJSON = json.RawMessage(lim)
	return e, nil
}

// ── Connections ─────────────────────────────────────────────────────────────────────────────────

const connectionCols = `id, name, type, env, config_json, config_version, enabled, metadata_json, created_at, updated_at, row_mac`

func (c *Connection) mark(v regView) {
	c.Stale = stale(v, connectionKey(c.ID), c.RowMAC, "")
}

func getConnection(ctx context.Context, q queryer, v regView, where string, arg any) (Connection, error) {
	c, err := scanConnection(q.QueryRowContext(ctx, `SELECT `+connectionCols+` FROM connections WHERE `+where, arg))
	if err != nil {
		return Connection{}, err
	}
	c.mark(v)
	return c, nil
}

// CreateConnection inserts a new connection (ErrRowChanged for an id GRAI
// remembers was removed outside GRAI).
func (s *Store) CreateConnection(ctx context.Context, c *Connection) error {
	nowMs := s.now().UnixMilli()
	if c.CreatedAt == 0 {
		c.CreatedAt = nowMs
	}
	c.UpdatedAt = nowMs
	if c.ConfigVersion < 1 {
		c.ConfigVersion = 1
	}
	if len(c.ConfigJSON) == 0 {
		c.ConfigJSON = json.RawMessage(`{}`)
	}
	if len(c.MetadataJSON) == 0 {
		c.MetadataJSON = json.RawMessage(`{}`)
	}
	if err := SignConnection(s.vault, c); err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO connections(id, name, type, env, config_json, config_version, enabled, metadata_json, created_at, updated_at, row_mac)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.Name, c.Type, c.Env, string(c.ConfigJSON), c.ConfigVersion, boolInt(c.Enabled),
			string(c.MetadataJSON), c.CreatedAt, c.UpdatedAt, c.RowMAC); err != nil {
			return mapSQLiteErr(err)
		}
		if _, remembered := st.entry(connectionKey(c.ID)); remembered {
			return rowChanged("connection", c.Name)
		}
		st.put(connectionKey(c.ID), c.RowMAC, "")
		c.Stale = false
		return nil
	})
}

// UpdateDiscovery publishes the result of a successful connector probe only
// for the exact signed connection that was tested: c must verify and still be
// the connection row GRAI wrote last. Discovery affects resource resolution,
// so a change must invalidate outstanding approvals too.
func (s *Store) UpdateDiscovery(ctx context.Context, c Connection, metadata json.RawMessage) error {
	if !VerifyConnection(s.vault, c) || !json.Valid(metadata) {
		return ErrConflict
	}
	if string(metadata) == string(c.MetadataJSON) {
		return nil
	}
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := getConnection(ctx, tx, st, `id=?`, c.ID)
		if err != nil {
			return ErrConflict
		}
		if !VerifyConnection(s.vault, cur) || cur.RowMAC != c.RowMAC || cur.ConfigVersion != c.ConfigVersion {
			return ErrConflict
		}
		next := cur
		next.MetadataJSON = metadata
		next.ConfigVersion++
		next.UpdatedAt = s.now().UnixMilli()
		if err := SignConnection(s.vault, &next); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE connections SET metadata_json=?, config_version=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=? AND config_version=?`,
			string(metadata), next.ConfigVersion, next.UpdatedAt, next.RowMAC, c.ID, cur.RowMAC, cur.ConfigVersion)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrConflict
		}
		st.put(connectionKey(c.ID), next.RowMAC, "")
		return nil
	})
}

// UpdateConnection saves c over the connection row GRAI wrote last (M2), with
// the next config version: the row in grai.db must verify (MAC and registry),
// and when c was read through the store it must still be that row.
func (s *Store) UpdateConnection(ctx context.Context, c *Connection) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := getConnection(ctx, tx, st, `id=?`, c.ID)
		if err != nil {
			return err
		}
		if err := checkWrite(VerifyConnection(s.vault, cur), cur.RowMAC, c.RowMAC, "connection "+cur.Name); err != nil {
			return err
		}
		c.ConfigVersion = cur.ConfigVersion + 1
		c.CreatedAt = cur.CreatedAt
		c.UpdatedAt = s.now().UnixMilli()
		if len(c.ConfigJSON) == 0 {
			c.ConfigJSON = json.RawMessage(`{}`)
		}
		if len(c.MetadataJSON) == 0 {
			c.MetadataJSON = json.RawMessage(`{}`)
		}
		if err := SignConnection(s.vault, c); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE connections SET name=?, type=?, env=?, config_json=?, config_version=?, enabled=?, metadata_json=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=?`,
			c.Name, c.Type, c.Env, string(c.ConfigJSON), c.ConfigVersion, boolInt(c.Enabled),
			string(c.MetadataJSON), c.UpdatedAt, c.RowMAC, c.ID, cur.RowMAC)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrConflict
		}
		st.put(connectionKey(c.ID), c.RowMAC, "")
		c.Stale = false
		return nil
	})
}

// ReplaceConnection is the person's save of a connection that may have been
// changed outside GRAI (design 7.3): after the page warned that the connection
// was changed and the person checked every setting, it writes c (what the form
// shows) over the row in grai.db whatever that row's state, with the next
// config version. Callers use it only for the person's save in the page.
// seenMAC is the row MAC of the row the form showed: when the row changed
// since, nothing is written (ErrConflict).
func (s *Store) ReplaceConnection(ctx context.Context, c *Connection, seenMAC string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := scanConnection(tx.QueryRowContext(ctx, `SELECT `+connectionCols+` FROM connections WHERE id=?`, c.ID))
		if err != nil {
			return err
		}
		if cur.RowMAC != seenMAC {
			return ErrConflict
		}
		c.ConfigVersion = cur.ConfigVersion + 1
		c.CreatedAt = cur.CreatedAt
		c.UpdatedAt = s.now().UnixMilli()
		if len(c.ConfigJSON) == 0 {
			c.ConfigJSON = json.RawMessage(`{}`)
		}
		if len(c.MetadataJSON) == 0 {
			c.MetadataJSON = json.RawMessage(`{}`)
		}
		if err := SignConnection(s.vault, c); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE connections SET name=?, type=?, env=?, config_json=?, config_version=?, enabled=?, metadata_json=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=?`,
			c.Name, c.Type, c.Env, string(c.ConfigJSON), c.ConfigVersion, boolInt(c.Enabled),
			string(c.MetadataJSON), c.UpdatedAt, c.RowMAC, c.ID, cur.RowMAC)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrConflict
		}
		st.put(connectionKey(c.ID), c.RowMAC, "")
		c.Stale = false
		return nil
	})
}

func (s *Store) GetConnection(ctx context.Context, id string) (Connection, error) {
	var c Connection
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		c, err = getConnection(ctx, q, v, `id=?`, id)
		return err
	})
	return c, err
}

func (s *Store) GetConnectionByName(ctx context.Context, name string) (Connection, error) {
	var c Connection
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		c, err = getConnection(ctx, q, v, `name=?`, name)
		return err
	})
	return c, err
}

func (s *Store) ListConnections(ctx context.Context) ([]Connection, error) {
	var out []Connection
	err := s.view(ctx, func(q queryer, v regView) error {
		rows, err := q.QueryContext(ctx, `SELECT `+connectionCols+` FROM connections ORDER BY name ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanConnection(rows)
			if err != nil {
				return err
			}
			c.mark(v)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteConnection removes a connection with its secrets and tool pairs.
func (s *Store) DeleteConnection(ctx context.Context, id string) error {
	return s.DeleteConnectionAtomic(ctx, id)
}

// DeleteConnectionAtomic deletes all encrypted secrets, tool pairs, and the connection row
// inside a single SQLite transaction while leaving append-only audit logs untouched.
func (s *Store) DeleteConnectionAtomic(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE connection_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tool_pairs WHERE connection_id=?`, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM connections WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		s.integ.cur.delConnectionRows(id)
		return nil
	})
}

func scanConnection(row interface{ Scan(...any) error }) (Connection, error) {
	var c Connection
	var cfg, meta string
	var en int
	err := row.Scan(&c.ID, &c.Name, &c.Type, &c.Env, &cfg, &c.ConfigVersion, &en, &meta, &c.CreatedAt, &c.UpdatedAt, &c.RowMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, err
	}
	c.ConfigJSON = json.RawMessage(cfg)
	c.MetadataJSON = json.RawMessage(meta)
	c.Enabled = en != 0
	return c, nil
}

// ── Secrets (encrypted via Vault XChaCha20-Poly1305, bound to owner, field and version) ─────────

func (s *Store) PutSecret(ctx context.Context, connID, field string, plaintext []byte, source string, metadata json.RawMessage) (SecretMeta, error) {
	if source == "" {
		source = "local"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	nowMs := s.now().UnixMilli()
	var meta SecretMeta
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		var existingID string
		var existingVer int
		err := tx.QueryRowContext(ctx,
			`SELECT id, version FROM secrets WHERE connection_id=? AND field=?`, connID, field).Scan(&existingID, &existingVer)
		if errors.Is(err, sql.ErrNoRows) {
			id := connID + ":" + field
			ver := 1
			ct, err := s.vault.EncryptSecretFor(vault.ConnectionSecret(connID), field, ver, plaintext)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO secrets(id, connection_id, field, version, ciphertext, source, metadata_json, updated_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
				id, connID, field, ver, ct, source, string(metadata), nowMs); err != nil {
				return err
			}
			st.put(secretKey(connID, field), secretTag(ver, ct), secretOwner(connID))
			meta = SecretMeta{ID: id, ConnectionID: connID, Field: field, Version: ver, Source: source, MetadataJSON: metadata, UpdatedAt: nowMs}
			return nil
		}
		if err != nil {
			return err
		}
		newVer := existingVer + 1
		ct, err := s.vault.EncryptSecretFor(vault.ConnectionSecret(connID), field, newVer, plaintext)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE secrets SET version=?, ciphertext=?, source=?, metadata_json=?, updated_at=? WHERE id=?`,
			newVer, ct, source, string(metadata), nowMs, existingID); err != nil {
			return err
		}
		st.put(secretKey(connID, field), secretTag(newVer, ct), secretOwner(connID))
		meta = SecretMeta{ID: existingID, ConnectionID: connID, Field: field, Version: newVer, Source: source, MetadataJSON: metadata, UpdatedAt: nowMs}
		return nil
	})
	return meta, err
}

// GetSecret decrypts a secret field of conn, the connection as the caller read
// and verified it (M3): GRAI releases a secret only for a connection row that
// is the one GRAI wrote last, so a host changed outside GRAI never receives
// it. conn must verify, the row in grai.db must still be conn (ErrConflict when
// GRAI changed it since), the secret must be the one GRAI stored last for the
// slot (ErrSecretChanged) and its ciphertext must open for the connection and
// field (ErrSecretMisplaced).
func (s *Store) GetSecret(ctx context.Context, conn Connection, field string) ([]byte, SecretMeta, error) {
	if s.vault.Closed() {
		return nil, SecretMeta{}, vault.ErrClosed
	}
	if !VerifyConnection(s.vault, conn) {
		return nil, SecretMeta{}, rowChanged("connection", conn.Name)
	}
	var m SecretMeta
	var ct []byte
	err := s.view(ctx, func(q queryer, v regView) error {
		cur, err := getConnection(ctx, q, v, `id=?`, conn.ID)
		if errors.Is(err, ErrNotFound) {
			return rowChanged("connection", conn.Name)
		}
		if err != nil {
			return err
		}
		if !VerifyConnection(s.vault, cur) {
			return rowChanged("connection", conn.Name)
		}
		if cur.RowMAC != conn.RowMAC {
			return ErrConflict
		}
		var metaStr string
		err = q.QueryRowContext(ctx,
			`SELECT id, connection_id, field, version, ciphertext, source, metadata_json, updated_at
			 FROM secrets WHERE connection_id=? AND field=?`, conn.ID, field).
			Scan(&m.ID, &m.ConnectionID, &m.Field, &m.Version, &ct, &m.Source, &metaStr, &m.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		m.MetadataJSON = json.RawMessage(metaStr)
		if stale(v, secretKey(conn.ID, field), secretTag(m.Version, ct), secretOwner(conn.ID)) {
			return fmt.Errorf("%w (%s of %s)", ErrSecretChanged, field, conn.Name)
		}
		return nil
	})
	if err != nil {
		return nil, SecretMeta{}, err
	}
	pt, err := s.vault.DecryptSecretFor(vault.ConnectionSecret(conn.ID), field, m.Version, ct)
	if err != nil {
		return nil, SecretMeta{}, secretOpenError(err, field, conn.ID)
	}
	return pt, m, nil
}

func (s *Store) GetSecretMeta(ctx context.Context, connID, field string) (SecretMeta, error) {
	var m SecretMeta
	var metaStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, connection_id, field, version, source, metadata_json, updated_at
		 FROM secrets WHERE connection_id=? AND field=?`, connID, field).
		Scan(&m.ID, &m.ConnectionID, &m.Field, &m.Version, &m.Source, &metaStr, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretMeta{}, ErrNotFound
	}
	if err != nil {
		return SecretMeta{}, err
	}
	m.MetadataJSON = json.RawMessage(metaStr)
	return m, nil
}

func (s *Store) ListSecretFields(ctx context.Context, connID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT field FROM secrets WHERE connection_id=? ORDER BY field ASC`, connID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var fields []string
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			return nil, err
		}
		fields = append(fields, f)
	}
	return fields, rows.Err()
}

func (s *Store) DeleteSecret(ctx context.Context, connID, field string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE connection_id=? AND field=?`, connID, field)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		s.integ.cur.del(secretKey(connID, field))
		return nil
	})
}

// ── Tool Pairs ──────────────────────────────────────────────────────────────────────────────────

const toolPairCols = `id, endpoint_id, connection_id, tool_name, mode, prod_mode, limits_json, definition_hash, reviewed_definition_json, temp_bypass_until, updated_at, row_mac`

func (p *ToolPair) mark(v regView) {
	p.Stale = stale(v, toolPairKey(p.ID), p.RowMAC, toolPairOwner(p.EndpointID, p.ConnectionID))
}

// UpsertToolPair saves a tool pair. Over an existing row it is a protected
// update (M2): that row must be the one GRAI wrote last (MAC and registry), and
// when p was read through the store it must still be that row; otherwise
// nothing is written (ErrRowChanged, or ErrConflict when GRAI changed the row
// since p was read). A new pair is refused when GRAI remembers one under that
// id that was removed outside GRAI, or when its tool name has control
// characters (S11).
func (s *Store) UpsertToolPair(ctx context.Context, p *ToolPair) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error { return s.upsertToolPairTx(ctx, tx, s.integ.cur, p) })
}

func (s *Store) upsertToolPairTx(ctx context.Context, tx *sql.Tx, st *integStage, p *ToolPair) error {
	p.UpdatedAt = s.now().UnixMilli()
	if len(p.LimitsJSON) == 0 {
		p.LimitsJSON = json.RawMessage(`{}`)
	}
	cur, err := scanToolPair(tx.QueryRowContext(ctx, `SELECT `+toolPairCols+` FROM tool_pairs WHERE endpoint_id=? AND connection_id=? AND tool_name=?`,
		p.EndpointID, p.ConnectionID, p.ToolName))
	switch {
	case errors.Is(err, ErrNotFound):
		if p.ID == "" {
			p.ID = p.EndpointID + ":" + p.ConnectionID + ":" + p.ToolName
		}
		if hasControlChars(p.ToolName) {
			return fmt.Errorf("store: tool name %q has control characters", p.ToolName)
		}
		if _, remembered := st.entry(toolPairKey(p.ID)); remembered {
			return rowChanged("tool settings", p.ToolName)
		}
		if err := SignToolPair(s.vault, p); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO tool_pairs(`+toolPairCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.EndpointID, p.ConnectionID, p.ToolName, p.Mode, p.ProdMode, string(p.LimitsJSON),
			p.DefinitionHash, p.ReviewedDefinitionJSON, p.TempBypassUntil, p.UpdatedAt, p.RowMAC); err != nil {
			return mapSQLiteErr(err)
		}
	case err != nil:
		return err
	default:
		cur.mark(st)
		if err := checkWrite(VerifyToolPair(s.vault, cur), cur.RowMAC, p.RowMAC, "tool settings "+cur.ToolName); err != nil {
			return err
		}
		p.ID = cur.ID
		if err := SignToolPair(s.vault, p); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE tool_pairs SET mode=?, prod_mode=?, limits_json=?, definition_hash=?, reviewed_definition_json=?,
			   temp_bypass_until=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=?`,
			p.Mode, p.ProdMode, string(p.LimitsJSON), p.DefinitionHash, p.ReviewedDefinitionJSON,
			p.TempBypassUntil, p.UpdatedAt, p.RowMAC, p.ID, cur.RowMAC)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrConflict
		}
	}
	st.put(toolPairKey(p.ID), p.RowMAC, toolPairOwner(p.EndpointID, p.ConnectionID))
	p.Stale = false
	return nil
}

// ReplaceToolPair is the person's own change of a tool pair that may have
// been changed outside GRAI (design 7.3): it writes p over the row in grai.db
// whatever that row's state. The caller builds p from the values registration
// writes and the person's choice, never from the changed row, and calls it
// only for the person's action in the page. seenMAC is the row MAC of the row
// the person saw: when the row changed since, nothing is written
// (ErrConflict). A pair that isn't there is created.
func (s *Store) ReplaceToolPair(ctx context.Context, p *ToolPair, seenMAC string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		p.UpdatedAt = s.now().UnixMilli()
		if len(p.LimitsJSON) == 0 {
			p.LimitsJSON = json.RawMessage(`{}`)
		}
		cur, err := scanToolPair(tx.QueryRowContext(ctx, `SELECT `+toolPairCols+` FROM tool_pairs WHERE endpoint_id=? AND connection_id=? AND tool_name=?`,
			p.EndpointID, p.ConnectionID, p.ToolName))
		switch {
		case errors.Is(err, ErrNotFound):
			if p.ID == "" {
				p.ID = p.EndpointID + ":" + p.ConnectionID + ":" + p.ToolName
			}
			if hasControlChars(p.ToolName) {
				return fmt.Errorf("store: tool name %q has control characters", p.ToolName)
			}
			if err := SignToolPair(s.vault, p); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO tool_pairs(`+toolPairCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				p.ID, p.EndpointID, p.ConnectionID, p.ToolName, p.Mode, p.ProdMode, string(p.LimitsJSON),
				p.DefinitionHash, p.ReviewedDefinitionJSON, p.TempBypassUntil, p.UpdatedAt, p.RowMAC); err != nil {
				return mapSQLiteErr(err)
			}
		case err != nil:
			return err
		default:
			if cur.RowMAC != seenMAC {
				return ErrConflict
			}
			p.ID = cur.ID
			if err := SignToolPair(s.vault, p); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE tool_pairs SET mode=?, prod_mode=?, limits_json=?, definition_hash=?, reviewed_definition_json=?,
				   temp_bypass_until=?, updated_at=?, row_mac=? WHERE id=? AND row_mac=?`,
				p.Mode, p.ProdMode, string(p.LimitsJSON), p.DefinitionHash, p.ReviewedDefinitionJSON,
				p.TempBypassUntil, p.UpdatedAt, p.RowMAC, p.ID, cur.RowMAC)
			if err != nil {
				return mapSQLiteErr(err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrConflict
			}
		}
		st.put(toolPairKey(p.ID), p.RowMAC, toolPairOwner(p.EndpointID, p.ConnectionID))
		p.Stale = false
		return nil
	})
}

func (s *Store) GetToolPair(ctx context.Context, endpointID, connectionID, toolName string) (ToolPair, error) {
	var p ToolPair
	err := s.view(ctx, func(q queryer, v regView) error {
		var err error
		p, err = scanToolPair(q.QueryRowContext(ctx,
			`SELECT `+toolPairCols+` FROM tool_pairs WHERE endpoint_id=? AND connection_id=? AND tool_name=?`,
			endpointID, connectionID, toolName))
		if err != nil {
			return err
		}
		p.mark(v)
		return nil
	})
	return p, err
}

// ToolCounts avoids loading external tool definitions when listing connections.
func (s *Store) ToolCounts(ctx context.Context, endpointID string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT connection_id, COUNT(*) FROM tool_pairs
		WHERE endpoint_id = ? AND mode <> 'OFF' GROUP BY connection_id`, endpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var id string
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			return nil, err
		}
		counts[id] = count
	}
	return counts, rows.Err()
}

func (s *Store) ListToolPairs(ctx context.Context, endpointID string) ([]ToolPair, error) {
	return s.FilterToolPairs(ctx, endpointID, "", nil)
}

// FilterToolPairs reads only the requested definitions for scoped or exact lookups.
func (s *Store) FilterToolPairs(ctx context.Context, endpointID, connectionID string, names []string) ([]ToolPair, error) {
	query := `SELECT ` + toolPairCols + ` FROM tool_pairs WHERE endpoint_id=?`
	args := []any{endpointID}
	if connectionID != "" {
		query += " AND connection_id=?"
		args = append(args, connectionID)
	}
	if len(names) > 0 {
		query += " AND tool_name IN (?" + strings.Repeat(",?", len(names)-1) + ")"
		for _, name := range names {
			args = append(args, name)
		}
	}
	return s.queryToolPairs(ctx, query+" ORDER BY connection_id, tool_name", args...)
}

func (s *Store) queryToolPairs(ctx context.Context, query string, args ...any) ([]ToolPair, error) {
	var out []ToolPair
	err := s.view(ctx, func(q queryer, v regView) error {
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanToolPair(rows)
			if err != nil {
				return err
			}
			p.mark(v)
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteToolPair(ctx context.Context, endpointID, connectionID, toolName string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, `SELECT id FROM tool_pairs WHERE endpoint_id=? AND connection_id=? AND tool_name=?`,
			endpointID, connectionID, toolName).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tool_pairs WHERE id=?`, id); err != nil {
			return err
		}
		s.integ.cur.del(toolPairKey(id))
		return nil
	})
}

func scanToolPair(row interface{ Scan(...any) error }) (ToolPair, error) {
	var p ToolPair
	var lim string
	var bypass sql.NullInt64
	err := row.Scan(&p.ID, &p.EndpointID, &p.ConnectionID, &p.ToolName, &p.Mode, &p.ProdMode,
		&lim, &p.DefinitionHash, &p.ReviewedDefinitionJSON, &bypass, &p.UpdatedAt, &p.RowMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return ToolPair{}, ErrNotFound
	}
	if err != nil {
		return ToolPair{}, err
	}
	p.LimitsJSON = json.RawMessage(lim)
	if bypass.Valid {
		v := bypass.Int64
		p.TempBypassUntil = &v
	}
	return p, nil
}

// ── Approvals ───────────────────────────────────────────────────────────────────────────────────

const approvalSelectCols = `id, handle, kind, endpoint_id, endpoint_slug, client_id, client_label,
	connection_id, connection_name, env, tool_name, tool_key, status, version, digest, action_sha256,
	rule_id, comment_policy, call_json, action_preview_json, prepared_state_json,
	result_json, result_expires_at, error_text, outcome_unknown, created_at, expires_at, resolved_at,
	resolved_by, decided_via, comment, row_mac`

// The approvals table keeps a change_request_json column from earlier releases. No MAC
// or digest covers it, so GRAI neither writes nor reads it: the change request a person
// approves is the one inside the digest-covered call_json.

func (s *Store) CreateApprovalTx(ctx context.Context, tx *sql.Tx, a *Approval) error {
	if err := SignApproval(s.vault, a); err != nil {
		return err
	}
	var resJSON any
	if len(a.ResultJSON) > 0 {
		resJSON = string(a.ResultJSON)
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO approvals(`+approvalSelectCols+`)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.Handle, string(a.Kind), a.EndpointID, a.EndpointSlug, a.ClientID, a.ClientLabel,
		a.ConnectionID, a.ConnectionName, a.Env, a.ToolName, a.ToolKey, string(a.Status), a.Version,
		a.Digest, a.ActionSHA256, a.RuleID, a.CommentPolicy, rawStrOrDefault(a.CallJSON, "{}"),
		rawStrOrDefault(a.ActionPreviewJSON, "{}"), string(a.PreparedStateJSON),
		resJSON, a.ResultExpiresAt, a.ErrorText, boolInt(a.OutcomeUnknown), a.CreatedAt, a.ExpiresAt,
		a.ResolvedAt, a.ResolvedBy, a.DecidedVia, a.Comment, a.RowMAC)
	return mapSQLiteErr(err)
}

func (s *Store) GetApproval(ctx context.Context, id string) (Approval, error) {
	return scanApprovalRow(s.db.QueryRowContext(ctx, `SELECT `+approvalSelectCols+` FROM approvals WHERE id=?`, id))
}

func (s *Store) GetApprovalByHandle(ctx context.Context, handle string) (Approval, error) {
	return scanApprovalRow(s.db.QueryRowContext(ctx, `SELECT `+approvalSelectCols+` FROM approvals WHERE handle=?`, handle))
}

func (s *Store) FindPendingApprovalByDigestTx(ctx context.Context, tx *sql.Tx, endpointID, clientID, digest string, nowMs int64) (Approval, error) {
	return scanApprovalRow(tx.QueryRowContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals
		 WHERE endpoint_id=? AND client_id=? AND digest=? AND status='PENDING' AND expires_at > ?
		 ORDER BY created_at DESC LIMIT 1`,
		endpointID, clientID, digest, nowMs))
}

func (s *Store) CountPendingApprovalsByClientTx(ctx context.Context, tx *sql.Tx, clientID string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE client_id=? AND status='PENDING'`, clientID).Scan(&n)
	return n, err
}

func (s *Store) ListApprovals(ctx context.Context, status ApprovalStatus, limit int) ([]Approval, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if status != "" {
		order := "created_at DESC"
		if status == ApprovalStatusPending {
			order = "expires_at ASC"
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+approvalSelectCols+` FROM approvals WHERE status=? ORDER BY `+order+` LIMIT ?`, string(status), limit)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+approvalSelectCols+` FROM approvals ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

// ListApprovalsForClient lists the approvals the client with this label asked for; labels
// match without regard to letter case, as client grants do.
func (s *Store) ListApprovalsForClient(ctx context.Context, clientLabel string, status ApprovalStatus, limit int) ([]Approval, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if status != "" {
		order := "created_at DESC"
		if status == ApprovalStatusPending {
			order = "expires_at ASC"
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+approvalSelectCols+` FROM approvals WHERE client_label=? COLLATE NOCASE AND status=? ORDER BY `+order+` LIMIT ?`, clientLabel, string(status), limit)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+approvalSelectCols+` FROM approvals WHERE client_label=? COLLATE NOCASE ORDER BY created_at DESC LIMIT ?`, clientLabel, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

func (s *Store) ListExpiredPendingApprovals(ctx context.Context, nowMs int64) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals WHERE status='PENDING' AND expires_at <= ? ORDER BY expires_at ASC`, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

func (s *Store) ListRunningApprovals(ctx context.Context) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals WHERE status='RUNNING' ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

func (s *Store) ListPendingApprovalsForConnection(ctx context.Context, connID, connName string) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals
		 WHERE status='PENDING' AND (connection_id=? OR (connection_id='' AND connection_name=?))
		 ORDER BY created_at ASC`,
		connID, connName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

// ListOpenApprovalsForDraft lists the change requests for a connection draft that wait
// for the person, and have not expired, or are being carried out.
func (s *Store) ListOpenApprovalsForDraft(ctx context.Context, draftID string) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals
		 WHERE connection_id=? AND kind=? AND (status='RUNNING' OR (status='PENDING' AND expires_at > ?))
		 ORDER BY created_at ASC`,
		draftID, string(ApprovalKindChangeRequest), s.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanApprovals(rows)
}

func (s *Store) CountRecentCallsForConnection(ctx context.Context, connName string, sinceMs int64) (int, error) {
	var n int
	var err error
	if sinceMs > 0 {
		err = s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM audit_tool_calls WHERE connection_name=? AND created_at >= ?`,
			connName, sinceMs).Scan(&n)
	} else {
		err = s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM audit_tool_calls WHERE connection_name=?`,
			connName).Scan(&n)
	}
	return n, err
}

// TransitionApprovalTx performs a versioned compare-and-set status transition.
func (s *Store) TransitionApprovalTx(
	ctx context.Context,
	tx *sql.Tx,
	id string,
	fromStatus ApprovalStatus,
	expectedVersion int64,
	toStatus ApprovalStatus,
	resolvedAtMs int64,
	resolvedBy, decidedVia, comment, errText string,
	outcomeUnknown bool,
	resultJSON json.RawMessage,
	resultExpiresAt *int64,
) error {
	var resVal any
	if len(resultJSON) > 0 {
		resVal = string(resultJSON)
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE approvals
		 SET status=?, version=version+1, resolved_at=COALESCE(resolved_at, ?),
		     resolved_by=CASE WHEN ? != '' THEN ? ELSE resolved_by END,
		     decided_via=CASE WHEN ? != '' THEN ? ELSE decided_via END,
		     comment=CASE WHEN ? != '' THEN ? ELSE comment END,
		     error_text=CASE WHEN ? != '' THEN ? ELSE error_text END,
		     outcome_unknown=CASE WHEN ? != 0 THEN 1 ELSE outcome_unknown END,
		     result_json=COALESCE(?, result_json),
		     result_expires_at=COALESCE(?, result_expires_at)
		 WHERE id=? AND status=? AND version=?`,
		string(toStatus), resolvedAtMs,
		resolvedBy, resolvedBy,
		decidedVia, decidedVia,
		comment, comment,
		errText, errText,
		boolInt(outcomeUnknown),
		resVal, resultExpiresAt,
		id, string(fromStatus), expectedVersion)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

// ForgetExpiredApprovalResults clears result_json for approvals whose 60-minute result window elapsed.
func (s *Store) ForgetExpiredApprovalResults(ctx context.Context, nowMs int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET result_json = NULL WHERE result_json IS NOT NULL AND result_expires_at IS NOT NULL AND result_expires_at <= ?`,
		nowMs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanApprovalRow(row *sql.Row) (Approval, error) {
	var a Approval
	var kind, status, callJSON, previewJSON, preparedJSON string
	var resultJSON sql.NullString
	var resultExp, resolvedAt sql.NullInt64
	var outcomeUnk int
	err := row.Scan(
		&a.ID, &a.Handle, &kind, &a.EndpointID, &a.EndpointSlug, &a.ClientID, &a.ClientLabel,
		&a.ConnectionID, &a.ConnectionName, &a.Env, &a.ToolName, &a.ToolKey, &status, &a.Version,
		&a.Digest, &a.ActionSHA256, &a.RuleID, &a.CommentPolicy, &callJSON, &previewJSON,
		&preparedJSON, &resultJSON, &resultExp, &a.ErrorText, &outcomeUnk,
		&a.CreatedAt, &a.ExpiresAt, &resolvedAt, &a.ResolvedBy, &a.DecidedVia, &a.Comment, &a.RowMAC,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	if err != nil {
		return Approval{}, err
	}
	return hydrateApproval(a, kind, status, callJSON, previewJSON, preparedJSON, resultJSON, resultExp, resolvedAt, outcomeUnk), nil
}

func scanApprovals(rows *sql.Rows) ([]Approval, error) {
	var out []Approval
	for rows.Next() {
		var a Approval
		var kind, status, callJSON, previewJSON, preparedJSON string
		var resultJSON sql.NullString
		var resultExp, resolvedAt sql.NullInt64
		var outcomeUnk int
		if err := rows.Scan(
			&a.ID, &a.Handle, &kind, &a.EndpointID, &a.EndpointSlug, &a.ClientID, &a.ClientLabel,
			&a.ConnectionID, &a.ConnectionName, &a.Env, &a.ToolName, &a.ToolKey, &status, &a.Version,
			&a.Digest, &a.ActionSHA256, &a.RuleID, &a.CommentPolicy, &callJSON, &previewJSON,
			&preparedJSON, &resultJSON, &resultExp, &a.ErrorText, &outcomeUnk,
			&a.CreatedAt, &a.ExpiresAt, &resolvedAt, &a.ResolvedBy, &a.DecidedVia, &a.Comment, &a.RowMAC,
		); err != nil {
			return nil, err
		}
		out = append(out, hydrateApproval(a, kind, status, callJSON, previewJSON, preparedJSON, resultJSON, resultExp, resolvedAt, outcomeUnk))
	}
	return out, rows.Err()
}

func hydrateApproval(a Approval, kind, status, callJSON, previewJSON, preparedJSON string,
	resultJSON sql.NullString, resultExp, resolvedAt sql.NullInt64, outcomeUnk int) Approval {
	a.Kind = ApprovalKind(kind)
	a.Status = ApprovalStatus(status)
	if callJSON != "" {
		a.CallJSON = json.RawMessage(callJSON)
	}
	if previewJSON != "" {
		a.ActionPreviewJSON = json.RawMessage(previewJSON)
	}
	if preparedJSON != "" {
		a.PreparedStateJSON = json.RawMessage(preparedJSON)
	}
	if resultJSON.Valid {
		a.ResultJSON = json.RawMessage(resultJSON.String)
	}
	if resultExp.Valid {
		v := resultExp.Int64
		a.ResultExpiresAt = &v
	}
	if resolvedAt.Valid {
		v := resolvedAt.Int64
		a.ResolvedAt = &v
	}
	a.OutcomeUnknown = outcomeUnk != 0
	return a
}

// ── Client Grants ───────────────────────────────────────────────────────────────────────────────

const clientGrantCols = `id, client_name, endpoint_id, status, created_at, last_seen_at, revoked_at, row_mac`

func (g *ClientGrant) mark(v regView) {
	g.Stale = stale(v, clientGrantKey(g.ID), g.RowMAC, clientGrantOwner(g.EndpointID, g.ClientName))
}

func scanClientGrant(row interface{ Scan(...any) error }) (ClientGrant, error) {
	var g ClientGrant
	var revoked sql.NullInt64
	err := row.Scan(&g.ID, &g.ClientName, &g.EndpointID, &g.Status, &g.CreatedAt, &g.LastSeenAt, &revoked, &g.RowMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return ClientGrant{}, ErrNotFound
	}
	if err != nil {
		return ClientGrant{}, err
	}
	if revoked.Valid {
		v := revoked.Int64
		g.RevokedAt = &v
	}
	return g, nil
}

// CreateClientGrant records a client's first access to an endpoint. When GRAI
// remembers a grant of that endpoint and (case-folded) name whose row is gone
// or changed outside GRAI, it refuses (ErrRowChanged): the person's revocation
// isn't undone by removing the row. When another request created the grant a
// moment earlier, g becomes that grant.
func (s *Store) CreateClientGrant(ctx context.Context, g *ClientGrant) error {
	nowMs := s.now().UnixMilli()
	if g.CreatedAt == 0 {
		g.CreatedAt = nowMs
	}
	if g.LastSeenAt == 0 {
		g.LastSeenAt = nowMs
	}
	if g.Status == "" {
		g.Status = "active"
	}
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		owner := clientGrantOwner(g.EndpointID, g.ClientName)
		var known []string
		for k, e := range st.merged() {
			if strings.HasPrefix(k, keyClientGrant) && e.Owner == owner {
				id, err := url.PathUnescape(strings.TrimPrefix(k, keyClientGrant))
				if err != nil {
					return rowChanged("access record of client", g.ClientName)
				}
				known = append(known, id)
			}
		}
		sort.Strings(known)
		for _, id := range known {
			cur, err := scanClientGrant(tx.QueryRowContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants WHERE id=?`, id))
			if errors.Is(err, ErrNotFound) {
				return rowChanged("access record of client", g.ClientName)
			}
			if err != nil {
				return err
			}
			cur.mark(st)
			if !VerifyClientGrant(s.vault, cur) {
				return rowChanged("access record of client", g.ClientName)
			}
			if cur.Status != "active" || cur.RevokedAt != nil {
				return ErrConflict
			}
			*g = cur
			return nil
		}
		if err := SignClientGrant(s.vault, g); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_grants(`+clientGrantCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.ClientName, g.EndpointID, g.Status, g.CreatedAt, g.LastSeenAt, g.RevokedAt, g.RowMAC); err != nil {
			return mapSQLiteErr(err)
		}
		st.put(clientGrantKey(g.ID), g.RowMAC, owner)
		g.Stale = false
		return nil
	})
}

func (s *Store) GetClientGrant(ctx context.Context, id string) (ClientGrant, error) {
	var g ClientGrant
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		g, err = scanClientGrant(q.QueryRowContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants WHERE id=?`, id))
		if err == nil {
			g.mark(v)
		}
		return err
	})
	return g, err
}

func (s *Store) ListClientGrants(ctx context.Context, endpointID string) ([]ClientGrant, error) {
	var out []ClientGrant
	err := s.view(ctx, func(q queryer, v regView) error {
		var (
			rows *sql.Rows
			err  error
		)
		if endpointID != "" {
			rows, err = q.QueryContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants WHERE endpoint_id=? ORDER BY created_at DESC`, endpointID)
		} else {
			rows, err = q.QueryContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants ORDER BY created_at DESC`)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanClientGrant(rows)
			if err != nil {
				return err
			}
			g.mark(v)
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// TouchClientGrant notes when a client was last seen; the grant's MAC doesn't
// cover it.
func (s *Store) TouchClientGrant(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE client_grants SET last_seen_at=? WHERE id=?`, s.now().UnixMilli(), id)
	return err
}

// RevokeClientGrant revokes a grant. Revoking only takes access away, so GRAI
// signs the revoked grant even when the row was changed outside GRAI.
func (s *Store) RevokeClientGrant(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := scanClientGrant(tx.QueryRowContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants WHERE id=?`, id))
		if err != nil {
			return err
		}
		nowMs := s.now().UnixMilli()
		next := cur
		next.Status, next.RevokedAt = "revoked", &nowMs
		return s.writeClientGrantTx(ctx, tx, st, cur, next)
	})
}

// RestoreClientGrant gives a revoked client its access back. It is the
// person's step (the page): the grant must be the one GRAI wrote last.
func (s *Store) RestoreClientGrant(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := scanClientGrant(tx.QueryRowContext(ctx, `SELECT `+clientGrantCols+` FROM client_grants WHERE id=?`, id))
		if err != nil {
			return err
		}
		cur.mark(st)
		if !VerifyClientGrant(s.vault, cur) {
			return rowChanged("access record of client", cur.ClientName)
		}
		if cur.Status != "revoked" {
			return ErrConflict
		}
		next := cur
		next.Status, next.RevokedAt = "active", nil
		if err := s.writeClientGrantTx(ctx, tx, st, cur, next); err != nil {
			return err
		}
		// Restoring access and recording who restored it must commit together.
		return s.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			What:       "restore-client-grant",
			Subject:    cur.ClientName + " (" + cur.ID + ")",
			ChangeFrom: "revoked",
			ChangeTo:   "active",
			Reason:     "restored via loopback console",
			ByActor:    "loopback-user",
		})
	})
}

func (s *Store) writeClientGrantTx(ctx context.Context, tx *sql.Tx, st *integStage, cur, next ClientGrant) error {
	if err := SignClientGrant(s.vault, &next); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE client_grants SET status=?, revoked_at=?, row_mac=? WHERE id=? AND row_mac=?`,
		next.Status, next.RevokedAt, next.RowMAC, cur.ID, cur.RowMAC)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	st.put(clientGrantKey(cur.ID), next.RowMAC, clientGrantOwner(next.EndpointID, next.ClientName))
	return nil
}

// ── Audit Hash Chains (Append-Only) ─────────────────────────────────────────────────────────────

func (s *Store) AppendToolCall(ctx context.Context, row *audit.ToolCallRow) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		return s.AppendToolCallTx(ctx, tx, row)
	})
}

// AppendToolCallTx appends an agent call row inside WithTx. It checks the last
// row against GRAI's head first (rows added, removed or changed outside GRAI
// raise alarms), chains the new row after the actual last row, signs it with
// the audit row MAC and moves the head to it.
func (s *Store) AppendToolCallTx(ctx context.Context, tx *sql.Tx, row *audit.ToolCallRow) error {
	st, err := s.stage()
	if err != nil {
		return err
	}
	if row.CreatedAtMs == 0 {
		row.CreatedAtMs = s.now().UnixMilli()
	}
	row.HourBucket = audit.HourBucket(row.CreatedAtMs)

	tail, err := s.checkAuditTail(ctx, tx, st, audit.TableToolCalls)
	if err != nil {
		return err
	}
	row.PrevSHA256 = tail.SHA
	row.RowSHA256, err = audit.HashToolCall(row.PrevSHA256, *row)
	if err != nil {
		return err
	}
	row.RowMAC = s.vault.AuditMAC(audit.RowMACPurpose, audit.RowMACData(audit.TableToolCalls, row.RowSHA256))
	if row.RowMAC == "" {
		return vault.ErrClosed
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO audit_tool_calls(
			call_id, phase, created_at, hour_bucket, endpoint_slug, tool_name, tool_key,
			connection_name, env, client, client_info_json, token_label, principal_kind,
			ingress, caller_ip, protocol_version, approval_delivery, trace_id, span_id,
			args_masked_json, args_sha256, request_bytes, classification, decision, rule_id,
			approval_id, duration_ms, gateway_ms, resource_ms, approval_wait_ms, result_bytes,
			result_sha256, result_preview, masked_count, truncated, error_kind, error_message,
			facets_json, action_sha256, executed_sha256, outcome_unknown, decided_via,
			comment_sha256, prev_sha256, row_sha256, row_mac
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		row.CallID, row.Phase, row.CreatedAtMs, row.HourBucket, row.EndpointSlug, row.ToolName, row.ToolKey,
		row.ConnectionName, row.Env, row.Client, nullRaw(row.ClientInfoJSON), row.TokenLabel, row.PrincipalKind,
		row.Ingress, row.CallerIP, row.ProtocolVersion, row.ApprovalDelivery, row.TraceID, row.SpanID,
		nullRaw(row.ArgsMaskedJSON), row.ArgsSHA256, row.RequestBytes, row.Classification, row.Decision, row.RuleID,
		row.ApprovalID, row.DurationMs, row.GatewayMs, row.ResourceMs, row.ApprovalWaitMs, row.ResultBytes,
		row.ResultSHA256, row.ResultPreview, row.MaskedCount, boolPtrToNullInt(row.Truncated), row.ErrorKind, row.ErrorMessage,
		nullRaw(row.FacetsJSON), row.ActionSHA256, row.ExecutedSHA256, boolPtrToNullInt(row.OutcomeUnknown), row.DecidedVia,
		row.CommentSHA256, row.PrevSHA256, row.RowSHA256, row.RowMAC)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	row.ID = id
	st.head.Audit.Tool = audit.Position{ID: id, SHA: row.RowSHA256}
	st.changed = true
	return nil
}

func (s *Store) AppendSetupChange(ctx context.Context, row *audit.SetupChangeRow) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		return s.AppendSetupChangeTx(ctx, tx, row)
	})
}

// AppendSetupChangeTx appends a setup change row inside WithTx, like
// AppendToolCallTx. Setup changes record changes of GRAI's configuration, so
// the transaction waits for the outside record before it reports success
// (M4.3); a failed record write returns a RecordNotSavedError after the commit.
func (s *Store) AppendSetupChangeTx(ctx context.Context, tx *sql.Tx, row *audit.SetupChangeRow) error {
	st, err := s.stage()
	if err != nil {
		return err
	}
	if err := s.appendSetupChangeStaged(ctx, tx, st, row); err != nil {
		return err
	}
	st.sync = true
	return nil
}

func (s *Store) appendSetupChangeStaged(ctx context.Context, tx *sql.Tx, st *integStage, row *audit.SetupChangeRow) error {
	if row.CreatedAtMs == 0 {
		row.CreatedAtMs = s.now().UnixMilli()
	}
	tail, err := s.checkAuditTail(ctx, tx, st, audit.TableSetupChanges)
	if err != nil {
		return err
	}
	row.PrevSHA256 = tail.SHA
	row.RowSHA256, err = audit.HashSetupChange(row.PrevSHA256, *row)
	if err != nil {
		return err
	}
	row.RowMAC = s.vault.AuditMAC(audit.RowMACPurpose, audit.RowMACData(audit.TableSetupChanges, row.RowSHA256))
	if row.RowMAC == "" {
		return vault.ErrClosed
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO audit_setup_changes(
			created_at, what, subject, change_from, change_to, reason, by_actor,
			env, endpoint_slug, connection_name, details_json, prev_sha256, row_sha256, row_mac
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		row.CreatedAtMs, row.What, row.Subject, row.ChangeFrom, row.ChangeTo, row.Reason, row.ByActor,
		row.Env, row.EndpointSlug, row.ConnectionName, nullRaw(row.DetailsJSON), row.PrevSHA256, row.RowSHA256, row.RowMAC)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	row.ID = id
	st.head.Audit.Setup = audit.Position{ID: id, SHA: row.RowSHA256}
	st.changed = true
	return nil
}

func (s *Store) ListToolCalls(ctx context.Context, limit int) ([]audit.ToolCallRow, error) {
	return listToolCalls(ctx, s.db, limit)
}

func listToolCalls(ctx context.Context, db queryer, limit int) ([]audit.ToolCallRow, error) {
	if limit <= 0 {
		limit = -1
	}
	return queryToolCalls(ctx, db, "ORDER BY id ASC LIMIT ?", limit)
}

func queryToolCalls(ctx context.Context, db queryer, suffix string, args ...any) ([]audit.ToolCallRow, error) {
	q := `SELECT id, call_id, phase, created_at, hour_bucket, endpoint_slug, tool_name, tool_key,
			connection_name, env, client, client_info_json, token_label, principal_kind,
			ingress, caller_ip, protocol_version, approval_delivery, trace_id, span_id,
			args_masked_json, args_sha256, request_bytes, classification, decision, rule_id,
			approval_id, duration_ms, gateway_ms, resource_ms, approval_wait_ms, result_bytes,
			result_sha256, result_preview, masked_count, truncated, error_kind, error_message,
			facets_json, action_sha256, executed_sha256, outcome_unknown, decided_via,
			comment_sha256, prev_sha256, row_sha256, row_mac
		  FROM audit_tool_calls `
	rows, err := db.QueryContext(ctx, q+suffix, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.ToolCallRow
	for rows.Next() {
		var r audit.ToolCallRow
		var clientInfo, argsMasked, facets sql.NullString
		var reqBytes, durMs, gwMs, resMs, waitMs, resBytes sql.NullInt64
		var maskedCnt, trunc, outUnk sql.NullInt64
		if err := rows.Scan(
			&r.ID, &r.CallID, &r.Phase, &r.CreatedAtMs, &r.HourBucket, &r.EndpointSlug, &r.ToolName, &r.ToolKey,
			&r.ConnectionName, &r.Env, &r.Client, &clientInfo, &r.TokenLabel, &r.PrincipalKind,
			&r.Ingress, &r.CallerIP, &r.ProtocolVersion, &r.ApprovalDelivery, &r.TraceID, &r.SpanID,
			&argsMasked, &r.ArgsSHA256, &reqBytes, &r.Classification, &r.Decision, &r.RuleID,
			&r.ApprovalID, &durMs, &gwMs, &resMs, &waitMs, &resBytes,
			&r.ResultSHA256, &r.ResultPreview, &maskedCnt, &trunc, &r.ErrorKind, &r.ErrorMessage,
			&facets, &r.ActionSHA256, &r.ExecutedSHA256, &outUnk, &r.DecidedVia,
			&r.CommentSHA256, &r.PrevSHA256, &r.RowSHA256, &r.RowMAC,
		); err != nil {
			return nil, err
		}
		if clientInfo.Valid {
			r.ClientInfoJSON = json.RawMessage(clientInfo.String)
		}
		if argsMasked.Valid {
			r.ArgsMaskedJSON = json.RawMessage(argsMasked.String)
		}
		if facets.Valid {
			r.FacetsJSON = json.RawMessage(facets.String)
		}
		r.RequestBytes = nullInt64Ptr(reqBytes)
		r.DurationMs = nullInt64Ptr(durMs)
		r.GatewayMs = nullInt64Ptr(gwMs)
		r.ResourceMs = nullInt64Ptr(resMs)
		r.ApprovalWaitMs = nullInt64Ptr(waitMs)
		r.ResultBytes = nullInt64Ptr(resBytes)
		if maskedCnt.Valid {
			v := int(maskedCnt.Int64)
			r.MaskedCount = &v
		}
		r.Truncated = nullBoolPtr(trunc)
		r.OutcomeUnknown = nullBoolPtr(outUnk)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListSetupChanges(ctx context.Context, limit int) ([]audit.SetupChangeRow, error) {
	return listSetupChanges(ctx, s.db, limit)
}

func listSetupChanges(ctx context.Context, db queryer, limit int) ([]audit.SetupChangeRow, error) {
	if limit <= 0 {
		limit = -1
	}
	return querySetupChanges(ctx, db, "ORDER BY id ASC LIMIT ?", limit)
}

func querySetupChanges(ctx context.Context, db queryer, suffix string, args ...any) ([]audit.SetupChangeRow, error) {
	q := `SELECT id, created_at, what, subject, change_from, change_to, reason, by_actor,
			env, endpoint_slug, connection_name, details_json, prev_sha256, row_sha256, row_mac
		  FROM audit_setup_changes `
	rows, err := db.QueryContext(ctx, q+suffix, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.SetupChangeRow
	for rows.Next() {
		var r audit.SetupChangeRow
		var details sql.NullString
		if err := rows.Scan(
			&r.ID, &r.CreatedAtMs, &r.What, &r.Subject, &r.ChangeFrom, &r.ChangeTo, &r.Reason, &r.ByActor,
			&r.Env, &r.EndpointSlug, &r.ConnectionName, &details, &r.PrevSHA256, &r.RowSHA256, &r.RowMAC,
		); err != nil {
			return nil, err
		}
		if details.Valid {
			r.DetailsJSON = json.RawMessage(details.String)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetToolCallByID(ctx context.Context, id int64) (audit.ToolCallRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, call_id, phase, created_at, hour_bucket, endpoint_slug, tool_name, tool_key,
			connection_name, env, client, client_info_json, token_label, principal_kind,
			ingress, caller_ip, protocol_version, approval_delivery, trace_id, span_id,
			args_masked_json, args_sha256, request_bytes, classification, decision, rule_id,
			approval_id, duration_ms, gateway_ms, resource_ms, approval_wait_ms, result_bytes,
			result_sha256, result_preview, masked_count, truncated, error_kind, error_message,
			facets_json, action_sha256, executed_sha256, outcome_unknown, decided_via,
			comment_sha256, prev_sha256, row_sha256, row_mac
		 FROM audit_tool_calls WHERE id=?`, id)
	var r audit.ToolCallRow
	var clientInfo, argsMasked, facets sql.NullString
	var reqBytes, durMs, gwMs, resMs, waitMs, resBytes sql.NullInt64
	var maskedCnt, trunc, outUnk sql.NullInt64
	err := row.Scan(
		&r.ID, &r.CallID, &r.Phase, &r.CreatedAtMs, &r.HourBucket, &r.EndpointSlug, &r.ToolName, &r.ToolKey,
		&r.ConnectionName, &r.Env, &r.Client, &clientInfo, &r.TokenLabel, &r.PrincipalKind,
		&r.Ingress, &r.CallerIP, &r.ProtocolVersion, &r.ApprovalDelivery, &r.TraceID, &r.SpanID,
		&argsMasked, &r.ArgsSHA256, &reqBytes, &r.Classification, &r.Decision, &r.RuleID,
		&r.ApprovalID, &durMs, &gwMs, &resMs, &waitMs, &resBytes,
		&r.ResultSHA256, &r.ResultPreview, &maskedCnt, &trunc, &r.ErrorKind, &r.ErrorMessage,
		&facets, &r.ActionSHA256, &r.ExecutedSHA256, &outUnk, &r.DecidedVia,
		&r.CommentSHA256, &r.PrevSHA256, &r.RowSHA256, &r.RowMAC,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.ToolCallRow{}, ErrNotFound
	}
	if err != nil {
		return audit.ToolCallRow{}, err
	}
	if clientInfo.Valid {
		r.ClientInfoJSON = json.RawMessage(clientInfo.String)
	}
	if argsMasked.Valid {
		r.ArgsMaskedJSON = json.RawMessage(argsMasked.String)
	}
	if facets.Valid {
		r.FacetsJSON = json.RawMessage(facets.String)
	}
	r.RequestBytes = nullInt64Ptr(reqBytes)
	r.DurationMs = nullInt64Ptr(durMs)
	r.GatewayMs = nullInt64Ptr(gwMs)
	r.ResourceMs = nullInt64Ptr(resMs)
	r.ApprovalWaitMs = nullInt64Ptr(waitMs)
	r.ResultBytes = nullInt64Ptr(resBytes)
	if maskedCnt.Valid {
		v := int(maskedCnt.Int64)
		r.MaskedCount = &v
	}
	r.Truncated = nullBoolPtr(trunc)
	r.OutcomeUnknown = nullBoolPtr(outUnk)
	return r, nil
}

func (s *Store) GetSetupChangeByID(ctx context.Context, id int64) (audit.SetupChangeRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, created_at, what, subject, change_from, change_to, reason, by_actor,
			env, endpoint_slug, connection_name, details_json, prev_sha256, row_sha256, row_mac
		 FROM audit_setup_changes WHERE id=?`, id)
	var r audit.SetupChangeRow
	var details sql.NullString
	err := row.Scan(
		&r.ID, &r.CreatedAtMs, &r.What, &r.Subject, &r.ChangeFrom, &r.ChangeTo, &r.Reason, &r.ByActor,
		&r.Env, &r.EndpointSlug, &r.ConnectionName, &details, &r.PrevSHA256, &r.RowSHA256, &r.RowMAC,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.SetupChangeRow{}, ErrNotFound
	}
	if err != nil {
		return audit.SetupChangeRow{}, err
	}
	if details.Valid {
		r.DetailsJSON = json.RawMessage(details.String)
	}
	return r, nil
}

// ── Companion Audit Detail Tables (Non-Hashed Enriched Previews) ────────────────────────────────

func (s *Store) UpsertAuditCallDetail(ctx context.Context, d *AuditCallDetail) error {
	if d == nil || strings.TrimSpace(d.CallID) == "" {
		return nil
	}
	if d.CreatedAtMs == 0 {
		d.CreatedAtMs = s.now().UnixMilli()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_call_details(
			call_id, connection_type, connection_env, client_name, action_language, action_text,
			arguments_json, result_preview, policy_reason, error_detail, approval_id, created_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(call_id) DO UPDATE SET
			connection_type = CASE WHEN excluded.connection_type != '' THEN excluded.connection_type ELSE audit_call_details.connection_type END,
			connection_env  = CASE WHEN excluded.connection_env  != '' THEN excluded.connection_env  ELSE audit_call_details.connection_env  END,
			client_name     = CASE WHEN excluded.client_name     != '' THEN excluded.client_name     ELSE audit_call_details.client_name     END,
			action_language = CASE WHEN excluded.action_language != '' THEN excluded.action_language ELSE audit_call_details.action_language END,
			action_text     = CASE WHEN excluded.action_text     != '' THEN excluded.action_text     ELSE audit_call_details.action_text     END,
			arguments_json  = CASE WHEN excluded.arguments_json  != '' THEN excluded.arguments_json  ELSE audit_call_details.arguments_json  END,
			result_preview  = CASE WHEN excluded.result_preview  != '' THEN excluded.result_preview  ELSE audit_call_details.result_preview  END,
			policy_reason   = CASE WHEN excluded.policy_reason   != '' THEN excluded.policy_reason   ELSE audit_call_details.policy_reason   END,
			error_detail    = CASE WHEN excluded.error_detail    != '' THEN excluded.error_detail    ELSE audit_call_details.error_detail    END,
			approval_id     = CASE WHEN excluded.approval_id     != '' THEN excluded.approval_id     ELSE audit_call_details.approval_id     END`,
		d.CallID, d.ConnectionType, d.ConnectionEnv, d.ClientName, d.ActionLanguage, d.ActionText,
		d.ArgumentsJSON, d.ResultPreview, d.PolicyReason, d.ErrorDetail, d.ApprovalID, d.CreatedAtMs)
	return err
}

func (s *Store) GetAuditCallDetail(ctx context.Context, callID string) (AuditCallDetail, error) {
	var d AuditCallDetail
	err := s.db.QueryRowContext(ctx,
		`SELECT call_id, connection_type, connection_env, client_name, action_language, action_text,
			arguments_json, result_preview, policy_reason, error_detail, approval_id, created_at_ms
		 FROM audit_call_details WHERE call_id=?`, callID).
		Scan(&d.CallID, &d.ConnectionType, &d.ConnectionEnv, &d.ClientName, &d.ActionLanguage, &d.ActionText,
			&d.ArgumentsJSON, &d.ResultPreview, &d.PolicyReason, &d.ErrorDetail, &d.ApprovalID, &d.CreatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditCallDetail{}, ErrNotFound
	}
	return d, err
}

func (s *Store) GetAuditCallDetailByApproval(ctx context.Context, approvalID string) (AuditCallDetail, error) {
	var d AuditCallDetail
	err := s.db.QueryRowContext(ctx,
		`SELECT call_id, connection_type, connection_env, client_name, action_language, action_text,
			arguments_json, result_preview, policy_reason, error_detail, approval_id, created_at_ms
		 FROM audit_call_details WHERE approval_id=? ORDER BY created_at_ms DESC LIMIT 1`, approvalID).
		Scan(&d.CallID, &d.ConnectionType, &d.ConnectionEnv, &d.ClientName, &d.ActionLanguage, &d.ActionText,
			&d.ArgumentsJSON, &d.ResultPreview, &d.PolicyReason, &d.ErrorDetail, &d.ApprovalID, &d.CreatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditCallDetail{}, ErrNotFound
	}
	return d, err
}

func (s *Store) ListAuditCallDetails(ctx context.Context) (map[string]AuditCallDetail, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT call_id, connection_type, connection_env, client_name, action_language, action_text,
			arguments_json, result_preview, policy_reason, error_detail, approval_id, created_at_ms
		 FROM audit_call_details`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]AuditCallDetail)
	for rows.Next() {
		var d AuditCallDetail
		if err := rows.Scan(&d.CallID, &d.ConnectionType, &d.ConnectionEnv, &d.ClientName, &d.ActionLanguage, &d.ActionText,
			&d.ArgumentsJSON, &d.ResultPreview, &d.PolicyReason, &d.ErrorDetail, &d.ApprovalID, &d.CreatedAtMs); err != nil {
			return nil, err
		}
		out[d.CallID] = d
	}
	return out, rows.Err()
}

func (s *Store) UpsertAuditSetupDetail(ctx context.Context, d *AuditSetupDetail) error {
	if d == nil || strings.TrimSpace(d.ChangeID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_setup_details(change_id, detail_json, error_detail)
		 VALUES (?,?,?)
		 ON CONFLICT(change_id) DO UPDATE SET
		   detail_json  = CASE WHEN excluded.detail_json  != '' THEN excluded.detail_json  ELSE audit_setup_details.detail_json  END,
		   error_detail = CASE WHEN excluded.error_detail != '' THEN excluded.error_detail ELSE audit_setup_details.error_detail END`,
		d.ChangeID, d.DetailJSON, d.ErrorDetail)
	return err
}

func (s *Store) GetAuditSetupDetail(ctx context.Context, changeID string) (AuditSetupDetail, error) {
	var d AuditSetupDetail
	err := s.db.QueryRowContext(ctx,
		`SELECT change_id, detail_json, error_detail FROM audit_setup_details WHERE change_id=?`, changeID).
		Scan(&d.ChangeID, &d.DetailJSON, &d.ErrorDetail)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditSetupDetail{}, ErrNotFound
	}
	return d, err
}

// FindApprovalForToolCall looks up the closest matching approval for historical audit rows
// that predate audit_call_details or lack an explicit approval_id link.
func (s *Store) FindApprovalForToolCall(ctx context.Context, connName, toolName string, createdAtMs int64) (Approval, error) {
	const windowMs = int64(15 * 60 * 1000)
	return scanApprovalRow(s.db.QueryRowContext(ctx,
		`SELECT `+approvalSelectCols+` FROM approvals
		 WHERE connection_name=? AND tool_name=? AND created_at BETWEEN ? AND ?
		 ORDER BY ABS(created_at - ?) ASC LIMIT 1`,
		connName, toolName, createdAtMs-windowMs, createdAtMs+windowMs, createdAtMs))
}

// VerifyAuditChain walks both audit chains and checks every link, hash, hour
// bucket and row MAC against GRAI's trusted head (audit.VerifyChain). The
// report also carries the open alarms and the hold, and is not OK while any is
// open. It reads the rows and the head together, so a concurrent write can't
// look like tampering; it must not run inside WithTx.
func (s *Store) VerifyAuditChain(ctx context.Context) (audit.VerifyReport, error) {
	in := s.integ
	if in.notProtected {
		return audit.VerifyReport{Problems: []string{"GRAI must start once to protect its records"}}, nil
	}
	in.mu.Lock()
	h := in.snapshot()
	calls, err := s.ListToolCalls(ctx, 0)
	if err != nil {
		in.mu.Unlock()
		return audit.VerifyReport{}, err
	}
	changes, err := s.ListSetupChanges(ctx, 0)
	in.mu.Unlock()
	if err != nil {
		return audit.VerifyReport{}, err
	}
	rep := audit.VerifyChain(s.vault, h.Audit, audit.Heads{Tool: h.Base.Tool, Setup: h.Base.Setup}, calls, changes)
	rep.AnchorPresent = true
	rep.AnchorValid = true
	for _, a := range h.Alarms {
		rep.Alarms = append(rep.Alarms, a.Text)
	}
	if h.AlarmsDropped > 0 {
		rep.Alarms = append(rep.Alarms, fmt.Sprintf("%d more problem(s) were found; the activity log lists them", h.AlarmsDropped))
	}
	if h.Hold != nil {
		rep.Hold = h.Hold.Text
	}
	if len(rep.Alarms) > 0 || rep.Hold != "" {
		rep.OK = false
	}
	return rep, nil
}

// ── Form Tickets ────────────────────────────────────────────────────────────────────────────────

func (s *Store) CreateFormTicket(ctx context.Context, t *FormTicket) error {
	if t.CreatedAt == 0 {
		t.CreatedAt = s.now().UnixMilli()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO form_tickets(id, client_id, kind, target_id, field, consumed, created_at, expires_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.ClientID, t.Kind, t.TargetID, t.Field, boolInt(t.Consumed), t.CreatedAt, t.ExpiresAt)
	return mapSQLiteErr(err)
}

func (s *Store) GetFormTicket(ctx context.Context, id string) (FormTicket, error) {
	var t FormTicket
	var consumed int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, client_id, kind, target_id, field, consumed, created_at, expires_at FROM form_tickets WHERE id=?`, id).
		Scan(&t.ID, &t.ClientID, &t.Kind, &t.TargetID, &t.Field, &consumed, &t.CreatedAt, &t.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return FormTicket{}, ErrNotFound
	}
	if err != nil {
		return FormTicket{}, err
	}
	t.Consumed = consumed != 0
	return t, nil
}

// ConsumeFormTicket atomically validates TTL and marks the ticket consumed once.
func (s *Store) ConsumeFormTicket(ctx context.Context, id string) (FormTicket, error) {
	nowMs := s.now().UnixMilli()
	var ticket FormTicket
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE form_tickets SET consumed=1 WHERE id=? AND consumed=0 AND expires_at > ?`, id, nowMs)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrTicketInvalid
		}
		var consumed int
		return tx.QueryRowContext(ctx,
			`SELECT id, client_id, kind, target_id, field, consumed, created_at, expires_at FROM form_tickets WHERE id=?`, id).
			Scan(&ticket.ID, &ticket.ClientID, &ticket.Kind, &ticket.TargetID, &ticket.Field, &consumed, &ticket.CreatedAt, &ticket.ExpiresAt)
	})
	if err != nil {
		return FormTicket{}, err
	}
	ticket.Consumed = true
	return ticket, nil
}

func (s *Store) PurgeExpiredFormTickets(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM form_tickets WHERE expires_at <= ?`, s.now().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ── Connection Drafts ───────────────────────────────────────────────────────────────────────────

// ErrDraftChanged reports a connection draft that was changed outside GRAI
// (its MAC fails or it isn't the draft row GRAI wrote last). GRAI won't use it;
// the AI or the person creates a new draft.
var ErrDraftChanged = errors.New("store: the connection draft was changed outside GRAI")

// DraftChangedError is ErrDraftChanged for one draft; it also matches
// ErrRowChanged.
type DraftChangedError struct{ ID string }

func (e *DraftChangedError) Error() string {
	return fmt.Sprintf("connection draft %s was changed outside GRAI; GRAI won't use it. Create a new draft", e.ID)
}

// Is makes a DraftChangedError match ErrDraftChanged and ErrRowChanged.
func (e *DraftChangedError) Is(target error) bool {
	return target == ErrDraftChanged || target == ErrRowChanged
}

const draftCols = `id, name, type, env, config_json, secret_fields_json, status, created_at, updated_at, expires_at, row_mac`

func (d *ConnectionDraft) mark(v regView) {
	d.Stale = stale(v, draftKey(d.ID), d.RowMAC, "")
}

func scanDraft(row interface{ Scan(...any) error }) (ConnectionDraft, error) {
	var d ConnectionDraft
	var cfg, sf string
	err := row.Scan(&d.ID, &d.Name, &d.Type, &d.Env, &cfg, &sf, &d.Status, &d.CreatedAt, &d.UpdatedAt, &d.ExpiresAt, &d.RowMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return ConnectionDraft{}, ErrNotFound
	}
	if err != nil {
		return ConnectionDraft{}, err
	}
	d.ConfigJSON = json.RawMessage(cfg)
	d.SecretFieldsJSON = json.RawMessage(sf)
	return d, nil
}

// liveDraftTx reads a draft for a write: it must exist, not have expired and
// be the draft row GRAI wrote last.
func (s *Store) liveDraftTx(ctx context.Context, q queryer, v regView, id string, nowMs int64) (ConnectionDraft, error) {
	d, err := scanDraft(q.QueryRowContext(ctx, `SELECT `+draftCols+` FROM connection_drafts WHERE id=?`, id))
	if err != nil {
		return ConnectionDraft{}, err
	}
	if d.ExpiresAt <= nowMs {
		return ConnectionDraft{}, &DraftExpiredError{ID: d.ID, ExpiresAt: d.ExpiresAt}
	}
	d.mark(v)
	if !VerifyConnectionDraft(s.vault, d) {
		return ConnectionDraft{}, &DraftChangedError{ID: d.ID}
	}
	return d, nil
}

func (s *Store) writeDraftTx(ctx context.Context, tx *sql.Tx, st *integStage, cur ConnectionDraft, next *ConnectionDraft) error {
	if err := SignConnectionDraft(s.vault, next); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE connection_drafts SET name=?, type=?, env=?, config_json=?, secret_fields_json=?, status=?, updated_at=?, expires_at=?, row_mac=?
		 WHERE id=? AND row_mac=?`,
		next.Name, next.Type, next.Env, string(next.ConfigJSON), string(next.SecretFieldsJSON), next.Status,
		next.UpdatedAt, next.ExpiresAt, next.RowMAC, cur.ID, cur.RowMAC)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	st.put(draftKey(cur.ID), next.RowMAC, "")
	next.Stale = false
	return nil
}

func (s *Store) CreateConnectionDraft(ctx context.Context, d *ConnectionDraft) error {
	nowMs := s.now().UnixMilli()
	if d.CreatedAt == 0 {
		d.CreatedAt = nowMs
	}
	d.UpdatedAt = nowMs
	if d.Status == "" {
		d.Status = "draft"
	}
	if len(d.ConfigJSON) == 0 {
		d.ConfigJSON = json.RawMessage(`{}`)
	}
	if len(d.SecretFieldsJSON) == 0 {
		d.SecretFieldsJSON = json.RawMessage(`[]`)
	}
	if err := checkDraftLifetime(*d); err != nil {
		return err
	}
	if err := SignConnectionDraft(s.vault, d); err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO connection_drafts(`+draftCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.ID, d.Name, d.Type, d.Env, string(d.ConfigJSON), string(d.SecretFieldsJSON),
			d.Status, d.CreatedAt, d.UpdatedAt, d.ExpiresAt, d.RowMAC); err != nil {
			return mapSQLiteErr(err)
		}
		if _, remembered := st.entry(draftKey(d.ID)); remembered {
			return &DraftChangedError{ID: d.ID}
		}
		st.put(draftKey(d.ID), d.RowMAC, "")
		d.Stale = false
		return nil
	})
}

// GetConnectionDraft returns a draft that has not expired and is the draft row
// GRAI wrote last; a draft changed outside GRAI returns a DraftChangedError.
func (s *Store) GetConnectionDraft(ctx context.Context, id string) (ConnectionDraft, error) {
	var d ConnectionDraft
	err := s.view(ctx, func(q queryer, v regView) (err error) {
		d, err = s.liveDraftTx(ctx, q, v, id, s.now().UnixMilli())
		return err
	})
	return d, err
}

// UpdateConnectionDraft saves a draft's name, type, settings, secret fields and status
// over the draft row GRAI wrote last (and, when d was read through the store, the row
// d was read from). It never changes when the draft expires (only ExtendConnectionDraft
// does) and refuses a draft that has expired.
func (s *Store) UpdateConnectionDraft(ctx context.Context, d *ConnectionDraft) error {
	nowMs := s.now().UnixMilli()
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := s.liveDraftTx(ctx, tx, st, d.ID, nowMs)
		if err != nil {
			return err
		}
		if d.RowMAC != "" && d.RowMAC != cur.RowMAC {
			return ErrConflict
		}
		d.UpdatedAt = nowMs
		d.CreatedAt, d.ExpiresAt = cur.CreatedAt, cur.ExpiresAt
		if len(d.ConfigJSON) == 0 {
			d.ConfigJSON = json.RawMessage(`{}`)
		}
		if len(d.SecretFieldsJSON) == 0 {
			d.SecretFieldsJSON = json.RawMessage(`[]`)
		}
		return s.writeDraftTx(ctx, tx, st, cur, d)
	})
}

func (s *Store) DeleteConnectionDraft(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM draft_secrets WHERE draft_id=?`, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM connection_drafts WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		s.integ.cur.delDraftRows(id, true)
		return nil
	})
}

// UpdateTestedConnectionDraft sets a draft's settings and status only while its settings
// are still the expected ones, those a test ran with, and says whether it did. A change
// made while the test ran wins over what the test would write. A draft changed outside
// GRAI is refused with a DraftChangedError.
func (s *Store) UpdateTestedConnectionDraft(ctx context.Context, id string, expected, config json.RawMessage, status string) (bool, error) {
	return s.updateDraftIf(ctx, id, expected, func(_ *sql.Tx, _ *integStage, d *ConnectionDraft) error {
		d.ConfigJSON, d.Status = config, status
		return nil
	})
}

// DraftImport is an import of secrets into a connection draft.
type DraftImport struct {
	DraftID string
	// Expected are the settings the import started from, Config and Type those that its
	// secrets belong to: a DSN fills in settings.
	Expected, Config json.RawMessage
	Type             string
	// Secrets are the plaintext values by field. Source and Metadata say where they came from.
	Secrets  map[string][]byte
	Source   string
	Metadata json.RawMessage
	// Replace removes the secrets that the draft already has: they don't belong to Config.
	Replace bool
}

// ImportDraftSecrets saves secrets in one step with the settings they belong to, so that no
// reader finds them with other settings. It does so only while the draft still has the
// expected settings, and says whether it did. removed lists the fields that Replace emptied,
// fields those that have a secret now.
func (s *Store) ImportDraftSecrets(ctx context.Context, imp DraftImport) (fields, removed []string, ok bool, err error) {
	ok, err = s.updateDraftIf(ctx, imp.DraftID, imp.Expected, func(tx *sql.Tx, st *integStage, d *ConnectionDraft) error {
		before, err := draftSecretFieldsTx(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		if imp.Replace {
			if _, err := tx.ExecContext(ctx, `DELETE FROM draft_secrets WHERE draft_id=?`, d.ID); err != nil {
				return err
			}
			st.delDraftRows(d.ID, false)
			d.Status = "draft"
		}
		for field, plaintext := range imp.Secrets {
			if _, err := s.putDraftSecretTx(ctx, tx, st, d.ID, field, plaintext, imp.Source, imp.Metadata); err != nil {
				return err
			}
		}
		if fields, err = draftSecretFieldsTx(ctx, tx, d.ID); err != nil {
			return err
		}
		for _, field := range before {
			if !slices.Contains(fields, field) {
				removed = append(removed, field)
			}
		}
		d.ConfigJSON, d.Type = imp.Config, imp.Type
		d.SecretFieldsJSON, err = json.Marshal(fields)
		return err
	})
	return fields, removed, ok, err
}

func draftSecretFieldsTx(ctx context.Context, tx *sql.Tx, draftID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT field FROM draft_secrets WHERE draft_id=? ORDER BY field ASC`, draftID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fields := []string{}
	for rows.Next() {
		var field string
		if err := rows.Scan(&field); err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	return fields, rows.Err()
}

func (s *Store) updateDraftIf(ctx context.Context, id string, expected json.RawMessage, change func(*sql.Tx, *integStage, *ConnectionDraft) error) (bool, error) {
	nowMs := s.now().UnixMilli()
	updated := false
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := s.liveDraftTx(ctx, tx, st, id, nowMs)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if string(cur.ConfigJSON) != string(expected) {
			return nil
		}
		next := cur
		if err := change(tx, st, &next); err != nil {
			return err
		}
		next.UpdatedAt = nowMs
		if err := s.writeDraftTx(ctx, tx, st, cur, &next); err != nil {
			return err
		}
		updated = true
		return nil
	})
	return updated, err
}

// DeleteDraftSecrets removes every secret imported into a connection draft and says how
// many there were.
func (s *Store) DeleteDraftSecrets(ctx context.Context, draftID string) (int64, error) {
	var n int64
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM draft_secrets WHERE draft_id=?`, draftID)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		s.integ.cur.delDraftRows(draftID, false)
		return nil
	})
	return n, err
}

// ListConnectionDrafts lists the drafts that have not expired; drafts changed
// outside GRAI are listed with Stale set or a MAC that fails
// VerifyConnectionDraft.
func (s *Store) ListConnectionDrafts(ctx context.Context) ([]ConnectionDraft, error) {
	var out []ConnectionDraft
	err := s.view(ctx, func(q queryer, v regView) error {
		rows, err := q.QueryContext(ctx,
			`SELECT `+draftCols+` FROM connection_drafts WHERE expires_at > ? ORDER BY updated_at DESC`, s.now().UnixMilli())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanDraft(rows)
			if err != nil {
				return err
			}
			d.mark(v)
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// ── Draft Secrets (encrypted via Vault XChaCha20-Poly1305, CASCADE deleted with draft) ──────────

func (s *Store) PutDraftSecret(ctx context.Context, draftID, field string, plaintext []byte, source string, metadata json.RawMessage) (SecretMeta, error) {
	var meta SecretMeta
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		// A secret goes only into a live draft that GRAI wrote.
		if _, err := s.liveDraftTx(ctx, tx, st, draftID, s.now().UnixMilli()); err != nil {
			return err
		}
		var err error
		meta, err = s.putDraftSecretTx(ctx, tx, st, draftID, field, plaintext, source, metadata)
		return err
	})
	return meta, err
}

// putDraftSecretTx writes a secret of a draft that the caller read with liveDraftTx.
func (s *Store) putDraftSecretTx(ctx context.Context, tx *sql.Tx, st *integStage, draftID, field string, plaintext []byte, source string, metadata json.RawMessage) (SecretMeta, error) {
	if source == "" {
		source = "local"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	nowMs := s.now().UnixMilli()
	var existingID string
	var existingVer int
	err := tx.QueryRowContext(ctx,
		`SELECT id, version FROM draft_secrets WHERE draft_id=? AND field=?`, draftID, field).Scan(&existingID, &existingVer)
	if errors.Is(err, sql.ErrNoRows) {
		id := "draft:" + draftID + ":" + field
		ver := 1
		ct, err := s.vault.EncryptSecretFor(vault.DraftSecret(draftID), field, ver, plaintext)
		if err != nil {
			return SecretMeta{}, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO draft_secrets(id, draft_id, field, version, ciphertext, source, metadata_json, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			id, draftID, field, ver, ct, source, string(metadata), nowMs); err != nil {
			return SecretMeta{}, err
		}
		st.put(draftSecretKey(draftID, field), secretTag(ver, ct), secretOwner(draftID))
		return SecretMeta{ID: id, ConnectionID: draftID, Field: field, Version: ver, Source: source, MetadataJSON: metadata, UpdatedAt: nowMs}, nil
	}
	if err != nil {
		return SecretMeta{}, err
	}
	newVer := existingVer + 1
	ct, err := s.vault.EncryptSecretFor(vault.DraftSecret(draftID), field, newVer, plaintext)
	if err != nil {
		return SecretMeta{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE draft_secrets SET version=?, ciphertext=?, source=?, metadata_json=?, updated_at=? WHERE id=?`,
		newVer, ct, source, string(metadata), nowMs, existingID); err != nil {
		return SecretMeta{}, err
	}
	st.put(draftSecretKey(draftID, field), secretTag(newVer, ct), secretOwner(draftID))
	return SecretMeta{ID: existingID, ConnectionID: draftID, Field: field, Version: newVer, Source: source, MetadataJSON: metadata, UpdatedAt: nowMs}, nil
}

// GetDraftSecret decrypts a secret of a draft that has not expired and is the
// draft row GRAI wrote last. The secret of an expired or changed draft is never
// decrypted; neither is a secret that isn't the one GRAI stored last.
func (s *Store) GetDraftSecret(ctx context.Context, draftID, field string) ([]byte, SecretMeta, error) {
	return s.draftSecret(ctx, draftID, field, func(ConnectionDraft) error { return nil })
}

// GetTestedDraftSecret is GetDraftSecret for a running test of the draft. It refuses with
// ErrConflict once the draft no longer has the tested settings, config: its secrets may
// belong to another server by then.
func (s *Store) GetTestedDraftSecret(ctx context.Context, draftID, field string, config json.RawMessage) ([]byte, SecretMeta, error) {
	return s.draftSecret(ctx, draftID, field, func(d ConnectionDraft) error {
		if string(d.ConfigJSON) != string(config) {
			return fmt.Errorf("%w: connection draft %s changed while it was tested; test it again", ErrConflict, draftID)
		}
		return nil
	})
}

func (s *Store) draftSecret(ctx context.Context, draftID, field string, check func(ConnectionDraft) error) ([]byte, SecretMeta, error) {
	var m SecretMeta
	var ct []byte
	err := s.view(ctx, func(q queryer, v regView) error {
		d, err := s.liveDraftTx(ctx, q, v, draftID, s.now().UnixMilli())
		if err != nil {
			return err
		}
		if err := check(d); err != nil {
			return err
		}
		var metaStr string
		err = q.QueryRowContext(ctx,
			`SELECT id, draft_id, field, version, ciphertext, source, metadata_json, updated_at
			 FROM draft_secrets WHERE draft_id=? AND field=?`, draftID, field).
			Scan(&m.ID, &m.ConnectionID, &m.Field, &m.Version, &ct, &m.Source, &metaStr, &m.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		m.MetadataJSON = json.RawMessage(metaStr)
		if stale(v, draftSecretKey(draftID, field), secretTag(m.Version, ct), secretOwner(draftID)) {
			return fmt.Errorf("%w (%s of draft %s)", ErrSecretChanged, field, draftID)
		}
		return nil
	})
	if err != nil {
		return nil, SecretMeta{}, err
	}
	pt, err := s.vault.DecryptSecretFor(vault.DraftSecret(draftID), field, m.Version, ct)
	if err != nil {
		return nil, SecretMeta{}, secretOpenError(err, field, "draft "+draftID)
	}
	return pt, m, nil
}

func (s *Store) GetDraftSecretMeta(ctx context.Context, draftID, field string) (SecretMeta, error) {
	var m SecretMeta
	var metaStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, draft_id, field, version, source, metadata_json, updated_at
		 FROM draft_secrets WHERE draft_id=? AND field=?`, draftID, field).
		Scan(&m.ID, &m.ConnectionID, &m.Field, &m.Version, &m.Source, &metaStr, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretMeta{}, ErrNotFound
	}
	if err != nil {
		return SecretMeta{}, err
	}
	m.MetadataJSON = json.RawMessage(metaStr)
	return m, nil
}

func (s *Store) ListDraftSecretMetas(ctx context.Context, draftID string) ([]SecretMeta, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, draft_id, field, version, source, metadata_json, updated_at
		 FROM draft_secrets WHERE draft_id=? ORDER BY field ASC`, draftID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretMeta
	for rows.Next() {
		var m SecretMeta
		var metaStr string
		if err := rows.Scan(&m.ID, &m.ConnectionID, &m.Field, &m.Version, &m.Source, &metaStr, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.MetadataJSON = json.RawMessage(metaStr)
		out = append(out, m)
	}
	return out, rows.Err()
}

// ── Internal Helpers ────────────────────────────────────────────────────────────────────────────

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func boolPtrToNullInt(p *bool) any {
	if p == nil {
		return nil
	}
	return boolInt(*p)
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	x := v.Int64
	return &x
}

func nullBoolPtr(v sql.NullInt64) *bool {
	if !v.Valid {
		return nil
	}
	b := v.Int64 != 0
	return &b
}

func nullRaw(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

func rawStrOrDefault(raw json.RawMessage, def string) string {
	if len(raw) == 0 {
		return def
	}
	return string(raw)
}

func mapSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}
