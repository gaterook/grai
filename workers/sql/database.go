package main

import (
	"bytes"
	"context"

	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	shared "github.com/gaterook/grai/internal/worker"
)

var (
	errFile        = errors.New("Choose an existing local SQLite file outside GRAI's private directory.")
	errCredentials = errors.New("The SQL worker could not obtain a scoped database login.")
	errDestination = errors.New("Database destination or TLS settings are outside the SQL worker's network grant.")
	errTooLarge    = errors.New("The database sent a row or reply larger than GRAI reads. Select fewer or smaller columns.")
	// errServerLimit reports a reply that no real server sends, such as a
	// list a driver would decode into far more memory than it reads.
	errServerLimit = errors.New("The database sent a reply outside its protocol's limits, so GRAI stopped reading it.")
	// errDriverFailed reports a panic in a database driver, which the guard
	// turns into this error.
	errDriverFailed = errors.New("The database driver failed unexpectedly, so GRAI closed the connection.")
	// errCommitUnknown reports a COMMIT whose outcome the worker never
	// learned: the connection ended, or the call was stopped, before the
	// database answered it, or the answer says that the connection to the
	// database was lost, that the database cannot tell either, or, as
	// CockroachDB's XXA00 does, that the transaction committed but a schema
	// change in it then failed. A server that has received COMMIT usually
	// finishes it, so the change may have been applied.
	errCommitUnknown = errors.New("The database did not confirm that the commit completed, so GRAI cannot tell whether the change was applied. Check the data before you retry.")
	// errAnswer reports a value that no database sends for the worker's own
	// probe or catalog queries, such as a NULL login or a count that is not a
	// number. publicError shows the generic failure for it.
	errAnswer = errors.New("the database's answer does not have the expected form")
)

const (
	// maxServerRead caps the bytes one call reads from a server, renewed after
	// each row of a result. 64 MiB is the default max_allowed_packet of MySQL 8
	// and of the Go MySQL driver. The budget counts bytes below TLS, and the
	// first row also pays for the connection setup, so one more MiB covers
	// TLS records and setup: every row such a server sends still fits.
	maxServerRead = 64<<20 + 1<<20
	// maxServerMessage caps one PostgreSQL message, such as a row. pgx
	// allocates the length a message header announces before the body
	// arrives, so a larger announcement fails before any allocation. Binary
	// cells come back as size placeholders whatever their size, so a row may
	// be as large as on MySQL.
	maxServerMessage = maxServerRead
)

// oversized reports whether err comes from a server that sent more than the
// worker reads. The MySQL driver replaces the budget's error with its own.
func oversized(err error, budget *shared.ReadBudget) bool {
	return err != nil && (budget.Exceeded() || tooLarge(err))
}

// refusal is the error a call reports. A COMMIT with an unknown outcome, and
// a CockroachDB batch that may have been applied in part, are reported as
// such whatever else failed with them, as the change may have been applied.
// A server outside the limits is named as such. A failure that
// maybeTimeout says the call's end may have caused, once the call's context
// has ended, is reported as the timeout or cancellation. Any other error is
// reported as it is.
func refusal(ctx context.Context, err error, budget *shared.ReadBudget) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errCommitUnknown):
		return errCommitUnknown
	case errors.Is(err, errPartialBatch):
		return errPartialBatch
	case serverLimit(err):
		return errServerLimit
	case oversized(err, budget):
		return errTooLarge
	case ctx.Err() != nil && maybeTimeout(err):
		return ctx.Err()
	}
	if own, ok := err.(notTimeout); ok {
		return own.error
	}
	return err
}

// maybeTimeout reports whether err may be a call's timeout or cancellation
// in disguise: a failure without a message of its own, such as the broken
// connection a driver reports once its socket is closed. A notTimeout error
// is known not to be one. Nor is errAnswer, the worker's verdict on an
// answer it has read.
func maybeTimeout(err error) bool {
	var own notTimeout
	return publicError(err) == failedMessage && !errors.Is(err, errAnswer) && !errors.As(err, &own)
}

// notTimeout is an error that the call's timeout or cancellation did not
// cause: a statement or probe step returned it while the call's context was
// still live, or the database answered COMMIT with it. So it keeps its own
// message, however long the cleanup after it took.
type notTimeout struct{ error }

func (e notTimeout) Unwrap() error { return e.error }

// markInTime marks *err as notTimeout if ctx is still live and refusal could
// take it for the timeout. Defer it right after a transaction's deferred
// Rollback, so that it runs first: MySQL's driver sends ROLLBACK without the
// context, and a server may take past the deadline to undo a large change.
func markInTime(ctx context.Context, err *error) {
	if *err != nil && ctx.Err() == nil && maybeTimeout(*err) {
		*err = notTimeout{*err}
	}
}

// files says where the worker may open local files: "~" means the user's
// home, GRAI's own home is never opened, and files in the sensitive roots are
// refused.
type files struct {
	userHome, home string
	roots          localpath.Roots
}

func newFiles(userHome, home string) files {
	return files{userHome: userHome, home: home, roots: localpath.FromEnv(userHome, home)}
}

// refusedOr keeps a refused local path, whose message says what to choose
// instead, and replaces any other error with fallback.
func refusedOr(err, fallback error) error {
	if errors.Is(err, localpath.ErrRefused) {
		return shared.PathRefusal(err)
	}
	return fallback
}

// sqliteSiblings are the files SQLite writes beside a database.
var sqliteSiblings = []string{"-journal", "-wal", "-shm"}

// sqliteFile checks a SQLite file setting and returns the file's real path.
// The path is checked before any other file-system call on it (package
// localpath), and links are resolved for every open, so an alias of the
// core's own database is found. A file in a sensitive root, or with a name
// that credential stores use, is refused. Each file SQLite writes beside the
// database must be absent or a regular file of its own: a link, folder or
// FIFO there, or a second name of another file, would take SQLite's reads
// and writes elsewhere.
func sqliteFile(file string, at files) (string, error) {
	if strings.ContainsAny(file, "?#") {
		return "", errFile
	}
	path, err := shared.LocalPath(file, at.userHome)
	if err != nil {
		return "", refusedOr(err, errFile)
	}
	if strings.HasPrefix(path, `\\`) || runtime.GOOS == "windows" && strings.Contains(strings.TrimPrefix(path, filepath.VolumeName(path)), ":") {
		return "", errFile
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errFile
	}
	private, err := os.Stat(at.home)
	if err != nil || !private.IsDir() {
		return "", errFile
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		d, err := os.Stat(dir)
		if err != nil || os.SameFile(d, private) {
			return "", errFile
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	for _, base := range []string{"grai.db", "gateway.db"} {
		db, err := os.Stat(filepath.Join(at.home, base))
		if err == nil && os.SameFile(db, info) {
			return "", errFile
		}
	}
	// Before the file is read: nothing of a protected file is told.
	if err := at.roots.CheckFile(path); err != nil {
		return "", refusedOr(err, errFile)
	}
	for _, suffix := range sqliteSiblings {
		sibling, err := os.Lstat(path + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !sibling.Mode().IsRegular() || at.roots.CheckFile(path+suffix) != nil {
			return "", errFile
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errFile
	}
	defer f.Close()
	// SQLite treats an existing empty file as an empty database. Stay in
	// mode=ro or mode=rw so a missing file is never created.
	if info.Size() == 0 {
		return path, nil
	}
	head := make([]byte, 16)
	if _, err = io.ReadFull(f, head); err != nil || !bytes.Equal(head, []byte("SQLite format 3\x00")) {
		return "", errFile
	}
	return path, nil
}

func (q query) sqlite(at files) (*sql.DB, error) {
	path, err := sqliteFile(q.cfg.Connection.File, at)
	if err != nil {
		return nil, err
	}
	return q.sqliteDB(path, false)
}

// sqliteDB opens the database at path, which sqliteFile returned. immutable
// tells SQLite that nothing changes the file while it is open, so a read
// needs no -shm file beside it; only a read-only probe asks for it (see
// readImmutable).
func (q query) sqliteDB(path string, immutable bool) (*sql.DB, error) {
	path = filepath.ToSlash(path)
	if runtime.GOOS == "windows" {
		path = "/" + path
	}
	busy := 2000
	if q.cfg.Advanced.BusyTimeoutMs != nil {
		busy = *q.cfg.Advanced.BusyTimeoutMs
	}
	if busy < 0 || busy > 30000 {
		return nil, errConfig
	}
	u := url.URL{Scheme: "file", Path: path}
	opts := url.Values{
		"mode":        {"ro"},
		"_defensive":  {"1"},
		"_dqs":        {"0"},
		"_query_only": {"1"},
		"_pragma":     {"trusted_schema(0)", "temp_store(memory)", "busy_timeout(" + strconv.Itoa(busy) + ")"},
	}
	if q.tool == "sql_execute" {
		if immutable {
			return nil, errConfig
		}
		opts.Set("mode", "rw")
		opts.Del("_query_only")
		if fk := q.cfg.Advanced.ForeignKeys; fk == nil || *fk {
			opts.Add("_pragma", "foreign_keys(1)")
		}
	}
	if immutable {
		opts.Set("immutable", "1")
	}
	u.RawQuery = opts.Encode()
	connector, err := sqliteConnector(u.String())
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(guard(connector)), nil
}

func (w *worker) login(ctx context.Context, p gpp.ExecuteParams, username string) (string, string, error) {
	const field = "/credentials/password"
	params := gpp.SecretFieldParams{CallToken: p.CallToken, Field: field}
	raw, err := w.peer.Call(ctx, gpp.MethodSecretsMeta, params)
	var meta gpp.SecretMetaResult
	if err != nil || json.Unmarshal(raw, &meta) != nil {
		return "", "", errCredentials
	}
	if !meta.Set {
		if username == "" || slices.Contains(p.Connection.SecretFields, field) {
			return "", "", errCredentials
		}
		return username, "", nil
	}
	if meta.Source == "dynamic" || slices.Contains(p.Connection.SecretFields, "/credentials/user") {
		raw, err = w.peer.Call(ctx, gpp.MethodSecretsLogin, params)
		var login gpp.SecretLoginResult
		if err != nil || json.Unmarshal(raw, &login) != nil || login.Encoding != "utf8" || login.Username == "" {
			return "", "", errCredentials
		}
		return login.Username, login.Password, nil
	}
	raw, err = w.peer.Call(ctx, gpp.MethodSecretsGet, params)
	var secret gpp.SecretResult
	if username == "" || err != nil || json.Unmarshal(raw, &secret) != nil || secret.Encoding != "utf8" {
		return "", "", errCredentials
	}
	return username, secret.Value, nil
}

func permitted(ip netip.Addr, grant gpp.EgressGrant, plaintext bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if plaintext && !ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		for _, cidr := range grant.AllowPrivate {
			if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(ip) {
				return true
			}
		}
		return false
	}
	return ip.IsGlobalUnicast()
}

// Resolve once and give the driver a pinned numeric destination. A second DNS
// lookup must not change the target after checking the egress grant.
func (q query) target(ctx context.Context, grant gpp.EgressGrant) (string, int, error) {
	c := q.cfg.Connection
	port := q.port()

	if !q.granted(grant) {
		return "", 0, errDestination
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", c.Host)
	if err != nil || len(ips) == 0 {
		return "", 0, errDestination
	}
	for _, ip := range ips {
		if !permitted(ip, grant, c.SSLMode == "disable") {
			if c.SSLMode == "disable" && permitted(ip, grant, false) {
				return "", 0, q.probeFailure(errDestination, "MYSQL_REMOTE_TLS")
			}
			return "", 0, errDestination
		}
	}
	return ips[0].Unmap().String(), port, nil
}

func (w *worker) open(ctx context.Context, p gpp.ExecuteParams, q *query) (*sql.DB, error) {
	if q.kind == "sqlite" {
		return q.sqlite(w.files)
	}
	if !q.granted(p.Egress) {
		return nil, errDestination
	}
	ip, port := "127.0.0.1", q.port()
	var err error
	if q.cfg.SSHTunnel.Host == "" {
		ip, port, err = q.target(ctx, p.Egress)
		if err != nil {
			return nil, err
		}
	}
	user, pw, err := w.login(ctx, p, q.cfg.Credentials.User)
	if err != nil {
		return nil, err
	}
	q.passwordMissing = q.probing && pw == ""
	timeout := time.Duration(q.cfg.Advanced.ConnectTimeoutMs) * time.Millisecond
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	encryption, err := q.tlsConfig()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	// Drivers dial with contexts of their own: pgx ends its dial context once
	// connected. A connection's lifetime follows the call's context.
	call := ctx
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != addr {
			return nil, errDestination
		}
		var conn net.Conn
		var err error
		if q.cfg.SSHTunnel.Host != "" {
			conn, err = w.tunnel(ctx, p, *q, timeout)
		} else {
			conn, err = (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		// Count the database's bytes before the driver's own TLS layer.
		conn = closeAfter(call, q.budget.Conn(conn))
		trackSocket(ctx, conn)
		return conn, nil
	}
	return q.connect(ip, port, user, pw, timeout, encryption, dial)
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (d dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d(ctx, network, address)
}

// lingerGrace is how long a connection may outlive the call that dialed it.
// A call closes its connections before its context ends, and pgx sends its
// cancel request and goodbye, and waits for the server to hang up, within
// 15 s of a call that timed out. A driver that ignores the context, or waits
// for the server in Close, would otherwise keep the call, and its request
// slot, for as long as the server likes. Once the grace has passed, the
// worker closes the connection's socket. The driver's call then fails, and
// the call reports the timeout or cancellation that ended it, unless an
// error the database reported while the call was live came first: that
// error keeps its message (see markInTime). A ROLLBACK still running is cut,
// and the server rolls the transaction back when the connection closes. A
// COMMIT in flight has commitGrace instead.
var lingerGrace = 20 * time.Second

// commitGrace is how long past the end of its call a connection may stay
// open while it commits an approved change. go-sql-driver/mysql sends COMMIT
// without the call's context, and a server may take long to commit, for
// example while it waits for a semi-synchronous replica or a backup's lock.
// A server that has received COMMIT usually finishes it after the client has
// gone, so if the worker closes the connection first, the call reports
// errCommitUnknown. Only an approved change commits, so neither a connection
// test nor a query can keep a request slot this long.
var commitGrace = 2 * time.Minute

// commitMark tells closeAfter that a call's transaction is committing.
type commitMark struct{ on atomic.Bool }

type commitKey struct{}

// closeAfter closes c once call has ended and lingerGrace has passed, or
// commitGrace if the call's COMMIT is in flight then, unless c is closed
// first. A connection dialed once call has ended, such as the one that
// carries pgx's cancel request, is left alone.
func closeAfter(call context.Context, c net.Conn) net.Conn {
	if call.Err() != nil {
		return c
	}
	grace, longer := lingerGrace, commitGrace
	mark, _ := call.Value(commitKey{}).(*commitMark)
	l := &lingering{Conn: c, closed: make(chan struct{})}
	l.stop = context.AfterFunc(call, func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-l.closed:
			return
		case <-t.C:
		}
		if mark != nil && mark.on.Load() {
			t.Reset(longer - grace)
			select {
			case <-l.closed:
				return
			case <-t.C:
			}
		}
		c.Close()
	})
	return l
}

type lingering struct {
	net.Conn
	stop   func() bool
	once   sync.Once
	closed chan struct{}
}

// Close disarms the force close only once the connection has closed, so that
// a close that blocks cannot cancel it.
func (l *lingering) Close() error {
	err := l.Conn.Close()
	l.once.Do(func() {
		l.stop()
		close(l.closed)
	})
	return err
}

func (w *worker) perform(parent context.Context, p gpp.ExecuteParams, q query) (_ gpp.ToolResult, err error) {
	var empty gpp.ToolResult
	// One budget for every connection of the call: database/sql may dial
	// again after a failed read, and that dial must not start afresh.
	q.budget = shared.NewReadBudget(maxServerRead)
	ms := int64(30000)
	for _, timeout := range []int64{p.TimeoutMs, p.Limits.StatementTimeoutMs, p.Limits.ToolTimeoutMs, int64(q.cfg.Advanced.StatementTimeoutMs)} {
		if timeout > 0 {
			ms = min(ms, timeout)
		}
	}
	// The mark lets the call's connections outlast it while they commit.
	ctx, cancel := context.WithTimeout(context.WithValue(parent, commitKey{}, &commitMark{}), time.Duration(ms)*time.Millisecond)
	defer cancel()
	// Deferred after cancel, so it runs before cancel ends ctx, but after
	// runNative's deferred Rollback and the deferred conn.Close and db.Close
	// below, which may run past the deadline. runNative marks an error that
	// arrived in time before that cleanup starts.
	defer func() { err = refusal(ctx, err, q.budget) }()
	if q.tool == "sql_execute" && !p.Approved {
		return empty, errApproval
	}
	db, err := w.open(ctx, p, &q)
	if err != nil {
		return empty, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	if p.Limits.MaxRows <= 0 || p.Limits.MaxResponseBytes <= 0 {
		return empty, errConfig
	}
	q.limit = min(q.limit, p.Limits.MaxRows)
	return w.runNative(ctx, p, q, conn, cancel)
}
