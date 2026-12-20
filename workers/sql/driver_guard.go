package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"reflect"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// guard wraps the connector of every engine so that a panic in its driver
// becomes an error. Drivers decode what a server sends in the caller's
// goroutine, and some panic on a reply they do not expect. database/sql holds
// locks across those calls that only a returning call releases: after a
// panic in a transaction, the deferred rollback and close waited forever and
// the request kept one of the worker's slots for good.
//
// A connection whose driver panicked is unusable. The guard closes the
// connection's sockets so that the driver's blocked reads and its goroutines
// end, logs the first panic's stack without waiting for the log, and from then
// on reports the connection to database/sql as bad, which discards it. Then it
// closes the driver's connection (see closeBroken).
//
// The wrappers have the optional interfaces whose presence database/sql reads
// only where the driver has them, and fill in the others as database/sql
// would, so a driver behaves as it does unwrapped. The exception is
// driver.RowsColumnScanner, kept only with scansColumns (see connState.rows).
func guard(c driver.Connector, options ...guardOption) driver.Connector {
	g := &guardedConnector{inner: c}
	for _, o := range options {
		g.options |= o
	}
	return g
}

// guardOption is something one driver needs of its guard.
type guardOption uint8

const (
	// scansColumns lets database/sql read results through the driver's
	// ScanColumn. pgx's is the only one whose decoding is bounded, by
	// pg_values.go.
	scansColumns guardOption = 1 << iota
	// drainsResults has the driver read its open results to their end after
	// a panic, before its connection is closed. Only go-mssqldb needs it.
	drainsResults
)

type guardedConnector struct {
	inner   driver.Connector
	options guardOption
}

func (g *guardedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	s := &connState{options: g.options}
	var conn driver.Conn
	err := s.protect(func() (err error) {
		conn, err = g.inner.Connect(context.WithValue(ctx, connStateKey{}, s))
		return err
	})
	if err != nil || conn == nil {
		return nil, err
	}
	return s.conn(conn), nil
}

func (g *guardedConnector) Driver() driver.Driver { return g.inner.Driver() }

// Close passes db.Close on to a connector that has state of its own.
func (g *guardedConnector) Close() error {
	if c, ok := g.inner.(io.Closer); ok {
		return (&connState{}).protect(c.Close)
	}
	return nil
}

// connState is the guard of one driver connection, shared by its statements,
// transactions and rows.
type connState struct {
	bad     atomic.Bool
	options guardOption

	mu      sync.Mutex
	sockets []net.Conn
	closed  bool
	// results are the results whose Close the driver has not run, kept
	// only with drainsResults.
	results map[*guardedRows]struct{}
	// unplugged is closed once fail has closed the connection's sockets. It
	// is nil until the driver panics, and for a connection without sockets.
	unplugged chan struct{}
}

type connStateKey struct{}

// trackSocket hands a socket that a driver dialed to the guard of the
// connection being opened, which closes it if the driver panics. ctx is the
// context the driver dials with: a dial outside Connect, such as pgx's cancel
// request, has no guard.
func trackSocket(ctx context.Context, c net.Conn) {
	s, ok := ctx.Value(connStateKey{}).(*connState)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		go c.Close()
		return
	}
	s.sockets = append(s.sockets, c)
}

// call runs f, a call into the driver. Once the driver has panicked, it
// returns errBrokenConn: database/sql takes it for driver.ErrBadConn, its sign
// to discard the connection.
func (s *connState) call(f func() error) error {
	if s.bad.Load() {
		return errBrokenConn
	}
	return s.protect(f)
}

// errBrokenConn is what a connection whose driver panicked answers every
// later call with. It reads as errDriverFailed, because a panic in a method
// that cannot return an error, such as ColumnTypeScanType, has only the
// connection's next call to report it.
var errBrokenConn error = brokenConn{}

type brokenConn struct{}

func (brokenConn) Error() string { return errDriverFailed.Error() }

// Is makes database/sql, which tests errors with errors.Is, discard the
// connection, and publicError report the driver failure.
func (brokenConn) Is(target error) bool {
	return target == driver.ErrBadConn || target == errDriverFailed
}

// protect runs f and turns a panic in it into errDriverFailed. The error is
// not driver.ErrBadConn: database/sql would run the failed call again on
// another connection.
func (s *connState) protect(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.fail(r)
			err = errDriverFailed
		}
	}()
	return f()
}

func (s *connState) fail(r any) {
	first := s.bad.CompareAndSwap(false, true)
	s.mu.Lock()
	s.closed = true
	sockets := s.sockets
	s.sockets = nil
	var unplugged chan struct{}
	if len(sockets) > 0 {
		unplugged = make(chan struct{})
		s.unplugged = unplugged
		// The call usually ends before drain reads the open results, and
		// go-mssqldb gives up reading a result whose context has ended.
		for g := range s.results {
			g.held = g.keep == nil || g.keep()
		}
	}
	s.mu.Unlock()
	if unplugged != nil {
		// Closing an SSH channel sends a message, which a server can hold up.
		go func() {
			for _, c := range sockets {
				c.Close()
			}
			close(unplugged)
		}()
	}
	if first {
		// The panic's value may quote the server's reply. Its type and the
		// stack are what a fix needs.
		workerLog.printf("sql: the database driver panicked (%T); its connection is closed\n%s", r, debug.Stack())
	}
}

// value returns what f returns, for a method that cannot return an error,
// or fallback once the connection is bad or if f panics.
func value[T any](s *connState, fallback T, f func() T) T {
	v := fallback
	if !s.bad.Load() {
		s.protect(func() error {
			v = f()
			return nil
		})
	}
	return v
}

// withDriver runs f with the driver's own connection, for what database/sql
// does not offer, under the connection's guard. It never returns
// driver.ErrBadConn: Raw then closes the connection, which waits for the open
// transaction that only the caller can end.
func withDriver(conn *sql.Conn, f func(driverConn any) error) error {
	return conn.Raw(func(c any) error {
		g, ok := c.(interface{ base() *guardedConn })
		if !ok {
			return f(c)
		}
		b := g.base()
		if b.bad.Load() {
			return errDriverFailed
		}
		return b.protect(func() error { return f(b.inner) })
	})
}

func (s *connState) conn(inner driver.Conn) driver.Conn {
	c := &guardedConn{connState: s, inner: inner}
	// database/sql keeps a connection whose transaction its context ended
	// only for a driver that both resets and validates sessions.
	_, resets := inner.(driver.SessionResetter)
	_, validates := inner.(driver.Validator)
	switch {
	case resets && validates:
		return &resetValidConn{c}
	case resets:
		return &resetConn{c}
	case validates:
		return &validConn{c}
	}
	return c
}

type guardedConn struct {
	*connState
	inner driver.Conn
}

type resetConn struct{ *guardedConn }

type validConn struct{ *guardedConn }

type resetValidConn struct{ *guardedConn }

func (c *resetConn) ResetSession(ctx context.Context) error      { return c.resetSession(ctx) }
func (c *validConn) IsValid() bool                               { return c.isValid() }
func (c *resetValidConn) ResetSession(ctx context.Context) error { return c.resetSession(ctx) }
func (c *resetValidConn) IsValid() bool                          { return c.isValid() }

func (c *guardedConn) resetSession(ctx context.Context) error {
	return c.call(func() error { return c.inner.(driver.SessionResetter).ResetSession(ctx) })
}

func (c *guardedConn) isValid() bool {
	return value(c.connState, false, c.inner.(driver.Validator).IsValid)
}

func (c *guardedConn) base() *guardedConn { return c }

// Unwrap lets the SQLite driver's helpers reach its connection.
func (c *guardedConn) Unwrap() driver.Conn { return c.inner }

func (c *guardedConn) Close() error {
	if c.bad.Load() {
		// After a panic the driver may hold its own locks, or wait in Close
		// for a server it can no longer reach.
		go c.closeBroken()
		return nil
	}
	return c.protect(c.inner.Close)
}

// closeBroken closes the driver's connection after a panic, once the
// connection's sockets are closed and, with drainsResults, the driver has
// read the results it had open to their end.
//
// go-mssqldb reads each reply in a goroutine of its own, which reads the
// session's 64 KiB buffer and hands the reply over token by token through a
// channel that holds five. Only the driver's Rows.Next and Rows.Close take
// tokens, and after a panic the guard calls neither, so that goroutine
// waited for good, one for each panic. The driver's Conn.Close puts the
// buffer back in a pool that all its connections share, without waiting for
// the goroutine, so the next connection could use the buffer the goroutine
// still read into. With the sockets closed, the goroutine has only what it
// has already received to hand over, and drain takes it. If drain cannot
// tell that a result has ended, the driver's Conn.Close is not run: a buffer
// that a stuck goroutine keeps is a leak, but a buffer that two connections
// use is a data race.
//
// pgx, go-sql-driver and go-ora have no such goroutine, and their results
// are left unread: read on after the sockets closed, pgx took the failed read
// for a lost connection and dialed the server again to cancel the query.
//
// A connection without sockets, such as SQLite's, is closed at once: its
// driver would read on from its database file.
func (c *guardedConn) closeBroken() {
	// drain reads the results without the lock, so they leave the
	// connection, whose map a result's Close changes.
	c.mu.Lock()
	unplugged, results := c.unplugged, c.results
	c.results = nil
	c.mu.Unlock()
	if unplugged == nil {
		c.protect(c.inner.Close)
		return
	}
	<-unplugged
	ended := true
	for r := range results {
		if !c.drain(r) {
			ended = false
		}
	}
	if ended {
		c.protect(c.inner.Close)
	}
}

// maxDrainCalls bounds the calls drain makes to read one result. With its
// sockets closed, a driver has at most a packet and what TLS has buffered
// left to read: tens of thousands of rows at most.
const maxDrainCalls = 1 << 20

// drain reads a result through the driver until it ends, then closes it. It
// reports whether the driver read the result to its end: Next reached the
// end of the last result set, or gave the same error twice, as a driver does
// once it has stopped reading.
//
// An error counts only for a result whose context fail kept open. Once the
// context has ended, go-mssqldb's Rows.Next asks the server to cancel as
// soon as no token is waiting, which fails at once on a closed socket, and
// from then on answers driver.ErrBadConn, while its goroutine may still hold
// tokens.
func (s *connState) drain(r *guardedRows) (ended bool) {
	s.protect(func() error {
		dest := make([]driver.Value, len(r.inner.Columns()))
		var last error
		for range maxDrainCalls {
			err := r.inner.Next(dest)
			if err == io.EOF {
				sets, ok := r.inner.(driver.RowsNextResultSet)
				if !ok || !sets.HasNextResultSet() {
					ended = true
					return nil
				}
				// An error moving to the next result set counts as Next's.
				err = sets.NextResultSet()
				dest = make([]driver.Value, len(r.inner.Columns()))
			}
			if err != nil && repeated(err, last) {
				ended = r.held
				return nil
			}
			// A different error, such as one SQL Server reported for a
			// statement of a batch, comes with more of the reply.
			last = err
		}
		return nil
	})
	s.protect(r.inner.Close)
	return ended
}

// repeated reports whether err is last again. An error that holds a value
// which cannot be compared, as go-mssqldb's server errors do, never repeats.
func repeated(err, last error) bool {
	return reflect.ValueOf(err).Comparable() && err == last
}

// readWith returns the context for the driver to read a result of a call
// with context ctx, and keep, which stops that context from ending with the
// call's and reports whether it has not ended yet. With drainsResults, on a
// connection with sockets, the context is a heldContext: drain needs it open,
// and a call has usually ended by the time drain reads. Other drivers read
// with the call's own context.
func (s *connState) readWith(ctx context.Context) (read context.Context, keep func() bool) {
	if s.options&drainsResults == 0 {
		return ctx, nil
	}
	s.mu.Lock()
	sockets := len(s.sockets) > 0
	s.mu.Unlock()
	switch {
	case !sockets:
		return ctx, nil
	case ctx.Err() != nil:
		return ctx, func() bool { return false }
	}
	end, cancel := context.WithCancel(context.Background())
	return &heldContext{Context: ctx, end: end}, context.AfterFunc(ctx, cancel)
}

// heldContext is a call's context that ends a moment after the call's,
// unless fail has kept it open for drain. Its values and deadline are the
// call's, and so is its error once it has ended: a timeout still reads as a
// timeout.
type heldContext struct {
	context.Context
	end context.Context
}

func (h *heldContext) Done() <-chan struct{} { return h.end.Done() }

func (h *heldContext) Err() error {
	if h.end.Err() == nil {
		return nil
	}
	return h.Context.Err()
}

// AfterFunc lets context.WithCancel and context.AfterFunc, which drivers
// call with this context, wait for it without a goroutine each.
func (h *heldContext) AfterFunc(f func()) func() bool { return context.AfterFunc(h.end, f) }

func (c *guardedConn) Prepare(query string) (driver.Stmt, error) {
	var st driver.Stmt
	err := c.call(func() (err error) {
		st, err = c.inner.Prepare(query)
		return err
	})
	return c.stmt(st, err)
}

func (c *guardedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	var st driver.Stmt
	err := c.call(func() (err error) {
		if p, ok := c.inner.(driver.ConnPrepareContext); ok {
			st, err = p.PrepareContext(ctx, query)
			return err
		}
		// What database/sql does for a driver without PrepareContext.
		if st, err = c.inner.Prepare(query); err == nil && ctx.Err() != nil {
			st.Close()
			return ctx.Err()
		}
		return err
	})
	return c.stmt(st, err)
}

func (c *guardedConn) Begin() (driver.Tx, error) {
	var tx driver.Tx
	err := c.call(func() (err error) {
		tx, err = c.inner.Begin()
		return err
	})
	return c.tx(tx, err)
}

func (c *guardedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	var tx driver.Tx
	err := c.call(func() (err error) {
		if b, ok := c.inner.(driver.ConnBeginTx); ok {
			tx, err = b.BeginTx(ctx, opts)
			return err
		}
		// What database/sql does for a driver without BeginTx.
		if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) {
			return errors.New("sql: driver does not support non-default isolation level")
		}
		if opts.ReadOnly {
			return errors.New("sql: driver does not support read-only transactions")
		}
		if tx, err = c.inner.Begin(); err == nil && ctx.Err() != nil {
			tx.Rollback()
			return ctx.Err()
		}
		return err
	})
	return c.tx(tx, err)
}

// ExecContext and QueryContext answer driver.ErrSkip for a driver without
// them, as database/sql then prepares the statement instead.
func (c *guardedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result
	err := c.call(func() (err error) {
		switch e := c.inner.(type) {
		case driver.ExecerContext:
			res, err = e.ExecContext(ctx, query, args)
		case driver.Execer:
			var values []driver.Value
			if values, err = positional(ctx, args); err == nil {
				res, err = e.Exec(query, values)
			}
		default:
			err = driver.ErrSkip
		}
		return err
	})
	return res, err
}

func (c *guardedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	var rows driver.Rows
	var keep func() bool
	err := c.call(func() (err error) {
		switch q := c.inner.(type) {
		case driver.QueryerContext:
			var read context.Context
			read, keep = c.readWith(ctx)
			rows, err = q.QueryContext(read, query, args)
		case driver.Queryer:
			var values []driver.Value
			if values, err = positional(ctx, args); err == nil {
				rows, err = q.Query(query, values)
			}
		default:
			err = driver.ErrSkip
		}
		return err
	})
	return c.rows(rows, err, keep)
}

func (c *guardedConn) Ping(ctx context.Context) error {
	return c.call(func() error {
		if p, ok := c.inner.(driver.Pinger); ok {
			return p.Ping(ctx)
		}
		return nil
	})
}

func (c *guardedConn) CheckNamedValue(v *driver.NamedValue) error {
	return c.call(func() error { return checkNamed(v, nil, c.inner) })
}

// checkNamed converts an argument with the driver's own checker, the
// statement's or else the connection's. driver.ErrSkip passes it on to
// database/sql's converters, as for a driver without a checker.
func checkNamed(v *driver.NamedValue, st driver.Stmt, conn driver.Conn) error {
	if c, ok := st.(driver.NamedValueChecker); ok {
		return c.CheckNamedValue(v)
	}
	if c, ok := conn.(driver.NamedValueChecker); ok {
		return c.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

// positional is what database/sql passes to a driver without the context
// methods.
func positional(ctx context.Context, args []driver.NamedValue) ([]driver.Value, error) {
	values := make([]driver.Value, len(args))
	for i, arg := range args {
		if arg.Name != "" {
			return nil, errors.New("sql: driver does not support the use of Named Parameters")
		}
		values[i] = arg.Value
	}
	return values, ctx.Err()
}

func (s *connState) tx(tx driver.Tx, err error) (driver.Tx, error) {
	if err != nil || tx == nil {
		return nil, err
	}
	return &guardedTx{s, tx}, nil
}

type guardedTx struct {
	*connState
	inner driver.Tx
}

func (t *guardedTx) Commit() error   { return t.call(t.inner.Commit) }
func (t *guardedTx) Rollback() error { return t.call(t.inner.Rollback) }

func (c *guardedConn) stmt(st driver.Stmt, err error) (driver.Stmt, error) {
	if err != nil || st == nil {
		return nil, err
	}
	g := &guardedStmt{connState: c.connState, inner: st, conn: c.inner}
	if _, ok := st.(driver.ColumnConverter); ok {
		return &convertingStmt{g}, nil
	}
	return g, nil
}

type guardedStmt struct {
	*connState
	inner driver.Stmt
	conn  driver.Conn
}

func (st *guardedStmt) Close() error { return st.call(st.inner.Close) }

// NumInput answers -1, "unknown", once the connection is bad.
func (st *guardedStmt) NumInput() int { return value(st.connState, -1, st.inner.NumInput) }

func (st *guardedStmt) Exec(args []driver.Value) (driver.Result, error) {
	var res driver.Result
	err := st.call(func() (err error) {
		res, err = st.inner.Exec(args)
		return err
	})
	return res, err
}

func (st *guardedStmt) Query(args []driver.Value) (driver.Rows, error) {
	var rows driver.Rows
	err := st.call(func() (err error) {
		rows, err = st.inner.Query(args)
		return err
	})
	return st.rows(rows, err, nil)
}

func (st *guardedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result
	err := st.call(func() (err error) {
		if e, ok := st.inner.(driver.StmtExecContext); ok {
			res, err = e.ExecContext(ctx, args)
			return err
		}
		var values []driver.Value
		if values, err = positional(ctx, args); err == nil {
			res, err = st.inner.Exec(values)
		}
		return err
	})
	return res, err
}

func (st *guardedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	var rows driver.Rows
	var keep func() bool
	err := st.call(func() (err error) {
		if q, ok := st.inner.(driver.StmtQueryContext); ok {
			var read context.Context
			read, keep = st.readWith(ctx)
			rows, err = q.QueryContext(read, args)
			return err
		}
		var values []driver.Value
		if values, err = positional(ctx, args); err == nil {
			rows, err = st.inner.Query(values)
		}
		return err
	})
	return st.rows(rows, err, keep)
}

func (st *guardedStmt) CheckNamedValue(v *driver.NamedValue) error {
	return st.call(func() error { return checkNamed(v, st.inner, st.conn) })
}

type convertingStmt struct{ *guardedStmt }

func (st *convertingStmt) ColumnConverter(i int) driver.ValueConverter {
	return value[driver.ValueConverter](st.connState, driver.DefaultParameterConverter, func() driver.ValueConverter {
		return st.inner.(driver.ColumnConverter).ColumnConverter(i)
	})
}

// rows wraps the result r of a query, with keep from readWith.
func (s *connState) rows(r driver.Rows, err error, keep func() bool) (driver.Rows, error) {
	if err != nil || r == nil {
		// Without a result, nothing reads with the query's context, and its
		// relay would stay registered on the call's context until the call
		// ends, which then starts a goroutine for each one. A driver that
		// panicked may have left a goroutine reading with it, which only the
		// call's end still reaches.
		if keep != nil && !s.bad.Load() {
			keep()
		}
		return nil, err
	}
	g := &guardedRows{connState: s, inner: r, keep: keep}
	if s.options&drainsResults != 0 {
		s.mu.Lock()
		if s.results == nil {
			s.results = map[*guardedRows]struct{}{}
		}
		s.results[g] = struct{}{}
		s.mu.Unlock()
	}
	// Since Go 1.27, database/sql reads a result through ScanColumn when the
	// rows have it, and at once wraps an error it returns in one that quotes
	// the column name and formats the driver's error. go-sql-driver's
	// ScanColumn parses a MySQL integer or float before it looks at the
	// destination, and its error quotes the value: a value of 8 MiB cost
	// about 36 times its size. Read through Next, a driver's error reaches
	// the worker as the driver made it.
	if scanner, ok := r.(driver.RowsColumnScanner); ok && s.options&scansColumns != 0 {
		return &scanningRows{g, scanner}, nil
	}
	return g, nil
}

type guardedRows struct {
	*connState
	inner driver.Rows
	// keep is readWith's, nil when the driver reads with the call's own
	// context or none. held, set under the connection's lock, tells whether
	// keep kept the result's context open after a panic.
	keep    func() bool
	held    bool
	columns atomic.Pointer[[]string]
}

// Columns keeps answering with the last names it read once the connection is
// bad: database/sql indexes them to describe a failed scan.
func (r *guardedRows) Columns() []string {
	if !r.bad.Load() {
		r.protect(func() error {
			names := r.inner.Columns()
			r.columns.Store(&names)
			return nil
		})
	}
	if names := r.columns.Load(); names != nil {
		return *names
	}
	return nil
}

func (r *guardedRows) Close() error {
	return r.call(func() error {
		err := r.inner.Close()
		// The driver has ended the result: closeBroken has nothing to read,
		// and nothing reads with the result's context any more. Its relay
		// stays until now, as a driver may wait in Close until the call
		// ends.
		r.mu.Lock()
		delete(r.results, r)
		r.mu.Unlock()
		if r.keep != nil {
			r.keep()
		}
		return err
	})
}

func (r *guardedRows) Next(dest []driver.Value) error {
	return r.call(func() error { return r.inner.Next(dest) })
}

func (r *guardedRows) HasNextResultSet() bool {
	more, ok := r.inner.(driver.RowsNextResultSet)
	return ok && value(r.connState, false, more.HasNextResultSet)
}

func (r *guardedRows) NextResultSet() error {
	more, ok := r.inner.(driver.RowsNextResultSet)
	if !ok {
		return io.EOF
	}
	return r.call(more.NextResultSet)
}

// The column types default to what database/sql assumes of a driver that does
// not report them.

func (r *guardedRows) ColumnTypeScanType(i int) reflect.Type {
	t, ok := r.inner.(driver.RowsColumnTypeScanType)
	if !ok {
		return reflect.TypeFor[any]()
	}
	return value(r.connState, reflect.TypeFor[any](), func() reflect.Type { return t.ColumnTypeScanType(i) })
}

func (r *guardedRows) ColumnTypeDatabaseTypeName(i int) string {
	t, ok := r.inner.(driver.RowsColumnTypeDatabaseTypeName)
	if !ok {
		return ""
	}
	return value(r.connState, "", func() string { return t.ColumnTypeDatabaseTypeName(i) })
}

func (r *guardedRows) ColumnTypeLength(i int) (int64, bool) {
	t, ok := r.inner.(driver.RowsColumnTypeLength)
	if !ok {
		return 0, false
	}
	v := value(r.connState, columnLength{}, func() (v columnLength) {
		v.n, v.ok = t.ColumnTypeLength(i)
		return v
	})
	return v.n, v.ok
}

func (r *guardedRows) ColumnTypeNullable(i int) (bool, bool) {
	t, ok := r.inner.(driver.RowsColumnTypeNullable)
	if !ok {
		return false, false
	}
	v := value(r.connState, [2]bool{}, func() (v [2]bool) {
		v[0], v[1] = t.ColumnTypeNullable(i)
		return v
	})
	return v[0], v[1]
}

func (r *guardedRows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	t, ok := r.inner.(driver.RowsColumnTypePrecisionScale)
	if !ok {
		return 0, 0, false
	}
	v := value(r.connState, precisionScale{}, func() (v precisionScale) {
		v.precision, v.scale, v.ok = t.ColumnTypePrecisionScale(i)
		return v
	})
	return v.precision, v.scale, v.ok
}

type columnLength struct {
	n  int64
	ok bool
}

type precisionScale struct {
	precision, scale int64
	ok               bool
}

type scanningRows struct {
	*guardedRows
	scanner driver.RowsColumnScanner
}

func (r *scanningRows) NextRow() error { return r.call(r.scanner.NextRow) }

func (r *scanningRows) ScanColumn(ctx driver.ScanContext, i int, dest any) error {
	return r.call(func() error { return r.scanner.ScanColumn(ctx, i, dest) })
}
