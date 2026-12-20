package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// feeder is a database driver whose results are read as go-mssqldb reads
// them: a goroutine of the result's own reads the reply and hands it over
// through a channel that holds two items, and only Next takes them. Its
// connection's Close stands for go-mssqldb's, which puts the buffer that
// goroutine reads into back in a pool that all connections share, so it
// must not run while the goroutine still reads. Its rows panic in
// ColumnTypeScanType, as go-mssqldb's do for an INTN column of a size it
// does not know.
type feeder struct {
	// dial opens each connection's socket. Without it, connections have no
	// sockets.
	dial func(ctx context.Context) (net.Conn, error)
	// columns are the columns of a result's first result set, and reply is
	// what its goroutine hands over: rows ([]driver.Value), the columns of a
	// next result set ([]string), and errors. After a fatal error the
	// connection answers driver.ErrBadConn, or, when sticky, the same error
	// again, as pgx and MySQL's driver do.
	columns []string
	reply   []any
	sticky  bool
	// endless results always have another row.
	endless bool
	// single results have no RowsNextResultSet methods.
	single bool
	// queryer connections run queries without a context, and preparing
	// connections only through statements, as go-mssqldb's do.
	queryer, preparing bool
	// calm rows do not panic in ColumnTypeScanType; restless rows panic in
	// Columns.
	calm, restless bool
	// closeErr is what a result's Close returns.
	closeErr error
	// refused is what a query fails with, as a statement the server
	// refuses. A query that panics does so once its goroutine reads.
	refused error
	panics  bool
	// A lingering result's Close sends on lingering and waits until the
	// context it was read with ends, as a driver that waits in Close for
	// the server gives up then.
	lingering chan struct{}

	conn atomic.Pointer[feederConn]
}

// fatal is an error after which a feeder's connection is unusable.
type fatal struct{ error }

func (f *feeder) Connect(ctx context.Context) (driver.Conn, error) {
	c := &feederConn{f: f, closed: make(chan int32, 1)}
	if f.dial != nil {
		socket, err := f.dial(ctx)
		if err != nil {
			return nil, err
		}
		c.socket = socket
	}
	f.conn.Store(c)
	switch {
	case f.queryer:
		return queryerConn{c}, nil
	case f.preparing:
		return preparingConn{c}, nil
	}
	return c, nil
}

func (f *feeder) Driver() driver.Driver { return nil }

// dialTracked dials addr as the worker's dialer does, handing the socket to
// the guard of the connection being opened.
func dialTracked(addr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) { return trackedDial(ctx, "tcp", addr) }
}

type feederConn struct {
	f      *feeder
	socket net.Conn
	// reading counts the goroutines that still read a reply. closed
	// receives that count when Close runs.
	reading atomic.Int32
	closed  chan int32
	// early counts the calls of Next after the panic while the socket was
	// still open.
	panicked atomic.Bool
	early    atomic.Int32
	broken   error
	rows     atomic.Pointer[feederRows]
}

func (c *feederConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("statements are not supported")
}

func (c *feederConn) Begin() (driver.Tx, error) { return feederTx{}, nil }

func (c *feederConn) Close() error {
	select {
	case c.closed <- c.reading.Load():
	default:
	}
	if c.socket != nil {
		return c.socket.Close()
	}
	return nil
}

func (c *feederConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.f.refused != nil {
		return nil, c.f.refused
	}
	// go-mssqldb reads a result with a context of its own, which ends with
	// the query's or when the result is closed.
	read, cancel := context.WithCancel(ctx)
	r := &feederRows{c: c, given: ctx, ctx: read, cancel: cancel, items: make(chan any, 2), columns: c.f.columns}
	c.rows.Store(r)
	reply := c.f.reply
	c.reading.Add(1)
	go func() {
		defer close(r.items)
		if len(reply) == 0 {
			c.reading.Add(-1)
		}
		for i, item := range reply {
			// go-mssqldb's goroutine is done with its buffer once it has
			// read the last token, before it hands that over.
			if i == len(reply)-1 {
				c.reading.Add(-1)
			}
			r.items <- item
		}
	}()
	if c.f.panics {
		c.panicked.Store(true)
		panic("invalid column metadata")
	}
	if c.f.single {
		return singleRows{r}, nil
	}
	return r, nil
}

// queryerConn is a feederConn without contexts.
type queryerConn struct{ c *feederConn }

func (q queryerConn) Prepare(query string) (driver.Stmt, error) { return q.c.Prepare(query) }
func (q queryerConn) Close() error                              { return q.c.Close() }
func (q queryerConn) Begin() (driver.Tx, error)                 { return q.c.Begin() }

func (q queryerConn) Query(query string, _ []driver.Value) (driver.Rows, error) {
	return q.c.QueryContext(context.Background(), query, nil)
}

// preparingConn is a feederConn that runs queries only through statements.
type preparingConn struct{ c *feederConn }

func (p preparingConn) Prepare(string) (driver.Stmt, error) { return feederStmt{p.c}, nil }
func (p preparingConn) Close() error                        { return p.c.Close() }
func (p preparingConn) Begin() (driver.Tx, error)           { return p.c.Begin() }

type feederStmt struct{ c *feederConn }

func (st feederStmt) Close() error  { return nil }
func (st feederStmt) NumInput() int { return -1 }

func (st feederStmt) Exec([]driver.Value) (driver.Result, error) {
	return nil, errors.New("changes are not supported")
}

func (st feederStmt) Query([]driver.Value) (driver.Rows, error) {
	return st.QueryContext(context.Background(), nil)
}

func (st feederStmt) QueryContext(ctx context.Context, _ []driver.NamedValue) (driver.Rows, error) {
	return st.c.QueryContext(ctx, "", nil)
}

type feederTx struct{}

func (feederTx) Commit() error   { return nil }
func (feederTx) Rollback() error { return nil }

type feederRows struct {
	c *feederConn
	// given is the context the query was given, and ctx the one the result
	// is read with.
	given, ctx context.Context
	cancel     context.CancelFunc
	items      chan any
	columns    []string
	next       []string
	nexts      atomic.Int32
	closed     atomic.Bool
}

func (r *feederRows) Columns() []string {
	if r.c.f.restless {
		panic("invalid column metadata")
	}
	return r.columns
}

func (r *feederRows) Close() error {
	if r.c.f.lingering != nil {
		r.c.f.lingering <- struct{}{}
		<-r.given.Done()
	}
	r.cancel()
	r.closed.Store(true)
	return r.c.f.closeErr
}

func (r *feederRows) Next(dest []driver.Value) error {
	r.nexts.Add(1)
	if r.c.panicked.Load() && r.c.socket != nil && r.c.socket.SetReadDeadline(time.Time{}) == nil {
		r.c.early.Add(1)
	}
	switch {
	case r.c.f.endless:
		return nil
	case r.c.broken != nil && r.c.f.sticky:
		return r.c.broken
	case r.c.broken != nil:
		return driver.ErrBadConn
	case r.next != nil:
		return io.EOF
	}
	select {
	case <-r.ctx.Done():
		// go-mssqldb asks the server to cancel, which fails at once on a
		// closed socket, and gives up.
		r.c.broken = errors.New("write: broken pipe")
		return r.c.broken
	default:
	}
	item, ok := <-r.items
	if !ok {
		return io.EOF
	}
	switch v := item.(type) {
	case []string:
		r.next = v
		return io.EOF
	case []driver.Value:
		for i := range r.columns {
			dest[i] = v[i]
		}
		return nil
	case fatal:
		r.c.broken = v.error
		return v.error
	}
	return item.(error)
}

func (r *feederRows) HasNextResultSet() bool { return r.next != nil }

func (r *feederRows) NextResultSet() error {
	if r.next == nil {
		return io.EOF
	}
	r.columns, r.next = r.next, nil
	return nil
}

func (r *feederRows) ColumnTypeScanType(int) reflect.Type {
	if !r.c.f.calm {
		r.c.panicked.Store(true)
		panic("invalid size of INTNTYPE")
	}
	return reflect.TypeFor[any]()
}

// singleRows are feederRows without result sets.
type singleRows struct{ r *feederRows }

func (s singleRows) Columns() []string                     { return s.r.Columns() }
func (s singleRows) Close() error                          { return s.r.Close() }
func (s singleRows) Next(dest []driver.Value) error        { return s.r.Next(dest) }
func (s singleRows) ColumnTypeScanType(i int) reflect.Type { return s.r.ColumnTypeScanType(i) }

// rowsOf is n rows of values.
func rowsOf(n int, values ...driver.Value) []any {
	reply := make([]any, n)
	for i := range reply {
		reply[i] = values
	}
	return reply
}

// serverError stands for go-mssqldb's server errors, which hold a list, so
// that they cannot be compared.
type serverError struct {
	msg string
	all []string
}

func (e serverError) Error() string { return e.msg }

// breakResult runs a query on db with ctx, has the driver panic in
// ColumnTypeScanType and checks that the next call reports the failure.
// Closing the rows then discards the connection.
func breakResult(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	rows, err := db.QueryContext(ctx, "SELECT a FROM t")
	if err != nil {
		t.Fatal(err)
	}
	rows.ColumnTypes()
	if rows.Next() || !errors.Is(rows.Err(), errDriverFailed) {
		t.Fatalf("want the driver failure reported, got %v", rows.Err())
	}
	rows.Close()
}

// closedWith waits until c's Close runs and returns how many goroutines
// still read a reply then.
func closedWith(t *testing.T, c *feederConn) int32 {
	t.Helper()
	select {
	case n := <-c.closed:
		return n
	case <-time.After(10 * time.Second):
		t.Fatal("the driver's connection was not closed")
	}
	return 0
}

// waitFor fails the test unless ok reports true within 10 s.
func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("still waiting after 10s")
		}
		time.Sleep(time.Millisecond)
	}
}

// goroutines returns the stacks of all goroutines.
func goroutines() string {
	buf := make([]byte, 4<<20)
	return string(buf[:runtime.Stack(buf, true)])
}

// closersDone waits until no broken connection is being closed in the
// background. Call it once the closing has begun: the stack of a goroutine
// that has not started yet names the go statement's wrapper instead.
func closersDone(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool { return !strings.Contains(goroutines(), "(*guardedConn).closeBroken(") })
}

// blockedIn reports whether a goroutine waits on a channel in the function
// named name itself. Stacks name functions by their package's import path.
func blockedIn(name string) bool {
	for _, g := range strings.Split(goroutines(), "\n\n") {
		header, frames, _ := strings.Cut(g, "\n")
		frame, _, _ := strings.Cut(frames, "\n")
		if strings.Contains(header, "[chan receive") && strings.Contains(frame, name+"(") {
			return true
		}
	}
	return false
}

func TestBrokenConnectionReadsItsResultsBeforeClosing(t *testing.T) {
	// go-mssqldb reads a reply in a goroutine that hands it over a few
	// tokens at a time, and its Conn.Close puts that goroutine's buffer back
	// in a pool that all its connections share. After a panic the guard read
	// nothing more, so the goroutine waited for good, and the next
	// connection could share its buffer.
	for _, tc := range []struct {
		name  string
		f     *feeder
		nexts int32
	}{
		{"rows", &feeder{columns: []string{"a", "b"}, reply: rowsOf(40, int64(1), "x")}, 41},
		{"rows without result sets", &feeder{columns: []string{"a"}, reply: rowsOf(5, int64(1)), single: true}, 6},
		{"result sets", &feeder{columns: []string{"a"}, reply: slices.Concat(rowsOf(3, int64(1)), []any{[]string{"a", "b", "c"}}, rowsOf(3, int64(1), int64(2), int64(3)))}, 8},
		{"empty result sets", &feeder{columns: []string{"a"}, reply: slices.Concat(rowsOf(1, int64(1)), []any{[]string{"b"}, []string{"c"}}, rowsOf(2, int64(1)))}, 6},
		{"errors between rows", &feeder{columns: []string{"a"}, reply: slices.Concat(rowsOf(1, int64(1)), []any{serverError{msg: "one"}, serverError{msg: "two"}}, rowsOf(2, int64(1)))}, 6},
		{"a socket that failed", &feeder{columns: []string{"a"}, reply: append(rowsOf(3, int64(1)), fatal{io.ErrUnexpectedEOF})}, 6},
		{"a socket that failed, reported again", &feeder{columns: []string{"a"}, reply: append(rowsOf(3, int64(1)), fatal{io.ErrUnexpectedEOF}), sticky: true}, 5},
		{"a query without a context", &feeder{columns: []string{"a"}, reply: append(rowsOf(3, int64(1)), fatal{io.ErrUnexpectedEOF}), queryer: true}, 6},
		{"a statement", &feeder{columns: []string{"a"}, reply: rowsOf(40, int64(1)), preparing: true}, 41},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureLog(t)
			server := socketServer(t)
			tc.f.dial = dialTracked(server.addr)
			db := sql.OpenDB(guard(tc.f, drainsResults))
			defer db.Close()
			breakResult(t, t.Context(), db)
			c := tc.f.conn.Load()
			if n := closedWith(t, c); n != 0 {
				t.Fatalf("the driver's connection was closed while %d goroutines read its reply", n)
			}
			r := c.rows.Load()
			if r.nexts.Load() != tc.nexts || !r.closed.Load() || c.early.Load() != 0 {
				t.Fatalf("read %d times, %d of them with the socket open, want %d; closed the result: %v", r.nexts.Load(), c.early.Load(), tc.nexts, r.closed.Load())
			}
		})
	}
}

func TestResultIsReadAfterItsCallEnds(t *testing.T) {
	// A call has usually ended by the time the guard reads its result, and
	// go-mssqldb gives up reading a result whose context has ended.
	for _, tc := range []struct {
		name      string
		preparing bool
	}{{"query", false}, {"statement", true}} {
		t.Run(tc.name, func(t *testing.T) {
			captureLog(t)
			server := socketServer(t)
			f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(40, int64(1)), preparing: tc.preparing}
			conn, err := guard(f, drainsResults).Connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			var rows driver.Rows
			if tc.preparing {
				st, err := conn.Prepare("SELECT a FROM t")
				if err != nil {
					t.Fatal(err)
				}
				rows, err = st.(driver.StmtQueryContext).QueryContext(ctx, nil)
			} else {
				rows, err = conn.(driver.QueryerContext).QueryContext(ctx, "SELECT a FROM t", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			c := f.conn.Load()
			r := c.rows.Load()
			rows.(driver.RowsColumnTypeScanType).ColumnTypeScanType(0)
			cancel()
			select {
			case <-r.ctx.Done():
				t.Fatal("the driver's context ended with the call after the driver panicked")
			case <-time.After(50 * time.Millisecond):
			}
			// A context reports an error only once it has ended.
			if err := r.given.Err(); err != nil {
				t.Fatalf("the context the driver was given reports %v and has not ended", err)
			}
			conn.Close()
			if n := closedWith(t, c); n != 0 || r.nexts.Load() != 41 {
				t.Fatalf("read %d times; the driver's connection was closed while %d goroutines read its reply", r.nexts.Load(), n)
			}
		})
	}
}

func TestResultWhoseContextEndedFirstKeepsItsConnection(t *testing.T) {
	// go-mssqldb gives up reading a result whose context ended before the
	// panic as soon as no token is waiting, while its goroutine may still
	// hold tokens and the buffer.
	captureLog(t)
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(40, int64(1))}
	conn, err := guard(f, drainsResults).Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	rows, err := conn.(driver.QueryerContext).QueryContext(ctx, "SELECT a FROM t", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := f.conn.Load()
	r := c.rows.Load()
	t.Cleanup(func() {
		for range r.items {
		}
	})
	cancel()
	select {
	case <-r.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the driver's context did not end with the call's")
	}
	if !errors.Is(r.ctx.Err(), context.Canceled) {
		t.Fatalf("the driver's context ended with %v", r.ctx.Err())
	}
	rows.(driver.RowsColumnTypeScanType).ColumnTypeScanType(0)
	conn.Close()
	waitFor(t, r.closed.Load)
	closersDone(t)
	select {
	case n := <-c.closed:
		t.Fatalf("the driver's connection was closed while %d goroutines read its reply", n)
	default:
	}
	if r.nexts.Load() != 3 || !r.closed.Load() {
		t.Fatalf("read %d times, want 3; closed the result: %v", r.nexts.Load(), r.closed.Load())
	}
}

func TestEndlessResultKeepsItsConnection(t *testing.T) {
	// The guard cannot tell whether the goroutine of a result that never
	// ends is done.
	captureLog(t)
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, endless: true}
	db := sql.OpenDB(guard(f, drainsResults))
	defer db.Close()
	breakResult(t, t.Context(), db)
	c := f.conn.Load()
	r := c.rows.Load()
	waitFor(t, r.closed.Load)
	closersDone(t)
	if len(c.closed) != 0 {
		t.Fatal("the driver's connection was closed")
	}
	if r.nexts.Load() != maxDrainCalls {
		t.Fatalf("read %d times, want %d", r.nexts.Load(), maxDrainCalls)
	}
}

// heldSocket is a socket whose Close waits for hold, as closing an SSH
// channel waits for its server.
type heldSocket struct {
	net.Conn
	hold chan struct{}
}

func (s *heldSocket) Close() error {
	<-s.hold
	return s.Conn.Close()
}

func TestBrokenConnectionReadsOnceItsSocketsAreClosed(t *testing.T) {
	// A driver that read on before its sockets closed would read whatever
	// the server still sends.
	captureLog(t)
	server := socketServer(t)
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	f := &feeder{columns: []string{"a"}, reply: rowsOf(40, int64(1))}
	f.dial = func(ctx context.Context) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.addr)
		if err != nil {
			return nil, err
		}
		socket := &heldSocket{Conn: c, hold: hold}
		trackSocket(ctx, socket)
		return socket, nil
	}
	db := sql.OpenDB(guard(f, drainsResults))
	defer db.Close()
	breakResult(t, t.Context(), db)
	c := f.conn.Load()
	waitFor(t, func() bool { return blockedIn(".(*guardedConn).closeBroken") || c.early.Load() > 0 })
	release()
	if n := closedWith(t, c); n != 0 || c.early.Load() != 0 {
		t.Fatalf("read %d times before the sockets closed; the driver's connection was closed while %d goroutines read its reply", c.early.Load(), n)
	}
}

func TestConnectionWithoutSocketsClosesAtOnce(t *testing.T) {
	// SQLite's driver would read on from its database file, and has no
	// socket to close first.
	captureLog(t)
	f := &feeder{columns: []string{"a"}, reply: rowsOf(40, int64(1))}
	db := sql.OpenDB(guard(f, drainsResults))
	defer db.Close()
	ctx := t.Context()
	breakResult(t, ctx, db)
	c := f.conn.Load()
	r := c.rows.Load()
	t.Cleanup(func() {
		for range r.items {
		}
	})
	closedWith(t, c)
	if r.nexts.Load() != 0 || r.given != ctx {
		t.Fatalf("read %d times after the panic, with %v", r.nexts.Load(), r.given)
	}
}

func TestClosedResultIsNotReadAgain(t *testing.T) {
	// The guard forgets a result once the driver has closed it. After a
	// later panic it would read it again, after its Close, and a connection
	// would keep every result it ever had.
	captureLog(t)
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(2, int64(1))}
	db := sql.OpenDB(guard(f, drainsResults))
	defer db.Close()
	db.SetMaxOpenConns(1)
	var read []*feederRows
	for range 3 {
		rows, err := db.QueryContext(t.Context(), "SELECT a FROM t")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		read = append(read, f.conn.Load().rows.Load())
	}
	breakResult(t, t.Context(), db)
	if n := closedWith(t, f.conn.Load()); n != 0 {
		t.Fatalf("the driver's connection was closed while %d goroutines read its reply", n)
	}
	for i, r := range read {
		if n := r.nexts.Load(); n != 3 {
			t.Fatalf("result %d was read %d times, want 3", i, n)
		}
	}
}

// endingContext is a context that ends when end is called.
type endingContext struct {
	context.Context
	done chan struct{}
	err  atomic.Pointer[error]
}

func (c *endingContext) Done() <-chan struct{} { return c.done }

func (c *endingContext) Err() error {
	if err := c.err.Load(); err != nil {
		return *err
	}
	return nil
}

func (c *endingContext) end(err error) {
	c.err.Store(&err)
	close(c.done)
}

func TestDriverReadsWithTheCallsContext(t *testing.T) {
	// The guard gives the driver a context of its own to read a result
	// with. Its values, deadline and error are the call's, so that a timeout
	// still reads as one, and drivers wait for it without a goroutine each.
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, calm: true}
	conn, err := guard(f, drainsResults).Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	type key struct{}
	deadline := time.Now().Add(time.Hour)
	parent, cancel := context.WithDeadline(context.WithValue(t.Context(), key{}, "value"), deadline)
	defer cancel()
	call := &endingContext{Context: parent, done: make(chan struct{})}
	if _, err := conn.(driver.QueryerContext).QueryContext(call, "SELECT a FROM t", nil); err != nil {
		t.Fatal(err)
	}
	read := f.conn.Load().rows.Load().given
	if d, ok := read.Deadline(); read == context.Context(call) || read.Value(key{}) != "value" || !ok || !d.Equal(deadline) {
		t.Fatalf("the driver read with %v, deadline %v", read, d)
	}
	before := runtime.NumGoroutine()
	for range 100 {
		_, cancel := context.WithCancel(read)
		defer cancel()
		defer context.AfterFunc(read, func() {})()
	}
	if n := runtime.NumGoroutine() - before; n >= 50 {
		t.Fatalf("%d goroutines wait for the driver's context", n)
	}
	if read.Err() != nil {
		t.Fatalf("the driver's context ended before the call's: %v", read.Err())
	}
	call.end(context.DeadlineExceeded)
	select {
	case <-read.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the driver's context did not end with the call's")
	}
	if read.Err() != context.DeadlineExceeded {
		t.Fatalf("the driver's context ended with %v", read.Err())
	}
	// A call whose context has already ended passes it on as it is.
	ended, end := context.WithCancel(t.Context())
	end()
	if _, err := conn.(driver.QueryerContext).QueryContext(ended, "SELECT a FROM t", nil); err != nil {
		t.Fatal(err)
	}
	if given := f.conn.Load().rows.Load().given; given != ended {
		t.Fatalf("the driver read a call that had ended with %v", given)
	}
}

func TestWideResultReportsTheDriverPanic(t *testing.T) {
	// query.run refused a result of more than 512 columns before its next
	// call to the driver, which reports a panic in a method that cannot
	// return an error, so the model was told to choose an accessible object.
	columns := make([]string, 513)
	for i := range columns {
		columns[i] = fmt.Sprintf("c%d", i)
	}
	for _, tc := range []struct {
		f    *feeder
		want error
	}{
		{&feeder{columns: columns}, errDriverFailed},
		{&feeder{columns: columns, calm: true}, errObject},
		// Another error from closing the result leaves the refusal as it is.
		{&feeder{columns: columns, calm: true, closeErr: io.ErrUnexpectedEOF}, errObject},
	} {
		captureLog(t)
		db := sql.OpenDB(guard(tc.f))
		defer db.Close()
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = query{statement: "SELECT * FROM wide"}.run(t.Context(), tx, gpp.Limits{MaxRows: 10, MaxResponseBytes: 1 << 20})
		if !errors.Is(err, tc.want) {
			t.Fatalf("want %v, got %v", tc.want, err)
		}
	}
}

func TestObjectDefinitionReportsTheDriverPanic(t *testing.T) {
	// A panic in Columns, which cannot return an error, left Next to report
	// it, and the definition was reported as an object that is not
	// accessible.
	captureLog(t)
	definition := func(f *feeder) (string, error) {
		db := sql.OpenDB(guard(f))
		defer db.Close()
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return query{kind: "mysql"}.mysqlDefinition(t.Context(), tx, "view", "app", "v")
	}
	if _, err := definition(&feeder{columns: []string{"View", "Create View"}, restless: true}); !errors.Is(err, errDriverFailed) {
		t.Fatalf("want the driver failure reported, got %v", err)
	}
	if _, err := definition(&feeder{columns: []string{"View", "Create View"}}); err != errObject {
		t.Fatalf("an object without a definition answered %v", err)
	}
	got, err := definition(&feeder{columns: []string{"View", "Create View"}, reply: rowsOf(1, "v", "CREATE VIEW v AS SELECT 1")})
	if err != nil || got != "CREATE VIEW v AS SELECT 1" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// catalogDriver lists one view as the catalog queries do, a JSON object per
// row, and answers the query for its definition, MySQL's or Oracle's. Its
// definitions panic in Columns when restless, and fail with refused when it
// is set.
type catalogDriver struct {
	restless bool
	refused  error
}

func (d *catalogDriver) Connect(context.Context) (driver.Conn, error) { return &catalogConn{d}, nil }
func (d *catalogDriver) Driver() driver.Driver                        { return nil }

type catalogConn struct{ d *catalogDriver }

func (c *catalogConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("statements are not supported")
}
func (c *catalogConn) Close() error              { return nil }
func (c *catalogConn) Begin() (driver.Tx, error) { return feederTx{}, nil }

func (c *catalogConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.HasPrefix(query, "SHOW CREATE "):
	case strings.Contains(query, "GET_DDL"):
	default:
		return &catalogRows{columns: []string{"object"}, rows: [][]driver.Value{{[]byte(`{"schema":"app","name":"v"}`)}}}, nil
	}
	if c.d.refused != nil {
		return nil, c.d.refused
	}
	r := &catalogRows{columns: []string{"View", "Create View"}, rows: [][]driver.Value{{"v", "CREATE VIEW v AS SELECT 1"}}, restless: c.d.restless}
	if strings.Contains(query, "GET_DDL") {
		r.columns, r.rows = []string{"DDL"}, [][]driver.Value{{"CREATE VIEW v AS SELECT 1"}}
	}
	return r, nil
}

type catalogRows struct {
	columns  []string
	rows     [][]driver.Value
	restless bool
}

func (r *catalogRows) Columns() []string {
	if r.restless {
		panic("invalid column metadata")
	}
	return r.columns
}

func (r *catalogRows) Close() error { return nil }

func (r *catalogRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func TestDescribedObjectsReportTheDriverPanic(t *testing.T) {
	// The describe loop dropped the error of an object's definition, so a
	// driver that panicked while reading one was reported as a success
	// without that definition and the ones after it. A definition the login
	// may not read still leaves the object listed without it.
	captureLog(t)
	refused := errors.New("the server refused the statement")
	describe := func(kind string, d *catalogDriver) (string, error) {
		db := sql.OpenDB(guard(d))
		defer db.Close()
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		q := query{kind: kind, tool: "sql_describe_object", database: "app", schema: "app", table: "v", limit: 100, args: arguments{Kind: "view"}}
		res, err := q.remoteObjects(t.Context(), tx, gpp.Limits{MaxRows: 100, MaxResponseBytes: 1 << 20}, map[string]string{"view": "SELECT view objects"})
		return string(res.StructuredContent), err
	}
	for _, kind := range []string{"mysql", "oracle"} {
		if res, err := describe(kind, &catalogDriver{restless: true}); !errors.Is(err, errDriverFailed) {
			t.Errorf("%s: want the driver failure reported, got %v %s", kind, err, res)
		}
		res, err := describe(kind, &catalogDriver{refused: refused})
		note := strings.Contains(res, "did not expose this object's definition")
		if err != nil || !strings.Contains(res, `"name":"v"`) || strings.Contains(res, "CREATE VIEW") || note != (kind == "oracle") {
			t.Errorf("%s: a view whose definition was refused: %v %s", kind, err, res)
		}
		if res, err := describe(kind, &catalogDriver{}); err != nil || !strings.Contains(res, `"definition":"CREATE VIEW v AS SELECT 1"`) {
			t.Errorf("%s: %v %s", kind, err, res)
		}
	}
}

// countingContext is a call's context that counts what waits for it to end:
// functions registered with context.AfterFunc and contexts derived from it,
// until their registration is stopped.
type countingContext struct {
	context.Context
	done    chan struct{}
	mu      sync.Mutex
	waiting map[*func()]struct{}
}

func newCountingContext() *countingContext {
	return &countingContext{Context: context.Background(), done: make(chan struct{}), waiting: map[*func()]struct{}{}}
}

func (c *countingContext) Done() <-chan struct{} { return c.done }

func (c *countingContext) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

// AfterFunc is what context.AfterFunc and context.WithCancel register
// through.
func (c *countingContext) AfterFunc(f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := &f
	c.waiting[key] = struct{}{}
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		_, ok := c.waiting[key]
		delete(c.waiting, key)
		return ok
	}
}

func (c *countingContext) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiting)
}

// end ends the call and runs what waits for it.
func (c *countingContext) end() {
	c.mu.Lock()
	waiting := c.waiting
	c.waiting = map[*func()]struct{}{}
	c.mu.Unlock()
	close(c.done)
	for f := range waiting {
		(*f)()
	}
}

func TestResultsLeaveNothingOnTheCallsContext(t *testing.T) {
	// The guard relays the end of a call to the context go-mssqldb reads a
	// result with. The relay stayed registered on the call's context until
	// the call ended, about 250 bytes for each query, and the call's end
	// then started a goroutine for each one. A described catalog runs a
	// query for each object in one call.
	refused := errors.New("the server refused the statement")
	for _, tc := range []struct {
		name string
		f    *feeder
	}{
		{"query", &feeder{columns: []string{"a"}, reply: rowsOf(1, int64(1)), calm: true}},
		{"statement", &feeder{columns: []string{"a"}, reply: rowsOf(1, int64(1)), calm: true, preparing: true}},
		{"refused query", &feeder{refused: refused}},
		{"refused statement", &feeder{refused: refused, preparing: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := socketServer(t)
			tc.f.dial = dialTracked(server.addr)
			db := sql.OpenDB(guard(tc.f, drainsResults))
			defer db.Close()
			call := newCountingContext()
			defer call.end()
			tx, err := db.BeginTx(call, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			before := call.count()
			for range 100 {
				rows, err := tx.QueryContext(call, "SELECT a FROM t")
				if tc.f.refused != nil {
					if !errors.Is(err, refused) {
						t.Fatalf("want the refusal, got %v", err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
				}
				if err := rows.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if n := call.count() - before; n != 0 {
				t.Fatalf("%d functions wait for the call's end after 100 queries", n)
			}
		})
	}
}

func TestResultClosesWhenTheCallEnds(t *testing.T) {
	// The relay is dropped once the driver has closed the result, not
	// before: a driver that waits in Close for the server gives up when the
	// call ends.
	server := socketServer(t)
	lingering := make(chan struct{}, 1)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(1, int64(1)), calm: true, lingering: lingering}
	conn, err := guard(f, drainsResults).Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	call := newCountingContext()
	rows, err := conn.(driver.QueryerContext).QueryContext(call, "SELECT a FROM t", nil)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- rows.Close() }()
	// The call ends only once the driver waits in Close.
	select {
	case <-lingering:
	case <-time.After(10 * time.Second):
		t.Fatal("the driver's Close was not called")
	}
	call.end()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the result did not close when the call ended")
	}
}

func TestPanicInQueryLeavesItsContextToTheCall(t *testing.T) {
	// go-mssqldb starts the goroutine that reads a reply before it reads
	// the reply's columns. After a panic in between, that goroutine reads
	// with the query's context, which must still end with the call.
	captureLog(t)
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(40, int64(1)), panics: true}
	conn, err := guard(f, drainsResults).Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	call := newCountingContext()
	if _, err := conn.(driver.QueryerContext).QueryContext(call, "SELECT a FROM t", nil); !errors.Is(err, errDriverFailed) {
		t.Fatalf("want the driver failure reported, got %v", err)
	}
	r := f.conn.Load().rows.Load()
	t.Cleanup(func() {
		for range r.items {
		}
	})
	if err := r.ctx.Err(); err != nil {
		t.Fatalf("the driver's context ended before the call: %v", err)
	}
	call.end()
	select {
	case <-r.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the driver's context did not end with the call")
	}
}

func TestBrokenConnectionLeavesItsResultsUnreadWithoutDraining(t *testing.T) {
	// Only go-mssqldb reads a reply in a goroutine of its own. pgx,
	// go-sql-driver and go-ora read with the call's context, and their
	// results are left unread after a panic: read on, pgx took the closed
	// socket for a lost connection and dialed the server again to cancel
	// the query.
	captureLog(t)
	server := socketServer(t)
	f := &feeder{dial: dialTracked(server.addr), columns: []string{"a"}, reply: rowsOf(40, int64(1))}
	db := sql.OpenDB(guard(f))
	defer db.Close()
	ctx := t.Context()
	breakResult(t, ctx, db)
	c := f.conn.Load()
	r := c.rows.Load()
	t.Cleanup(func() {
		for range r.items {
		}
	})
	closedWith(t, c)
	if r.nexts.Load() != 0 || r.given != ctx {
		t.Fatalf("read %d times after the panic, with %v", r.nexts.Load(), r.given)
	}
}
