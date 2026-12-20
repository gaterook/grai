package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	shared "github.com/gaterook/grai/internal/worker"
)

// panicky is a database driver whose connections panic in one method, as a
// driver does on a reply it fails to decode. Each connection dials its socket
// through dial, as the real drivers dial through the worker's dialer.
type panicky struct {
	method string
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	addr   string
	// stuck holds up Close on a connection that panicked, as a driver that
	// panicked while holding its own lock would.
	stuck chan struct{}
}

// panicValue stands for a server's reply quoted in a driver's panic.
const panicValue = "the reply the server sent"

func (p *panicky) Connect(ctx context.Context) (driver.Conn, error) {
	socket, err := p.dial(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	c := &panickyConn{p: p, socket: socket}
	c.maybe("connect")
	return c, nil
}

func (p *panicky) Driver() driver.Driver { return nil }

type panickyConn struct {
	p        *panicky
	socket   net.Conn
	panicked atomic.Bool
}

func (c *panickyConn) maybe(method string) {
	if c.p.method == method {
		c.panicked.Store(true)
		panic(panicValue)
	}
}

func (c *panickyConn) Close() error {
	if c.panicked.Load() {
		<-c.p.stuck
	}
	c.maybe("close")
	return c.socket.Close()
}

func (c *panickyConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("statements are not supported")
}

func (c *panickyConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *panickyConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.maybe("begin")
	return &panickyTx{c}, nil
}

// QueryContext answers a count with 1 and anything else with a version and a
// login, which is what the worker asks before it runs a statement.
func (c *panickyConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.maybe("query")
	if c.p.method == "hang" {
		// A driver that ignores the context waits until its socket fails.
		_, err := c.socket.Read(make([]byte, 1))
		return nil, err
	}
	values := []driver.Value{"8.0.36", "reader"}
	if strings.Contains(query, "count(") {
		values = []driver.Value{int64(1)}
	}
	r := &panickyRows{c: c, values: values}
	if c.p.method == "nextrow" || c.p.method == "scancolumn" {
		return &panickyScanRows{r}, nil
	}
	return r, nil
}

type panickyTx struct{ c *panickyConn }

func (t *panickyTx) Commit() error   { t.c.maybe("commit"); return nil }
func (t *panickyTx) Rollback() error { t.c.maybe("rollback"); return nil }

type panickyRows struct {
	c      *panickyConn
	values []driver.Value
	done   bool
}

func (r *panickyRows) Columns() []string { return []string{"version", "login"}[:len(r.values)] }
func (r *panickyRows) Close() error      { return nil }

func (r *panickyRows) Next(dest []driver.Value) error {
	r.c.maybe("next")
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.values)
	return nil
}

type panickyScanRows struct{ *panickyRows }

func (r *panickyScanRows) NextRow() error {
	r.c.maybe("nextrow")
	if r.done {
		return io.EOF
	}
	r.done = true
	return nil
}

func (r *panickyScanRows) ScanColumn(ctx driver.ScanContext, i int, dest any) error {
	r.c.maybe("scancolumn")
	return sql.ConvertAssign(ctx, dest, r.values[i])
}

// sockets is a server that tells when a client closes a connection to it.
type sockets struct {
	addr   string
	port   int
	closed chan struct{}
}

func socketServer(t *testing.T) *sockets {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &sockets{addr: l.Addr().String(), port: l.Addr().(*net.TCPAddr).Port, closed: make(chan struct{}, 64)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(io.Discard, c)
				s.closed <- struct{}{}
			}()
		}
	}()
	return s
}

// waitClosed fails unless the client closes a connection within 3 s.
func (s *sockets) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-s.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection's socket stayed open")
	}
}

// trackedDial dials as the worker's dialer does, handing the socket to the
// guard of the connection being opened.
func trackedDial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err == nil {
		trackSocket(ctx, c)
	}
	return c, err
}

// within runs f and fails the test unless it returns within d.
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("still running after %s", d)
	}
}

// logBuffer collects what the worker logs during a test.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// String waits for what the worker has logged so far, which it writes in the
// background, and returns what the buffer holds.
func (l *logBuffer) String() string {
	workerLog.flush()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// flush waits until the entries logged so far are written.
func (q *logQueue) flush() {
	q.start.Do(func() { go q.run() })
	done := make(chan struct{})
	q.writes <- func() { close(done) }
	<-done
}

// captureLog collects the worker's log until the test ends. What earlier
// tests logged goes to the log they had.
func captureLog(t *testing.T) *logBuffer {
	b := &logBuffer{}
	workerLog.flush()
	log.SetOutput(b)
	t.Cleanup(func() {
		workerLog.flush()
		log.SetOutput(os.Stderr)
	})
	return b
}

func TestWithDriverEndsCallOnPanic(t *testing.T) {
	// Raw closes a connection whose function panicked, and that close waits
	// for the open transaction: pgOrigins and the SQLite guard used to hang
	// on a driver panic.
	logs := captureLog(t)
	server := socketServer(t)
	fake := &panicky{dial: trackedDial, addr: server.addr, stuck: make(chan struct{})}
	t.Cleanup(func() { close(fake.stuck) })
	within(t, 5*time.Second, func() {
		db := sql.OpenDB(guard(fake))
		defer db.Close()
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		tx, err := conn.BeginTx(t.Context(), nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer tx.Rollback()
		var seen any
		if err := withDriver(conn, func(c any) error { seen = c; panic(panicValue) }); !errors.Is(err, errDriverFailed) {
			t.Errorf("want the panic reported as a driver failure, got %v", err)
		}
		if _, ok := seen.(*panickyConn); !ok {
			t.Errorf("the function got %T, not the driver's connection", seen)
		}
		// Raw must not see driver.ErrBadConn while the transaction is open.
		if err := withDriver(conn, func(any) error { return nil }); !errors.Is(err, errDriverFailed) {
			t.Errorf("want a failed connection reported as such, got %v", err)
		}
	})
	server.waitClosed(t)
	if n := strings.Count(logs.String(), "the database driver panicked"); n != 1 {
		t.Fatalf("logged %d panics, want 1: %s", n, logs)
	}
}

func TestGuardReportsFailedConnectionAsBad(t *testing.T) {
	logs := captureLog(t)
	server := socketServer(t)
	fake := &panicky{method: "query", dial: trackedDial, addr: server.addr, stuck: make(chan struct{})}
	t.Cleanup(func() { close(fake.stuck) })
	conn, err := guard(fake).Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	inner := conn.(interface{ Unwrap() driver.Conn }).Unwrap().(*panickyConn)
	if _, err := conn.(driver.QueryerContext).QueryContext(t.Context(), "SELECT 1", nil); !errors.Is(err, errDriverFailed) {
		t.Fatalf("want the panic reported as a driver failure, got %v", err)
	}
	server.waitClosed(t)
	// Every later call reports the connection as bad without reaching the
	// driver, which would panic again.
	if _, err := conn.(driver.QueryerContext).QueryContext(t.Context(), "SELECT 1", nil); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("want driver.ErrBadConn, got %v", err)
	}
	if _, err := conn.(driver.ConnBeginTx).BeginTx(t.Context(), driver.TxOptions{}); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("want driver.ErrBadConn, got %v", err)
	}
	if err := conn.(driver.Pinger).Ping(t.Context()); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("want driver.ErrBadConn, got %v", err)
	}
	if !inner.panicked.Load() {
		t.Fatal("the driver did not panic")
	}
	// Close returns at once although the driver's own Close never does.
	within(t, time.Second, func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	log := logs.String()
	if strings.Count(log, "the database driver panicked (string)") != 1 || !strings.Contains(log, "panickyConn") || strings.Contains(log, panicValue) {
		t.Fatalf("want the panic's type and stack logged once, without its value: %s", log)
	}
}

func TestGuardLogsTheFirstPanicOfAConnection(t *testing.T) {
	// A later panic, such as one in the Close that database/sql runs in the
	// background, adds nothing a fix needs.
	logs := captureLog(t)
	s := &connState{}
	for range 2 {
		if err := s.protect(func() error { panic(panicValue) }); !errors.Is(err, errDriverFailed) {
			t.Fatalf("want the panic reported as a driver failure, got %v", err)
		}
	}
	if n := strings.Count(logs.String(), "the database driver panicked"); n != 1 {
		t.Fatalf("logged %d panics, want 1", n)
	}
}

// resetter and validator add the optional interfaces whose presence
// database/sql reads.
type resetter struct{ driver.Conn }

func (resetter) ResetSession(context.Context) error { return nil }

type validator struct{ driver.Conn }

func (validator) IsValid() bool { return true }

type resetValidator struct{ driver.Conn }

func (resetValidator) ResetSession(context.Context) error { return nil }
func (resetValidator) IsValid() bool                      { return true }

type plainStatement struct{ driver.Stmt }

type convertingStatement struct{ driver.Stmt }

func (convertingStatement) ColumnConverter(int) driver.ValueConverter {
	return driver.DefaultParameterConverter
}

func TestFailedConnectionFailsItsChecks(t *testing.T) {
	// database/sql checks a connection that resets and validates sessions
	// before it reuses it: after a panic, the checks discard it.
	captureLog(t)
	c := (&connState{}).conn(resetValidator{&panickyConn{p: &panicky{method: "begin"}}})
	checks, ok := c.(interface {
		driver.Validator
		driver.SessionResetter
	})
	if !ok {
		t.Fatalf("%T lost the checks of the driver's connection", c)
	}
	if !checks.IsValid() || checks.ResetSession(t.Context()) != nil {
		t.Fatal("a working connection failed its checks")
	}
	if _, err := c.(driver.ConnBeginTx).BeginTx(t.Context(), driver.TxOptions{}); !errors.Is(err, errDriverFailed) {
		t.Fatalf("want the panic reported as a driver failure, got %v", err)
	}
	if checks.IsValid() {
		t.Error("a connection whose driver panicked reports itself valid")
	}
	if err := checks.ResetSession(t.Context()); !errors.Is(err, driver.ErrBadConn) {
		t.Errorf("want driver.ErrBadConn from a reset, got %v", err)
	}
	// A socket the driver dials after its panic is closed as well.
	late := &countingConn{}
	trackSocket(context.WithValue(t.Context(), connStateKey{}, c.(interface{ base() *guardedConn }).base().connState), late)
	deadline := time.Now().Add(3 * time.Second)
	for late.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if late.closes.Load() != 1 {
		t.Fatal("a socket dialed after the panic stayed open")
	}
}

// dialsBehindGuard opens a database through connect and checks that its
// driver dials with the context of the guarded Connect, which is how the
// guard finds the sockets to close after a panic, and that the guard has the
// options its driver needs.
func dialsBehindGuard(t *testing.T, options guardOption, connect func(dialFunc) (*sql.DB, error)) {
	t.Helper()
	tracked := make(chan *connState, 1)
	db, err := connect(func(ctx context.Context, _, _ string) (net.Conn, error) {
		s, _ := ctx.Value(connStateKey{}).(*connState)
		select {
		case tracked <- s:
		default:
		}
		return nil, errDestination
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if db.PingContext(ctx) == nil {
		t.Fatal("a database whose dial failed answered")
	}
	select {
	case s := <-tracked:
		if s == nil {
			t.Fatal("the driver dials without the context of the guarded Connect")
		}
		if s.options != options {
			t.Fatalf("the guard has options %b, want %b", s.options, options)
		}
	default:
		t.Fatal("the driver never dialed")
	}
}

func TestGuardKeepsWhatDatabaseSQLReads(t *testing.T) {
	// database/sql reads which optional interfaces a driver has. It keeps a
	// connection whose transaction's context ended only if the driver both
	// resets and validates sessions, scans through rows that can scan, and
	// converts arguments with a statement's column converter. The guard has
	// each of them exactly where the driver has it, except that rows scan
	// through the driver only with scansColumns.
	base := &panickyConn{p: &panicky{}}
	for _, tc := range []struct {
		conn             driver.Conn
		resets, validate bool
	}{
		{base, false, false}, {resetter{base}, true, false}, {validator{base}, false, true}, {resetValidator{base}, true, true},
	} {
		c := (&connState{}).conn(tc.conn)
		_, resets := c.(driver.SessionResetter)
		_, validates := c.(driver.Validator)
		if resets != tc.resets || validates != tc.validate {
			t.Errorf("%T: resets %v and validates %v", tc.conn, resets, validates)
		}
	}
	s := &connState{}
	plain, _ := s.rows(&panickyRows{c: base}, nil, nil)
	scanning, _ := (&connState{options: scansColumns}).rows(&panickyScanRows{&panickyRows{c: base}}, nil, nil)
	unscanned, _ := s.rows(&panickyScanRows{&panickyRows{c: base}}, nil, nil)
	if _, ok := plain.(driver.RowsColumnScanner); ok {
		t.Error("rows that cannot scan columns claim they can")
	}
	if _, ok := scanning.(driver.RowsColumnScanner); !ok {
		t.Error("rows that scan columns lost the ability")
	}
	if _, ok := unscanned.(driver.RowsColumnScanner); ok {
		t.Error("rows scan through a driver without scansColumns")
	}
	g := &guardedConn{connState: s, inner: base}
	if st, _ := g.stmt(convertingStatement{}, nil); st == nil {
		t.Error("lost the statement")
	} else if _, ok := st.(driver.ColumnConverter); !ok {
		t.Error("a statement lost its column converter")
	}
	if st, _ := g.stmt(plainStatement{}, nil); st == nil {
		t.Error("lost the statement")
	} else if _, ok := st.(driver.ColumnConverter); ok {
		t.Error("a statement without a column converter claims one")
	}
	// What a driver lacks is filled in as database/sql would.
	r := plain.(*guardedRows)
	if r.ColumnTypeScanType(0) != reflect.TypeFor[any]() || r.ColumnTypeDatabaseTypeName(0) != "" || r.HasNextResultSet() || r.NextResultSet() != io.EOF {
		t.Error("missing column types or result sets are not filled in as database/sql does")
	}
	if n, ok := r.ColumnTypeLength(0); n != 0 || ok {
		t.Error("a missing length is not filled in")
	}
	if null, ok := r.ColumnTypeNullable(0); null || ok {
		t.Error("a missing nullability is not filled in")
	}
	if p, s, ok := r.ColumnTypePrecisionScale(0); p != 0 || s != 0 || ok {
		t.Error("a missing precision is not filled in")
	}
	if _, err := g.ExecContext(t.Context(), "SELECT 1", nil); err != driver.ErrSkip {
		t.Errorf("want driver.ErrSkip from a driver that cannot execute directly, got %v", err)
	}
	if err := g.CheckNamedValue(&driver.NamedValue{Value: 1}); err != driver.ErrSkip {
		t.Errorf("want driver.ErrSkip from a driver without a checker, got %v", err)
	}
	if err := g.Ping(t.Context()); err != nil {
		t.Errorf("want nil from a driver without Ping, got %v", err)
	}
}

func TestGuardedRowsKeepColumnNamesAfterPanic(t *testing.T) {
	// database/sql names the column of a failed scan by index: the names
	// must outlive the panic that failed it.
	captureLog(t)
	fake := &panicky{method: "scancolumn"}
	conn := &panickyConn{p: fake}
	s := &connState{options: scansColumns}
	rows, _ := s.rows(&panickyScanRows{&panickyRows{c: conn, values: []driver.Value{"a", "b"}}}, nil, nil)
	r, ok := rows.(*scanningRows)
	if !ok {
		t.Fatalf("rows that scan columns became %T", rows)
	}
	if got := r.Columns(); len(got) != 2 {
		t.Fatalf("columns %v", got)
	}
	var v any
	if err := r.ScanColumn(driver.ScanContext{}, 1, &v); !errors.Is(err, errDriverFailed) {
		t.Fatalf("want a driver failure, got %v", err)
	}
	if got := r.Columns(); len(got) != 2 || got[1] != "login" {
		t.Fatalf("after the panic the columns are %v", got)
	}
}

func TestScanningGuardEndsCallsThatPanicInScanColumn(t *testing.T) {
	// database/sql reads pgx's results through NextRow and ScanColumn. A
	// panic in either left database/sql's lock held: the call never
	// answered and kept one of the worker's request slots.
	logs := captureLog(t)
	for _, method := range []string{"nextrow", "scancolumn"} {
		server := socketServer(t)
		fake := &panicky{method: method, dial: trackedDial, addr: server.addr, stuck: make(chan struct{})}
		t.Cleanup(func() { close(fake.stuck) })
		db := sql.OpenDB(guard(fake, scansColumns))
		defer db.Close()
		for range 16 {
			within(t, 5*time.Second, func() {
				tx, err := db.BeginTx(t.Context(), nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer tx.Rollback()
				var version, login any
				if err := tx.QueryRowContext(t.Context(), "SELECT VERSION()").Scan(&version, &login); !errors.Is(err, errDriverFailed) {
					t.Errorf("%s: want the panic reported as a driver failure, got %v", method, err)
				}
			})
			server.waitClosed(t)
		}
	}
	if n := strings.Count(logs.String(), "the database driver panicked"); n != 32 {
		t.Fatalf("logged %d panics of 32", n)
	}
}

func TestRefusalNamesTheCauseOfAFailedCall(t *testing.T) {
	budget := shared.NewReadBudget(maxServerRead)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	broken := errors.New("read tcp: use of closed network connection")
	for _, tc := range []struct {
		ctx       context.Context
		err, want error
	}{
		{t.Context(), nil, nil},
		{ended, nil, nil},
		{t.Context(), broken, broken},
		// A connection that broke once the call's time ran out broke
		// because of it.
		{ended, broken, context.Canceled},
		{ended, driver.ErrBadConn, context.Canceled},
		// Errors with a message of their own keep it.
		{ended, errDriverFailed, errDriverFailed},
		{ended, errPolicy, errPolicy},
		{t.Context(), errDriverFailed, errDriverFailed},
	} {
		if got := refusal(tc.ctx, tc.err, budget); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
			t.Errorf("refusal(%v, %v) = %v, want %v", tc.ctx.Err(), tc.err, got, tc.want)
		}
	}
	if got := refusal(ended, broken, exceeded(t)); got != errTooLarge {
		t.Errorf("a call that ran out of its read budget reported %v", got)
	}
}

// countingConn counts how often it is closed and keeps when it first was.
type countingConn struct {
	net.Conn
	closes atomic.Int32
	at     atomic.Int64
}

func (c *countingConn) Close() error {
	if c.closes.Add(1) == 1 {
		c.at.Store(time.Now().UnixNano())
	}
	return nil
}

func TestConnectionsCloseAfterTheirCall(t *testing.T) {
	// The connection of a call that ended is closed after the grace period,
	// unless it was closed first; one dialed once the call had ended, such
	// as pgx's cancel request, is never closed by it.
	saved := lingerGrace
	t.Cleanup(func() { lingerGrace = saved })
	lingerGrace = 50 * time.Millisecond
	if saved < 15*time.Second {
		t.Fatalf("connections may close %s after their call, before pgx's 15 s for its cancel request", saved)
	}
	wait := func(c *countingConn, want int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for c.closes.Load() != want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(4 * lingerGrace)
		if got := c.closes.Load(); got != want {
			t.Fatalf("closed %d times, want %d", got, want)
		}
	}

	call, cancel := context.WithCancel(context.Background())
	stuck := &countingConn{}
	closeAfter(call, stuck)
	time.Sleep(4 * lingerGrace)
	if stuck.closes.Load() != 0 {
		t.Fatal("closed a connection while its call was running")
	}
	ended := time.Now()
	cancel()
	wait(stuck, 1)
	if after := time.Unix(0, stuck.at.Load()).Sub(ended); after < lingerGrace {
		t.Fatalf("closed a connection %s after its call ended, before the grace", after)
	}

	call, cancel = context.WithCancel(context.Background())
	closed := &countingConn{}
	closeAfter(call, closed).Close()
	cancel()
	wait(closed, 1)

	// As pgx closes its connection once the server has hung up.
	call, cancel = context.WithCancel(context.Background())
	hungUp := &countingConn{}
	c := closeAfter(call, hungUp)
	cancel()
	c.Close()
	wait(hungUp, 1)

	late := &countingConn{}
	if c := closeAfter(call, late); c != net.Conn(late) {
		t.Fatalf("a connection dialed after its call ended was wrapped in %T", c)
	}
	wait(late, 0)
}
