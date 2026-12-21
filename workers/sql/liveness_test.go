//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgproto3"
)

// within10s runs an approved change or a query, which must answer within
// 10 s once the worker has prepared its parser.
func (c client) within10s(t *testing.T, tool, sql string) (gpp.ToolResult, error) {
	t.Helper()
	c.warm(t, sql)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	res, err := c.call(ctx, "liveness", tool, object{"sql": sql}, tool == "sql_execute")
	if ctx.Err() != nil {
		t.Fatalf("the tool call did not answer within 10 s: %v", err)
	}
	return res, err
}

// never is a delay after which changeFake never answers.
const never = -1

// changeFake is a MySQL server. It starts transactions, answers the
// worker's version query, accepts UPDATE, refuses INSERT as a duplicate and
// any other statement, and answers COMMIT and ROLLBACK after the given
// delays, COMMIT with commitError if it is set. It records the statements
// it receives.
type changeFake struct {
	commit, rollback time.Duration
	commitError      *mysql.MySQLError
	// onVersion, if set, runs when the version query arrives. A silent
	// fake then never answers it.
	onVersion func()
	silent    bool

	mu   sync.Mutex
	seen []string
}

func (f *changeFake) statements() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

func (f *changeFake) serve(c net.Conn) {
	seq := byte(0)
	packet := func(payload []byte) error {
		if _, err := c.Write([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}); err != nil {
			return err
		}
		seq++
		_, err := c.Write(payload)
		return err
	}
	read := func() ([]byte, error) {
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil {
			return nil, err
		}
		seq = h[3] + 1
		b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
		_, err := io.ReadFull(c, b)
		return b, err
	}
	refusal := func(code uint16, state, message string) []byte {
		return append([]byte{0xff, byte(code), byte(code >> 8), '#'}, state+message...)
	}
	column := func(name string) []byte {
		b := []byte{}
		for _, s := range []string{"def", "", "", "", name, name} {
			b = append(append(b, lenenc(len(s))...), s...)
		}
		return append(b, 0x0c, 33, 0, 0xff, 0xff, 0xff, 0xff, 0xfd, 0, 0, 0, 0, 0)
	}
	// later answers after delay, or never if delay is negative, unless the
	// client hangs up first. The conversation ends with the client.
	later := func(delay time.Duration, answer []byte) {
		gone := make(chan struct{})
		go func() {
			io.Copy(io.Discard, c)
			close(gone)
		}()
		if delay >= 0 {
			select {
			case <-gone:
				return
			case <-time.After(delay):
				packet(answer)
			}
		}
		<-gone
	}
	// No CLIENT_DEPRECATE_EOF: results end with EOF packets.
	caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
	greeting := append([]byte{10}, "8.0.36\x00"...)
	greeting = append(greeting, 1, 0, 0, 0)
	greeting = append(greeting, "abcdefgh"...)
	greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
	if packet(greeting) != nil {
		return
	}
	if _, err := read(); err != nil {
		return
	}
	ok := []byte{0, 0, 0, 2, 0, 0, 0}
	eof := []byte{0xfe, 0, 0, 2, 0}
	packet(ok)
	for {
		cmd, err := read()
		if err != nil || len(cmd) == 0 || cmd[0] != 3 {
			return
		}
		statement := string(cmd[1:])
		f.mu.Lock()
		f.seen = append(f.seen, statement)
		f.mu.Unlock()
		switch {
		case strings.HasPrefix(statement, "START TRANSACTION"):
			packet(ok)
		case statement == "SELECT VERSION(),@@SESSION.sql_mode":
			if f.onVersion != nil {
				f.onVersion()
			}
			if f.silent {
				later(never, nil)
				return
			}
			packet([]byte{2})
			packet(column("VERSION()"))
			packet(column("sql_mode"))
			packet(eof)
			packet(append(append(lenenc(6), "8.0.36"...), lenenc(0)...))
			packet(eof)
		case strings.HasPrefix(statement, "UPDATE"):
			packet([]byte{0, 1, 0, 2, 0, 0, 0})
		case statement == "COMMIT" && f.commitError != nil:
			e := f.commitError
			later(f.commit, refusal(e.Number, string(e.SQLState[:]), e.Message))
			return
		case statement == "COMMIT":
			later(f.commit, ok)
			return
		case statement == "ROLLBACK":
			later(f.rollback, ok)
			return
		case strings.HasPrefix(statement, "INSERT"):
			packet(refusal(1062, "23000", "Duplicate entry '1' for key 'notes.PRIMARY'"))
		default:
			packet(refusal(1064, "42000", "refused"))
		}
	}
}

func TestSlowCommitOutlastsTheGrace(t *testing.T) {
	// go-sql-driver/mysql sends COMMIT without the call's context, and a
	// server may take long to commit, for example while it waits for a
	// semi-synchronous replica. The connection used to be closed when the
	// grace ran out, and the call reported a timeout for a change that the
	// server went on to commit.
	graces(t, 100*time.Millisecond, 20*time.Second)
	fake := &changeFake{commit: 1500 * time.Millisecond}
	c := timeLimited(hostile(inProcess(t), "mysql", loopback(t, fake.serve), "disable"), 300)
	res, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1")
	if err != nil || !strings.Contains(string(res.StructuredContent), `"committed":true,"rowsAffected":1`) {
		t.Fatalf("want the change committed, got %v %s", err, res.StructuredContent)
	}
	if got := fake.statements(); slices.Contains(got, "ROLLBACK") || got[len(got)-1] != "COMMIT" {
		t.Fatalf("the server got %q", got)
	}
}

func TestCutCommitReportsUnknownOutcome(t *testing.T) {
	// A COMMIT that has not answered when its longer grace runs out is cut.
	// The server may still commit the change, so the call must not report
	// that it failed or timed out.
	graces(t, 100*time.Millisecond, 500*time.Millisecond)
	fake := &changeFake{commit: never}
	c := timeLimited(hostile(inProcess(t), "mysql", loopback(t, fake.serve), "disable"), 300)
	_, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1")
	if err == nil || !strings.Contains(err.Error(), errCommitUnknown.Error()) {
		t.Fatalf("want the outcome reported as unknown, got %v", err)
	}
	if got := fake.statements(); got[len(got)-1] != "COMMIT" || slices.Contains(got, "ROLLBACK") {
		t.Fatalf("the server got %q", got)
	}
}

// pgCommitFake is a PostgreSQL server for simple queries, which pgx uses for
// a statement without parameters and to end transactions. It answers each
// statement with its command tag, and COMMIT with the given tag, with the
// error in pgCommitErrors for the given SQLSTATE, or, if held, never.
type pgCommitFake struct {
	commitTag, commitError string
	// hold leaves COMMIT unanswered and closes the connection once the
	// client ends the session. holdOpen, if set, leaves COMMIT unanswered
	// and the connection open, even then, until the channel is closed.
	hold     bool
	holdOpen chan struct{}
	// cockroach makes the fake report a crdb_version, as CockroachDB does.
	cockroach bool
	// setting answers the worker's read of autocommit_before_ddl (txRead),
	// as text, or as NULL, the answer of a version without the setting, if
	// it is empty. settingType, if set, is the type the answer claims.
	setting     string
	settingType uint32
	// readError, if set, answers the read with the error in pgReadErrors for
	// that SQLSTATE, or closes the connection if it is "hang up", or never
	// answers if it is "hold".
	readError string
	// refuse answers each statement it names, by its text, with the error in
	// pgStatementErrors for the given SQLSTATE, and closes the connection if
	// the error ends the session. The transaction has then failed, unless
	// afterCommit is set: the refusal then comes outside any transaction, as
	// CockroachDB's does once it has committed the transaction before a
	// schema change.
	refuse      map[string]string
	afterCommit bool
	// holdAt, if set, names a statement that the fake never answers, and
	// hangUpAt one that it answers by closing the connection.
	holdAt, hangUpAt string
	// seen, if set, records the statements the fake receives.
	seen *statementLog
}

// statementLog records the statements a fake server receives.
type statementLog struct {
	mu         sync.Mutex
	statements []string
}

func (l *statementLog) add(statement string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.statements = append(l.statements, statement)
}

func (l *statementLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.statements)
}

// pgCommitErrors are errors that answer COMMIT: a serialization failure
// that refuses it, CockroachDB's answers when it cannot tell whether the
// commit happened and when a schema change failed after it committed, and
// PgBouncer's when it loses its server connection, after which it closes the
// client's connection.
var pgCommitErrors = map[string]pgproto3.ErrorResponse{
	"40001": {Severity: "ERROR", Code: "40001", Message: "could not serialize access due to read/write dependencies among transactions"},
	"40003": {Severity: "ERROR", Code: "40003", Message: "result is ambiguous: error=rpc error: code = Unavailable desc = transport is closing [exhausted]"},
	"XXA00": {Severity: "ERROR", Code: "XXA00", Message: "transaction committed but schema change aborted with error: (23505): duplicate key value violates unique constraint \"notes_v\"",
		Hint: "Some of the non-DDL statements may have committed successfully, but some of the DDL statement(s) failed.\nManual inspection may be required to determine the actual state of the database."},
	"08P01": {Severity: "FATAL", Code: "08P01", Message: "server conn crashed?"},
}

func (f pgCommitFake) serve(c net.Conn) {
	be := pgproto3.NewBackend(c, c)
	startup, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	if _, ok := startup.(*pgproto3.StartupMessage); !ok {
		// pgx's cancel request, sent after a call timed out.
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	statuses := standardStatuses()
	if f.cockroach {
		statuses = standardStatuses(pgproto3.ParameterStatus{Name: "crdb_version", Value: "CockroachDB CCL v26.3.5 (aarch64-unknown-linux-gnu, built 2026/11/03 21:01:52, go1.26.10)"})
	}
	for i := range statuses {
		be.Send(&statuses[i])
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		query, ok := msg.(*pgproto3.Query)
		if !ok {
			return
		}
		f.seen.add(query.String)
		if query.String == txRead {
			if !f.answerRead(be) {
				return
			}
			continue
		}
		if f.holdAt != "" && strings.TrimSpace(query.String) == f.holdAt {
			holdUntilTerminate(be)
			return
		}
		if f.hangUpAt != "" && strings.TrimSpace(query.String) == f.hangUpAt {
			return
		}
		words := strings.Fields(strings.ToUpper(query.String))
		if len(words) == 0 {
			words = []string{"SELECT"}
		}
		tag, status := words[0], byte('T')
		if code, ok := f.refuse[strings.TrimSpace(query.String)]; ok {
			// An error answers the statement and aborts the transaction,
			// which can then only end, unless CockroachDB had committed it.
			e, ok := pgStatementErrors[code]
			if !ok {
				panic("pgCommitFake has no statement error " + code)
			}
			status = 'E'
			if f.afterCommit {
				status = 'I'
			}
			be.Send(&e)
			if e.Severity == "FATAL" {
				be.Flush()
				return
			}
			be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if be.Flush() != nil {
				return
			}
			continue
		}
		switch tag {
		case "COMMIT":
			if f.holdOpen != nil {
				keepOpenUntil(c, f.holdOpen)
				return
			}
			if f.hold {
				holdUntilTerminate(be)
				return
			}
			tag, status = f.commitTag, 'I'
		case "ROLLBACK":
			status = 'I'
		case "UPDATE":
			tag = "UPDATE 1"
		}
		if tag == "COMMIT" && f.commitError != "" {
			answer, ok := pgCommitErrors[f.commitError]
			if !ok {
				panic("pgCommitFake has no error " + f.commitError)
			}
			be.Send(&answer)
			if answer.Severity == "FATAL" {
				be.Flush()
				return
			}
		} else {
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
		}
		be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
		if be.Flush() != nil {
			return
		}
	}
}

// holdUntilTerminate leaves a statement unanswered and closes the
// connection once the client ends the session. pgx, once it gives up on a
// statement, ends the session and then waits up to 15 s for the server to
// close the connection, and a goroutine of its own waits with it.
func holdUntilTerminate(be *pgproto3.Backend) {
	for {
		msg, err := be.Receive()
		if _, end := msg.(*pgproto3.Terminate); err != nil || end {
			return
		}
	}
}

// keepOpenUntil leaves a statement unanswered and keeps the connection open,
// even once the client ends the session, until release is closed. pgx then
// waits its whole 15 s, or until release, before it closes its side.
func keepOpenUntil(c net.Conn, release <-chan struct{}) {
	go func() {
		<-release
		c.Close()
	}()
	io.Copy(io.Discard, c)
}

// answerRead answers the worker's read of autocommit_before_ddl, outside a
// transaction, and reports whether the connection stays open.
func (f pgCommitFake) answerRead(be *pgproto3.Backend) bool {
	switch f.readError {
	case "":
	case "hang up":
		return false
	case "hold":
		holdUntilTerminate(be)
		return false
	default:
		e, ok := pgReadErrors[f.readError]
		if !ok {
			panic("pgCommitFake has no read error " + f.readError)
		}
		be.Send(&e)
		if e.Severity == "FATAL" {
			be.Flush()
			return false
		}
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		return be.Flush() == nil
	}
	field := text("current_setting")
	if f.settingType != 0 {
		field.DataTypeOID = f.settingType
	}
	value := []byte(f.setting)
	if f.setting == "" {
		value = nil
	}
	be.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{field}})
	be.Send(&pgproto3.DataRow{Values: [][]byte{value}})
	be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	return be.Flush() == nil
}

func TestPostgresCommitPastDeadlineReportsUnknownOutcome(t *testing.T) {
	// pgx gives up on a COMMIT when the call's time runs out. The server may
	// still commit, so this is not a timeout of the change. pgx then ends the
	// session and waits, in a goroutine of its own, up to 15 s for the server
	// to close the connection, which the call must not wait for. This server
	// keeps it open until the test ends, and then closes it, so that no
	// goroutine of pgx outlives the test.
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		waitFor(t, func() bool { return !strings.Contains(goroutines(), "pgconn.(*PgConn).asyncClose") })
	})
	fake := pgCommitFake{holdOpen: release}
	c := timeLimited(hostile(inProcess(t), "postgres", loopback(t, fake.serve), "disable"), 500)
	_, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1")
	if err == nil || !strings.Contains(err.Error(), errCommitUnknown.Error()) {
		t.Fatalf("want the outcome reported as unknown, got %v", err)
	}
}

// diskFull is MySQL's refusal of a COMMIT it could not write.
var diskFull = &mysql.MySQLError{Number: 1180, SQLState: [5]byte{'H', 'Y', '0', '0', '0'}, Message: "Got error 28 during COMMIT"}

func TestCommitAnswerWithoutAnOutcomeIsNotAFailure(t *testing.T) {
	// Some errors that answer COMMIT say that the database, or a proxy in
	// front of it, lost track of it. They were reported as failures, so a
	// person could retry a change the database had applied.
	core := inProcess(t)
	unknown := func(t *testing.T, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), errCommitUnknown.Error()) {
			t.Fatalf("want the outcome reported as unknown, got %v", err)
		}
	}
	for name, fake := range map[string]pgCommitFake{
		"cockroachdb cannot tell":                {commitTag: "COMMIT", commitError: "40003"},
		"cockroachdb schema change after commit": {commitTag: "COMMIT", commitError: "XXA00"},
		"pgbouncer lost its server":              {commitTag: "COMMIT", commitError: "08P01"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hostile(core, "postgres", loopback(t, fake.serve), "disable").within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1")
			unknown(t, err)
			// What the server wrote stays out of what the model sees.
			if answer := pgCommitErrors[fake.commitError]; strings.Contains(err.Error(), answer.Message) || answer.Hint != "" && strings.Contains(err.Error(), answer.Hint) {
				t.Fatalf("the call passed on the server's text: %v", err)
			}
		})
	}
	for name, answer := range map[string]*mysql.MySQLError{
		"mysql proxy lost its server": {Number: 2013, SQLState: [5]byte{'H', 'Y', '0', '0', '0'}, Message: "Lost connection to MySQL server during query"},
		"mysql connection exception":  {Number: 1053, SQLState: [5]byte{'0', '8', 'S', '0', '1'}, Message: "Server shutdown in progress"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &changeFake{commitError: answer}
			_, err := hostile(core, "mysql", loopback(t, fake.serve), "disable").within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1")
			unknown(t, err)
			if got := fake.statements(); got[len(got)-1] != "COMMIT" {
				t.Fatalf("the server got %q", got)
			}
		})
	}
}

func TestCommitTheServerRefusedIsAFailure(t *testing.T) {
	// A database that answers COMMIT with an error has not applied the
	// change: the call reports the failure, not an unknown outcome.
	core := inProcess(t)
	t.Run("mysql", func(t *testing.T) {
		fake := &changeFake{commitError: diskFull}
		c := hostile(core, "mysql", loopback(t, fake.serve), "disable")
		if _, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1"); err == nil || !strings.Contains(err.Error(), failedMessage) {
			t.Fatalf("want the refused COMMIT reported as a failure, got %v", err)
		}
		if got := fake.statements(); got[len(got)-1] != "COMMIT" {
			t.Fatalf("the server got %q", got)
		}
	})
	t.Run("mysql after the deadline", func(t *testing.T) {
		// MySQL's driver waits for the answer to COMMIT past the call's end,
		// and nothing it sends could draw that answer instead.
		graces(t, 100*time.Millisecond, 20*time.Second)
		fake := &changeFake{commit: 1500 * time.Millisecond, commitError: diskFull}
		c := timeLimited(hostile(core, "mysql", loopback(t, fake.serve), "disable"), 300)
		if _, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1"); err == nil || !strings.Contains(err.Error(), failedMessage) {
			t.Fatalf("want the refused COMMIT reported as a failure, got %v", err)
		}
		if got := fake.statements(); got[len(got)-1] != "COMMIT" || slices.Contains(got, "ROLLBACK") {
			t.Fatalf("the server got %q", got)
		}
	})
	for name, fake := range map[string]pgCommitFake{
		"postgres error":    {commitTag: "COMMIT", commitError: "40001"},
		"postgres rollback": {commitTag: "ROLLBACK"},
	} {
		t.Run(name, func(t *testing.T) {
			c := hostile(core, "postgres", loopback(t, fake.serve), "disable")
			if _, err := c.within10s(t, "sql_execute", "UPDATE notes SET body='x' WHERE id=1"); err == nil || !strings.Contains(err.Error(), failedMessage) {
				t.Fatalf("want the refused COMMIT reported as a failure, got %v", err)
			}
		})
	}
	t.Run("sqlite", func(t *testing.T) {
		// SQLite checks a deferred foreign key when it commits.
		path := filepath.Join(t.TempDir(), "pets.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if _, err = db.Exec(`CREATE TABLE owners(id INTEGER PRIMARY KEY);
 CREATE TABLE pets(id INTEGER PRIMARY KEY, owner INTEGER REFERENCES owners(id) DEFERRABLE INITIALLY DEFERRED);`); err != nil {
			t.Fatal(err)
		}
		c := client{peer: core, conn: fileConnection(path), token: "test-token"}
		if _, err := c.within10s(t, "sql_execute", "INSERT INTO pets(id, owner) VALUES (1, 42)"); err == nil || !strings.Contains(err.Error(), failedMessage) {
			t.Fatalf("want the refused COMMIT reported as a failure, got %v", err)
		}
		var pets int
		if err := db.QueryRow("SELECT count(*) FROM pets").Scan(&pets); err != nil || pets != 0 {
			t.Fatalf("the refused change left %d rows: %v", pets, err)
		}
	})
}

func TestRefusedChangeKeepsItsMessageDuringSlowRollback(t *testing.T) {
	// The server refuses the statement at once, then takes past the deadline
	// to roll back, as it does to undo a large change. The refusal used to
	// be reported as a timeout. A ROLLBACK keeps the short grace: a cut
	// connection rolls back anyway.
	graces(t, 100*time.Millisecond, time.Hour)
	fake := &changeFake{rollback: never}
	c := timeLimited(hostile(inProcess(t), "mysql", loopback(t, fake.serve), "disable"), 300)
	if _, err := c.within10s(t, "sql_execute", "INSERT INTO notes (id) VALUES (1)"); err == nil || !strings.Contains(err.Error(), failedMessage) {
		t.Fatalf("want the refusal reported as a failure, got %v", err)
	}
	if got := fake.statements(); got[len(got)-1] != "ROLLBACK" || slices.Contains(got, "COMMIT") {
		t.Fatalf("the server got %q", got)
	}
}

func TestProbeRefusalKeepsItsMessageDuringSlowRollback(t *testing.T) {
	// The same holds for a connection test's read-only transaction.
	graces(t, 100*time.Millisecond, time.Hour)
	fake := &changeFake{rollback: never}
	c := hostile(inProcess(t), "mysql", loopback(t, fake.serve), "disable")
	if res := c.probeWithin(t, 300); res.OK || res.Error == nil || res.Error.Code != "MYSQL_IDENTITY" || res.Error.Message != gpp.SQLProbeMessage("MYSQL_IDENTITY") {
		t.Fatalf("want the identity query refusal preserved, got %s", js(res))
	}
	if got := fake.statements(); got[len(got)-1] != "ROLLBACK" {
		t.Fatalf("the server got %q", got)
	}
}

// stuckConnector is a driver that ignores the context. Its version query
// either fails at once or waits for an answer that never comes, and its
// ROLLBACK waits the same way, until the force close fails its socket.
type stuckConnector struct {
	dial    func(context.Context, string, string) (net.Conn, error)
	addr    string
	refused bool
}

func (s stuckConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := s.dial(ctx, "tcp", s.addr)
	if err != nil {
		return nil, err
	}
	return stuckConn{c, s.refused}, nil
}

func (stuckConnector) Driver() driver.Driver { return nil }

type stuckConn struct {
	net.Conn
	refused bool
}

func (c stuckConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c stuckConn) Begin() (driver.Tx, error)           { return c, nil }

func (c stuckConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) { return c, nil }

func (c stuckConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if c.refused {
		return nil, errors.New("Error 1064 (42000): refused")
	}
	return nil, c.wait()
}

func (c stuckConn) Commit() error   { return c.wait() }
func (c stuckConn) Rollback() error { return c.wait() }

func (c stuckConn) wait() error {
	_, err := c.Read(make([]byte, 1))
	return err
}

func TestTimeoutNamesOnlyTheFailuresItCaused(t *testing.T) {
	// A failure that came before the deadline keeps its message, however
	// long the ROLLBACK after it takes. A statement still running at the
	// deadline fails because of it: its broken connection reports the
	// timeout.
	graces(t, 100*time.Millisecond, time.Hour)
	core := inProcess(t)
	saved := mysqlConnector
	t.Cleanup(func() { mysqlConnector = saved })
	for _, tc := range []struct {
		refused bool
		want    string
	}{{true, failedMessage}, {false, "SQL operation timed out."}} {
		mysqlConnector = func(cfg *mysql.Config) (driver.Connector, error) {
			return stuckConnector{dial: cfg.DialFunc, addr: cfg.Addr, refused: tc.refused}, nil
		}
		c := timeLimited(hostile(core, "mysql", loopback(t, func(c net.Conn) { io.Copy(io.Discard, c) }), "disable"), 300)
		if _, err := c.within10s(t, "sql_query", "SELECT 1"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("refused %v: want %q, got %v", tc.refused, tc.want, err)
		}
	}
}
