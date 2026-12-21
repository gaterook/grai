package cassandra

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
)

// head returns a frame: its header, of the version, flags, stream and
// opcode given, then its body.
func head(version, flags byte, stream int16, op byte, body []byte) []byte {
	b := []byte{version, flags, 0, 0, op, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(stream))
	binary.BigEndian.PutUint32(b[5:], uint32(len(body)))
	return append(b, body...)
}

func ask(stream int16, op byte, body []byte) []byte    { return head(0x04, 0, stream, op, body) }
func answer(stream int16, op byte, body []byte) []byte { return head(0x84, 0, stream, op, body) }

// build returns the bytes that f writes.
func build(f func(b *frame)) []byte {
	b := new(frame)
	f(b)
	return b.Bytes()
}

// statementBody is the body of a QUERY or PREPARE of q.
func statementBody(q string) []byte {
	return build(func(b *frame) {
		b.i(len(q))
		b.WriteString(q)
		b.s(1)
		b.WriteByte(0)
	})
}

// cellOf writes [bytes], nil as a null.
func cellOf(b *frame, v []byte) {
	if v == nil {
		b.i(-1)
		return
	}
	b.i(len(v))
	b.Write(v)
}

// rowsBody is the body of a ROWS result. Its columns, of the types given,
// are named c0, c1… of demo.t; with flag 0x01 the table is named once.
// state, when set, is the paging state of the next page.
func rowsBody(flags int, state []byte, types [][]byte, rows [][][]byte) []byte {
	return build(func(b *frame) {
		b.i(resultRows)
		if state != nil {
			flags |= 0x02
		}
		b.i(flags)
		b.i(len(types))
		if state != nil {
			cellOf(b, state)
		}
		if flags&0x04 == 0 {
			if flags&0x01 != 0 {
				b.text("demo")
				b.text("t")
			}
			for i, typ := range types {
				if flags&0x01 == 0 {
					b.text("demo")
					b.text("t")
				}
				b.text("c" + string(rune('0'+i%10)))
				b.Write(typ)
			}
		}
		b.i(len(rows))
		for _, row := range rows {
			for _, cell := range row {
				cellOf(b, cell)
			}
		}
	})
}

// nullRowsBody is the body of a ROWS result of n rows of null cells.
func nullRowsBody(types [][]byte, n int) []byte {
	b := rowsBody(0, nil, types, nil)
	b = append(b[:len(b)-4], int32Cell(n)...)
	return append(b, bytes.Repeat([]byte{0xff, 0xff, 0xff, 0xff}, n*len(types))...)
}

func int32Cell(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }

// collectionCell encodes a list or set of the elements given, or a map of
// keys and values in turn.
func collectionCell(elems ...[]byte) []byte {
	b := new(frame)
	n := len(elems)
	b.i(n)
	for _, e := range elems {
		cellOf(b, e)
	}
	return b.Bytes()
}

func mapCell(pairs ...[]byte) []byte {
	b := new(frame)
	b.i(len(pairs) / 2)
	for _, e := range pairs {
		cellOf(b, e)
	}
	return b.Bytes()
}

// tuples are the options of custom tuple types of the sizes given, whose
// elements are of a type that gocql does not know.
func tuples(sizes ...int) [][]byte {
	var types [][]byte
	for _, n := range sizes {
		types = append(types, customType("tuple<"+strings.Repeat("a,", n-1)+"a>"))
	}
	return types
}

// customType is the option of a custom type of the name given.
func customType(name string) []byte {
	return append(typeBytes(0, len(name)), name...)
}

// script is a connection whose reads return the bytes given, in the pieces
// given, then EOF, and which keeps what is written to it.
type script struct {
	pieces  [][]byte
	written bytes.Buffer
	closed  bool
}

func (c *script) Read(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	for len(c.pieces) > 0 && len(c.pieces[0]) == 0 {
		c.pieces = c.pieces[1:]
	}
	if len(c.pieces) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.pieces[0])
	c.pieces[0] = c.pieces[0][n:]
	return n, nil
}
func (c *script) Write(p []byte) (int, error)      { return c.written.Write(p) }
func (c *script) Close() error                     { c.closed = true; return nil }
func (c *script) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *script) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *script) SetDeadline(time.Time) error      { return nil }
func (c *script) SetReadDeadline(time.Time) error  { return nil }
func (c *script) SetWriteDeadline(time.Time) error { return nil }

// cut cuts data at the offsets given, in order.
func cut(data []byte, at ...int) [][]byte {
	var out [][]byte
	from := 0
	for _, i := range at {
		out = append(out, data[from:i])
		from = i
	}
	return append(out, data[from:])
}

// through writes requests through a guard of w, then returns what the guard
// hands on of answers, which arrive in pieces cut at the offsets given.
func through(w *watch, requests [][]byte, answers []byte, at ...int) ([]byte, *script, error) {
	c := &script{pieces: cut(answers, at...)}
	g := newGuard(c, w)
	for _, r := range requests {
		if _, err := g.Write(r); err != nil {
			return nil, c, err
		}
	}
	got, err := io.ReadAll(g)
	return got, c, err
}

func held(w *watch) int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.held
}

// exchange is a request and its answer.
type exchange struct{ request, answer []byte }

// session is what a real server and gocql exchange, each answer valid:
// the handshake, a keyspace, prepared reads and changes, schema changes,
// gocql's reads of system tables, errors, warnings, payloads and traces.
func session() []exchange {
	local := [][]byte{typeBytes(0xd), typeBytes(0xd), typeBytes(0x10), typeBytes(0x22, 0xd), typeBytes(0x21, 0xc, 3), typeBytes(0xc)}
	uuid := bytes.Repeat([]byte{7}, 16)
	return []exchange{
		{ask(1, opStartup, build(func(b *frame) { b.s(1); b.text("CQL_VERSION"); b.text("3.0.0") })),
			answer(1, opAuthenticate, build(func(b *frame) { b.text("org.apache.cassandra.auth.PasswordAuthenticator") }))},
		{ask(2, opAuthResponse, build(func(b *frame) { cellOf(b, []byte("\x00demo\x00demo-password")) })),
			answer(2, opAuthSuccess, build(func(b *frame) { b.i(-1) }))},
		{ask(3, opOptions, nil),
			answer(3, opSupported, build(func(b *frame) {
				b.s(2)
				b.text("CQL_VERSION")
				b.s(1)
				b.text("3.4.6")
				b.text("COMPRESSION")
				b.s(0)
			}))},
		{ask(4, opQuery, statementBody(`USE "demo"`)),
			answer(4, opResult, build(func(b *frame) { b.i(resultKeyspace); b.text("demo") }))},
		{ask(5, opPrepare, statementBody("SELECT k, tags FROM demo.t WHERE k = ?")),
			answer(5, opResult, build(func(b *frame) {
				b.i(resultPrepared)
				b.text("id-5")
				b.i(1)
				b.i(1)
				b.i(1)
				b.s(0)
				b.text("demo")
				b.text("t")
				b.text("k")
				b.s(9)
				b.i(1)
				b.i(2)
				b.text("demo")
				b.text("t")
				b.text("k")
				b.s(9)
				b.text("tags")
				b.Write(typeBytes(0x20, 0xd))
			}))},
		{ask(6, opExecute, []byte("id-5 and values")),
			head(0x84, flagWarning, 6, opResult, build(func(b *frame) {
				b.warn("careful")
				b.Write(rowsBody(1, nil, [][]byte{typeBytes(9), typeBytes(0x20, 0xd)}, [][][]byte{
					{int32Cell(1), collectionCell([]byte("a"), nil)},
					{int32Cell(2), nil},
				}))
			}))},
		{ask(7, opQuery, statementBody("  /* new */ CREATE TABLE demo.u (k int PRIMARY KEY)")),
			answer(7, opResult, build(func(b *frame) {
				b.i(resultSchemaChange)
				b.text("CREATED")
				b.text("TABLE")
				b.text("demo")
				b.text("u")
			}))},
		{ask(8, opQuery, statementBody("SELECT * FROM system.local WHERE key='local'")),
			answer(8, opResult, rowsBody(0, nil, local, [][][]byte{{
				[]byte("dc1"), []byte("4.1.0"), {127, 0, 0, 1},
				collectionCell([]byte("-1"), []byte("1")),
				mapCell(uuid, []byte{1, 2}),
				uuid,
			}}))},
		{ask(9, opBatch, []byte("batch")),
			head(0x84, flagPayload, 9, opResult, build(func(b *frame) {
				b.s(1)
				b.text("k")
				cellOf(b, []byte("v"))
				b.i(resultVoid)
			}))},
		{head(0x04, flagTracing, 10, opExecute, []byte("traced")),
			head(0x84, flagTracing, 10, opResult, append(bytes.Repeat([]byte{9}, 16), int32Cell(resultVoid)...))},
		{ask(11, opQuery, statementBody("SELECT x FROM demo.t")),
			answer(11, opError, build(func(b *frame) { b.i(0x2200); b.text("bad") }))},
		{ask(12, opExecute, []byte("gone")),
			answer(12, opError, build(func(b *frame) { b.i(0x2500); b.text("unprepared"); b.text("id-5") }))},
		{ask(13, opPrepare, statementBody("INSERT INTO demo.t (k) VALUES (?)")),
			answer(13, opResult, build(func(b *frame) {
				b.i(resultPrepared)
				b.text("id-13")
				b.i(1)
				b.i(1)
				b.i(1)
				b.s(0)
				b.text("demo")
				b.text("t")
				b.text("k")
				b.s(9)
				b.i(4)
				b.i(0)
			}))},
		{ask(14, opExecute, []byte("id-13")),
			head(0x84, flagWarning, 14, opResult, build(func(b *frame) { b.warn("w1", "w2"); b.i(resultVoid) }))},
		{ask(15, opQuery, statementBody("SELECT * FROM system.peers_v2")),
			answer(15, opResult, rowsBody(0, nil, nil, nil))},
		{ask(16, opRegister, []byte{0, 0}), answer(16, opReady, nil)},
		{ask(17, opQuery, statementBody("SELECT demo.f(k) FROM demo.t")),
			answer(17, opError, build(func(b *frame) {
				b.i(0x1400)
				b.text("failed")
				b.text("demo")
				b.text("f")
				b.s(1)
				b.text("int")
			}))},
		{ask(18, opQuery, statementBody("alter table demo.t add v text")),
			answer(18, opResult, build(func(b *frame) {
				b.i(resultSchemaChange)
				b.text("UPDATED")
				b.text("KEYSPACE")
				b.text("demo")
			}))},
		{ask(19, opQuery, statementBody("-- gone\nDROP FUNCTION demo.f")),
			answer(19, opResult, build(func(b *frame) {
				b.i(resultSchemaChange)
				b.text("DROPPED")
				b.text("FUNCTION")
				b.text("demo")
				b.text("f")
				b.s(1)
				b.text("int")
			}))},
		{ask(20, opExecute, []byte("vectors, UDTs and tuples")),
			answer(20, opResult, rowsBody(0, []byte{0, 0, 0, 3}, [][]byte{
				customType("org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType, 3)"),
				build(func(b *frame) {
					b.s(0x30)
					b.text("demo")
					b.text("point")
					b.s(2)
					b.text("x")
					b.s(9)
					b.text("tags")
					b.Write(typeBytes(0x22, 0xd))
				}),
				typeBytes(0x31, 2, 9, 0xd),
				customType("org.apache.cassandra.db.marshal.MapType(org.apache.cassandra.db.marshal.UTF8Type,org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.Int32Type))"),
				customType("frozen<map<text, frozen<tuple<int, text>>>>"),
				customType("com.example.Unknown"),
			}, [][][]byte{{make([]byte, 12), nil, nil, nil, nil, []byte("x")}}))},
		{ask(21, opQuery, statementBody("CREATE TYPE demo.p (x int)")),
			answer(21, opResult, build(func(b *frame) {
				b.i(resultSchemaChange)
				b.text("CREATED")
				b.text("TYPE")
				b.text("demo")
				b.text("p")
			}))},
		{ask(22, opExecute, []byte("an empty page")),
			answer(22, opResult, rowsBody(4, []byte{1}, [][]byte{typeBytes(9)}, nil))},
	}
}

func requestsOf(xs []exchange) [][]byte {
	var out [][]byte
	for _, x := range xs {
		out = append(out, x.request)
	}
	return out
}

func answersOf(xs []exchange) []byte {
	var out []byte
	for _, x := range xs {
		out = append(out, x.answer...)
	}
	return out
}

// TestGuardPassesFramesWhole hands gocql every frame of a session byte for
// byte, however the frames arrive and however gocql reads them, and holds
// nothing once they are read.
func TestGuardPassesFramesWhole(t *testing.T) {
	xs := session()
	requests, answers := requestsOf(xs), answersOf(xs)
	for i := range len(answers) + 1 {
		w := newWatch(time.Second, 1)
		got, c, err := through(w, requests, answers, i)
		if err != nil || !bytes.Equal(got, answers) {
			t.Fatalf("cut at %d: %v, %d of %d bytes", i, err, len(got), len(answers))
		}
		if !bytes.Equal(c.written.Bytes(), bytes.Join(requests, nil)) || held(w) != 0 || w.refusal() != nil {
			t.Fatalf("cut at %d: %d bytes written, %d held, %v", i, c.written.Len(), held(w), w.refusal())
		}
	}
	// Requests written in pieces, answers read a byte at a time.
	all := bytes.Join(requests, nil)
	for i := range len(all) + 1 {
		w := newWatch(time.Second, 1)
		c := &script{pieces: [][]byte{answers}}
		g := newGuard(c, w)
		for _, piece := range cut(all, i) {
			if n, err := g.Write(piece); err != nil || n != len(piece) {
				t.Fatal(n, err)
			}
		}
		got, err := io.ReadAll(iotest.OneByteReader(g))
		if err != nil || !bytes.Equal(got, answers) || !bytes.Equal(c.written.Bytes(), all) {
			t.Fatalf("requests cut at %d: %v", i, err)
		}
	}
}

// TestStatementKinds tells DDL, USE and reads of system tables in the text
// of a QUERY.
func TestStatementKinds(t *testing.T) {
	for _, tc := range []struct {
		q    string
		want stmtKind
	}{
		{"CREATE TABLE demo.t (k int PRIMARY KEY)", ddlStatement},
		{"  \n\talter table demo.t add v int", ddlStatement},
		{"/* a */ -- b\n// c\nDrop KEYSPACE demo", ddlStatement},
		{`USE "demo"`, useStatement},
		{"use demo", useStatement},
		{"SELECT * FROM system.local WHERE key='local'", systemStatement},
		{"SELECT * FROM SYSTEM.PEERS_V2", systemStatement},
		{"select schema_version from System.Peers", systemStatement},
		{"INSERT INTO demo.t (k) VALUES (1)", otherStatement},
		{"CREATED TABLE demo.t", otherStatement},
		{"CREATEX demo.t", otherStatement},
		{"USED demo", otherStatement},
		{"/* CREATE */ SELECT 1", otherStatement},
		{"/* unterminated CREATE", otherStatement},
		{"-- CREATE", otherStatement},
		{"LIST ROLES OF 'demo'", otherStatement},
		{"SELECT * FROM system.localities", systemStatement},
		{"SELECT * FROM system_schema.tables", otherStatement},
		{"", otherStatement},
	} {
		if got := statementKind(statementBody(tc.q), false); got != tc.want {
			t.Errorf("%q: %d, want %d", tc.q, got, tc.want)
		}
	}
	// A custom payload comes before the statement.
	withPayload := append(build(func(b *frame) { b.s(1); b.text("k"); cellOf(b, []byte("CREATE")) }), statementBody("DROP TABLE demo.t")...)
	if got := statementKind(withPayload, true); got != ddlStatement {
		t.Error(got)
	}
	for _, body := range [][]byte{nil, {0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		if got := statementKind(body, false); got != otherStatement {
			t.Error(body, got)
		}
	}
	// A statement longer than the guard keeps is told by its start.
	long := "CREATE TABLE demo.t (k int PRIMARY KEY) WITH comment = '" + strings.Repeat("x", 2*statementPrefix) + "'"
	w := newWatch(time.Second, 1)
	g := newGuard(&script{}, w)
	if _, err := g.Write(ask(3, opQuery, statementBody(long))); err != nil || g.pending[3].kind != ddlStatement || len(g.text) > statementPrefix {
		t.Fatal(err, g.pending[3], len(g.text))
	}
}

// refusal is a session that a hostile answer ends.
type refusalCase struct {
	name string
	// asks are the requests; prefix are valid answers to some of them,
	// which pass before the hostile one.
	asks   [][]byte
	prefix [][]byte
	bad    []byte
	want   error
}

func refusalCases() []refusalCase {
	query := func(stream int16, q string) []byte { return ask(stream, opQuery, statementBody(q)) }
	execute := func(stream int16) []byte { return ask(stream, opExecute, []byte("id")) }
	prepare := func(stream int16) []byte { return ask(stream, opPrepare, statementBody("SELECT * FROM demo.t")) }
	void := int32Cell(resultVoid)
	ready := answer(1, opReady, nil)
	startup := ask(1, opStartup, nil)
	rows := func(stream int16, types [][]byte, cells [][][]byte) []byte {
		return answer(stream, opResult, rowsBody(0, nil, types, cells))
	}
	system := query(2, "SELECT * FROM system.local WHERE key='local'")
	strict := func(types ...[]byte) func(cells ...[]byte) refusalCase {
		return func(cells ...[]byte) refusalCase {
			return refusalCase{asks: [][]byte{system}, bad: rows(2, types, [][][]byte{cells})}
		}
	}
	nested := func(levels int) []byte {
		var typ []byte
		for range levels {
			typ = append(typ, 0, 0x20)
		}
		return append(typ, 0, 9)
	}
	prepared := func(flags, columns, keys int, indexes ...int) []byte {
		return answer(3, opResult, build(func(b *frame) {
			b.i(resultPrepared)
			b.text("id")
			b.i(flags)
			b.i(columns)
			b.i(keys)
			for _, i := range indexes {
				b.s(i)
			}
			b.text("demo")
			b.text("t")
			for i := range max(0, columns) {
				b.text("c" + string(rune('0'+i)))
				b.s(9)
			}
			b.i(4)
			b.i(0)
		}))
	}
	tuple := func(n int) []byte {
		typ := typeBytes(0x31, n)
		for range n {
			typ = append(typ, 0, 9)
		}
		return typ
	}
	cases := []refusalCase{
		{name: "version before the handshake", asks: [][]byte{startup}, bad: head(0x83, 0, 1, opError, build(func(b *frame) { b.i(10); b.text("Invalid or unsupported protocol version (4)") })), want: errVersion},
		{name: "version 5 before the handshake", asks: [][]byte{startup}, bad: head(0x85, 0, 1, opReady, nil), want: errVersion},
		{name: "version after the handshake", asks: [][]byte{startup, query(2, "SELECT 1")}, prefix: [][]byte{ready}, bad: head(0x83, 0, 2, opResult, void), want: errProtocol},
		{name: "request version", asks: [][]byte{startup}, bad: head(0x04, 0, 1, opReady, nil), want: errProtocol},
		{name: "compressed", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, 0x01, 2, opResult, void), want: errFlags},
		{name: "beta", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, 0x10, 2, opResult, void), want: errFlags},
		{name: "event", asks: [][]byte{startup}, prefix: [][]byte{ready}, bad: answer(-1, 0x0C, build(func(b *frame) { b.text("BOGUS_CHANGE") })), want: errUnasked},
		{name: "stream 0", asks: [][]byte{startup}, bad: answer(0, opReady, nil), want: errUnasked},
		{name: "unknown stream", asks: [][]byte{startup}, bad: answer(2, opReady, nil), want: errUnasked},
		{name: "answered twice", asks: [][]byte{startup}, prefix: [][]byte{ready}, bad: ready, want: errUnasked},
		{name: "heartbeat answered with READY", asks: [][]byte{ask(5, opOptions, nil)}, bad: answer(5, opReady, nil), want: errAnswer},
		{name: "QUERY answered with READY", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opReady, nil), want: errAnswer},
		{name: "STARTUP answered with RESULT", asks: [][]byte{startup}, bad: answer(1, opResult, void), want: errAnswer},
		{name: "AUTH_RESPONSE answered with READY", asks: [][]byte{ask(1, opAuthResponse, nil)}, bad: answer(1, opReady, nil), want: errAnswer},
		{name: "REGISTER answered with SUPPORTED", asks: [][]byte{ask(1, opRegister, nil)}, bad: answer(1, opSupported, []byte{0, 0}), want: errAnswer},
		{name: "unknown request", asks: [][]byte{ask(1, 0x04, nil)}, bad: answer(1, opReady, nil), want: errAnswer},
		{name: "negative length", asks: [][]byte{startup}, bad: []byte{0x84, 0, 0, 1, opReady, 0xff, 0xff, 0xff, 0xff}, want: errFrameTooLarge},
		{name: "large error", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, 0, 2, opError, make([]byte, maxAnswer+1))[:9], want: errFrameTooLarge},
		{name: "large result", asks: [][]byte{query(2, "SELECT 1")}, bad: binary.BigEndian.AppendUint32([]byte{0x84, 0, 0, 2, opResult}, maxResult+1), want: errFrameTooLarge},
		{name: "large supported", asks: [][]byte{ask(2, opOptions, nil)}, bad: binary.BigEndian.AppendUint32([]byte{0x84, 0, 0, 2, opSupported}, maxAnswer+1), want: errFrameTooLarge},
		{name: "unasked trace", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, flagTracing, 2, opResult, append(make([]byte, 16), void...)), want: errProtocol},
		{name: "short trace", asks: [][]byte{head(0x04, flagTracing, 2, opQuery, statementBody("SELECT 1"))}, bad: head(0x84, flagTracing, 2, opResult, make([]byte, 15)), want: errProtocol},
		{name: "warnings", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, flagWarning, 2, opResult, append([]byte{0xff, 0xff, 0, 1, 'w'}, void...)), want: errProtocol},
		{name: "payload", asks: [][]byte{query(2, "SELECT 1")}, bad: head(0x84, flagPayload, 2, opResult, append([]byte{0x10, 0, 0, 1, 'k', 0, 0, 0, 0}, void...)), want: errProtocol},
		{name: "supported", asks: [][]byte{ask(2, opOptions, nil)}, bad: answer(2, opSupported, []byte{0x40, 0, 0, 1, 'k', 0, 0}), want: errProtocol},
		{name: "supported values", asks: [][]byte{ask(2, opOptions, nil)}, bad: answer(2, opSupported, []byte{0, 1, 0, 1, 'k', 0x20, 0, 0, 1, 'v'}), want: errProtocol},
		{name: "authenticate", asks: [][]byte{startup}, bad: answer(1, opAuthenticate, []byte{0, 9, 'x'}), want: errProtocol},
		{name: "challenge", asks: [][]byte{ask(1, opAuthResponse, nil)}, bad: answer(1, opAuthChallenge, []byte{0, 0, 1, 0}), want: errProtocol},
		{name: "error", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opError, []byte{0, 0, 0x22, 0, 0, 5, 'b'}), want: errProtocol},
		{name: "function failure", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opError, build(func(b *frame) { b.i(0x1400); b.text("x"); b.text("demo"); b.text("f"); b.s(0x7fff) })), want: errProtocol},
		{name: "unprepared id", asks: [][]byte{execute(2)}, bad: answer(2, opError, build(func(b *frame) { b.i(0x2500); b.text("x"); b.s(40) })), want: errProtocol},
		{name: "result kind", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opResult, int32Cell(6)), want: errProtocol},
		{name: "empty result", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opResult, nil), want: errProtocol},
		{name: "PREPARED to EXECUTE", asks: [][]byte{execute(3)}, bad: prepared(1, 1, 1, 0), want: errAnswer},
		{name: "PREPARED to QUERY", asks: [][]byte{query(3, "SELECT 1")}, bad: prepared(1, 1, 1, 0), want: errAnswer},
		{name: "ROWS to PREPARE", asks: [][]byte{prepare(2)}, bad: rows(2, nil, nil), want: errAnswer},
		{name: "VOID to PREPARE", asks: [][]byte{prepare(2)}, bad: answer(2, opResult, void), want: errAnswer},
		{name: "SET_KEYSPACE to SELECT", asks: [][]byte{query(2, "SELECT 1")}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultKeyspace); b.text("demo") })), want: errAnswer},
		{name: "SET_KEYSPACE to EXECUTE", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultKeyspace); b.text("demo") })), want: errAnswer},
		{name: "SET_KEYSPACE cut", asks: [][]byte{query(2, "USE demo")}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultKeyspace); b.s(9) })), want: errProtocol},
		{name: "SCHEMA_CHANGE to EXECUTE", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultSchemaChange); b.text("CREATED"); b.text("KEYSPACE"); b.text("demo") })), want: errSchemaChange},
		{name: "SCHEMA_CHANGE to SELECT", asks: [][]byte{query(2, "SELECT data_center FROM system.local")}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultSchemaChange); b.text("CREATED"); b.text("KEYSPACE"); b.text("demo") })), want: errSchemaChange},
		{name: "SCHEMA_CHANGE to BATCH", asks: [][]byte{ask(2, opBatch, nil)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultSchemaChange); b.text("CREATED"); b.text("KEYSPACE"); b.text("demo") })), want: errSchemaChange},
		{name: "SCHEMA_CHANGE target", asks: [][]byte{query(2, "CREATE KEYSPACE demo")}, bad: answer(2, opResult, build(func(b *frame) {
			b.i(resultSchemaChange)
			b.text("CREATED")
			b.text("VIEW")
			b.text("demo")
			b.text("v")
		})), want: errProtocol},
		{name: "SCHEMA_CHANGE arguments", asks: [][]byte{query(2, "CREATE FUNCTION demo.f")}, bad: answer(2, opResult, build(func(b *frame) {
			b.i(resultSchemaChange)
			b.text("CREATED")
			b.text("FUNCTION")
			b.text("demo")
			b.text("f")
			b.s(3)
		})), want: errProtocol},
		{name: "metadata flags", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(8); b.i(0); b.i(0) })), want: errProtocol},
		{name: "negative columns", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(0); b.i(-1); b.i(0) })), want: errProtocol},
		{name: "too many columns", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(4); b.i(maxTypeNodes + 1); b.i(0) })), want: errTooComplex},
		{name: "columns cut", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) {
			b.i(resultRows)
			b.i(1)
			b.i(1000)
			b.text("demo")
			b.text("t")
			b.text("k")
			b.s(9)
		})), want: errProtocol},
		{name: "negative primary key count", asks: [][]byte{prepare(3)}, bad: prepared(1, 1, -1), want: errProtocol},
		{name: "primary key count over the columns", asks: [][]byte{prepare(3)}, bad: prepared(1, 1, 2, 0, 0), want: errProtocol},
		{name: "primary key index out of the columns", asks: [][]byte{prepare(3)}, bad: prepared(1, 2, 1, 2), want: errProtocol},
		{name: "primary key count of a million", asks: [][]byte{prepare(3)}, bad: prepared(1, 1, 1_000_000), want: errProtocol},
		{name: "negative rows", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) {
			b.i(resultRows)
			b.i(1)
			b.i(0)
			b.text("demo")
			b.text("t")
			b.i(-1)
		})), want: errProtocol},
		{name: "rows of no column", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1_000_000) })), want: errRows},
		{name: "rows of no column, one", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1) })), want: errRows},
		{name: "rows not backed", asks: [][]byte{execute(2)}, bad: answer(2, opResult, append(rowsBody(0, nil, [][]byte{typeBytes(9), typeBytes(9)}, nil)[:len(rowsBody(0, nil, [][]byte{typeBytes(9), typeBytes(9)}, nil))-4], append(int32Cell(2), make([]byte, 15)...)...)), want: errRows},
		{name: "rows without metadata", asks: [][]byte{execute(2)}, bad: answer(2, opResult, rowsBody(4, nil, [][]byte{typeBytes(9)}, [][][]byte{{int32Cell(1)}})), want: errProtocol},
		{name: "cell cut", asks: [][]byte{execute(2)}, bad: answer(2, opResult, append(rowsBody(0, nil, [][]byte{typeBytes(9)}, nil)[:len(rowsBody(0, nil, [][]byte{typeBytes(9)}, nil))-4], append(int32Cell(1), int32Cell(3)...)...)), want: errProtocol},
		{name: "paging state cut", asks: [][]byte{execute(2)}, bad: answer(2, opResult, build(func(b *frame) { b.i(resultRows); b.i(2); b.i(0); b.i(100) })), want: errProtocol},
		{name: "native type 0x16", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(0x16)}, nil), want: errProtocol},
		{name: "type 0x23", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(0x23)}, nil), want: errProtocol},
		{name: "type 0x32", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(0x32)}, nil), want: errProtocol},
		{name: "nested 65 deep", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{nested(65)}, nil), want: errTooComplex},
		{name: "nested 10,000 deep", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{nested(10000)}, nil), want: errTooComplex},
		{name: "65,537 types", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(9), tuple(65535)}, nil), want: errTooComplex},
		{name: "UDT fields", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{build(func(b *frame) { b.s(0x30); b.text("demo"); b.text("p"); b.s(0xffff); b.text("x") })}, nil), want: errProtocol},
		{name: "tuple elements", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(0x31, 0xffff, 9)}, nil), want: errProtocol},
		{name: "type name cut", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{typeBytes(0, 100)}, nil), want: errProtocol},
		{name: "brackets reversed", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType(")(")}, nil), want: errTypeName},
		{name: "bracket open", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("org.apache.cassandra.db.marshal.ListType(org.apache.cassandra.db.marshal.Int32Type")}, nil), want: errTypeName},
		{name: "angle open", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("list<int")}, nil), want: errTypeName},
		{name: "angle closed twice", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("list<int>>")}, nil), want: errTypeName},
		{name: "brackets mixed", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("list<int)")}, nil), want: errTypeName},
		{name: "brackets mixed and nested", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("org.apache.cassandra.db.marshal.ListType(list<int>)")}, nil), want: errTypeName},
		{name: "Java parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("org.apache.cassandra.db.marshal.TupleType(org.apache.cassandra.db.marshal.Int32Type)x(y)")}, nil), want: errTypeName},
		{name: "parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("TupleType(Int32Type)x(y)")}, nil), want: errTypeName},
		{name: "CQL parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("tuple<int>x<y>")}, nil), want: errTypeName},
		{name: "frozen parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("frozen<tuple<int>x<y>>")}, nil), want: errTypeName},
		{name: "map parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("map<int, tuple<int>x<y>>")}, nil), want: errTypeName},
		{name: "UDT parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("org.apache.cassandra.db.marshal.UserType(demo,70,78:org.apache.cassandra.db.marshal.TupleType(Int32Type)x(y))")}, nil), want: errTypeName},
		{name: "UDT without names out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("udt<tuple<int>x<y>>")}, nil), want: errTypeName},
		{name: "vector parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("vector<tuple<int>x<y>, 3>")}, nil), want: errTypeName},
		{name: "set parameters out of order", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("SetType(TupleType(Int32Type)x(y))")}, nil), want: errTypeName},
		{name: "vector of no dimension", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("vector<float, 0>")}, nil), want: errVector},
		{name: "vector of 65,537 dimensions", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType,65537)")}, nil), want: errVector},
		{name: "vector of negative dimensions", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("VectorType(FloatType,-3)")}, nil), want: errVector},
		{name: "vector dimensions not a number", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType("vector<float, three>")}, nil), want: errTypeName},
		{name: "names nested 65 deep", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType(strings.Repeat("list<", 65) + "int" + strings.Repeat(">", 65))}, nil), want: errTooComplex},
		{name: "names nested 65 deep in Java", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType(strings.Repeat("org.apache.cassandra.db.marshal.ListType(", 65) + "org.apache.cassandra.db.marshal.Int32Type" + strings.Repeat(")", 65))}, nil), want: errTooComplex},
		{name: "names nested in frozen", asks: [][]byte{execute(2)}, bad: rows(2, [][]byte{customType(strings.Repeat("frozen<", 65) + "int" + strings.Repeat(">", 65))}, nil), want: errTooComplex},
		{name: "65,537 types in names", asks: [][]byte{execute(2)}, bad: rows(2, tuples(21845, 21843, 21843), nil), want: errTooComplex},
		{name: "unprepared", asks: [][]byte{execute(2)}, bad: answer(2, opError, build(func(b *frame) { b.i(0x2500); b.text("x"); b.text("id") })), want: errUnprepared},
		{name: "system map of blob keys", want: errSystemTypes},
		{name: "system map of inet keys", want: errSystemTypes},
		{name: "system list of lists", want: errSystemTypes},
		{name: "system map of maps", want: errSystemTypes},
		{name: "system custom type", want: errSystemTypes},
		{name: "system vector", want: errSystemTypes},
		{name: "system UDT", want: errSystemTypes},
		{name: "system tuple", want: errSystemTypes},
		{name: "system map of tuple keys", want: errSystemTypes},
		{name: "system pages", want: errSystemRows},
		{name: "system list count", want: errProtocol},
		{name: "system negative list count", want: errProtocol},
		{name: "system map count", want: errProtocol},
		{name: "system negative map count", want: errProtocol},
		{name: "system nested list count", want: errProtocol},
		{name: "system list element cut", want: errProtocol},
		{name: "system rows", want: errSystemRows},
	}
	specials := map[string]refusalCase{
		"system map of blob keys": strict(typeBytes(0x21, 3, 9))(mapCell([]byte{1}, int32Cell(1))),
		"system map of inet keys": strict(typeBytes(0x21, 0x10, 0xd))(mapCell([]byte{127, 0, 0, 1}, []byte("x"))),
		"system list of lists":    strict(typeBytes(0x20, 0x20, 9))(nil),
		"system map of maps":      strict(typeBytes(0x21, 0xd, 0x21, 0xd, 9))(nil),
		"system custom type":      strict(customType("org.apache.cassandra.db.marshal.UTF8Type"))(nil),
		"system vector":           strict(customType("org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType,2)"))(nil),
		"system UDT": strict(build(func(b *frame) {
			b.s(0x30)
			b.text("system")
			b.text("p")
			b.s(1)
			b.text("x")
			b.s(9)
		}))(nil),
		"system tuple":               strict(typeBytes(0x31, 1, 9))(nil),
		"system map of tuple keys":   strict(typeBytes(0x21, 0x31, 1, 9, 9))(nil),
		"system list count":          strict(typeBytes(0x20, 0xd))(append(int32Cell(1000), 0, 0, 0, 1, 'x')),
		"system negative list count": strict(typeBytes(0x20, 0xd))(int32Cell(-1)),
		"system map count":           strict(typeBytes(0x21, 0xd, 9))(append(int32Cell(2), 0, 0, 0, 1, 'x', 0, 0, 0, 4, 0, 0, 0, 1)),
		"system negative map count":  strict(typeBytes(0x21, 0xd, 9))(int32Cell(-1)),
		"system nested list count":   strict(typeBytes(0x21, 0xd, 0x20, 9))(mapCell([]byte("k"), int32Cell(-5))),
		"system list element cut":    strict(typeBytes(0x20, 0xd))(append(int32Cell(1), 0, 0, 0, 9, 'x')),
		"system pages":               {asks: [][]byte{system}, bad: answer(2, opResult, rowsBody(0, []byte{1}, [][]byte{typeBytes(0xd)}, [][][]byte{{[]byte("x")}}))},
		"system rows":                {asks: [][]byte{system}, bad: answer(2, opResult, nullRowsBody([][]byte{typeBytes(0xd)}, 559241))},
	}
	for i, tc := range cases {
		if s, ok := specials[tc.name]; ok {
			s.name, s.want = tc.name, tc.want
			cases[i] = s
		}
	}
	// The 17th UNPREPARED of one open is refused.
	for i := range cases {
		if cases[i].name == "unprepared" {
			for n := range int16(maxUnprepared) {
				cases[i].asks = append(cases[i].asks, execute(10+n))
				cases[i].prefix = append(cases[i].prefix, answer(10+n, opError, build(func(b *frame) { b.i(0x2500); b.text("x"); b.text("id") })))
			}
		}
	}
	return cases
}

// TestGuardRefusals refuses each hostile answer with its own error, after
// the valid answers before it pass, closes the connection and holds
// nothing.
func TestGuardRefusals(t *testing.T) {
	for _, tc := range refusalCases() {
		w := newWatch(time.Second, 1)
		var prefix []byte
		for _, p := range tc.prefix {
			prefix = append(prefix, p...)
		}
		got, c, err := through(w, tc.asks, append(prefix, tc.bad...))
		if !errors.Is(err, tc.want) || w.refusal() != tc.want || !bytes.Equal(got, prefix) || !c.closed || held(w) != 0 {
			t.Errorf("%s: %v (recorded %v), %d of %d bytes, closed %v, %d held", tc.name, err, w.refusal(), len(got), len(prefix), c.closed, held(w))
		}
	}
}

// TestGuardBounds passes answers at each bound and refuses them one past it.
func TestGuardBounds(t *testing.T) {
	execute := ask(2, opExecute, []byte("id"))
	system := ask(2, opQuery, statementBody("SELECT * FROM system.peers"))
	nested := func(levels int) []byte {
		var typ []byte
		for range levels {
			typ = append(typ, 0, 0x20)
		}
		return append(typ, 0, 9)
	}
	tuple := func(n int) []byte {
		typ := typeBytes(0x31, n)
		for range n {
			typ = append(typ, 0, 9)
		}
		return typ
	}
	columns := func(n int) [][]byte {
		types := make([][]byte, n)
		for i := range types {
			types[i] = typeBytes(9)
		}
		return types
	}
	// A bracketed parameter of n bytes, which gocql copies n²/2 bytes to
	// split: n = 11,585 is the last within maxParseWork.
	list := marshalPrefix + "ListType("
	work := func(fill string) []byte {
		return customType(marshalPrefix + "TupleType(" + list + fill + "))")
	}
	unprepared := answer(2, opError, build(func(b *frame) { b.i(0x2500); b.text("x"); b.text("id") }))
	for _, tc := range []struct {
		name      string
		ask       []byte
		pass, bad []byte
		want      error
	}{
		{"error length", ask(2, opQuery, statementBody("SELECT 1")),
			answer(2, opError, append(build(func(b *frame) { b.i(0x2200); b.text("x") }), make([]byte, maxAnswer-7)...)),
			answer(2, opError, append(build(func(b *frame) { b.i(0x2200); b.text("x") }), make([]byte, maxAnswer-6)...)), errFrameTooLarge},
		{"depth", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{nested(64)}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{nested(65)}, nil)), errTooComplex},
		{"types", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{tuple(65535)}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{tuple(65535), typeBytes(9)}, nil)), errTooComplex},
		{"columns", execute, answer(2, opResult, rowsBody(1, nil, columns(maxTypeNodes), nil)), answer(2, opResult, rowsBody(1, nil, columns(maxTypeNodes+1), nil)), errTooComplex},
		// The option of a custom type and its name count one each, and the
		// entries of all columns add up.
		{"type names", execute, answer(2, opResult, rowsBody(0, nil, tuples(21844, 21843, 21843), nil)), answer(2, opResult, rowsBody(0, nil, tuples(21845, 21843, 21843), nil)), errTooComplex},
		{"vector", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{customType("vector<float, 65536>")}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{customType("vector<float, 65537>")}, nil)), errVector},
		{"vector of one", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{customType("vector<float, 1>")}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{customType("vector<float, 0>")}, nil)), errVector},
		{"parse work", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{work(strings.Repeat("a", 11585-len(list)-1))}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{work(strings.Repeat("a", 11586-len(list)-1))}, nil)), errTooComplex},
		{"parse work of bytes not UTF-8", execute, answer(2, opResult, rowsBody(0, nil, [][]byte{work(strings.Repeat("\xff", (11585-len(list)-1)/3))}, nil)), answer(2, opResult, rowsBody(0, nil, [][]byte{work(strings.Repeat("\xff", (11585-len(list)-1)/3+1))}, nil)), errTooComplex},
		// A row count is backed by four bytes a cell: two rows of two
		// columns by 16 bytes, whatever the bytes are.
		{"rows", execute,
			answer(2, opResult, rowsBody(0, nil, [][]byte{typeBytes(9), typeBytes(9)}, [][][]byte{{nil, nil}, {nil, nil}})),
			answer(2, opResult, func() []byte {
				b := rowsBody(0, nil, [][]byte{typeBytes(9), typeBytes(9)}, nil)
				return append(b[:len(b)-4], append(int32Cell(2), make([]byte, 15)...)...)
			}()), errRows},
		// gocql's generic decoding takes 480 bytes a row of one column: 256
		// MiB hold 559,240 rows.
		{"system rows", system, answer(2, opResult, nullRowsBody([][]byte{typeBytes(0xd)}, 559240)), answer(2, opResult, nullRowsBody([][]byte{typeBytes(0xd)}, 559241)), errSystemRows},
		{"system list", system, answer(2, opResult, rowsBody(0, nil, [][]byte{typeBytes(0x22, 0xd)}, [][][]byte{{append(int32Cell(2), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)}})), answer(2, opResult, rowsBody(0, nil, [][]byte{typeBytes(0x22, 0xd)}, [][][]byte{{append(int32Cell(3), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0)}})), errProtocol},
		{"system map", system, answer(2, opResult, rowsBody(0, nil, [][]byte{typeBytes(0x21, 0xd, 0xd)}, [][][]byte{{append(int32Cell(1), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)}})), answer(2, opResult, rowsBody(0, nil, [][]byte{typeBytes(0x21, 0xd, 0xd)}, [][][]byte{{append(int32Cell(2), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0)}})), errProtocol},
	} {
		w := newWatch(time.Second, 1)
		if got, _, err := through(w, [][]byte{tc.ask}, tc.pass); err != nil || !bytes.Equal(got, tc.pass) {
			t.Errorf("%s at the bound: %v", tc.name, err)
		}
		w = newWatch(time.Second, 1)
		if _, _, err := through(w, [][]byte{tc.ask}, tc.bad); !errors.Is(err, tc.want) {
			t.Errorf("%s past the bound: %v", tc.name, err)
		}
	}
	// Primary key indexes run up to the last column.
	pass := answer(3, opResult, build(func(b *frame) {
		b.i(resultPrepared)
		b.text("id")
		b.i(1)
		b.i(2)
		b.i(2)
		b.s(1)
		b.s(0)
		b.text("demo")
		b.text("t")
		b.text("a")
		b.s(9)
		b.text("b")
		b.s(9)
		b.i(4)
		b.i(0)
	}))
	if got, _, err := through(newWatch(time.Second, 1), [][]byte{ask(3, opPrepare, statementBody("SELECT 1"))}, pass); err != nil || !bytes.Equal(got, pass) {
		t.Error(err)
	}
	// Sixteen UNPREPARED pass, across the connections of one open.
	w := newWatch(time.Second, 1)
	for range maxUnprepared {
		if _, _, err := through(w, [][]byte{ask(2, opExecute, nil)}, unprepared); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := through(w, [][]byte{ask(2, opExecute, nil)}, unprepared); !errors.Is(err, errUnprepared) {
		t.Fatal(err)
	}
}

// TestGuardResultLimit passes a RESULT of exactly 65 MiB, read a chunk at a
// time from a connection that makes its bytes as they are read.
func TestGuardResultLimit(t *testing.T) {
	for _, tc := range []struct {
		length int
		want   error
	}{{maxResult, nil}, {maxResult + 1, errFrameTooLarge}} {
		w := newWatch(time.Second, 1)
		c := &endlessConn{header: append([]byte{0x84, 0, 0, 2, opResult}, binary.BigEndian.AppendUint32(nil, uint32(tc.length))...), left: tc.length}
		g := newGuard(c, w)
		if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, g)
		if !errors.Is(err, tc.want) || tc.want == nil && n != int64(9+tc.length) || held(w) != 0 {
			t.Errorf("%d bytes: %v, %d passed, %d held", tc.length, err, n, held(w))
		}
	}
}

// endlessConn sends a header, then a VOID result padded with zeros to the
// length of the header.
type endlessConn struct {
	script
	header []byte
	left   int
}

func (c *endlessConn) Read(p []byte) (int, error) {
	if len(c.header) > 0 {
		n := copy(p, c.header)
		c.header = c.header[n:]
		return n, nil
	}
	if c.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.left)
	clear(p[:n])
	if c.left == maxResult || c.left == maxResult+1 {
		copy(p, int32Cell(resultVoid))
	}
	c.left -= n
	return n, nil
}

// TestGuardHoldsTwoFrames refuses a third large frame while two others are
// still arriving: bodies count from their header on, so an open holds at
// most two of the largest frames at once.
func TestGuardHoldsTwoFrames(t *testing.T) {
	w := newWatch(time.Minute, 1)
	header := binary.BigEndian.AppendUint32([]byte{0x84, 0, 0, 2, opResult}, maxResult)
	var servers []net.Conn
	errs := make(chan error, 3)
	for i := range 3 {
		client, server := pipe()
		servers = append(servers, server)
		g := newGuard(client, w)
		if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
			t.Fatal(err)
		}
		go func() {
			_, err := io.Copy(io.Discard, g)
			errs <- err
		}()
		if _, err := server.Write(header); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			deadline := time.Now().Add(5 * time.Second)
			for held(w) != int64(i+1)*maxResult {
				if time.Now().After(deadline) {
					t.Fatal(held(w))
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
	select {
	case err := <-errs:
		if !errors.Is(err, errHeld) || held(w) != 2*maxResult {
			t.Fatal(err, held(w))
		}
	case <-time.After(5 * time.Second):
		for _, s := range servers {
			s.Close()
		}
		t.Fatal("the guard held a third frame", held(w))
	}
	for _, s := range servers {
		s.Close()
	}
	for range 2 {
		<-errs
	}
	if held(w) != 0 {
		t.Fatal(held(w))
	}
}

// TestGuardTimesOutBodies refuses a body that does not arrive within the
// statement timeout, while a header may take any time.
func TestGuardTimesOutBodies(t *testing.T) {
	w := newWatch(50*time.Millisecond, 1)
	client, server := pipe()
	defer server.Close()
	g := newGuard(client, w)
	if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(g)
		errs <- err
	}()
	time.Sleep(100 * time.Millisecond)
	frame := answer(2, opResult, int32Cell(resultVoid))
	if _, err := server.Write(frame[:10]); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errs:
		if !errors.Is(err, errSlow) || held(w) != 0 {
			t.Fatal(err, held(w))
		}
	case <-time.After(5 * time.Second):
		server.Close()
		t.Fatal("the guard waited for the body without a deadline")
	}
}

// TestGuardKeepsHeadersAcrossTimeouts keeps the bytes of a header that a
// timeout cut, as gocql reads again after one during the handshake.
func TestGuardKeepsHeadersAcrossTimeouts(t *testing.T) {
	w := newWatch(time.Second, 1)
	client, server := pipe()
	defer server.Close()
	g := newGuard(client, w)
	if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
		t.Fatal(err)
	}
	frame := answer(2, opResult, int32Cell(resultVoid))
	go server.Write(frame[:4])
	g.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buf := make([]byte, 64)
	if _, err := g.Read(buf); !timedOut(err) {
		t.Fatal(err)
	}
	g.SetReadDeadline(time.Time{})
	go server.Write(frame[4:])
	n, err := io.ReadFull(g, buf[:len(frame)])
	if err != nil || !bytes.Equal(buf[:n], frame) {
		t.Fatal(n, err)
	}
}

// TestGuardRecovers turns a panic of its own into a refusal, on either side.
func TestGuardRecovers(t *testing.T) {
	defer func(f func(request, byte, byte, wire, *watch) error) { inspectFrame = f }(inspectFrame)
	inspectFrame = func(request, byte, byte, wire, *watch) error { panic("checker") }
	w := newWatch(time.Second, 1)
	_, c, err := through(w, [][]byte{ask(2, opExecute, nil)}, answer(2, opResult, int32Cell(resultVoid)))
	if !errors.Is(err, errGuard) || w.refusal() != errGuard || !c.closed || held(w) != 0 {
		t.Fatal(err, c.closed, held(w))
	}
	w = newWatch(time.Second, 1)
	c = &script{}
	g := newGuard(c, w)
	g.pending = nil
	if _, err := g.Write(ask(2, opExecute, nil)); !errors.Is(err, errGuard) || w.refusal() != errGuard || !c.closed || c.written.Len() != 0 {
		t.Fatal(err, c.closed)
	}
}

// buffered is a connection that still hands out the bytes it holds once
// closed, as a TLS connection may.
type buffered struct{ script }

func (c *buffered) Read(p []byte) (int, error) {
	closed := c.closed
	c.closed = false
	defer func() { c.closed = closed }()
	return c.script.Read(p)
}

// TestGuardReleasesAfterClose releases a frame that arrives whole after
// gocql closed the connection, which gocql never reads.
func TestGuardReleasesAfterClose(t *testing.T) {
	w := newWatch(time.Second, 1)
	c := &buffered{script{pieces: [][]byte{answer(2, opResult, int32Cell(resultVoid))}}}
	g := newGuard(c, w)
	if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if n, err := g.Read(make([]byte, 3)); err != nil || n != 3 || held(w) != 0 {
		t.Fatal(n, err, held(w))
	}
}

// TestGuardCloseReleases releases a frame that gocql will not read.
func TestGuardCloseReleases(t *testing.T) {
	w := newWatch(time.Second, 1)
	c := &script{pieces: [][]byte{answer(2, opResult, int32Cell(resultVoid))}}
	g := newGuard(c, w)
	if _, err := g.Write(ask(2, opExecute, nil)); err != nil {
		t.Fatal(err)
	}
	if n, err := g.Read(make([]byte, 3)); err != nil || n != 3 || held(w) != 4 {
		t.Fatal(n, err, held(w))
	}
	g.Close()
	if held(w) != 0 || !c.closed {
		t.Fatal(held(w), c.closed)
	}
}

// TestWatch keeps one pool's host, refuses dials after a refusal and past
// the connections of an open.
func TestWatch(t *testing.T) {
	host := func(id string) *gocql.HostInfo {
		row := map[string]any{"rpc_address": net.IPv4(10, 0, 0, 1)}
		if id != "" {
			row["host_id"] = id
		}
		h, err := gocql.NewTestHostInfoFromRow(row)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	first, second := "00000000-0000-0000-0000-000000000007", "00000000-0000-0000-0000-000000000008"
	w := newWatch(time.Second, 2)
	if !w.Accept(host("")) || !w.Accept(host(first)) || w.Accept(host(second)) || !w.Accept(host(first)) || !w.Accept(host("")) {
		t.Fatal("filter")
	}
	for range w.dials {
		if err := w.dial(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.dial(); !errors.Is(err, errConnections) || w.dials != 8 {
		t.Fatal(err, w.dials)
	}
	w = newWatch(time.Second, 1)
	w.refuse(errRows)
	w.refuse(errFlags)
	if err := w.dial(); err != errRows || w.refusal() != errRows {
		t.Fatal(err)
	}
	var none *watch
	if none.refusal() != nil {
		t.Fatal("nil watch")
	}
	for _, err := range refusals {
		if !isRefusal(err) {
			t.Fatal(err)
		}
	}
	if isRefusal(errConnections) || isRefusal(queryError) || isRefusal(nil) {
		t.Fatal("not refusals")
	}
}

// pipe returns the ends of a connection whose far end drops what the near
// end writes.
func pipe() (near, far net.Conn) {
	near, far = net.Pipe()
	go io.Copy(io.Discard, far)
	return near, far
}
