package cassandra

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// hostile is a fake Cassandra whose answers a test chooses. It numbers the
// connections it accepts from 1 and answers each request as an ordinary
// server does, unless answer answers it first.
type hostile struct {
	conns atomic.Int32
	// control is the first connection that read system.local by QUERY, as
	// gocql's control connection does.
	control atomic.Int32
	// answer returns the frames that answer a request, or end to close the
	// connection, or neither to answer it as an ordinary server does.
	answer func(s served) (frames []byte, end bool)

	mu      sync.Mutex
	started map[int]bool
}

// served is a request that reached the hostile server.
type served struct {
	conn   int
	op     byte
	stream int16
	// q is the statement of a QUERY or PREPARE, or the id of an EXECUTE,
	// which the server makes the statement.
	q string
	// control marks the first connection that read system.local by QUERY,
	// and started a connection whose handshake ended.
	control, started bool
}

const controlRead = "SELECT * FROM system.local WHERE key='local'"

func (h *hostile) dial(_ context.Context, addr string) (net.Conn, error) {
	if addr != "demo.example:9042" {
		return nil, io.EOF
	}
	a, b := net.Pipe()
	go h.serve(int(h.conns.Add(1)), b)
	return a, nil
}

func (h *hostile) serve(n int, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	for {
		var header [9]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint32(header[5:])))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		s := served{conn: n, op: header[4], stream: int16(binary.BigEndian.Uint16(header[2:]))}
		switch s.op {
		case opQuery, opPrepare:
			s.q = string(body[4 : 4+int(binary.BigEndian.Uint32(body))])
		case opExecute:
			s.q = string(body[2 : 2+int(binary.BigEndian.Uint16(body))])
		}
		if s.op == opQuery && s.q == controlRead {
			h.control.CompareAndSwap(0, int32(n))
		}
		h.mu.Lock()
		s.started = h.started[n]
		if s.op == opStartup {
			if h.started == nil {
				h.started = map[int]bool{}
			}
			h.started[n] = true
		}
		h.mu.Unlock()
		s.control = int(h.control.Load()) == n
		var out []byte
		if h.answer != nil {
			var end bool
			if out, end = h.answer(s); end {
				return
			}
		}
		if out == nil {
			out = ordinary(s)
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

// ordinary answers a request as a plain server of one node does.
func ordinary(s served) []byte {
	b := new(frame)
	op := byte(opResult)
	switch s.op {
	case opOptions:
		op = opSupported
		b.s(1)
		b.text("CQL_VERSION")
		b.s(1)
		b.text("3.0.0")
	case opStartup, opRegister:
		op = opReady
	case opPrepare:
		b.i(resultPrepared)
		b.text(s.q)
		b.i(0)
		types := params(s.q)
		b.i(len(types))
		b.i(0)
		for _, typ := range types {
			b.column("name", typ)
		}
		b.i(0)
		b.i(0)
	default:
		switch q := s.q; {
		case strings.HasPrefix(q, "USE "):
			b.i(resultKeyspace)
			b.text("demo")
		case strings.HasPrefix(q, "SELECT data_center FROM system.local"):
			b.rows(map[string]string{"data_center": "dc1"})
		case strings.HasPrefix(q, "SELECT schema_version FROM system.local"):
			b.resultOf("local", []column{{"schema_version", typeBytes(0xc)}}, nil, 1, func(b *frame, _ int) { cellOf(b, uuidOf(9)) })
		case strings.Contains(q, "system.local"):
			b.Write(localRows())
		case strings.HasPrefix(q, "CREATE TABLE"):
			b.i(resultSchemaChange)
			b.text("CREATED")
			b.text("TABLE")
			b.text("demo")
			b.text("t")
		case strings.HasPrefix(q, "INSERT"):
			b.i(resultVoid)
		default:
			b.rows(nil)
		}
	}
	return answer(s.stream, op, b.Bytes())
}

func uuidOf(n byte) []byte { return append(make([]byte, 15), n) }

// localRows is the system.local of the node whose host id ends in 7, with
// the extra columns given, each holding an empty collection or a null.
func localRows(extra ...column) []byte {
	cols := []column{
		{"key", typeBytes(0xd)}, {"cluster_name", typeBytes(0xd)}, {"data_center", typeBytes(0xd)},
		{"host_id", typeBytes(0xc)}, {"partitioner", typeBytes(0xd)}, {"rack", typeBytes(0xd)},
		{"release_version", typeBytes(0xd)}, {"schema_version", typeBytes(0xc)}, {"tokens", typeBytes(0x22, 0xd)},
		{"truncated_at", typeBytes(0x21, 0xc, 3)},
	}
	b := new(frame)
	b.resultOf("local", append(cols, extra...), nil, 1, func(b *frame, _ int) {
		for _, v := range []string{"local", "demo", "dc1"} {
			cellOf(b, []byte(v))
		}
		cellOf(b, uuidOf(7))
		cellOf(b, []byte("org.apache.cassandra.dht.Murmur3Partitioner"))
		cellOf(b, []byte("rack1"))
		cellOf(b, []byte("4.1.0"))
		cellOf(b, uuidOf(9))
		cellOf(b, collectionCell([]byte("0")))
		cellOf(b, mapCell(uuidOf(1), []byte{1}))
		for _, c := range extra {
			if c.typ[1] == typeMap {
				cellOf(b, int32Cell(0))
			} else {
				cellOf(b, nil)
			}
		}
	})
	return b.Bytes()
}

// peerRows is system.peers with n valid peers, each a host that gocql would
// pool connections to.
func peerRows(n int) []byte {
	cols := []column{
		{"peer", typeBytes(0x10)}, {"data_center", typeBytes(0xd)}, {"host_id", typeBytes(0xc)},
		{"preferred_ip", typeBytes(0x10)}, {"rack", typeBytes(0xd)}, {"release_version", typeBytes(0xd)},
		{"rpc_address", typeBytes(0x10)}, {"schema_version", typeBytes(0xc)}, {"tokens", typeBytes(0x22, 0xd)},
	}
	b := new(frame)
	b.resultOf("peers", cols, nil, n, func(b *frame, i int) {
		addr := []byte{10, 0, byte(i >> 8), byte(i)}
		cellOf(b, addr)
		cellOf(b, []byte("dc1"))
		cellOf(b, append(make([]byte, 12), 1, 0, byte(i>>8), byte(i)))
		cellOf(b, nil)
		cellOf(b, []byte("rack1"))
		cellOf(b, []byte("4.1.0"))
		cellOf(b, addr)
		cellOf(b, uuidOf(9))
		cellOf(b, collectionCell([]byte(fmt.Sprint(i+1))))
	})
	return b.Bytes()
}

// errorBody is the body of an ERROR.
func errorBody(code int, message string) []byte {
	return build(func(b *frame) { b.i(code); b.text(message) })
}

// hostileClient opens a client of the demo connection on h.
func hostileClient(t *testing.T, ctx context.Context, h *hostile) (*client, error) {
	t.Helper()
	cfg := demo()
	s, err := parseSettings(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	w := worker.Session{Dial: h.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	return open(ctx, w, cfg, s, gpp.Limits{MaxRows: 100, MaxCellChars: 4096, MaxResponseBytes: 65536}, false)
}

// TestOrdinaryServerPasses opens a client of the ordinary fake server, which
// reads system.local and system.peers through the guard, and pools
// connections to its one host alone.
func TestOrdinaryServerPasses(t *testing.T) {
	h := &hostile{}
	h.answer = func(s served) ([]byte, bool) {
		if s.op == opQuery && strings.Contains(s.q, "system.peers") {
			// Peers that gocql would pool connections to, but for the host
			// filter.
			return answer(s.stream, opResult, peerRows(3)), false
		}
		return nil, false
	}
	c, err := hostileClient(t, t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	rows, err := c.read("SELECT * FROM system.local", 1)
	if err != nil || len(rows) != 1 || str(rows[0]["cluster_name"]) != "demo" {
		t.Fatal(rows, err)
	}
	if n := h.conns.Load(); n != 2 || c.watch.refusal() != nil {
		t.Fatal(n, c.watch.refusal())
	}
}

// TestVersionMismatch says that the server speaks another version of the
// protocol, which it says with an ERROR in a version of its own, and dials
// no more.
func TestVersionMismatch(t *testing.T) {
	h := &hostile{answer: func(s served) ([]byte, bool) {
		body := errorBody(0x000A, "Invalid or unsupported protocol version (4); supported versions are (3/v3)")
		return head(0x83, 0, s.stream, opError, body), false
	}}
	cfg := demo()
	w := worker.Session{Dial: h.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	r := testConnection(t.Context(), w, gpp.TestParams{Connection: cfg})
	if r.OK || r.Error == nil || r.Error.Message != errVersion.Error() || h.conns.Load() != 1 {
		t.Fatal(r.Error, h.conns.Load())
	}
}

// TestRefusalsReachTheCaller reports what the server did wrong on a read,
// and an unknown outcome on a change whose answer the guard refused.
func TestRefusalsReachTheCaller(t *testing.T) {
	var hostileAnswers atomic.Bool
	// flagged names the statement whose answer comes compressed.
	var flagged atomic.Value
	flagged.Store("")
	h := &hostile{answer: func(s served) ([]byte, bool) {
		if s.op == opExecute && s.q == flagged.Load() {
			return head(0x84, 0x01, s.stream, opResult, int32Cell(resultVoid)), false
		}
		if !hostileAnswers.Load() || s.op != opExecute || !strings.Contains(s.q, "demo.records") {
			return nil, false
		}
		// One million rows of no column.
		return answer(s.stream, opResult, build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1_000_000) })), false
	}}
	d := Drivers()["cassandra"]
	cfg := demo()
	w := worker.Session{Dial: h.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	limits := gpp.Limits{MaxRows: 100, MaxCellChars: 4096, MaxResponseBytes: 65536}
	args := raw(object{"statement": "INSERT INTO demo.records (name) VALUES (?)", "values": []any{"Ada"}})
	approved, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: cfg, Call: gpp.ToolCall{Tool: execute, Arguments: args}, Limits: limits})
	if err != nil || approved.Preview == nil {
		t.Fatal(approved, err)
	}
	hostileAnswers.Store(true)
	_, err = d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: cfg, Tool: execute, Arguments: args, Limits: limits, Approved: true, ApprovalID: "yes", ApprovedPayload: approved.Preview.Payload})
	if !errors.Is(err, unknown) {
		t.Fatal(err)
	}
	read := raw(object{"statement": "SELECT * FROM demo.records WHERE name=?", "values": []any{"Ada"}})
	_, err = d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: cfg, Tool: query, Arguments: read, Limits: limits})
	if !errors.Is(err, errRows) {
		t.Fatal(err)
	}
	hostileAnswers.Store(false)
	for _, tc := range []struct{ q, code string }{
		// The read of the data center when opening: the open says why it
		// failed.
		{"SELECT data_center FROM system.local", "cassandra.unreachable"},
		// The probe of the connection test, once open: it says what the
		// server did rather than that it did not answer.
		{"SELECT * FROM system.local", "cassandra.probe"},
	} {
		flagged.Store(tc.q)
		if r := testConnection(t.Context(), w, gpp.TestParams{Connection: cfg}); r.OK || r.Error == nil || r.Error.Code != tc.code || r.Error.Message != errFlags.Error() {
			t.Fatal(tc.q, r.Error)
		}
	}
}

// TestSchemaChangesPass passes a DDL statement, its schema change and the
// schema agreement that follows.
func TestSchemaChangesPass(t *testing.T) {
	h := &hostile{}
	d := Drivers()["cassandra"]
	cfg := demo()
	w := worker.Session{Dial: h.dial, Secret: func(context.Context, string) (string, error) { return "demo-password", nil }}
	limits := gpp.Limits{MaxRows: 100, MaxCellChars: 4096, MaxResponseBytes: 65536}
	args := raw(object{"statement": "CREATE TABLE demo.t (k int PRIMARY KEY)"})
	approved, err := d.Prepare(t.Context(), w, gpp.PrepareParams{Connection: cfg, Call: gpp.ToolCall{Tool: execute, Arguments: args}, Limits: limits})
	if err != nil || approved.Preview == nil {
		t.Fatal(approved, err)
	}
	out, err := d.Execute(t.Context(), w, gpp.ExecuteParams{Connection: cfg, Tool: execute, Arguments: args, Limits: limits, Approved: true, ApprovalID: "yes", ApprovedPayload: approved.Preview.Payload})
	if err != nil || !bytes.Contains(out.StructuredContent, []byte(`"committed":true`)) || !bytes.Contains(out.StructuredContent, []byte(`"schemaInAgreement":true`)) {
		t.Fatal(string(out.StructuredContent), err)
	}
}

// TestSchemaAgreementRows refuses rows of no column that a server announces
// a million of while gocql awaits schema agreement, where its generic
// decoding would build each.
func TestSchemaAgreementRows(t *testing.T) {
	var hostileAnswers atomic.Bool
	var peers atomic.Int32
	h := &hostile{answer: func(s served) ([]byte, bool) {
		if hostileAnswers.Load() && s.op == opQuery && strings.Contains(s.q, "system.peers") {
			peers.Add(1)
			return answer(s.stream, opResult, build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1_000_000) })), false
		}
		return nil, false
	}}
	c, err := hostileClient(t, t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	hostileAnswers.Store(true)
	n := allocated(func() {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		c.session.Query("CREATE TABLE demo.t (k int PRIMARY KEY)").ExecContext(ctx)
	})
	if c.watch.refusal() != errRows || peers.Load() == 0 || n > 8<<20 {
		t.Fatal(c.watch.refusal(), peers.Load(), n)
	}
}

// scenarioEnv names the scenario that a child process of the test binary
// plays: one whose failure would end the process from one of gocql's own
// goroutines.
const scenarioEnv = "GRAI_CASSANDRA_GUARD_SCENARIO"

// scenarioResult is what a child reports.
type scenarioResult struct {
	Conns   int    `json:"conns"`
	Refusal string `json:"refusal"`
	// Controls counts distinct connections that read system.local by QUERY.
	Controls int `json:"controls"`
	// Peers reports that the server sent the peers after closing the
	// control connection.
	Peers bool `json:"peers"`
}

// TestDriverGoroutines plays each scenario in a child process, which must
// end well, and counts the connections it made.
func TestDriverGoroutines(t *testing.T) {
	if os.Getenv(scenarioEnv) != "" {
		t.Skip("plays the scenarios in child processes")
	}
	for _, tc := range []struct {
		name  string
		conns int
		want  error
	}{
		// The control connection's heartbeat fails, and the control
		// connection that replaces it reads a system.local whose type
		// gocql's generic decoding cannot build: a map with keys that Go
		// cannot compare. gocql reads it in the heartbeat's goroutine.
		{"heartbeat-error-blob-keys", 3, errSystemTypes},
		{"heartbeat-error-inet-keys", 3, errSystemTypes},
		// The server closes the control connection, and the one that
		// replaces it reads system.peers with 40 valid peers, which gocql
		// would pool connections to.
		// Count pool connections only: both the failed heartbeat and
		// HandleError can reconnect the control connection. They may
		// overlap (one reconnect) or run in sequence (two).
		{"closed-control-peers", 1, nil},
		// The server answers heartbeats with READY, on which gocql panics
		// in each connection's heartbeat goroutine.
		{"heartbeat-ready", 2, errAnswer},
		// Each answer of siteCases, to a read of GRAI or to gocql's own
		// read of system.local, one open each.
		{"sites", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestScenarioChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), scenarioEnv+"="+tc.name)
			cmd.WaitDelay = 5 * time.Second
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, tailOf(out))
			}
			if tc.name == "sites" {
				checkSites(t, out)
				return
			}
			var r scenarioResult
			for line := range strings.Lines(string(out)) {
				if v, ok := strings.CutPrefix(line, "scenario "); ok {
					if err := json.Unmarshal([]byte(v), &r); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := ""
			if tc.want != nil {
				want = tc.want.Error()
			}
			conns := r.Conns
			if tc.name == "closed-control-peers" {
				if r.Controls < 2 || r.Controls > 3 {
					t.Fatalf("unexpected number of control connections: %+v", r)
				}
				conns -= r.Controls
			}
			if conns != tc.conns || r.Refusal != want || r.Peers != (tc.name == "closed-control-peers") {
				t.Fatalf("%+v\n%s", r, tailOf(out))
			}
		})
	}
}

// tailOf returns the end of a child's output.
func tailOf(out []byte) []byte { return out[max(0, len(out)-4096):] }

// TestScenarioChild plays the scenario that scenarioEnv names.
func TestScenarioChild(t *testing.T) {
	name := os.Getenv(scenarioEnv)
	if name == "" {
		t.Skip("runs in a child process of TestDriverGoroutines")
	}
	h := &hostile{}
	var done atomic.Bool
	var controls sync.Map
	switch name {
	case "heartbeat-error-blob-keys", "heartbeat-error-inet-keys":
		odd := column{"odd", typeBytes(typeMap, typeBlob, 9)}
		if name == "heartbeat-error-inet-keys" {
			odd = column{"odd", typeBytes(typeMap, typeInet, 0xd)}
		}
		h.answer = func(s served) ([]byte, bool) {
			switch {
			case s.op == opOptions && s.control && s.started:
				return answer(s.stream, opError, errorBody(0x1001, "overloaded")), false
			case s.op == opQuery && s.q == controlRead && !s.control:
				return answer(s.stream, opResult, localRows(odd)), false
			}
			return nil, false
		}
	case "closed-control-peers":
		var closed atomic.Bool
		h.answer = func(s served) ([]byte, bool) {
			switch {
			case s.op == opQuery && s.q == controlRead:
				controls.Store(s.conn, true)
			case s.op == opOptions && s.control && s.started:
				closed.Store(true)
				return nil, true
			case s.op == opQuery && strings.Contains(s.q, "system.peers") && closed.Load():
				done.Store(true)
				return answer(s.stream, opResult, peerRows(40)), false
			}
			return nil, false
		}
	case "sites":
		for _, sc := range siteCases() {
			r := siteResult{Name: sc.name}
			r.Alloc = allocated(func() { r.Error = playSite(t, sc) })
			b, _ := json.Marshal(r)
			fmt.Printf("site %s\n", b)
		}
		return
	case "heartbeat-ready":
		h.answer = func(s served) ([]byte, bool) {
			if s.op == opOptions && s.started {
				return answer(s.stream, opReady, nil), false
			}
			return nil, false
		}
	default:
		t.Fatal(name)
	}
	c, err := hostileClient(t, t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && !done.Load() && c.watch.refusal() == nil; {
		time.Sleep(20 * time.Millisecond)
	}
	// Whatever would dial or fail next has a heartbeat's time to.
	time.Sleep(2 * time.Second)
	c.session.Close()
	r := scenarioResult{Conns: int(h.conns.Load()), Peers: done.Load()}
	controls.Range(func(_, _ any) bool {
		r.Controls++
		return true
	})
	if err := c.watch.refusal(); err != nil {
		r.Refusal = err.Error()
	}
	b, _ := json.Marshal(r)
	fmt.Printf("scenario %s\n", b)
}

// siteCase is an answer that gocql mishandles at a site of its code: a
// panic, an allocation of the size the answer announces, or work that grows
// faster than the answer.
type siteCase struct {
	name string
	// control answers gocql's own read of system.local, prepare the PREPARE
	// of a read of GRAI and otherwise the EXECUTE of that read.
	control, prepare bool
	frame            func(stream int16) []byte
	want             error
}

func siteCases() []siteCase {
	rows := func(types ...[]byte) func(int16) []byte {
		return func(stream int16) []byte { return answer(stream, opResult, rowsBody(0, nil, types, nil)) }
	}
	local := func(body []byte) func(int16) []byte {
		return func(stream int16) []byte { return answer(stream, opResult, body) }
	}
	header := func(op byte, length uint32) func(int16) []byte {
		return func(stream int16) []byte {
			return binary.BigEndian.AppendUint32([]byte{0x84, 0, byte(uint16(stream) >> 8), byte(stream), op}, length)
		}
	}
	nested := make([]byte, 0, 20004)
	for range 10000 {
		nested = append(nested, 0, typeList)
	}
	nested = append(nested, 0, 9)
	list := marshalPrefix + "ListType("
	return []siteCase{
		{name: "frame over 65 MiB", frame: header(opResult, maxResult+1), want: errFrameTooLarge},
		{name: "error over 1 MiB", frame: header(opError, maxAnswer+1), want: errFrameTooLarge},
		{name: "negative frame length", frame: header(opResult, 0xffffffff), want: errFrameTooLarge},
		{name: "trace not asked for", frame: func(stream int16) []byte { return head(0x84, flagTracing, stream, opResult, make([]byte, 3)) }, want: errProtocol},
		{name: "event", frame: func(stream int16) []byte {
			return append(answer(-1, 0x0C, build(func(b *frame) { b.text("BOGUS_CHANGE") })), answer(stream, opResult, int32Cell(resultVoid))...)
		}, want: errUnasked},
		{name: "compressed", frame: func(stream int16) []byte { return head(0x84, 0x01, stream, opResult, int32Cell(resultVoid)) }, want: errFlags},
		{name: "a million rows of no column", frame: local(build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1_000_000) })), want: errRows},
		{name: "rows not backed", frame: func(stream int16) []byte {
			b := rowsBody(0, nil, [][]byte{typeBytes(9)}, nil)
			return answer(stream, opResult, append(b[:len(b)-4], int32Cell(1_000_000)...))
		}, want: errRows},
		{name: "primary keys", prepare: true, frame: local(build(func(b *frame) {
			b.i(resultPrepared)
			b.text("id")
			b.i(0)
			b.i(0)
			b.i(-1)
		})), want: errProtocol},
		{name: "type name out of order", frame: rows(customType(marshalPrefix + "TupleType(" + marshalPrefix + "Int32Type)x(y)")), want: errTypeName},
		{name: "types 10,000 deep", frame: rows(nested), want: errTooComplex},
		{name: "UDT of 65,535 fields", frame: rows(build(func(b *frame) { b.s(typeUDT); b.text("demo"); b.text("p"); b.s(0xffff) })), want: errProtocol},
		{name: "tuple of 65,535 elements", frame: rows(typeBytes(typeTup, 0xffff)), want: errProtocol},
		{name: "vector of 70,000 dimensions", frame: rows(customType(marshalPrefix + "VectorType(" + marshalPrefix + "FloatType,70000)")), want: errVector},
		{name: "type name splitting", frame: rows(customType(marshalPrefix + "TupleType(" + list + strings.Repeat("a", 40000) + "))")), want: errTooComplex},
		{name: "warnings", frame: func(stream int16) []byte {
			return head(0x84, flagWarning, stream, opResult, append([]byte{0xff, 0xff, 0, 0}, int32Cell(resultVoid)...))
		}, want: errProtocol},
		{name: "schema change to a read", frame: local(build(func(b *frame) {
			b.i(resultSchemaChange)
			b.text("CREATED")
			b.text("KEYSPACE")
			b.text("demo")
		})), want: errSchemaChange},
		{name: "keyspace to a read", frame: local(build(func(b *frame) { b.i(resultKeyspace); b.text("demo") })), want: errAnswer},
		{name: "system.local map of blob keys", control: true, frame: local(localRows(column{"odd", typeBytes(typeMap, typeBlob, 9)})), want: errSystemTypes},
		{name: "system.local map of inet keys", control: true, frame: local(localRows(column{"odd", typeBytes(typeMap, typeInet, 0xd)})), want: errSystemTypes},
		{name: "system.local list count", control: true, frame: local(rowsBody(0, nil, [][]byte{typeBytes(typeSet, 0xd)}, [][][]byte{{int32Cell(-1)}})), want: errProtocol},
		{name: "system.local of a million rows of no column", control: true, frame: local(build(func(b *frame) { b.i(resultRows); b.i(0); b.i(0); b.i(1_000_000) })), want: errRows},
		{name: "system.local in pages", control: true, frame: local(rowsBody(0, []byte{1}, [][]byte{typeBytes(0xd)}, [][][]byte{{[]byte("local")}})), want: errSystemRows},
	}
}

// siteResult is what a child reports of a siteCase: the error of the read
// or of the open, and the bytes allocated meanwhile.
type siteResult struct {
	Name  string `json:"name"`
	Error string `json:"error"`
	Alloc uint64 `json:"alloc"`
}

// playSite opens a client of a server that answers as sc says, and returns
// the error of the open, or of a read.
func playSite(t *testing.T, sc siteCase) string {
	h := &hostile{answer: func(s served) ([]byte, bool) {
		ours := strings.Contains(s.q, "demo.records") && (sc.prepare && s.op == opPrepare || !sc.prepare && s.op == opExecute)
		if sc.control && s.op == opQuery && s.q == controlRead || !sc.control && ours {
			return sc.frame(s.stream), false
		}
		return nil, false
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := hostileClient(t, ctx, h)
	if err != nil {
		return err.Error()
	}
	defer c.session.Close()
	_, err = c.read("SELECT * FROM demo.records", 10)
	return fmt.Sprint(err)
}

// checkSites checks what the sites child reports: each answer refused for
// its reason, without allocating what it announced.
func checkSites(t *testing.T, out []byte) {
	results := map[string]siteResult{}
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(line, "site "); ok {
			var r siteResult
			if err := json.Unmarshal([]byte(v), &r); err != nil {
				t.Fatal(err)
			}
			results[r.Name] = r
		}
	}
	for _, sc := range siteCases() {
		r, ok := results[sc.name]
		if !ok || r.Error != sc.want.Error() || r.Alloc > 8<<20 {
			t.Errorf("%s: %+v", sc.name, r)
		}
	}
}
