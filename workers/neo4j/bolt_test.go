package neo4j

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/neo4j/neo4j-go-driver/v6/neo4j/config"
)

// ps writes PackStream values for tests.
type ps struct{ bytes.Buffer }

func (p *ps) raw(b ...byte) *ps { p.Write(b); return p }

// sized writes a marker for n items: tiny form when tiny is set and n < 16.
func (p *ps) sized(tiny, wide byte, n int) *ps {
	switch {
	case tiny != 0 && n < 16:
		return p.raw(tiny + byte(n))
	case n < 1<<8:
		return p.raw(wide, byte(n))
	case n < 1<<16:
		return p.raw(wide+1, byte(n>>8), byte(n))
	}
	return p.raw(wide + 2).raw(binary.BigEndian.AppendUint32(nil, uint32(n))...)
}
func (p *ps) str(s string) *ps       { p.sized(0x80, 0xD0, len(s)); p.WriteString(s); return p }
func (p *ps) bin(b []byte) *ps       { p.sized(0, 0xCC, len(b)); p.Write(b); return p }
func (p *ps) list(n int) *ps         { return p.sized(0x90, 0xD4, n) }
func (p *ps) dict(n int) *ps         { return p.sized(0xA0, 0xD8, n) }
func (p *ps) st(n int, tag byte) *ps { return p.raw(0xB0+byte(n), tag) }
func (p *ps) null() *ps              { return p.raw(0xC0) }
func (p *ps) float(f float64) *ps {
	return p.raw(0xC1).raw(binary.BigEndian.AppendUint64(nil, math.Float64bits(f))...)
}
func (p *ps) boolean(v bool) *ps {
	if v {
		return p.raw(0xC3)
	}
	return p.raw(0xC2)
}
func (p *ps) strs(s ...string) *ps {
	p.list(len(s))
	for _, x := range s {
		p.str(x)
	}
	return p
}

// int writes v in its shortest form.
func (p *ps) int(v int64) *ps {
	switch {
	case v >= -16 && v < 128:
		return p.raw(byte(v))
	case v >= math.MinInt8 && v <= math.MaxInt8:
		return p.raw(0xC8, byte(v))
	case v >= math.MinInt16 && v <= math.MaxInt16:
		return p.raw(0xC9).raw(binary.BigEndian.AppendUint16(nil, uint16(v))...)
	case v >= math.MinInt32 && v <= math.MaxInt32:
		return p.raw(0xCA).raw(binary.BigEndian.AppendUint32(nil, uint32(v))...)
	}
	return p.raw(0xCB).raw(binary.BigEndian.AppendUint64(nil, uint64(v))...)
}

// build returns what f writes.
func build(f func(p *ps)) []byte {
	var p ps
	f(&p)
	return p.Bytes()
}

// recordOf returns a RECORD of the given values.
func recordOf(values ...[]byte) []byte {
	return build(func(p *ps) {
		p.st(1, msgRecord).list(len(values))
		for _, v := range values {
			p.Write(v)
		}
	})
}

// meta returns a SUCCESS or FAILURE of n entries that f writes.
func meta(tag byte, n int, f func(p *ps)) []byte {
	return build(func(p *ps) {
		p.st(1, tag).dict(n)
		if f != nil {
			f(p)
		}
	})
}

// chunk frames msg in chunks of at most size bytes and ends it.
func chunk(msg []byte, size int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(len(msg), size, maxChunk)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return append(out, 0, 0)
}

// framed frames each message in chunks of at most size bytes.
func framed(size int, msgs ...[]byte) []byte {
	var out []byte
	for _, m := range msgs {
		out = append(out, chunk(m, size)...)
	}
	return out
}

// messages splits what reached the driver into its messages, dropping
// keep-alives, and returns the bytes of a last message that never ended.
// It fails the test on a chunk the driver could not read.
func messages(t testing.TB, b []byte) ([][]byte, []byte) {
	t.Helper()
	var msgs [][]byte
	var cur []byte
	for len(b) > 0 {
		if len(b) < 2 {
			t.Fatalf("a chunk header was cut")
		}
		n := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if n == 0 {
			if cur != nil {
				msgs = append(msgs, cur)
				cur = nil
			}
			continue
		}
		if len(b) < n {
			return msgs, append(cur, b...)
		}
		cur = append(cur, b[:n]...)
		b = b[n:]
	}
	return msgs, cur
}

// legacy is a handshake answer that selects a version.
func legacy(major, minor byte) []byte { return []byte{0, 0, minor, major} }

// run passes a server stream through a new guard and returns what reached
// the driver, the guard and what ended the stream.
func run(stream ...[]byte) ([]byte, *guard, error) {
	g := newGuard()
	var out bytes.Buffer
	err := g.pass(&out, bytes.NewReader(bytes.Join(stream, nil)))
	return out.Bytes(), g, err
}

// refusal passes msgs, each in one chunk, after a handshake for the version
// and returns the guard's refusal, or nil.
func refusal(major, minor byte, msgs ...[]byte) error {
	_, g, _ := run(legacy(major, minor), framed(maxChunk, msgs...))
	return g.refusal()
}

// spent returns the modeled heap a guard charged.
func spent(g *guard) int64 { return maxCallCost - g.cost.Load() }

// boltServer is a fake Neo4j. It answers the handshake with handshake (Bolt
// 5.4 if nil), HELLO with hello and a RUN with answer(statement). The PULL
// that follows gets every message answer returned for it, a DISCARD only the
// last.
type boltServer struct {
	handshake []byte
	hello     []byte
	answer    func(statement string) (run []byte, pull [][]byte)
	// frame frames each message the server sends, in whole chunks if nil.
	frame func(msg []byte) []byte
	// confirm receives the driver's manifest confirmation, then the
	// connection ends.
	confirm chan []byte
	addr    string
	mu      sync.Mutex
	conns   []net.Conn
	commits int
}

func (f *boltServer) start(t testing.TB) *boltServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	t.Cleanup(func() {
		ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

// readMessage reads one message the driver sent.
func readMessage(r io.Reader) ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint16(h[:])
		if n == 0 {
			if len(msg) > 0 {
				return msg, nil
			}
			continue
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		msg = append(msg, b...)
	}
}

// statementOf returns the statement of a RUN message.
func statementOf(msg []byte) string {
	if len(msg) < 4 {
		return ""
	}
	m, b := msg[2], msg[3:]
	n := 0
	switch {
	case m >= 0x80 && m <= 0x8F:
		n = int(m & 0x0F)
	case m == 0xD0 && len(b) >= 1:
		n, b = int(b[0]), b[1:]
	case m == 0xD1 && len(b) >= 2:
		n, b = int(binary.BigEndian.Uint16(b)), b[2:]
	}
	return string(b[:min(n, len(b))])
}

func (f *boltServer) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var hs [20]byte
	if _, err := io.ReadFull(c, hs[:]); err != nil {
		return
	}
	answer := f.handshake
	if answer == nil {
		answer = legacy(5, 4)
	}
	if _, err := c.Write(answer); err != nil {
		return
	}
	if answer[3] == 0xFF && answer[2] == 0x01 {
		var confirm [5]byte
		n, _ := io.ReadFull(c, confirm[:])
		if f.confirm != nil {
			f.confirm <- confirm[:n]
			return
		}
	}
	var pending [][]byte
	for {
		msg, err := readMessage(c)
		if err != nil || len(msg) < 2 {
			return
		}
		var out [][]byte
		switch msg[1] {
		case 0x01: // HELLO
			hello := f.hello
			if hello == nil {
				hello = meta(msgSuccess, 2, func(p *ps) { p.str("server").str("Neo4j/5.26.0").str("connection_id").str("bolt-1") })
			}
			out = [][]byte{hello}
		case 0x02: // GOODBYE
			return
		case 0x10: // RUN
			run, pull := f.reply(statementOf(msg))
			out, pending = [][]byte{run}, pull
		case 0x3F, 0x2F: // PULL, DISCARD
			out, pending = pending, nil
			if len(out) == 0 {
				out = [][]byte{meta(msgSuccess, 1, func(p *ps) { p.str("type").str("r") })}
			} else if msg[1] == 0x2F {
				out = out[len(out)-1:]
			}
		case 0x12: // COMMIT
			f.mu.Lock()
			f.commits++
			f.mu.Unlock()
			out = [][]byte{meta(msgSuccess, 1, func(p *ps) { p.str("bookmark").str("b:1") })}
		default: // LOGON, BEGIN, ROLLBACK, RESET, TELEMETRY
			out = [][]byte{meta(msgSuccess, 0, nil)}
		}
		for _, m := range out {
			if bytes.Equal(m, hugeRow) {
				if writeRecord(c, 66<<20, true) != nil {
					return
				}
				continue
			}
			var framed []byte
			if f.frame != nil {
				framed = f.frame(m)
			} else {
				framed = chunk(m, maxChunk)
			}
			if _, err := c.Write(framed); err != nil {
				return
			}
		}
	}
}

func (f *boltServer) reply(statement string) ([]byte, [][]byte) {
	if f.answer != nil {
		return f.answer(statement)
	}
	return answering([]string{"x"})(statement)
}

// answering answers a RUN with fields and its PULL with the messages given
// and a SUCCESS of a read. An EXPLAIN gets that SUCCESS alone.
func answering(fields []string, msgs ...[]byte) func(string) ([]byte, [][]byte) {
	return func(statement string) ([]byte, [][]byte) {
		run := meta(msgSuccess, 2, func(p *ps) { p.str("fields").strs(fields...).str("t_first").int(1) })
		end := meta(msgSuccess, 1, func(p *ps) { p.str("type").str("r") })
		if len(statement) >= 7 && statement[:7] == "EXPLAIN" {
			return run, [][]byte{end}
		}
		return run, append(append([][]byte(nil), msgs...), end)
	}
}

// session dials the fake server whatever address the worker asks for.
func (f *boltServer) session() worker.Session {
	return worker.Session{
		Secret: func(context.Context, string) (string, error) { return "secret", nil },
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", f.addr)
			if err != nil {
				dialFailures.Add(1)
			}
			return c, err
		},
	}
}

// dialFailures counts the relay's dials to fake servers that failed, which a
// fuzzer that opens connections fast enough to run out of ports can cause.
var dialFailures atomic.Int64

var testLimits = gpp.Limits{MaxRows: 100, MaxCellChars: 256, MaxResponseBytes: 1 << 20}

// guarded opens a worker client to the fake server through the guarded relay.
func (f *boltServer) guarded(t testing.TB) *client {
	t.Helper()
	c, done := f.open(t)
	t.Cleanup(done)
	return c
}

// open opens a worker client to the fake server through the guarded relay
// and returns it with the function that closes it.
func (f *boltServer) open(t testing.TB) (*client, func()) {
	t.Helper()
	s, err := parseSettings(demo())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	c, err := open(ctx, f.session(), s, testLimits, "")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	return c, func() { c.close(); cancel() }
}

// direct opens the driver to the fake server without the relay or the guard.
func (f *boltServer) direct(t testing.TB) bolt.Driver {
	t.Helper()
	d, err := bolt.NewDriver("bolt://"+f.addr, bolt.BasicAuth("tester", "secret", ""), func(c *config.Config) {
		c.MaxConnectionPoolSize = 1
		c.MaxTransactionRetryTime = 0
		c.TelemetryDisabled = true
		c.SocketConnectTimeout = 5 * time.Second
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close(context.Background()) })
	return d
}

// fetched is what the driver returned for one read.
type fetched struct {
	keys    []string
	records [][]any
	summary bolt.ResultSummary
	err     error
}

// read runs statement in a read transaction and keeps what the driver returns.
func read(ctx context.Context, d bolt.Driver, database, statement string) fetched {
	var out fetched
	s := d.NewSession(ctx, bolt.SessionConfig{DatabaseName: database, AccessMode: bolt.AccessModeRead, FetchSize: 1000})
	defer s.Close(ctx)
	tx, err := s.BeginTransaction(ctx)
	if err != nil {
		out.err = err
		return out
	}
	defer tx.Close(ctx)
	r, err := tx.Run(ctx, statement, nil)
	if err != nil {
		out.err = err
		return out
	}
	if out.keys, err = r.Keys(); err != nil {
		out.err = err
		return out
	}
	for r.Next(ctx) {
		out.records = append(out.records, r.Record().Values)
	}
	out.summary, out.err = r.Consume(ctx)
	return out
}

// allocated returns the bytes f allocates, all goroutines included.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// heap returns the live heap after a collection.
func heap() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// lookupThrough runs one read through a guarded client to f and returns the
// guard, the bytes the call allocated and the call's error.
func lookupThrough(t testing.TB, f *boltServer) (*guard, uint64, error) {
	t.Helper()
	var err error
	var g *guard
	used := allocated(func() {
		c, done := f.open(t)
		g = c.guard
		_, _, err = c.lookup("demo", "test", "RETURN 1 AS x", nil, 10)
		done()
	})
	return g, used, err
}

// public reports whether err is one the worker shows as it is.
func public(err error) bool {
	var p worker.PublicError
	return errors.As(err, &p)
}
