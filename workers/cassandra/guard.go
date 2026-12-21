package cassandra

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/worker"
)

// The guard sits between gocql and the connection that GRAI dials, above
// GRAI's TLS. It hands gocql only whole frames that answer a request gocql
// sent, fit GRAI's limits, and hold every count, length, type and flag that
// gocql trusts before it reads the bytes behind them.
//
// gocql v2.2.0 allocates the length a frame announces before the body
// arrives. In its own goroutines, where nothing recovers, it panics on an
// event of an unknown type, a heartbeat answered by something other than
// SUPPORTED or an error, a negative primary key count, and a custom type name
// whose brackets do not nest. It reads types recursively without a bound. It
// decodes the rows of its own reads of system.local and system.peers
// generically, where a map whose key Go cannot compare panics and an
// unchecked count allocates without a bound, and its control connection runs
// those reads again whenever it reconnects. It starts a pool of connections
// for every host that system.peers lists, and GRAI's dialer sends them all to
// the one address of the connection.

const (
	// maxResult bounds the body of a RESULT: 64 MiB of rows, as the SQL
	// worker reads, and 1 MiB for the rest. gocql reads frames of up to 256
	// MiB.
	maxResult = 64<<20 + 1<<20
	// maxAnswer bounds the body of any other answer: an error, SUPPORTED,
	// READY or a step of the login, a few hundred bytes from a real server.
	maxAnswer = 1 << 20
	// maxHeld bounds the frame bodies that the guards of one open hold at
	// once, read and not yet handed to gocql: two of the largest. A body
	// handed to gocql no longer counts, so a call may read any number of
	// frames in turn.
	maxHeld = 2 * maxResult
	// maxTypeNodes and maxTypeDepth bound the types that one frame describes,
	// custom type names included, and so the columns of a result: gocql reads
	// types recursively and allocates for each element of a UDT or tuple
	// before it reads it.
	maxTypeNodes = 1 << 16
	maxTypeDepth = 64
	// maxDims bounds the dimensions of a vector type.
	maxDims = 1 << 16
	// maxParseWork bounds the bytes that gocql copies to split the custom
	// type names of one frame, which it builds one character at a time.
	maxParseWork = 1 << 26
	// maxSystemHeap bounds the heap that gocql's generic decoding of one
	// answer to its read of system.local or system.peers takes, as the guard
	// models it, at jsonbudget.MaxCost.
	maxSystemHeap = 256 << 20
	// maxUnprepared bounds the UNPREPARED errors of one open: gocql prepares
	// the statement again and retries it by recursion, without a bound.
	maxUnprepared = 16
	// statementPrefix bounds the bytes of a QUERY that the guard keeps to
	// tell what kind of statement it carries.
	statementPrefix = 64 << 10
)

// Opcodes of the native protocol.
const (
	opError         = 0x00
	opStartup       = 0x01
	opReady         = 0x02
	opAuthenticate  = 0x03
	opOptions       = 0x05
	opSupported     = 0x06
	opQuery         = 0x07
	opResult        = 0x08
	opPrepare       = 0x09
	opExecute       = 0x0A
	opRegister      = 0x0B
	opBatch         = 0x0D
	opAuthChallenge = 0x0E
	opAuthResponse  = 0x0F
	opAuthSuccess   = 0x10
)

// Header flags that an answer may carry. GRAI asks for neither compression
// nor beta frames.
const (
	flagTracing = 0x02
	flagPayload = 0x04
	flagWarning = 0x08
)

// Kinds of RESULT.
const (
	resultVoid         = 1
	resultRows         = 2
	resultKeyspace     = 3
	resultPrepared     = 4
	resultSchemaChange = 5
)

// answers lists, for each request opcode, the opcodes that may answer it.
var answers = map[byte][]byte{
	opStartup:      {opReady, opAuthenticate, opError},
	opOptions:      {opSupported, opError},
	opQuery:        {opResult, opError},
	opPrepare:      {opResult, opError},
	opExecute:      {opResult, opError},
	opBatch:        {opResult, opError},
	opRegister:     {opReady, opError},
	opAuthResponse: {opAuthChallenge, opAuthSuccess, opError},
}

// Each refusal says what Cassandra did. The guard closes the connection, so
// gocql fails whatever waits on it, and GRAI reports the first refusal of the
// open instead of the driver's text.
var (
	errFrameTooLarge = worker.PublicError("Cassandra sent a frame larger than GRAI reads (65 MiB of rows, 1 MiB for other answers), so GRAI closed the connection.")
	errHeld          = worker.PublicError("Cassandra sent more data at once than GRAI holds for one call (130 MiB), so GRAI closed the connection.")
	errUnasked       = worker.PublicError("Cassandra sent a frame that answers no request of GRAI, such as an event GRAI did not register for, so GRAI closed the connection.")
	errAnswer        = worker.PublicError("Cassandra answered a request with an answer of another kind, so GRAI closed the connection.")
	errSchemaChange  = worker.PublicError("Cassandra answered a statement that changes no schema with a schema change, so GRAI closed the connection.")
	errVersion       = worker.PublicError("The server does not speak version 4 of the Cassandra native protocol, which GRAI asks for. Check that the contact points lead to Cassandra 2.2 or later.")
	errFlags         = worker.PublicError("Cassandra sent a compressed, beta or otherwise flagged frame that GRAI did not ask for, so GRAI closed the connection.")
	errProtocol      = worker.PublicError("Cassandra sent an answer that breaks the native protocol, so GRAI closed the connection.")
	errRows          = worker.PublicError("Cassandra announced more rows than its answer holds, so GRAI closed the connection.")
	errTooComplex    = worker.PublicError("Cassandra described a result with types nested more than 64 deep or more than 65,536 type entries, so GRAI closed the connection.")
	errTypeName      = worker.PublicError("Cassandra described a column with a malformed custom type name, so GRAI closed the connection.")
	errVector        = worker.PublicError("Cassandra described a vector of no dimension or of more than 65,536, so GRAI closed the connection.")
	errSystemTypes   = worker.PublicError("Cassandra described system.local or system.peers with column types that the driver cannot read there, so GRAI closed the connection.")
	errSystemRows    = worker.PublicError("Cassandra sent system.local or system.peers rows that the driver would hold in more than one page or 256 MiB, so GRAI closed the connection.")
	errUnprepared    = worker.PublicError("Cassandra asked GRAI to prepare statements again more than 16 times in one call, so GRAI closed the connection.")
	errSlow          = worker.PublicError("Cassandra did not send the rest of an answer within the statement timeout, so GRAI closed the connection.")
	errGuard         = worker.PublicError("GRAI could not check an answer from Cassandra, so it closed the connection.")
	// errConnections is not a refusal: the call goes on with the connections
	// it has.
	errConnections = worker.PublicError("Cassandra closed GRAI's connections more often than GRAI reconnects in one call.")
)

// refusals lists the refusals of the guard.
var refusals = []error{errFrameTooLarge, errHeld, errUnasked, errAnswer, errSchemaChange, errVersion, errFlags, errProtocol, errRows, errTooComplex, errTypeName, errVector, errSystemTypes, errSystemRows, errUnprepared, errSlow, errGuard}

// isRefusal reports whether err is a refusal of the guard.
func isRefusal(err error) bool {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// watch is what the guards of one open share: the first refusal, the bodies
// they hold, the host that gocql may pool connections to, the connections
// dialed, and the statements the server asked to prepare again.
type watch struct {
	// timeout bounds the read of a frame's body once its header arrived.
	timeout time.Duration
	// dials bounds the connections of the open: each of the control
	// connection and the NumConns of the pool may be replaced once.
	dials int

	mu         sync.Mutex
	refused    error
	held       int64
	host       string
	dialed     int
	unprepared int
}

func newWatch(timeout time.Duration, conns int) *watch {
	return &watch{timeout: timeout, dials: 2*(conns+1) + 2}
}

// refuse records err unless a refusal came first, and returns err.
func (w *watch) refuse(err error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.refused == nil {
		w.refused = err
	}
	return err
}

// refusal returns the first refusal of the open, or nil.
func (w *watch) refusal() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.refused
}

// dial counts a connection, and reports whether the open may make it.
func (w *watch) dial() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.refused != nil {
		return w.refused
	}
	if w.dialed >= w.dials {
		return errConnections
	}
	w.dialed++
	return nil
}

func (w *watch) hold(n int64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.held+n > maxHeld {
		return false
	}
	w.held += n
	return true
}

func (w *watch) release(n int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.held -= n
}

func (w *watch) unprepare() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.unprepared++
	return w.unprepared <= maxUnprepared
}

// Accept is gocql's host filter. The control connection asks first, for the
// host that system.local describes; the filter keeps its host id and refuses
// every other, so gocql pools connections to that host alone and to none of
// the peers that system.peers lists. A host without an id passes: gocql pools
// by id, so all such hosts share one pool.
func (w *watch) Accept(h *gocql.HostInfo) bool {
	id := h.HostID()
	if id == "" {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.host == "" {
		w.host = id
	}
	return id == w.host
}

// stmtKind is what the guard needs to know of a statement sent in a QUERY.
type stmtKind byte

const (
	otherStatement stmtKind = iota
	// ddlStatement creates, alters or drops schema: only it may be answered
	// by a schema change.
	ddlStatement
	// useStatement is a USE, which gocql sends on each connection when the
	// connection names a keyspace: only it may be answered by SET_KEYSPACE.
	useStatement
	// systemStatement reads system.local or system.peers. gocql's own reads
	// of those tables are QUERY frames whose rows it decodes generically.
	systemStatement
)

// request is a request that waits for its answer.
type request struct {
	op     byte
	traced bool
	kind   stmtKind
}

type guard struct {
	net.Conn
	w *watch

	// The write side, under mu: the request being written, and the
	// requests that wait for an answer by stream. mu also guards deadline,
	// gocql's read deadline.
	mu       sync.Mutex
	out      [9]byte
	outGot   int
	outLeft  int64
	text     []byte
	pending  map[int16]request
	deadline time.Time

	// The read side, used by gocql's reader goroutine alone: the header
	// being read, the checked frame in chunks and the bytes of it that gocql
	// has not read yet, whether the handshake finished, and the error that
	// ended the reads.
	in      [9]byte
	inGot   int
	ready   heldFrame
	started bool
	dead    error
	// held is the body of ready, counted by the watch until gocql reads it.
	held   atomic.Int64
	closed atomic.Bool
}

func newGuard(conn net.Conn, w *watch) *guard {
	return &guard{Conn: conn, w: w, pending: map[int16]request{}}
}

// Write notes the stream and kind of each request, which passes whole and
// unchanged.
func (g *guard) Write(p []byte) (int, error) {
	if err := g.note(p); err != nil {
		return 0, err
	}
	return g.Conn.Write(p)
}

func (g *guard) note(p []byte) (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() {
		if recover() != nil {
			g.Conn.Close()
			err = g.w.refuse(errGuard)
		}
	}()
	for len(p) > 0 {
		if g.outGot < len(g.out) {
			n := copy(g.out[g.outGot:], p)
			g.outGot += n
			p = p[n:]
			if g.outGot == len(g.out) {
				g.outLeft = int64(binary.BigEndian.Uint32(g.out[5:]))
				g.text = g.text[:0]
				if g.outLeft == 0 {
					g.sent()
				}
			}
			continue
		}
		n := int(min(g.outLeft, int64(len(p))))
		if g.out[4] == opQuery && len(g.text) < statementPrefix {
			g.text = append(g.text, p[:min(n, statementPrefix-len(g.text))]...)
		}
		g.outLeft -= int64(n)
		p = p[n:]
		if g.outLeft == 0 {
			g.sent()
		}
	}
	return nil
}

// sent records the request whose last byte is about to be written: no answer
// can come before it.
func (g *guard) sent() {
	r := request{op: g.out[4], traced: g.out[1]&flagTracing != 0}
	if r.op == opQuery {
		r.kind = statementKind(g.text, g.out[1]&flagPayload != 0)
	}
	g.pending[int16(binary.BigEndian.Uint16(g.out[2:]))] = r
	g.outGot = 0
}

func (g *guard) SetDeadline(t time.Time) error {
	g.mu.Lock()
	g.deadline = t
	g.mu.Unlock()
	return g.Conn.SetDeadline(t)
}

func (g *guard) SetReadDeadline(t time.Time) error {
	g.mu.Lock()
	g.deadline = t
	g.mu.Unlock()
	return g.Conn.SetReadDeadline(t)
}

// Read hands gocql the checked frames: it reads and checks a whole frame
// before gocql sees a byte of its header. It runs in gocql's reader
// goroutine, where a panic would end the worker, so a panic is a refusal.
func (g *guard) Read(p []byte) (n int, err error) {
	defer func() {
		if recover() != nil {
			g.ready = heldFrame{}
			n, err = 0, g.refuse(errGuard)
		}
	}()
	for g.ready.left == 0 {
		g.ready.recycle()
		g.drop()
		if g.dead != nil {
			return 0, g.dead
		}
		if err := g.next(); err != nil {
			return 0, err
		}
	}
	n = g.ready.read(p)
	if g.ready.left == 0 {
		g.ready.recycle()
		g.drop()
	}
	return n, nil
}

func (g *guard) Close() error {
	g.closed.Store(true)
	g.drop()
	return g.Conn.Close()
}

// drop releases the body that the guard held.
func (g *guard) drop() {
	if n := g.held.Swap(0); n > 0 {
		g.w.release(n)
	}
}

// refuse records err for the open, closes the connection and ends the reads.
func (g *guard) refuse(err error) error {
	g.dead = err
	g.drop()
	g.Conn.Close()
	return g.w.refuse(err)
}

// timedOut reports whether err is a deadline that passed.
func timedOut(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

// next reads, checks and readies the next frame.
func (g *guard) next() error {
	for g.inGot < len(g.in) {
		n, err := g.Conn.Read(g.in[g.inGot:])
		g.inGot += n
		if err != nil && g.inGot < len(g.in) {
			// gocql reads headers without a deadline, except during the
			// handshake, and tries again after a timeout: the bytes read so
			// far stay.
			if !timedOut(err) {
				g.dead = err
			}
			return err
		}
	}
	g.inGot = 0
	h := g.in
	version, flags, op := h[0], h[1], h[4]
	stream := int16(binary.BigEndian.Uint16(h[2:]))
	length := int64(int32(binary.BigEndian.Uint32(h[5:])))
	g.mu.Lock()
	req, asked := g.pending[stream]
	delete(g.pending, stream)
	g.mu.Unlock()
	switch {
	case version != 0x84:
		// A server that speaks other versions answers the first request
		// with an error in a version of its own.
		if version >= 0x81 && version <= 0x85 && !g.started {
			return g.refuse(errVersion)
		}
		return g.refuse(errProtocol)
	case flags&^(flagTracing|flagPayload|flagWarning) != 0:
		return g.refuse(errFlags)
	case !asked:
		return g.refuse(errUnasked)
	case bytes.IndexByte(answers[req.op], op) < 0:
		return g.refuse(errAnswer)
	}
	limit := int64(maxAnswer)
	if op == opResult {
		limit = maxResult
	}
	if length < 0 || length > limit {
		return g.refuse(errFrameTooLarge)
	}
	if !g.w.hold(length) {
		return g.refuse(errHeld)
	}
	g.held.Store(length)
	if g.closed.Load() {
		g.drop()
	}
	f, err := g.body(h, int(length))
	if err != nil {
		f.recycle()
		if timedOut(err) {
			return g.refuse(errSlow)
		}
		g.dead = err
		g.drop()
		return err
	}
	if err := inspectFrame(req, flags, op, f.body(), g.w); err != nil {
		f.recycle()
		return g.refuse(err)
	}
	if op == opReady || op == opAuthSuccess {
		g.started = true
	}
	g.ready = f
	return nil
}

// body reads the body of a frame after its header, a chunk at a time: the
// chunks follow the bytes that arrive, never the length announced. The read
// ends at the statement timeout, since gocql reads headers without a
// deadline.
func (g *guard) body(h [9]byte, length int) (heldFrame, error) {
	g.mu.Lock()
	deadline := g.deadline
	g.mu.Unlock()
	if g.w.timeout > 0 {
		if d := time.Now().Add(g.w.timeout); deadline.IsZero() || d.Before(deadline) {
			deadline = d
		}
	}
	g.Conn.SetReadDeadline(deadline)
	defer func() {
		g.mu.Lock()
		d := g.deadline
		g.mu.Unlock()
		g.Conn.SetReadDeadline(d)
	}()
	var f heldFrame
	for f.left < len(h)+length {
		c := chunks.Get().(*chunk)
		b := c[:min(chunkSize, len(h)+length-f.left)]
		f.chunks = append(f.chunks, c)
		f.parts = append(f.parts, b)
		f.left += len(b)
		from := 0
		if len(f.parts) == 1 {
			from = copy(b, h[:])
		}
		if _, err := io.ReadFull(g.Conn, b[from:]); err != nil {
			return f, err
		}
	}
	return f, nil
}

// chunkSize is the size of the chunks that hold frames. Chunks come from a
// pool and go back to it once gocql has read their frame.
const chunkSize = 64 << 10

type chunk [chunkSize]byte

var chunks = sync.Pool{New: func() any { return new(chunk) }}

// heldFrame is a frame held in chunks, its header first, and the bytes of it
// that are left to read.
type heldFrame struct {
	chunks []*chunk
	parts  [][]byte
	left   int
	// at and off are the position of the next byte to read.
	at, off int
}

// body returns a reader of the frame's body.
func (f *heldFrame) body() wire {
	r := wire{parts: f.parts, left: f.left}
	r.skip(9)
	return r
}

// read copies the next bytes of the frame to p.
func (f *heldFrame) read(p []byte) int {
	n := 0
	for n < len(p) && f.left > 0 {
		k := copy(p[n:], f.parts[f.at][f.off:])
		n += k
		f.off += k
		f.left -= k
		if f.off == len(f.parts[f.at]) {
			f.at, f.off = f.at+1, 0
		}
	}
	return n
}

// recycle gives the chunks back to the pool.
func (f *heldFrame) recycle() {
	for _, c := range f.chunks {
		chunks.Put(c)
	}
	*f = heldFrame{}
}

// statementKind tells the kind of the statement in the body of a QUERY, of
// which body holds at most statementPrefix bytes.
func statementKind(body []byte, payload bool) stmtKind {
	r := wire{parts: [][]byte{body}, left: len(body)}
	if payload {
		for n := r.u16(); n > 0 && r.err == nil; n-- {
			r.skipStr()
			r.skipCell()
		}
	}
	n := r.i32()
	if r.err != nil || n < 0 {
		return otherStatement
	}
	text := r.take(min(r.left, n))
	switch firstWord(text) {
	case "CREATE", "ALTER", "DROP":
		return ddlStatement
	case "USE":
		return useStatement
	}
	if containsFold(text, "system.local") || containsFold(text, "system.peers") {
		return systemStatement
	}
	return otherStatement
}

// firstWord returns the first word of a statement in upper case, after
// spaces and comments, or the first 8 letters of a longer word.
func firstWord(s []byte) string {
	for {
		s = bytes.TrimLeft(s, " \t\r\n\f\v")
		switch {
		case bytes.HasPrefix(s, []byte("--")) || bytes.HasPrefix(s, []byte("//")):
			i := bytes.IndexByte(s, '\n')
			if i < 0 {
				return ""
			}
			s = s[i+1:]
			continue
		case bytes.HasPrefix(s, []byte("/*")):
			i := bytes.Index(s[2:], []byte("*/"))
			if i < 0 {
				return ""
			}
			s = s[2+i+2:]
			continue
		}
		i := 0
		for i < len(s) && i < 8 && s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z' {
			i++
		}
		return strings.ToUpper(string(s[:i]))
	}
}

// containsFold reports whether s holds sub, lower-case ASCII, in any case.
func containsFold(s []byte, sub string) bool {
next:
	for i := 0; i+len(sub) <= len(s); i++ {
		for j := 0; j < len(sub); j++ {
			if b := s[i+j]; b != sub[j] && !(b >= 'A' && b <= 'Z' && b|0x20 == sub[j]) {
				continue next
			}
		}
		return true
	}
	return false
}

// inspectFrame checks the body of an answer. A test replaces it to make it
// panic.
var inspectFrame = inspect

func inspect(req request, flags, op byte, body wire, w *watch) error {
	c := &inspection{wire: body, strict: req.op == opQuery && req.kind == systemStatement}
	if flags&flagTracing != 0 {
		// gocql reads the 16 bytes of a trace id before anything else.
		if !req.traced {
			return errProtocol
		}
		c.take(16)
	}
	if flags&flagWarning != 0 {
		c.stringList()
	}
	if flags&flagPayload != 0 {
		c.bytesMap()
	}
	switch op {
	case opError:
		c.errorBody(w)
	case opAuthenticate:
		c.skipStr()
	case opSupported:
		c.multimap()
	case opAuthChallenge, opAuthSuccess:
		c.skipCell()
	case opResult:
		c.result(req)
	}
	return c.err
}

// wire reads the values of the protocol from bytes in parts, of which left
// are left to read. The first problem sticks.
type wire struct {
	parts [][]byte
	left  int
	// at and off are the position of the next byte.
	at, off int
	err     error
}

func (r *wire) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

// have reports whether n more bytes are left, and fails the read if not.
func (r *wire) have(n int) bool {
	if r.err == nil && (n < 0 || n > r.left) {
		r.fail(errProtocol)
	}
	return r.err == nil
}

// skip passes n bytes.
func (r *wire) skip(n int) {
	if !r.have(n) {
		return
	}
	r.left -= n
	for n > 0 {
		k := min(n, len(r.parts[r.at])-r.off)
		r.off += k
		n -= k
		if r.off == len(r.parts[r.at]) {
			r.at, r.off = r.at+1, 0
		}
	}
}

// take returns the next n bytes, copied when they span parts.
func (r *wire) take(n int) []byte {
	if !r.have(n) || n == 0 {
		return nil
	}
	if part := r.parts[r.at][r.off:]; n <= len(part) {
		r.skip(n)
		return part[:n:n]
	}
	v := make([]byte, 0, n)
	for len(v) < n {
		k := min(n-len(v), len(r.parts[r.at])-r.off)
		v = append(v, r.parts[r.at][r.off:r.off+k]...)
		r.skip(k)
	}
	return v
}

// view returns a reader of the next n bytes, and passes them.
func (r *wire) view(n int) wire {
	if !r.have(n) {
		return wire{err: r.err}
	}
	v := wire{parts: r.parts, left: n, at: r.at, off: r.off}
	r.skip(n)
	return v
}

func (r *wire) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *wire) i32() int {
	if b := r.take(4); b != nil {
		return int(int32(binary.BigEndian.Uint32(b)))
	}
	return 0
}

// readStr reads a [string].
func (r *wire) readStr() string { return string(r.take(r.u16())) }

// skipStr passes a [string].
func (r *wire) skipStr() { r.skip(r.u16()) }

// skipCell passes [bytes], whose negative length is a null.
func (r *wire) skipCell() {
	if n := r.i32(); n > 0 {
		r.skip(n)
	}
}

// cell returns a reader of [bytes], and false for a null.
func (r *wire) cell() (wire, bool) {
	n := r.i32()
	if n < 0 || r.err != nil {
		return wire{}, false
	}
	return r.view(n), r.err == nil
}

// count reads a count of items of at least size bytes each, which the bytes
// left must hold: gocql allocates for the items before it reads them.
func (r *wire) count(n, size int) int {
	if r.err == nil && n > r.left/size {
		r.fail(errProtocol)
	}
	if r.err != nil {
		return 0
	}
	return n
}

func (r *wire) stringList() {
	for n := r.count(r.u16(), 2); n > 0 && r.err == nil; n-- {
		r.skipStr()
	}
}

func (r *wire) bytesMap() {
	for n := r.count(r.u16(), 6); n > 0 && r.err == nil; n-- {
		r.skipStr()
		r.skipCell()
	}
}

func (r *wire) multimap() {
	for n := r.count(r.u16(), 4); n > 0 && r.err == nil; n-- {
		r.skipStr()
		r.stringList()
	}
}

// Option ids of the types that the generic decoding of system tables reads
// apart from the other natives.
const (
	typeBlob = 0x0003
	typeInet = 0x0010
	typeList = 0x0020
	typeMap  = 0x0021
	typeSet  = 0x0022
	typeUDT  = 0x0030
	typeTup  = 0x0031
)

// cqlType is a type of a column of system.local or system.peers: its option
// id, 0 for a custom type, and the types of its elements.
type cqlType struct {
	id    int
	elems []*cqlType
}

// scalar reports whether t is a native type other than a collection, a UDT
// and a tuple.
func (t *cqlType) scalar() bool { return t.id >= 0x0001 && t.id <= 0x0015 }

// collection reports whether t is a list or set of scalars.
func (t *cqlType) collection() bool {
	return (t.id == typeList || t.id == typeSet) && t.elems[0].scalar()
}

// generic reports whether gocql's generic decoding reads t safely: a scalar,
// a list or set of scalars, or a map whose keys are scalars that Go can
// compare, which leaves out blob and inet, and whose values are scalars or
// lists or sets of scalars.
func (t *cqlType) generic() bool {
	switch {
	case t.scalar() || t.collection():
		return true
	case t.id == typeMap:
		key, value := t.elems[0], t.elems[1]
		return key.scalar() && key.id != typeBlob && key.id != typeInet && (value.scalar() || value.collection())
	}
	return false
}

// inspection checks the body of one answer. nodes counts its type entries,
// work the bytes that gocql copies to split its custom type names, and heap,
// for an answer to gocql's own read of system.local or system.peers, which
// strict marks, the modeled heap of the generic decoding of its rows.
type inspection struct {
	wire
	strict bool
	nodes  int
	work   int64
	heap   int64
}

func (c *inspection) errorBody(w *watch) {
	code := c.i32()
	c.skipStr()
	switch code {
	case 0x1400: // a function failed: its keyspace, name and argument types
		c.skipStr()
		c.skipStr()
		c.stringList()
	case 0x2500: // UNPREPARED and the id of the statement
		c.skip(c.u16())
		if c.err == nil && !w.unprepare() {
			c.fail(errUnprepared)
		}
	}
}

func (c *inspection) result(req request) {
	kind := c.i32()
	if c.err != nil {
		return
	}
	if (kind == resultPrepared) != (req.op == opPrepare) {
		c.fail(errAnswer)
		return
	}
	switch kind {
	case resultVoid:
	case resultRows:
		c.rows()
	case resultKeyspace:
		if req.op != opQuery || req.kind != useStatement {
			c.fail(errAnswer)
		}
		c.skipStr()
	case resultPrepared:
		c.skip(c.u16())
		c.metadata(true)
		c.metadata(false)
	case resultSchemaChange:
		// gocql awaits schema agreement after a schema change, reading
		// system.peers every 200 ms for up to five seconds.
		if req.op != opQuery || req.kind != ddlStatement {
			c.fail(errSchemaChange)
			return
		}
		c.skipStr()
		switch c.readStr() {
		case "KEYSPACE":
			c.skipStr()
		case "TABLE", "TYPE":
			c.skipStr()
			c.skipStr()
		case "FUNCTION", "AGGREGATE":
			c.skipStr()
			c.skipStr()
			c.stringList()
		default:
			c.fail(errProtocol)
		}
	default:
		c.fail(errProtocol)
	}
}

// metadata reads the metadata of a result, or with bind the metadata of the
// bind markers of a PREPARED result. It returns the count of the columns, the
// types of the columns of a strict answer, and whether the server left the
// column specs out.
func (c *inspection) metadata(bind bool) (columns int, types []*cqlType, bare bool) {
	flags, columns := c.i32(), c.i32()
	if c.err != nil {
		return 0, nil, false
	}
	if flags&^0x07 != 0 || columns < 0 {
		c.fail(errProtocol)
		return 0, nil, false
	}
	if columns > maxTypeNodes {
		c.fail(errTooComplex)
		return 0, nil, false
	}
	if bind {
		// gocql allocates the primary key indexes before it reads them, and
		// looks the columns up by them.
		keys := c.i32()
		if keys < 0 || keys > columns {
			c.fail(errProtocol)
		}
		for ; keys > 0 && c.err == nil; keys-- {
			if c.u16() >= columns {
				c.fail(errProtocol)
			}
		}
	}
	if flags&0x02 != 0 {
		// gocql's own reads of system tables fetch every page, a stack frame
		// and more rows each, for as long as the server announces another.
		// Real ones fit in the first.
		if c.strict {
			c.fail(errSystemRows)
		}
		c.skipCell()
	}
	if c.err != nil || flags&0x04 != 0 {
		return columns, nil, true
	}
	global := flags&0x01 != 0
	if global {
		c.skipStr()
		c.skipStr()
	}
	for i := 0; i < columns && c.err == nil; i++ {
		if !global {
			c.skipStr()
			c.skipStr()
		}
		c.skipStr()
		t := c.option(0)
		if c.strict && c.err == nil {
			if !t.generic() {
				c.fail(errSystemTypes)
			}
			types = append(types, t)
		}
	}
	return columns, types, false
}

// node counts a type entry at depth.
func (c *inspection) node(depth int) bool {
	c.nodes++
	if depth > maxTypeDepth || c.nodes > maxTypeNodes {
		c.fail(errTooComplex)
	}
	return c.err == nil
}

// option reads a type as gocql's readTypeInfo does, within bounds. It builds
// the type only for a strict answer.
func (c *inspection) option(depth int) *cqlType {
	if !c.node(depth) {
		return nil
	}
	id := c.u16()
	var t *cqlType
	if c.strict {
		t = &cqlType{id: id}
	}
	elem := func() {
		e := c.option(depth + 1)
		if t != nil {
			t.elems = append(t.elems, e)
		}
	}
	switch {
	case c.err != nil:
	case id == 0x0000:
		c.custom(c.readStr(), depth)
	case id <= 0x0015:
	case id == typeList || id == typeSet:
		elem()
	case id == typeMap:
		elem()
		elem()
	case id == typeUDT:
		// Its keyspace, its name and its fields, each a name and a type.
		c.skipStr()
		c.skipStr()
		for n := c.count(c.u16(), 4); n > 0 && c.err == nil; n-- {
			c.skipStr()
			elem()
		}
	case id == typeTup:
		for n := c.count(c.u16(), 2); n > 0 && c.err == nil; n-- {
			elem()
		}
	default:
		c.fail(errProtocol)
	}
	return t
}

// marshalPrefix starts the Java class names of Cassandra's types.
const marshalPrefix = "org.apache.cassandra.db.marshal."

// custom checks a custom type name. Splitting a name, gocql slices its
// parameters from the first opening bracket to the last closing one and
// panics when the last closes before the first opens, and it counts only the
// kind of bracket it meets first. Real servers name custom types in Java
// form, with round brackets alone. A name must use one kind of bracket,
// nested properly, and the guard follows gocql through it, refusing any slice
// that would panic.
func (c *inspection) custom(spec string, depth int) {
	if c.err != nil {
		return
	}
	angle, round := strings.ContainsAny(spec, "<>"), strings.ContainsAny(spec, "()")
	opening, closing := byte('<'), byte('>')
	if round {
		opening, closing = '(', ')'
	}
	level := 0
	for i := 0; i < len(spec) && level >= 0; i++ {
		switch spec[i] {
		case opening:
			level++
		case closing:
			level--
		}
	}
	if angle && round || level != 0 {
		c.fail(errTypeName)
		return
	}
	c.parse(spec, depth)
}

// parse follows gocql's typeInfoFromString through a custom type name: one
// type entry for each name it parses, the work of splitting parameters, and
// the dimensions of a vector. gocql fails the query on a name it does not
// know.
func (c *inspection) parse(spec string, depth int) {
	if c.err != nil || !c.node(depth) {
		return
	}
	if strings.HasPrefix(spec, marshalPrefix) {
		c.parseClass(spec, depth)
		return
	}
	if i := strings.IndexByte(spec, '<'); i >= 0 {
		j := strings.LastIndexByte(spec, '>')
		if j < i {
			c.fail(errTypeName)
			return
		}
		if head, args := spec[:i], spec[i+1:j]; head == "frozen" {
			c.parse(args, depth+1)
		} else {
			c.composite(head, args, depth)
		}
		return
	}
	if strings.IndexByte(spec, '(') >= 0 {
		c.parseClass(spec, depth)
	}
}

// parseClass follows gocql's typeInfoFromJavaString.
func (c *inspection) parseClass(spec string, depth int) {
	spec = strings.TrimPrefix(spec, marshalPrefix)
	i := strings.IndexByte(spec, '(')
	if i < 0 {
		return
	}
	j := strings.LastIndexByte(spec, ')')
	if j < i {
		c.fail(errTypeName)
		return
	}
	c.composite(spec[:i], spec[i+1:j], depth)
}

// composite follows the parameters of a composite type to the types in them.
func (c *inspection) composite(head, args string, depth int) {
	switch strings.TrimPrefix(head, marshalPrefix) {
	case "list", "ListType", "set", "SetType":
		c.parse(args, depth+1)
	case "map", "MapType":
		if parts := c.split(args); len(parts) == 2 {
			c.parse(parts[0], depth+1)
			c.parse(parts[1], depth+1)
		}
	case "tuple", "TupleType":
		for _, p := range c.split(args) {
			c.parse(p, depth+1)
		}
	case "udt", "UserType":
		parts := c.split(args)
		if !strings.Contains(args, ":") {
			for _, p := range parts {
				c.parse(p, depth+1)
			}
			return
		}
		// Its keyspace, its name in hex, then fields as hexname:type.
		for _, p := range parts[min(2, len(parts)):] {
			if k := strings.IndexByte(p, ':'); k >= 0 {
				p = p[k+1:]
			}
			c.parse(p, depth+1)
		}
	case "vector", "VectorType":
		parts := c.split(args)
		if len(parts) != 2 {
			return
		}
		c.parse(parts[0], depth+1)
		if dims, err := strconv.Atoi(parts[1]); err != nil {
			c.fail(errTypeName)
		} else if dims < 1 || dims > maxDims {
			c.fail(errVector)
		}
	}
}

// split splits parameters as gocql's splitCompositeTypes does, and counts the
// bytes it copies: once the parameters hold a bracket, it builds each part a
// character at a time, copying the part each time, and writes each byte that
// is not UTF-8 as three.
func (c *inspection) split(s string) []string {
	if !strings.ContainsAny(s, "(<") {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	var parts []string
	var opening, closing byte
	level, start := 0, 0
	add := func(part string) {
		if part == "" {
			return
		}
		parts = append(parts, strings.TrimSpace(part))
		n := int64(len(part))
		for i := 0; i < len(part); {
			r, size := utf8.DecodeRuneInString(part[i:])
			if r == utf8.RuneError && size == 1 {
				n += 2
			}
			i += size
		}
		c.work += n * n / 2
	}
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == ',' && level == 0:
			add(s[start:i])
			start = i + 1
		case opening == 0 && (ch == '<' || ch == '('):
			opening, closing = ch, '>'
			if ch == '(' {
				closing = ')'
			}
			level++
		case opening != 0 && ch == opening:
			level++
		case opening != 0 && ch == closing:
			level--
		}
	}
	add(s[start:])
	if c.work > maxParseWork {
		c.fail(errTooComplex)
	}
	return parts
}

// rows checks the rows of a ROWS result: their count must be backed by four
// bytes for each of their cells, and each cell by its bytes.
func (c *inspection) rows() {
	columns, types, bare := c.metadata(false)
	n := c.i32()
	switch {
	case c.err != nil:
		return
	case n < 0:
		c.fail(errProtocol)
	case n == 0:
	case bare:
		// GRAI sets DisableSkipMetadata, so a server describes the columns
		// of the rows it sends.
		c.fail(errProtocol)
	case columns == 0:
		// gocql builds every row of no column, which takes no byte.
		c.fail(errRows)
	case n > c.left/(4*columns):
		c.fail(errRows)
	}
	if c.err != nil {
		return
	}
	if c.strict {
		// A map a row, with an entry a column, and its slot in a slice:
		// measured at 380 bytes a row up to 8 columns and 76 a column above.
		c.heap += int64(n) * (400 + 80*int64(columns))
	}
	for ; n > 0 && c.err == nil; n-- {
		for i := 0; i < columns && c.err == nil; i++ {
			if !c.strict {
				c.skipCell()
			} else if cell, ok := c.cell(); ok {
				c.value(types[i], cell)
			}
		}
		if c.heap > maxSystemHeap {
			c.fail(errSystemRows)
		}
	}
}

// value checks a cell of gocql's own read of a system table, as its generic
// decoding reads it, and adds what the decoding takes to the modeled heap.
func (c *inspection) value(t *cqlType, r wire) {
	if t.scalar() {
		c.heap += 16 + int64(r.left)
		return
	}
	// gocql makes the slice or map of a collection from its count, and a
	// negative count panics.
	n, size := r.i32(), 4
	if t.id == typeMap {
		size = 8
	}
	if r.err != nil || n < 0 || n > r.left/size {
		c.fail(errProtocol)
		return
	}
	if t.id == typeMap {
		c.heap += 384 + 96*int64(n)
	} else {
		c.heap += 24 + 24*int64(n)
	}
	for ; n > 0 && r.err == nil && c.err == nil; n-- {
		for _, e := range t.elems {
			if cell, ok := r.cell(); ok {
				c.value(e, cell)
			}
		}
	}
	if r.err != nil {
		c.fail(r.err)
	}
}
