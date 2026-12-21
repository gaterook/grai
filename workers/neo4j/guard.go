package neo4j

// The Go driver trusts the counts, lengths and types in what a server sends:
// it allocates the lengths a message announces, reads every value with the
// type it expects whatever the marker says, recurses without a depth limit
// and caches every time zone id it is asked for, forever. The relay already
// holds the plaintext between the server and the driver, so the guard checks
// each message there, in the server-to-driver direction, before the driver
// can hydrate it. A message is forwarded as it arrives, re-chunked, but its
// end marker only once the whole message has passed. The first refusal closes
// the connection, is kept for the call and is what the call reports.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	// Named zones load on systems without a zone database, such as Windows:
	// the guard refuses those that do not.
	_ "time/tzdata"

	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

const (
	// maxCallRead caps the bytes one call reads from Neo4j, as maxServerRead
	// does for SQL: 64 MiB for values and 1 MiB for framing and metadata. The
	// driver's dechunker copies a message once per 64 KiB chunk, so this also
	// bounds that quadratic work to one large message per call.
	maxCallRead = 64<<20 + 1<<20
	// maxCallCost caps the modeled heap the driver builds from one call's
	// messages, kept or not: jsonbudget's limit for one decoded answer.
	maxCallCost = jsonbudget.MaxCost
	// maxOffers bounds the protocol ranges of a manifest handshake. Servers
	// offer one to four.
	maxOffers = 64
	// maxZoneID bounds a time zone id. IANA ids have at most 38 bytes.
	maxZoneID = 64
	// maxZones bounds the distinct zone ids the worker admits while it runs,
	// as the driver caches each one for the life of the process. The IANA
	// database has about 600.
	maxZones = 1024
	maxChunk = 0xFFFF
)

var (
	errBolt     = worker.PublicError("Neo4j sent an answer that breaks the Bolt protocol, so GRAI closed the connection.")
	errTooMuch  = worker.PublicError("Neo4j sent more than GRAI reads in one call (64 MiB). Narrow the query or return fewer or smaller values.")
	errZone     = worker.PublicError("Neo4j sent a time zone that GRAI cannot load, so GRAI closed the connection.")
	errRelay    = worker.PublicError("GRAI's connection to Neo4j failed unexpectedly, so GRAI closed it.")
	errCommit   = worker.PublicError("Neo4j did not confirm the commit. Verify the graph before retrying.")
	endOfFrame  = []byte{0, 0}
	errNotBolt  = errors.New("the server answered the handshake with no Bolt version the driver uses")
	driverBolts = []struct{ major, minor, back byte }{{6, 1, 1}, {5, 8, 8}, {4, 4, 2}, {3, 0, 0}}
)

// guard holds what one call may still read and the call's first refusal.
type guard struct {
	bytes, cost atomic.Int64
	first       atomic.Pointer[error]
}

func newGuard() *guard {
	g := &guard{}
	g.bytes.Store(maxCallRead)
	g.cost.Store(maxCallCost)
	return g
}

// refuse keeps the call's first refusal and returns err.
func (g *guard) refuse(err error) error {
	g.first.CompareAndSwap(nil, &err)
	return err
}

// refusal returns the call's first refusal, if any.
func (g *guard) refusal() error {
	if g == nil {
		return nil
	}
	if p := g.first.Load(); p != nil {
		return *p
	}
	return nil
}

// spend reserves n bytes of modeled heap and reports whether they fit.
func (g *guard) spend(n int64) bool {
	for {
		left := g.cost.Load()
		if n > left {
			return false
		}
		if g.cost.CompareAndSwap(left, left-n) {
			return true
		}
	}
}

// overBudget reports whether err says a call read or built more than it may.
// A read keeps the rows it converted before that.
func overBudget(err error) bool {
	return errors.Is(err, errTooMuch) || errors.Is(err, jsonbudget.ErrTooLarge)
}

// budgetReader counts the server's bytes against the call's read budget.
type budgetReader struct {
	g *guard
	r io.Reader
}

func (b budgetReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var allowed int64
	for {
		left := b.g.bytes.Load()
		if left <= 0 {
			return 0, b.g.refuse(errTooMuch)
		}
		allowed = min(int64(len(p)), left)
		if b.g.bytes.CompareAndSwap(left, left-allowed) {
			break
		}
	}
	n, err := b.r.Read(p[:allowed])
	b.g.bytes.Add(allowed - int64(max(n, 0)))
	return n, err
}

// flushReader sends what waits for the driver before it waits for the server.
type flushReader struct {
	w *bufio.Writer
	r io.Reader
}

func (f flushReader) Read(p []byte) (int, error) {
	if err := f.w.Flush(); err != nil {
		return 0, err
	}
	return f.r.Read(p)
}

// stop ends a connection's checks. A refusal is also kept by the guard.
type stop struct{ err error }

// conn is the server-to-driver direction of one relayed connection.
type conn struct {
	g   *guard
	in  *bufio.Reader
	out *bufio.Writer
	// left counts the payload bytes not yet read from the server's current
	// chunk; buf[2:2+n] holds payload checked but not yet sent to the driver.
	left, n int
	buf     [2 + maxChunk]byte
	scratch [maxZoneID]byte
	m       byte // the marker of the value being read
	// The hydrator's settings for the negotiated version: element ids from
	// Bolt 5, UTC date-times on Bolt 5 and up or once Bolt 4.3+ agrees to the
	// utc patch in the answer to HELLO, UUIDs from Bolt 6.1.
	major, minor int
	utc, uuid    bool
	answered     bool
	patch        bool // the last patch_bolt of the message lists utc
	// cost is modeled heap not yet reserved from the call; factor doubles the
	// metadata of SUCCESS and FAILURE, which the driver copies once more.
	cost, factor int64
}

// newConn reads src for dst within the guard's budget.
func (g *guard) newConn(dst io.Writer, src io.Reader) *conn {
	c := &conn{g: g, out: bufio.NewWriterSize(dst, 64<<10)}
	c.in = bufio.NewReaderSize(flushReader{c.out, budgetReader{g, src}}, 64<<10)
	return c
}

// pass copies one connection from the server to the driver until either side
// ends it or the guard refuses what the server sent.
func (g *guard) pass(dst io.Writer, src io.Reader) (err error) {
	c := g.newConn(dst, src)
	defer func() {
		if r := recover(); r != nil {
			if s, ok := r.(stop); ok {
				err = s.err
			} else {
				err = g.refuse(errRelay)
			}
		}
		if g.refusal() != nil {
			// Messages that passed still reach the driver; the one refused
			// lacks its end and is never hydrated.
			if d, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
				d.SetWriteDeadline(time.Now().Add(time.Second))
			}
			c.out.Flush()
		}
	}()
	if err := g.refusal(); err != nil {
		return err
	}
	if !c.handshake() {
		c.flush()
		return errNotBolt
	}
	for {
		size := c.header()
		if size == 0 {
			c.write(endOfFrame) // a keep-alive between messages
			continue
		}
		c.left = size
		c.message()
		if c.left != 0 || c.header() != 0 {
			c.refuse(errBolt) // bytes after the message's value
		}
		c.reserve()
		c.emit()
		c.write(endOfFrame)
	}
}

func (c *conn) refuse(err error) { panic(stop{c.g.refuse(err)}) }

func (c *conn) read(p []byte) {
	if _, err := io.ReadFull(c.in, p); err != nil {
		panic(stop{err})
	}
}

func (c *conn) write(p []byte) {
	if _, err := c.out.Write(p); err != nil {
		panic(stop{err})
	}
}

func (c *conn) flush() {
	if err := c.out.Flush(); err != nil {
		panic(stop{err})
	}
}

// header reads a chunk header.
func (c *conn) header() int {
	var h [2]byte
	c.read(h[:])
	return int(binary.BigEndian.Uint16(h[:]))
}

// more makes the server's current chunk hold payload. A message that ends
// inside a value is refused: the hydrator would read zeros in its place.
func (c *conn) more() {
	for c.left == 0 {
		if c.left = c.header(); c.left == 0 {
			c.refuse(errBolt)
		}
	}
}

// emit sends the payload checked so far to the driver as one chunk.
func (c *conn) emit() {
	if c.n > 0 {
		binary.BigEndian.PutUint16(c.buf[:2], uint16(c.n))
		c.write(c.buf[:2+c.n])
		c.n = 0
	}
}

// byte reads the next payload byte.
func (c *conn) byte() byte {
	c.more()
	b, err := c.in.ReadByte()
	if err != nil {
		panic(stop{err})
	}
	c.left--
	if c.n == maxChunk {
		c.emit()
	}
	c.buf[2+c.n] = b
	c.n++
	return b
}

// small reads the next n payload bytes, n at most len(scratch).
func (c *conn) small(n int) []byte {
	p := c.scratch[:n]
	for i := range p {
		p[i] = c.byte()
	}
	return p
}

// skip passes n payload bytes without looking at them.
func (c *conn) skip(n int) {
	for n > 0 {
		c.more()
		if c.n == maxChunk {
			c.emit()
		}
		k := min(n, c.left, maxChunk-c.n)
		c.read(c.buf[2+c.n : 2+c.n+k])
		c.n += k
		c.left -= k
		n -= k
	}
}

// charge models heap the driver builds and reserves it from the call in
// steps, so a count that alone exceeds the budget is refused at once.
func (c *conn) charge(n int64) {
	if c.cost += n * c.factor; c.cost >= 64<<10 {
		c.reserve()
	}
}

func (c *conn) reserve() {
	if !c.g.spend(c.cost) {
		c.refuse(jsonbudget.ErrTooLarge)
	}
	c.cost = 0
}

// handshake checks the server's answer to the driver's version offer and
// sends it on whole, so the driver never reads a count the guard refuses. It
// reports false for an answer that selects no version the driver uses: the
// driver then fails by itself.
func (c *conn) handshake() bool {
	var head [4]byte
	c.read(head[:])
	answer := head[:]
	major, minor := head[3], head[2]
	if major == 0xFF && minor == 0x01 {
		count, raw := c.uvarint()
		if count > maxOffers {
			c.refuse(errBolt)
		}
		answer = append(answer, raw...)
		offers := make([]byte, 4*count)
		c.read(offers)
		answer = append(answer, offers...)
		_, raw = c.uvarint()
		answer = append(answer, raw...)
		var ok bool
		if major, minor, ok = choose(offers); !ok {
			c.write(answer)
			return false
		}
	}
	c.write(answer)
	if major < 3 || major > 6 {
		return false
	}
	c.major, c.minor = int(major), int(minor)
	c.utc = major >= 5
	c.uuid = major == 6 && minor >= 1
	return true
}

// uvarint reads a manifest varint as the driver does: at most ten bytes, the
// last at most 1.
func (c *conn) uvarint() (uint64, []byte) {
	var raw [binary.MaxVarintLen64]byte
	for i := range raw {
		c.read(raw[i : i+1])
		if raw[i] < 0x80 {
			v, n := binary.Uvarint(raw[:i+1])
			if n <= 0 {
				c.refuse(errBolt)
			}
			return v, raw[:i+1]
		}
	}
	c.refuse(errBolt)
	return 0, nil
}

// choose mirrors the driver's selectProtocol: its versions in order of
// preference, each from its newest minor down, against the server's ranges.
// Each offer is four bytes: unused, range, minor, major.
func choose(offers []byte) (byte, byte, bool) {
	for _, d := range driverBolts {
		for v := int(d.minor); v >= int(d.minor)-int(d.back); v-- {
			for o := 0; o+4 <= len(offers); o += 4 {
				back, minor, major := offers[o+1], offers[o+2], offers[o+3]
				if major == d.major && byte(v) <= minor && byte(v) >= minor-back {
					return d.major, byte(v), true
				}
			}
		}
	}
	return 0, 0, false
}

// zones holds the time zone ids the worker has admitted. The driver caches
// each id it hydrates, and each failure, for the life of the process, so the
// guard admits only ids that load, written with the letters, digits and
// punctuation of IANA ids, and at most maxZones of them. On a
// case-insensitive file system "europe/paris" loads too: only the first
// spelling of each id is admitted. Neo4j sends the ids of Java's tz database,
// which has no posix/ or right/ copies of it.
var zones = struct {
	sync.Mutex
	ids   map[string]bool
	folds map[string]bool
}{ids: map[string]bool{}, folds: map[string]bool{}}

func admitZone(id []byte) bool {
	zones.Lock()
	defer zones.Unlock()
	if zones.ids[string(id)] {
		return true
	}
	if len(id) == 0 || len(id) > maxZoneID || len(zones.ids) >= maxZones || string(id) == "Local" {
		return false
	}
	for i, b := range id {
		ok := b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '+'
		if !ok && (b != '/' || i == 0 || i == len(id)-1 || id[i-1] == '/') {
			return false
		}
	}
	name := string(id)
	fold := strings.ToLower(name)
	if zones.folds[fold] || strings.HasPrefix(fold, "posix/") || strings.HasPrefix(fold, "right/") {
		return false
	}
	if _, err := time.LoadLocation(name); err != nil {
		return false
	}
	zones.ids[name] = true
	zones.folds[fold] = true
	return true
}
