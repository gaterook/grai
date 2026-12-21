package redis

import (
	"errors"
	"net"
	"sync"
	"syscall"

	"github.com/gaterook/grai/internal/worker"
)

// GRAI reads Redis over RESP2. go-redis allocates for a reply what its headers
// announce before the elements arrive: 16 bytes per element of an array, a map
// for a RESP3 map, and up to 32 MiB for a bulk string. It parses RESP3 types on
// a RESP2 connection all the same, and it sends HELLO first on every
// connection, so a header of a few bytes from any server it reaches could cost
// gigabytes. Every connection is therefore read through a guard, above the TLS
// that GRAI runs itself. The guard follows the replies as they pass and
// refuses one as soon as it passes one of these limits, before go-redis reads
// the bytes that pass it. Each limit applies to one reply and starts again
// with the next.
//
// go-redis reads a reply in the goroutine that sent the command, the HELLO of
// a new connection included, so the guard runs in the request's goroutine.
// Its own goroutines only dial (see the Dialer in open) and close
// connections.
const (
	// maxReplyBytes bounds the bytes of one reply: 64 MiB of data and 1 MiB of
	// framing. A bulk string takes its length and CRLF from it as soon as its
	// header arrives.
	maxReplyBytes = 64<<20 + 1<<20
	// maxReplyLine bounds one line, with its type byte and CRLF: a status, an
	// error, an integer, or the header of a bulk string or an array.
	maxReplyLine = 64 << 10
	// maxReplyElements bounds the elements that the arrays of one reply
	// announce in all.
	maxReplyElements = 1 << 20
	// maxReplyAhead bounds the elements announced and not yet begun, across
	// every level of a reply.
	maxReplyAhead = 1 << 18
	// maxReplyDepth bounds how deep the arrays of a reply nest.
	maxReplyDepth = 32
	// maxCountDigits bounds the digits of a length or a count.
	maxCountDigits = 12
	// leastElement is the fewest bytes an element takes, as in "+\r\n": each
	// element announced and not yet begun needs that much of what is left of
	// maxReplyBytes.
	leastElement = 3
)

// Each refusal names the limit a reply passed. The replies GRAI reads stay far
// within them: pages of a few thousand elements, values cut to at most 1 MiB,
// status lines of a few bytes, and arrays a few levels deep.
const (
	replyType     = worker.PublicError("Redis sent a RESP3 reply, such as a map, a set or a push, on GRAI's RESP2 connection. GRAI does not read it.")
	replyFrame    = worker.PublicError("Redis sent a malformed reply: a line that does not end in CRLF, an unknown type, or a length or count that is not a number of at most 12 digits.")
	replyLine     = worker.PublicError("Redis sent a reply line longer than 64 KiB, the most GRAI reads.")
	replyDepth    = worker.PublicError("Redis sent a reply nested more than 32 levels deep, the most GRAI reads.")
	replyElements = worker.PublicError("Redis sent a reply of more than 1,048,576 elements, the most GRAI reads in one reply. Ask for fewer elements.")
	replyAhead    = worker.PublicError("Redis announced more than 262,144 elements of one reply before sending them, the most GRAI accepts. Ask for fewer elements.")
	replyBytes    = worker.PublicError("Redis sent a reply larger than 65 MiB, the most GRAI reads in one reply. Ask for fewer or smaller elements.")
	replyFault    = worker.PublicError("GRAI could not check a Redis reply and closed the connection.")
)

// sizeRefusal reports whether a reply was refused for its size alone, which a
// smaller count can avoid: for its bytes or the number of its elements.
func sizeRefusal(err error) bool {
	return errors.Is(err, replyBytes) || errors.Is(err, replyElements) || errors.Is(err, replyAhead)
}

// replies is what the commands of one call share, and with them the guards of
// the connections of the call's client.
type replies struct {
	mu sync.Mutex
	// refusal is the limit that the first refused reply of the call passed. It
	// stays, and fails each later command of the call without sending it, so
	// that the call reports that limit rather than a generic failure. Only a
	// command whose reply GRAI sizes itself clears it, to ask again for less
	// (see channel.sized).
	refusal error
	// ready reports that Redis answered the last command, so that a connection
	// past its handshake waits in the pool for the next one.
	ready bool
	// tenth reports that the call asks for a tenth of each count it sizes
	// itself, after a reply to a whole count was refused.
	tenth bool
}

// wrap returns c read through a guard of its own. A plain socket keeps its
// syscall.Conn: go-redis peeks at it to find a connection that the server
// closed before it reuses one, and that peek never takes a byte of a reply.
func (s *replies) wrap(c net.Conn) net.Conn {
	g := &guard{Conn: c, replies: s}
	if raw, ok := c.(syscall.Conn); ok {
		return rawGuard{g, raw}
	}
	return g
}

// refuse records the limit that a reply passed, unless the call has a refusal
// already.
func (s *replies) refuse(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refusal == nil {
		s.refusal = err
	}
}

// refused returns the limit that a refused reply of the call passed, or nil.
func (s *replies) refused() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refusal
}

// answered records whether Redis answered the last command: go-redis keeps
// the connection in the pool after an answer, and closes it after any other
// failure.
func (s *replies) answered(ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = ok
}

// waiting reports whether a connection past its handshake waits for the next
// command.
func (s *replies) waiting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

// scale returns the count to ask for where the call would ask for n: a tenth
// of it, and at least one, once a reply to a whole count was refused.
func (s *replies) scale(n int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tenth {
		return max(1, n/10)
	}
	return n
}

// shrink reports whether a command that asked for n elements and failed with
// err is sent again with a tenth of the count. That happens once per call,
// when the reply was refused for its size and a smaller count exists. It then
// clears the refusal, and the call asks for a tenth of each count it sizes
// from then on.
func (s *replies) shrink(err error, n int) bool {
	if n <= 1 || !sizeRefusal(err) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tenth || s.refusal != err {
		return false
	}
	s.tenth, s.refusal = true, nil
	return true
}

// What a guard reads next.
const (
	// atType is the type byte of a line.
	atType = iota
	// inLine is the rest of a line, up to its CRLF.
	inLine
	// inBody is the body of a bulk string and its CRLF.
	inBody
)

// guard reads a connection for go-redis and checks each chunk before go-redis
// sees it. It follows RESP2 with a small state machine: the type byte of a
// line, the line itself, and the body of a bulk string, which it skips without
// looking at it, so that a chunk costs no more than the lines in it. For the
// arrays of the current reply, it keeps how many elements each has yet to
// begin. Once it refuses a chunk, every later read fails.
type guard struct {
	net.Conn
	replies *replies
	// err is the refusal; every read fails with it once it is set.
	err error

	state int
	// kind is the type byte of the line, and line how many bytes of the line
	// have arrived, its type byte included.
	kind byte
	line int
	// num is the length or count of a header as its digits so far give it.
	// minus reports a leading minus sign, and cr that the line's CR arrived.
	num    int64
	digits int
	minus  bool
	cr     bool
	// body is what is left of a bulk string, its CRLF included.
	body int64
	// open holds how many elements each open array of the reply has yet to
	// begin, the innermost last.
	open []int64
	// total and ahead are the elements that the reply announced, in all and
	// not yet begun. used is the bytes of the reply that arrived, or that its
	// bulk strings announced.
	total, ahead, used int64
}

// rawGuard is a guard of a socket that go-redis may peek at.
type rawGuard struct {
	*guard
	raw syscall.Conn
}

func (r rawGuard) SyscallConn() (syscall.RawConn, error) { return r.raw.SyscallConn() }

func (g *guard) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	n, err := g.Conn.Read(p)
	if n != 0 {
		if e := g.check(p, n); e != nil {
			return 0, e
		}
	}
	return n, err
}

// check scans the n bytes read into p. A panic refuses the reply and closes
// the connection, so that a defect of the guard fails one call rather than the
// worker and every call it serves.
func (g *guard) check(p []byte, n int) (err error) {
	defer func() {
		if recover() != nil {
			g.Conn.Close()
			err = g.refuse(replyFault)
		}
	}()
	if e := g.scan(p[:n]); e != nil {
		return g.refuse(e)
	}
	return nil
}

func (g *guard) refuse(err error) error {
	g.err = err
	g.replies.refuse(err)
	return err
}

// scan follows b through the replies.
func (g *guard) scan(b []byte) error {
	for len(b) > 0 {
		if g.state == inBody {
			k := min(int64(len(b)), g.body)
			g.body -= k
			b = b[k:]
			if g.body == 0 {
				g.state = atType
				g.end()
			}
			continue
		}
		c := b[0]
		b = b[1:]
		if g.used++; g.used > maxReplyBytes {
			return replyBytes
		}
		if g.state == atType {
			if err := g.begin(c); err != nil {
				return err
			}
			continue
		}
		if g.line++; g.line > maxReplyLine {
			return replyLine
		}
		switch {
		case g.cr:
			if c != '\n' {
				return replyFrame
			}
			if err := g.header(); err != nil {
				return err
			}
		case c == '\r':
			g.cr = true
		case c == '\n':
			// go-redis ends a line at its LF and refuses it without a CR
			// before it; the guard refuses it at once.
			return replyFrame
		case g.kind == '$' || g.kind == '*':
			if c == '-' && g.digits == 0 && !g.minus {
				g.minus = true
				continue
			}
			if c < '0' || c > '9' {
				return replyFrame
			}
			if g.digits++; g.digits > maxCountDigits {
				return replyFrame
			}
			g.num = g.num*10 + int64(c-'0')
		}
	}
	return nil
}

// begin starts a line with type byte c. The line begins an element of the
// innermost open array, if there is one.
func (g *guard) begin(c byte) error {
	switch c {
	case '+', '-', ':', '$', '*':
	case '%', '~', '>', '|', '_', ',', '#', '!', '=', '(':
		// Redis sends no RESP3 type on a RESP2 connection, and go-redis would
		// parse each of them all the same.
		return replyType
	default:
		return replyFrame
	}
	if n := len(g.open); n > 0 {
		g.open[n-1]--
		g.ahead--
	}
	g.kind, g.state, g.line = c, inLine, 1
	g.num, g.digits, g.minus, g.cr = 0, 0, false, false
	return nil
}

// header ends a line. A bulk string takes its bytes, and an array its
// elements, from what is left of the reply's limits before go-redis reads the
// header.
func (g *guard) header() error {
	g.state = atType
	if g.kind != '$' && g.kind != '*' {
		g.end()
		return nil
	}
	switch {
	case g.digits == 0, g.minus && (g.digits != 1 || g.num != 1):
		return replyFrame
	case g.minus:
		// A null bulk string or a null array.
		g.end()
		return nil
	}
	// What the reply may still take, less the least that its elements
	// announced and not yet begun take.
	room := maxReplyBytes - g.used - leastElement*g.ahead
	if g.kind == '$' {
		if g.num+2 > room {
			return replyBytes
		}
		g.used += g.num + 2
		g.body, g.state = g.num+2, inBody
		return nil
	}
	if g.num == 0 {
		g.end()
		return nil
	}
	switch {
	case g.num > maxReplyElements-g.total:
		return replyElements
	case g.num > maxReplyAhead-g.ahead:
		return replyAhead
	case len(g.open) == maxReplyDepth:
		return replyDepth
	case g.num*leastElement > room:
		return replyBytes
	}
	g.total += g.num
	g.ahead += g.num
	g.open = append(g.open, g.num)
	return nil
}

// end ends an element. It closes each array whose last element ended with it,
// and once the reply has ended, the limits start again for the next one.
func (g *guard) end() {
	for len(g.open) > 0 && g.open[len(g.open)-1] == 0 {
		g.open = g.open[:len(g.open)-1]
	}
	if len(g.open) == 0 {
		g.total, g.ahead, g.used = 0, 0, 0
	}
}
