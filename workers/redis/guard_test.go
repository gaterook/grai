package redis

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	client "github.com/redis/go-redis/v9"
)

// part is a piece of what a test server sends: data, sent times times, or
// once when times is 0. Repeated parts stand for bodies and lists of many
// megabytes without holding them.
type part struct {
	data  []byte
	times int64
}

func lit(s string) part { return part{data: []byte(s)} }

// repeated is s sent n times.
func repeated(s string, n int64) part { return part{data: []byte(s), times: n} }

// filler is n bytes of x, sent from a buffer of 64 KiB.
func filler(n int64) []part {
	block := bytes.Repeat([]byte("x"), 64<<10)
	var parts []part
	if k := n / int64(len(block)); k > 0 {
		parts = append(parts, part{data: block, times: k})
	}
	if rest := n % int64(len(block)); rest > 0 {
		parts = append(parts, part{data: block[:rest]})
	}
	return parts
}

// join is the parts of a reply in order.
func join(parts ...[]part) []part { return slices.Concat(parts...) }

// memConn is an in-memory connection that serves parts. A read returns bytes
// of one part only, at most size of them, and at most first in the first
// read when first is set, so that a reply arrives split where a test chooses.
type memConn struct {
	net.Conn
	parts       []part
	pos         int
	size, first int
	reads       int
	closed      bool
}

func newMemConn(parts []part, size int) *memConn {
	return &memConn{parts: slices.Clone(parts), size: size}
}

func (c *memConn) Read(p []byte) (int, error) {
	for len(c.parts) > 0 && len(c.parts[0].data) == 0 {
		c.parts = c.parts[1:]
	}
	if len(c.parts) == 0 {
		return 0, io.EOF
	}
	c.reads++
	limit := c.size
	if c.reads == 1 && c.first > 0 {
		limit = c.first
	}
	if limit > 0 && len(p) > limit {
		p = p[:limit]
	}
	cur := &c.parts[0]
	n := 0
	for n < len(p) {
		k := copy(p[n:], cur.data[c.pos:])
		n += k
		c.pos += k
		if c.pos == len(cur.data) {
			c.pos = 0
			if cur.times--; cur.times <= 0 {
				c.parts = c.parts[1:]
				break
			}
		}
	}
	return n, nil
}

func (c *memConn) Close() error { c.closed = true; return nil }

// read reads conn through a guard of its own, in reads of at most buf bytes,
// and hands each piece the guard passes to keep. It returns the guard and the
// error that stopped it, nil at the end of the data.
func read(conn net.Conn, buf int, keep func([]byte)) (*guard, error) {
	g := (&replies{}).wrap(conn).(*guard)
	p := make([]byte, buf)
	for {
		n, err := g.Read(p)
		keep(p[:n])
		switch {
		case err == io.EOF:
			return g, nil
		case err != nil:
			return g, err
		}
	}
}

// through returns what a guard passes of conn.
func through(conn *memConn, buf int) ([]byte, *guard, error) {
	var out bytes.Buffer
	g, err := read(conn, buf, func(b []byte) { out.Write(b) })
	return out.Bytes(), g, err
}

// checksum returns the CRC-32 and the length of what a guard passes of conn.
func checksum(conn *memConn, buf int) (uint32, int64, *guard, error) {
	h := crc32.NewIEEE()
	var n int64
	g, err := read(conn, buf, func(b []byte) { h.Write(b); n += int64(len(b)) })
	return h.Sum32(), n, g, err
}

// plain returns the CRC-32 and the length of parts as sent.
func plain(parts []part) (uint32, int64) {
	h := crc32.NewIEEE()
	n, _ := io.Copy(h, newMemConn(parts, 0))
	return h.Sum32(), n
}

// atBoundary reports whether a guard waits for the first byte of a reply.
func atBoundary(g *guard) bool {
	return g.state == atType && len(g.open) == 0 && g.used == 0 && g.total == 0 && g.ahead == 0
}

// hello2 is what Redis 7.4 answers to HELLO 2.
var hello2 = respArray(respBulk("server"), respBulk("redis"), respBulk("version"), respBulk("7.4.1"), respBulk("proto"), respInt(2),
	respBulk("id"), respInt(3), respBulk("mode"), respBulk("standalone"), respBulk("role"), respBulk("master"), respBulk("modules"),
	respArray(respArray(respBulk("name"), respBulk("vectorset"), respBulk("ver"), respInt(1), respBulk("path"), respBulk(""), respBulk("args"), respArray())))

// bulks is an array of n bulk strings of size bytes, numbered.
func bulks(n, size int) string {
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(n) + "\r\n")
	for i := range n {
		b.WriteString(respBulk(fmt.Sprintf("%04d", i) + strings.Repeat("v", size-4)))
	}
	return b.String()
}

// xrange is a nested XRANGE reply: entries with their fields.
var xrange = respArray(
	respArray(respBulk("1700000000000-0"), respArray(respBulk("name"), respBulk("ada"), respBulk("city"), respBulk("london"))),
	respArray(respBulk("1700000000000-1"), respArray(respBulk("body"), respBulk("*3\r\n%1\r\n+x\r\n"))),
)

// Legitimate replies pass the guard unchanged wherever a read splits them:
// each reply is cut in two at every offset, and also read a byte at a time,
// and the guard ends waiting for the next reply.
func TestGuardPassesRepliesSplitAnywhere(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"status", "+OK\r\n"},
		{"empty status", "+\r\n"},
		{"error", "-ERR unknown command 'HELLO', with args beginning with: '2'\r\n"},
		{"integer", ":-9223372036854775808\r\n"},
		{"null bulk", "$-1\r\n"},
		{"null array", "*-1\r\n"},
		{"empty array", "*0\r\n"},
		{"empty bulk", "$0\r\n\r\n"},
		{"nulls and empty arrays in an array", "*4\r\n$-1\r\n*-1\r\n*0\r\n*2\r\n*0\r\n$0\r\n\r\n"},
		{"bulk holding RESP", respBulk("*2\r\n%1\r\n\n\r\r\n$-5\r\n")},
		{"HELLO 2", hello2},
		{"nested XRANGE", xrange},
		{"pipelined replies", "+OK\r\n" + hello2 + ":1\r\n*0\r\n$-1\r\n" + xrange},
	} {
		reply := []byte(tc.reply)
		for k := 0; k <= len(reply); k++ {
			out, g, err := through(newMemConn([]part{{data: reply[:k]}, {data: reply[k:]}}, 0), 64<<10)
			if err != nil || !bytes.Equal(out, reply) || !atBoundary(g) {
				t.Fatalf("%s split at %d: %v, %q", tc.name, k, err, out)
			}
		}
		out, g, err := through(newMemConn([]part{{data: reply}}, 1), 64<<10)
		if err != nil || !bytes.Equal(out, reply) || !atBoundary(g) {
			t.Fatalf("%s a byte at a time: %v", tc.name, err)
		}
	}
}

// The large replies pass too. The list is cut in two at every offset of its
// header and of its first and last elements, and elsewhere every 997 bytes,
// and read 1 and 7 bytes at a time. The bulk string of 48 MiB is cut at every
// offset of its header and of its CRLF and a few times in its body, which the
// guard only counts down, whatever the cut.
func TestGuardPassesLargeReplies(t *testing.T) {
	list := []byte(bulks(1000, 1024))
	want := crc32.ChecksumIEEE(list)
	n := len(list)
	for k := 0; k <= n; k++ {
		if k > 1040 && k < n-1040 && k%997 != 0 {
			continue
		}
		sum, size, g, err := checksum(newMemConn([]part{{data: list[:k]}, {data: list[k:]}}, 0), 1<<20)
		if err != nil || sum != want || size != int64(n) || !atBoundary(g) {
			t.Fatalf("1,000 bulks split at %d: %v after %d bytes", k, err, size)
		}
	}
	for _, size := range []int{1, 7} {
		sum, _, g, err := checksum(newMemConn([]part{{data: list}}, size), 64<<10)
		if err != nil || sum != want || !atBoundary(g) {
			t.Fatalf("1,000 bulks %d bytes at a time: %v", size, err)
		}
	}

	const size = 48 << 20
	head := "$" + strconv.Itoa(size) + "\r\n"
	big := func(cut int, tail ...part) []part {
		return join([]part{lit(head[:cut]), lit(head[cut:])}, filler(size), tail)
	}
	wantSum, wantLen := plain(big(0, lit("\r\n")))
	cases := [][]part{}
	for k := 0; k <= len(head); k++ {
		cases = append(cases, big(k, lit("\r\n")))
	}
	cases = append(cases, big(0, lit("\r"), lit("\n")), big(0, lit("\r\n+OK\r\n")))
	for i, parts := range cases {
		if i == len(cases)-1 {
			// The last case ends with a second reply.
			wantSum, wantLen = plain(parts)
		}
		for _, first := range []int{0, 5} {
			conn := newMemConn(parts, 1<<20)
			conn.first = first
			sum, n, g, err := checksum(conn, 1<<20)
			if err != nil || sum != wantSum || n != wantLen || !atBoundary(g) {
				t.Fatalf("48 MiB, case %d, first read %d: %v after %d bytes", i, first, err, n)
			}
		}
	}
}

// A reply that reaches a limit exactly passes it.
func TestGuardPassesRepliesAtTheLimits(t *testing.T) {
	// The longest bulk string: its header and CRLF take the rest.
	most := int64(maxReplyBytes - len("$68157427\r\n") - 2)
	for _, tc := range []struct {
		name  string
		parts []part
	}{
		{"a line of 64 KiB", []part{lit("+" + strings.Repeat("a", maxReplyLine-3) + "\r\n")}},
		{"262,144 elements ahead", []part{lit("*262144\r\n"), repeated("+\r\n", maxReplyAhead)}},
		{"262,144 elements ahead on two levels", []part{lit("*2\r\n*262143\r\n"), repeated(":1\r\n", maxReplyAhead-1), lit("$-1\r\n")}},
		{"1,048,576 elements", []part{lit("*16\r\n"), repeated("*65535\r\n"+strings.Repeat("+\r\n", 65535), 16)}},
		{"32 levels", []part{lit(strings.Repeat("*1\r\n", maxReplyDepth) + ":1\r\n")}},
		{"12 digits", []part{lit("$000000000003\r\nabc\r\n*000000000001\r\n:1\r\n")}},
		{"a bulk of 65 MiB less its framing", join([]part{lit("$" + strconv.FormatInt(most, 10) + "\r\n")}, filler(most), []part{lit("\r\n")})},
		// The bulk takes all that is left but the 3 bytes of each element of
		// the array that has yet to begin, and those take the rest.
		{"a bulk beside two elements", join([]part{lit("*3\r\n$68157417\r\n")}, filler(68157417), []part{lit("\r\n+\r\n+\r\n")})},
		// The array takes 3 bytes of what is left for each element.
		{"elements after a large bulk", join([]part{lit("*2\r\n$67500000\r\n")}, filler(67_500_000), []part{lit("\r\n*219138\r\n"), repeated("+\r\n", 219138)})},
		// A line that takes the last byte.
		{"a line after a large bulk", join([]part{lit("*2\r\n$68157400\r\n")}, filler(68157400), []part{lit("\r\n+" + strings.Repeat("a", 20) + "\r\n")})},
	} {
		wantSum, wantLen := plain(tc.parts)
		sizes := []int{1 << 20}
		if wantLen < 8<<20 {
			sizes = append(sizes, 7)
		}
		for _, size := range sizes {
			sum, n, g, err := checksum(newMemConn(tc.parts, size), 1<<20)
			if err != nil || sum != wantSum || n != wantLen || !atBoundary(g) {
				t.Fatalf("%s, %d bytes at a time: %v", tc.name, size, err)
			}
		}
	}
}

// refusal is a reply that the guard refuses, and the limit it passes.
type refusal struct {
	name  string
	parts []part
	err   error
}

var refusals = []refusal{
	{"an array of 1e6", []part{lit("*1000000\r\n")}, replyAhead},
	{"262,145 elements ahead", []part{lit("*262145\r\n")}, replyAhead},
	{"262,145 elements ahead on two levels", []part{lit("*3\r\n*262143\r\n")}, replyAhead},
	{"ten nested arrays of 200,000", []part{lit(strings.Repeat("*200000\r\n", 10))}, replyAhead},
	{"1,048,577 elements", []part{lit("*17\r\n"), repeated("*61680\r\n"+strings.Repeat("+\r\n", 61680), 17)}, replyElements},
	{"an array of 2e6", []part{lit("*2000000\r\n")}, replyElements},
	{"depth 33", []part{lit(strings.Repeat("*1\r\n", maxReplyDepth+1) + ":1\r\n")}, replyDepth},
	{"depth 40", []part{lit(strings.Repeat("*1\r\n", 40))}, replyDepth},
	{"a line of 64 KiB and a byte", []part{lit("+" + strings.Repeat("a", maxReplyLine-2) + "\r\n")}, replyLine},
	{"an error line of 100 KiB", []part{lit("-ERR " + strings.Repeat("e", 100<<10) + "\r\n")}, replyLine},
	{"a bare LF", []part{lit("+OK\n")}, replyFrame},
	{"a CR inside a line", []part{lit("+O\rK\r\n")}, replyFrame},
	{"two CRs", []part{lit("+OK\r\r\n")}, replyFrame},
	{"a CR before another byte", []part{lit("+a\rX+OK\r\n")}, replyFrame},
	{"a count of -5", []part{lit("*-5\r\n")}, replyFrame},
	{"a length of -5", []part{lit("$-5\r\n")}, replyFrame},
	{"a count of -01", []part{lit("*-01\r\n")}, replyFrame},
	{"a count of --1", []part{lit("*--1\r\n")}, replyFrame},
	{"a minus alone", []part{lit("$-\r\n")}, replyFrame},
	{"a minus after a digit", []part{lit("$1-\r\n")}, replyFrame},
	{"a count of 13 digits", []part{lit("*1000000000000\r\n")}, replyFrame},
	{"a length of 13 digits", []part{lit("$0000000000001\r\nx\r\n")}, replyFrame},
	{"a count without digits", []part{lit("*\r\n")}, replyFrame},
	{"a count with a plus sign", []part{lit("*+1\r\n:1\r\n")}, replyFrame},
	{"a length that is not a number", []part{lit("$1x\r\n")}, replyFrame},
	{"an unknown type", []part{lit("x\r\n")}, replyFrame},
	{"an empty line", []part{lit("\r\n")}, replyFrame},
	{"a bulk of 65 MiB", []part{lit("$68157440\r\n")}, replyBytes},
	{"a bulk of 100 MB", []part{lit("$100000000\r\n")}, replyBytes},
	{"a bulk of 65 MiB less its framing and a byte", []part{lit("$68157428\r\n")}, replyBytes},
	{"a bulk beside two elements and a byte", []part{lit("*3\r\n$68157418\r\n")}, replyBytes},
	{"two bulks of 40 MiB", join([]part{lit("*2\r\n$41943040\r\n")}, filler(40<<20), []part{lit("\r\n$41943040\r\n")}), replyBytes},
	{"elements after a large bulk and a byte", join([]part{lit("*2\r\n$67500000\r\n")}, filler(67_500_000), []part{lit("\r\n*219139\r\n")}), replyBytes},
	{"a line after a large bulk and a byte", join([]part{lit("*2\r\n$68157400\r\n")}, filler(68157400), []part{lit("\r\n+" + strings.Repeat("a", 21) + "\r\n")}), replyBytes},
}

// Each refusal names the limit the reply passed, returns no byte of the read
// that passed it, is recorded for the call, and fails every later read
// without reading.
func TestGuardRefusesRepliesPastItsLimits(t *testing.T) {
	cases := slices.Clone(refusals)
	for _, c := range "%~>|_,#!=(" {
		cases = append(cases,
			refusal{"type " + string(c), []part{lit(string(c) + "1\r\n+a\r\n+b\r\n")}, replyType},
			refusal{"nested type " + string(c), []part{lit("*2\r\n+a\r\n" + string(c) + "1\r\n")}, replyType})
	}
	for _, tc := range cases {
		for _, size := range []int{1 << 20, 1} {
			if size == 1 && len(tc.parts) > 1 {
				continue
			}
			s := &replies{}
			conn := newMemConn(tc.parts, size)
			g := s.wrap(conn).(*guard)
			p := make([]byte, 1<<20)
			var err error
			for err == nil {
				var n int
				n, err = g.Read(p)
				if err != nil && n != 0 {
					t.Fatalf("%s: a refused read returned %d bytes", tc.name, n)
				}
			}
			if err != tc.err || s.refused() != tc.err {
				t.Fatalf("%s, %d bytes at a time: %v, recorded %v", tc.name, size, err, s.refused())
			}
			reads := conn.reads
			if n, again := g.Read(p); n != 0 || again != tc.err || conn.reads != reads {
				t.Fatalf("%s: read again: %d, %v", tc.name, n, again)
			}
		}
	}
}

// Every limit applies to one reply and starts again with the next.
func TestGuardLimitsStartAgainWithEachReply(t *testing.T) {
	elements := []part{lit("*16\r\n"), repeated("*65535\r\n"+strings.Repeat("+\r\n", 65535), 16)}
	bulk := join([]part{lit("$41943040\r\n")}, filler(40<<20), []part{lit("\r\n")})
	most := join([]part{lit("$67108864\r\n")}, filler(64<<20), []part{lit("\r\n")})
	// Lines of 2 MiB, which pass 65 MiB with a bulk of 64 MiB.
	lines := []part{lit("*8192\r\n"), repeated("+"+strings.Repeat("a", 253)+"\r\n", 8192)}
	for _, tc := range []struct {
		name  string
		parts []part
	}{
		{"elements", join(elements, elements)},
		{"bulks", join(bulk, bulk)},
		{"lines, then a bulk", join(lines, most)},
		{"a bulk, then lines", join(most, lines)},
	} {
		_, _, g, err := checksum(newMemConn(tc.parts, 1<<20), 1<<20)
		if err != nil || !atBoundary(g) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

// The guards of one call share the first refusal, which a later one does not
// replace.
func TestGuardsShareTheFirstRefusal(t *testing.T) {
	s := &replies{}
	a := s.wrap(newMemConn([]part{lit("%1\r\n")}, 0))
	b := s.wrap(newMemConn([]part{lit("*-5\r\n")}, 0))
	p := make([]byte, 64)
	if _, err := a.Read(p); err != replyType {
		t.Fatal(err)
	}
	if _, err := b.Read(p); err != replyFrame || s.refused() != replyType {
		t.Fatalf("%v, recorded %v", err, s.refused())
	}
	if (*replies)(nil).refused() != nil {
		t.Fatal("no call refused a reply")
	}
}

// A panic of the guard refuses the reply and closes the connection, rather
// than ending the worker.
func TestGuardPanicRefusesAndCloses(t *testing.T) {
	s := &replies{}
	conn := newMemConn([]part{lit("+OK\r\n")}, 0)
	g := s.wrap(conn).(*guard)
	// A body that cannot be: skipping it slices out of range.
	g.state, g.body = inBody, -1
	if n, err := g.Read(make([]byte, 64)); n != 0 || err != replyFault || !conn.closed || s.refused() != replyFault {
		t.Fatalf("%d, %v, closed %v", n, err, conn.closed)
	}
	if _, err := g.Read(make([]byte, 64)); err != replyFault {
		t.Fatal(err)
	}
}

// A plain socket keeps the syscall.Conn that go-redis peeks at; others are
// wrapped as they are.
func TestGuardKeepsTheSocketToPeekAt(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	socket, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	s := &replies{}
	if _, ok := s.wrap(socket).(syscall.Conn); !ok {
		t.Fatal("a TCP socket lost its syscall.Conn")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := s.wrap(a).(syscall.Conn); ok {
		t.Fatal("a pipe gained a syscall.Conn")
	}
}

// A call asks for a tenth of a count once, after a reply to the whole count
// was refused for its size, and from then on asks for a tenth of each count.
func TestRepliesShrinkCountsOnce(t *testing.T) {
	for _, err := range []error{replyBytes, replyElements, replyAhead} {
		s := &replies{}
		if s.scale(1000) != 1000 || s.shrink(err, 1000) {
			t.Fatal("shrank before a refusal")
		}
		s.refuse(err)
		if s.shrink(err, 1) {
			t.Fatal("shrank a count of one")
		}
		if !s.shrink(err, 1000) || s.refused() != nil || s.scale(1000) != 100 || s.scale(5) != 1 {
			t.Fatalf("%v: did not shrink", err)
		}
		s.refuse(err)
		if s.shrink(err, 100) || s.refused() != err {
			t.Fatalf("%v: shrank twice", err)
		}
	}
	for _, err := range []error{replyType, replyFrame, replyLine, replyDepth, replyFault} {
		s := &replies{}
		s.refuse(err)
		if s.shrink(err, 1000) || s.refused() != err {
			t.Fatalf("%v: shrank", err)
		}
	}
	other := &replies{}
	other.refuse(replyAhead)
	if other.shrink(replyBytes, 1000) || other.refused() != replyAhead {
		t.Fatal("cleared another refusal")
	}
}

// script is a connection that answers whatever a client writes with the
// bytes of a script, in reads of at most the sizes listed, the last one
// repeating. Like a socket, it is a syscall.Conn, so the guard of it is one
// too.
type script struct {
	data  []byte
	sizes []int
}

func (s *script) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if len(s.sizes) > 0 {
		n = min(n, s.sizes[0])
		if len(s.sizes) > 1 {
			s.sizes = s.sizes[1:]
		}
	}
	n = copy(p, s.data[:min(n, len(s.data))])
	s.data = s.data[n:]
	return n, nil
}
func (s *script) Write(p []byte) (int, error)           { return len(p), nil }
func (s *script) Close() error                          { return nil }
func (s *script) LocalAddr() net.Addr                   { return &net.TCPAddr{} }
func (s *script) RemoteAddr() net.Addr                  { return &net.TCPAddr{} }
func (s *script) SetDeadline(time.Time) error           { return nil }
func (s *script) SetReadDeadline(time.Time) error       { return nil }
func (s *script) SetWriteDeadline(time.Time) error      { return nil }
func (s *script) SyscallConn() (syscall.RawConn, error) { return nil, errors.New("no socket") }

// parsed returns what go-redis reads as the reply to PING, after the answer
// of a server without HELLO, with or without the guard.
func parsed(reply []byte, sizes []int, guarded bool) (any, error) {
	data := append([]byte("-ERR unknown command 'hello'\r\n"), reply...)
	cli := client.NewClient(&client.Options{Addr: "redis.test:6379", Protocol: 2, PoolSize: 1, MaxRetries: -1, DialerRetries: 1, DisableIdentity: true,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn = &script{data: data, sizes: slices.Clone(sizes)}
			if guarded {
				c = (&replies{}).wrap(c)
			}
			return c, nil
		}})
	defer cli.Close()
	return cli.Do(context.Background(), "PING").Result()
}

// generator builds valid RESP2 replies from fuzz input. Each array takes two
// bytes of the input and holds at most 8 elements, so a reply has at most
// about four elements per byte of input.
type generator struct{ in []byte }

func (g *generator) next() byte {
	if len(g.in) == 0 {
		return 0
	}
	c := g.in[0]
	g.in = g.in[1:]
	return c
}

// text returns up to n bytes of the input as printable ASCII.
func (g *generator) text(n int) string {
	b := make([]byte, int(g.next())%(n+1))
	for i := range b {
		b[i] = ' ' + g.next()%95
	}
	return string(b)
}

func (g *generator) reply(w *bytes.Buffer, depth int) {
	switch g.next() % 9 {
	case 0:
		w.WriteString("+" + g.text(40) + "\r\n")
	case 1:
		w.WriteString("-ERR " + g.text(40) + "\r\n")
	case 2:
		n := int64(0)
		for range 8 {
			n = n<<8 | int64(g.next())
		}
		w.WriteString(":" + strconv.FormatInt(n, 10) + "\r\n")
	case 3:
		b := make([]byte, int(g.next())*int(g.next()%4+1))
		for i := range b {
			b[i] = g.next()
		}
		w.WriteString("$" + strconv.Itoa(len(b)) + "\r\n")
		w.Write(b)
		w.WriteString("\r\n")
	case 4:
		w.WriteString("$-1\r\n")
	case 5:
		w.WriteString("*-1\r\n")
	default:
		if depth == 8 {
			w.WriteString("*0\r\n")
			return
		}
		n := int(g.next() % 9)
		w.WriteString("*" + strconv.Itoa(n) + "\r\n")
		for range n {
			g.reply(w, depth+1)
		}
	}
}

// Valid RESP2 replies pass the guard byte for byte, however the reads split
// them, and go-redis reads the same value from them with and without the
// guard.
func FuzzGuardPassesValidReplies(f *testing.F) {
	for _, seed := range []string{"", "\x00abc", "\x01\x05ERR", "\x02\x00\x00\x00\x00\x00\x00\x01\x00", "\x03\x10\x01xyz\r\n",
		"\x04", "\x05", "\x06\x03\x00\x01\x03\x02\x03\x04", "\x07\x08\x07\x08\x07\x08\x07\x08\x07\x08\x07\x08\x07\x08\x07\x08\x07\x08",
		"\x08\x02\x03\xff\x02\x08\x01\x04"} {
		f.Add([]byte(seed), []byte{1, 7, 3})
	}
	f.Fuzz(func(t *testing.T, in, splits []byte) {
		var w bytes.Buffer
		(&generator{in: in}).reply(&w, 0)
		reply := w.Bytes()
		sizes := []int{}
		for _, b := range splits {
			sizes = append(sizes, int(b)%64+1)
		}
		conn := newMemConn([]part{{data: reply}}, 0)
		if len(sizes) > 0 {
			conn.size = sizes[0]
		}
		out, g, err := through(conn, 64<<10)
		if err != nil || !bytes.Equal(out, reply) || !atBoundary(g) {
			t.Fatalf("%q: %v, passed %q", reply, err, out)
		}
		want, wantErr := parsed(reply, sizes, false)
		got, gotErr := parsed(reply, sizes, true)
		if !reflect.DeepEqual(got, want) || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
			t.Fatalf("%q: read %#v, %v with the guard, %#v, %v without", reply, got, gotErr, want, wantErr)
		}
	})
}

// The guard does not panic, whatever arrives, and keeps its counts within its
// limits.
func FuzzGuardScan(f *testing.F) {
	for _, seed := range []string{"+OK\r\n", "*2\r\n$1\r\na\r\n:1\r\n", "%1\r\n", "*-1\r\n$-1\r\n", "*1\r\n*1\r\n*1\r\n", "$3\r\nab"} {
		f.Add([]byte(seed), byte(3))
	}
	f.Fuzz(func(t *testing.T, in []byte, size byte) {
		g := &guard{replies: &replies{}}
		step := int(size)%16 + 1
		for len(in) > 0 {
			n := min(step, len(in))
			if g.scan(in[:n]) != nil {
				return
			}
			in = in[n:]
			if len(g.open) > maxReplyDepth || g.ahead < 0 || g.total > maxReplyElements || g.ahead > maxReplyAhead || g.used > maxReplyBytes || g.body < 0 {
				t.Fatalf("state out of its limits: %+v", g)
			}
		}
	})
}

// go-redis reads the same values with and without the guard, however the
// reads split the replies.
func TestGoRedisReadsTheSameThroughTheGuard(t *testing.T) {
	for _, reply := range []string{"+OK\r\n", "-ERR no\r\n", ":5\r\n", "$-1\r\n", "*-1\r\n", "*0\r\n", hello2, xrange, bulks(50, 100)} {
		for _, sizes := range [][]int{nil, {1}, {7}, {3, 1, 64}} {
			want, wantErr := parsed([]byte(reply), sizes, false)
			got, gotErr := parsed([]byte(reply), sizes, true)
			if !reflect.DeepEqual(got, want) || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
				t.Fatalf("%.40q: read %#v, %v with the guard, %#v, %v without", reply, got, gotErr, want, wantErr)
			}
		}
	}
	if v, err := parsed([]byte("+OK\r\n"), nil, true); v != "OK" || err != nil {
		t.Fatalf("PING read %v, %v", v, err)
	}
	if v, err := parsed([]byte(xrange), nil, true); fmt.Sprint(v) != "[[1700000000000-0 [name ada city london]] [1700000000000-1 [body *3\r\n%1\r\n+x\r\n]]]" || err != nil {
		t.Fatalf("XRANGE read %q, %v", v, err)
	}
}
