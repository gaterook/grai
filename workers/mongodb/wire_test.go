package mongodb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// script is a connection whose reads return the given pieces in order: a
// []byte as data, over as many reads as it takes, and an error as the error
// of one read. It records what is written and whether it was closed.
type script struct {
	mu     sync.Mutex
	reads  []any
	writes [][]byte
	closed bool
	// panics makes the next read or write panic.
	panics bool
}

func (s *script) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panics {
		panic("script read")
	}
	if len(s.reads) == 0 {
		return 0, io.EOF
	}
	switch r := s.reads[0].(type) {
	case error:
		s.reads = s.reads[1:]
		return 0, r
	case []byte:
		n := copy(p, r)
		if n == len(r) {
			s.reads = s.reads[1:]
		} else {
			s.reads[0] = r[n:]
		}
		return n, nil
	}
	panic("bad script")
}

func (s *script) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panics {
		panic("script write")
	}
	s.writes = append(s.writes, bytes.Clone(p))
	return len(p), nil
}

func (s *script) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *script) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (*script) LocalAddr() net.Addr              { return nil }
func (*script) RemoteAddr() net.Addr             { return nil }
func (*script) SetDeadline(time.Time) error      { return nil }
func (*script) SetReadDeadline(time.Time) error  { return nil }
func (*script) SetWriteDeadline(time.Time) error { return nil }

func (s *script) add(reads ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, reads...)
}

// newGuard returns a wire guard of state over a script of reads.
func newGuard(state *wireState, reads ...any) (*wireGuard, *script) {
	s := &script{reads: reads}
	return &wireGuard{Conn: s, state: state}, s
}

// splitAt cuts msg into pieces at the given offsets.
func splitAt(msg []byte, at []int) []any {
	var out []any
	prev := 0
	for _, i := range at {
		out = append(out, msg[prev:i])
		prev = i
	}
	return append(out, msg[prev:])
}

func requestDoc(command string) []byte {
	return bsoncore.BuildDocument(nil, bsoncore.AppendInt32Element(nil, command, 1))
}

func helloOf(extra func([]byte) []byte) []byte { return helloReply(1, extra) }
func msgReply(doc []byte) []byte               { return opMsgMessage(1, doc) }
func timedOut() error                          { return os.ErrDeadlineExceeded }

// msgRequest is an OP_MSG request with doc as its body.
func msgRequest(doc []byte) []byte {
	b := header(0, 0, fakeMsg)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = append(b, 0)
	return withLength(append(b, doc...))
}

// queryRequest is a legacy OP_QUERY request of doc on admin.$cmd.
func queryRequest(doc []byte) []byte {
	b := header(0, 0, fakeQuery)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = append(b, "admin.$cmd\x00"...)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, ^uint32(0))
	return withLength(append(b, doc...))
}

// readReply reads one reply through g as the driver does: its length, then
// the rest.
func readReply(g io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(g, size[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(size[:])
	if n < 4 || n > maxReply {
		return nil, errors.New("bad length " + strconv.Itoa(int(n)))
	}
	msg := make([]byte, n)
	copy(msg, size[:])
	_, err := io.ReadFull(g, msg[4:])
	return msg, err
}

// The guard tells hello and authentication requests from the others by the
// first key of their body, as the driver writes them.
func TestRequestKinds(t *testing.T) {
	wrapped := bsoncore.BuildDocument(nil, bsoncore.AppendDocumentElement(bsoncore.AppendDocumentElement(nil, "$query", requestDoc("isMaster")), "$readPreference", requestDoc("mode")))
	notDoc := bsoncore.BuildDocument(nil, bsoncore.AppendStringElement(nil, "$query", "isMaster"))
	sequence := header(0, 0, fakeMsg)
	sequence = append(binary.LittleEndian.AppendUint32(sequence, 0), 1)
	sequence = withLength(append(binary.LittleEndian.AppendUint32(sequence, 4+6+5), append([]byte("hello\x00"), requestDoc("x")[:5]...)...))
	noKey := withLength(append(append(header(0, 0, fakeMsg), 0, 0, 0, 0, 0), 9, 0, 0, 0, 0x10, 'h', 'e'))
	for _, tt := range []struct {
		name    string
		request []byte
		want    int32
	}{
		{"hello", msgRequest(requestDoc("hello")), helloRequest},
		{"isMaster", msgRequest(requestDoc("isMaster")), helloRequest},
		{"ismaster", msgRequest(requestDoc("ismaster")), helloRequest},
		{"HELLO", msgRequest(requestDoc("HELLO")), helloRequest},
		{"saslStart", msgRequest(requestDoc("saslStart")), saslRequest},
		{"saslContinue", msgRequest(requestDoc("saslContinue")), saslRequest},
		{"find", msgRequest(requestDoc("find")), plainRequest},
		{"helloOk first", msgRequest(requestDoc("helloOk")), plainRequest},
		{"hello in a later key", msgRequest(bsoncore.BuildDocument(nil, bsoncore.AppendInt32Element(bsoncore.AppendInt32Element(nil, "ping", 1), "hello", 1))), plainRequest},
		{"legacy isMaster", queryRequest(requestDoc("isMaster")), helloRequest},
		{"legacy saslStart", queryRequest(requestDoc("saslStart")), saslRequest},
		{"legacy $query wrapper", queryRequest(wrapped), helloRequest},
		{"legacy $query string", queryRequest(notDoc), plainRequest},
		{"legacy find", queryRequest(requestDoc("find")), plainRequest},
		{"document sequence first", sequence, plainRequest},
		{"key without end", noKey, plainRequest},
		{"short", msgRequest(nil)[:15], plainRequest},
		{"no body", msgRequest(nil), plainRequest},
		{"legacy without name end", withLength(append(header(0, 0, fakeQuery), 0, 0, 0, 0, 'a', 'b')), plainRequest},
		{"legacy without counts", withLength(append(header(0, 0, fakeQuery), 0, 0, 0, 0, 'a', 0, 1, 2, 3)), plainRequest},
		{"legacy short", withLength(append(header(0, 0, fakeQuery), 0, 0)), plainRequest},
		{"compressed", withLength(append(header(0, 0, fakeCompressed), requestDoc("hello")...)), plainRequest},
	} {
		if got := requestKind(tt.request); got != tt.want {
			t.Errorf("%s: kind %d, want %d", tt.name, got, tt.want)
		}
	}
}

// Every reply's header is checked before the driver reads a byte of it.
// The limits are the design's, and the public errors state them. The first
// refusal of a call stays its reason.
func TestWireLimits(t *testing.T) {
	if maxReply != 16<<20+64<<10 || maxWhole != 64<<10 || minReply != 21 || allowance != 65<<20 || maxServers != 64 || maxIterations != 10_000_000 {
		t.Fatal(maxReply, maxWhole, minReply, allowance, maxServers, maxIterations)
	}
	for err, parts := range map[error][]string{
		errReply:          {"16 MiB", "64 KiB"},
		errAllowance:      {"64 MiB"},
		errTopology:       {"64 servers"},
		errIterations(11): {" 11 ", "10,000,000"},
	} {
		for _, part := range parts {
			if !strings.Contains(err.Error(), part) {
				t.Fatalf("%q lacks %q", err, part)
			}
		}
	}
	state := newWireState()
	state.refuse(errTopology)
	state.refuse(errReply)
	if state.refusal() != errTopology {
		t.Fatal(state.refusal())
	}
}

func TestReplyHeaders(t *testing.T) {
	head := func(size int64, op int32) []byte {
		b := header(0, 1, op)
		binary.LittleEndian.PutUint32(b, uint32(size))
		return b
	}
	for _, tt := range []struct {
		name    string
		command string
		head    []byte
		want    error
	}{
		{"smallest", "find", head(minReply, fakeMsg), nil},
		{"too small", "find", head(minReply-1, fakeMsg), errReply},
		{"largest", "find", head(maxReply, fakeMsg), nil},
		{"too large", "find", head(maxReply+1, fakeMsg), errReply},
		{"maxMessageSizeBytes", "find", head(48000000, fakeMsg), errReply},
		{"negative", "find", head(-1, fakeMsg), errReply},
		{"2^31-1", "find", head(1<<31-1, fakeMsg), errReply},
		{"OP_REPLY", "find", head(minReply, fakeReply), nil},
		{"OP_COMPRESSED", "find", head(minReply, fakeCompressed), errCompressed},
		{"OP_QUERY", "find", head(minReply, fakeQuery), errCompressed},
		{"opcode 0", "find", head(minReply, 0), errCompressed},
		{"hello too large", "hello", head(maxWhole+1, fakeMsg), errReply},
		{"isMaster too large", "isMaster", head(maxWhole+1, fakeReply), errReply},
		{"authentication too large", "saslStart", head(maxWhole+1, fakeMsg), errReply},
		{"hello compressed", "hello", head(100, fakeCompressed), errCompressed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := newWireState()
			g, s := newGuard(state, tt.head)
			g.Write(msgRequest(requestDoc(tt.command)))
			b := make([]byte, 16)
			n, err := g.Read(b)
			if tt.want == nil {
				if err != nil || n != 16 || !bytes.Equal(b, tt.head) || state.refusal() != nil {
					t.Fatalf("%d %v", n, err)
				}
				return
			}
			if n != 0 || err != tt.want || state.refusal() != tt.want || !s.isClosed() {
				t.Fatalf("%d %v %v", n, err, state.refusal())
			}
			// The refusal is sticky.
			s.add(msgReply(helloOf(nil)))
			if n, err := g.Read(b); n != 0 || err != tt.want {
				t.Fatalf("after: %d %v", n, err)
			}
		})
	}
	// A hello reply of exactly 64 KiB is read.
	state := newWireState()
	padded := func(size int) []byte {
		return msgReply(helloOf(func(b []byte) []byte {
			return bsoncore.AppendStringElement(b, "pad", strings.Repeat("x", size-len(msgReply(helloOf(nil)))-10))
		}))
	}
	msg := padded(maxWhole)
	if len(msg) != maxWhole {
		t.Fatal(len(msg))
	}
	g, _ := newGuard(state, msg)
	g.Write(msgRequest(requestDoc("hello")))
	if got, err := readReply(g); err != nil || !bytes.Equal(got, msg) {
		t.Fatal(err)
	}
	g, _ = newGuard(state, padded(maxWhole+1))
	g.Write(msgRequest(requestDoc("hello")))
	if _, err := readReply(g); err != errReply {
		t.Fatal(err)
	}
}

// One call reads at most 65 MiB of replies over all its connections, and
// once a reply does not fit, nothing more.
func TestCallAllowance(t *testing.T) {
	state := newWireState()
	head := func(size int) []byte {
		b := header(0, 1, fakeMsg)
		binary.LittleEndian.PutUint32(b, uint32(size))
		return b
	}
	for i := range 4 {
		g, _ := newGuard(state, head(maxReply))
		if _, err := g.Read(make([]byte, 16)); err != nil {
			t.Fatal(i, err)
		}
	}
	// 4 * (16 MiB + 64 KiB) leaves 768 KiB.
	if state.left != allowance-4*maxReply {
		t.Fatal(state.left)
	}
	g, s := newGuard(state, head(int(allowance-4*maxReply+1)))
	if _, err := g.Read(make([]byte, 16)); err != errAllowance || state.refusal() != errAllowance || !s.isClosed() {
		t.Fatal(err)
	}
	// The allowance is not renewed, for any connection.
	g, _ = newGuard(state, head(minReply))
	if _, err := g.Read(make([]byte, 16)); err != errAllowance {
		t.Fatal(err)
	}
	// Exactly the allowance fits.
	state = newWireState()
	for range 65 {
		g, _ := newGuard(state, head(1<<20))
		if _, err := g.Read(make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
	}
	if state.left != 0 || state.refusal() != nil {
		t.Fatal(state.left)
	}
	g, _ = newGuard(state, head(minReply))
	if _, err := g.Read(make([]byte, 16)); err != errAllowance {
		t.Fatal(err)
	}
}

// Connections that read at once share the allowance: exactly 65 replies of
// 1 MiB are read in all. Run with -race.
func TestCallAllowanceConcurrent(t *testing.T) {
	state := newWireState()
	head := header(0, 1, fakeMsg)
	binary.LittleEndian.PutUint32(head, 1<<20)
	var read atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				g, _ := newGuard(state, head)
				if _, err := g.Read(make([]byte, 16)); err != nil {
					if err != errAllowance {
						t.Error(err)
					}
					return
				}
				read.Add(1)
			}
		})
	}
	wg.Wait()
	if read.Load() != 65 || state.refusal() != errAllowance {
		t.Fatal(read.Load(), state.refusal())
	}
}

// A reply passes through the guard byte for byte, however it is split.
func TestWirePassThrough(t *testing.T) {
	docs := []bson.Raw{
		marshal(t, add(d("cursor", add(add(d("id", int64(0)), "ns", "store.items"), "firstBatch", bson.A{d("x", strings.Repeat("y", 70000))})), "ok", 1.0)),
		marshal(t, d("ok", 1.0)),
	}
	for _, command := range []string{"find", "hello", "saslContinue"} {
		for _, doc := range docs {
			for _, msg := range [][]byte{msgReply(doc), opReplyMessage(1, doc)} {
				if command != "find" && len(msg) > maxWhole {
					continue
				}
				for _, at := range [][]int{nil, {1}, {3, 4, 5}, {15, 16, 17}, {16}, {20, len(msg) - 1}} {
					g, _ := newGuard(newWireState(), splitAt(msg, at)...)
					g.Write(msgRequest(requestDoc(command)))
					got, err := readReply(g)
					if err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("%s %v: %v", command, at, err)
					}
					// One byte at a time.
					g, _ = newGuard(newWireState(), msg)
					g.Write(msgRequest(requestDoc(command)))
					var out []byte
					b := make([]byte, 1)
					for len(out) < len(msg) {
						n, err := g.Read(b)
						if err != nil {
							t.Fatal(err)
						}
						out = append(out, b[:n]...)
					}
					if !bytes.Equal(out, msg) {
						t.Fatal(command)
					}
				}
			}
		}
	}
	// A read never takes bytes of the next reply, whose header the guard
	// has not checked yet: here it announces too much.
	first := msgReply(marshal(t, d("ok", 1.0)))
	g, _ := newGuard(newWireState(), append(slices.Clone(first), lengthOnly(2, maxReply+1, fakeMsg)...))
	g.Write(msgRequest(requestDoc("find")))
	var got []byte
	b := make([]byte, 64<<10)
	for len(got) < len(first) {
		n, err := g.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b[:n]...)
	}
	if n, err := g.Read(b); !bytes.Equal(got, first) || n != 0 || err != errReply {
		t.Fatalf("%d bytes past the reply, then %d and %v", len(got)-len(first), n, err)
	}
	// Two replies in a row on one connection, as a streaming monitor reads
	// them.
	one, two := msgReply(helloOf(nil)), msgReply(helloOf(func(b []byte) []byte { return bsoncore.AppendStringElement(b, "setName", "rs0") }))
	g, _ = newGuard(newWireState(), append(slices.Clone(one), two...))
	g.Write(msgRequest(requestDoc("hello")))
	for _, want := range [][]byte{one, two} {
		if got, err := readReply(g); err != nil || !bytes.Equal(got, want) {
			t.Fatal(err)
		}
	}
}

// A read deadline that passes in the middle of a header, of a body or of a
// reply read whole keeps what was read: the next read goes on from there.
// It never records a refusal for the call. Other errors end the connection.
func TestWireDeadlines(t *testing.T) {
	find := msgReply(marshal(t, d("ok", 1.0)))
	hello := msgReply(helloOf(nil))
	for _, tt := range []struct {
		name    string
		command string
		msg     []byte
		at      int
	}{
		{"in a header", "find", find, 7},
		{"after a whole header", "find", find, 16},
		{"in a body", "find", find, 19},
		{"in a hello header", "hello", hello, 3},
		{"in a hello", "hello", hello, 40},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := newWireState()
			g, s := newGuard(state, tt.msg[:tt.at], timedOut(), timedOut(), tt.msg[tt.at:])
			g.Write(msgRequest(requestDoc(tt.command)))
			var got []byte
			timeouts := 0
			b := make([]byte, 5)
			for len(got) < len(tt.msg) {
				n, err := g.Read(b)
				got = append(got, b[:n]...)
				if err != nil {
					if !timeout(err) {
						t.Fatal(err)
					}
					if timeouts++; timeouts > 2 {
						t.Fatal("the timeout stuck to the connection")
					}
					// The driver keeps a connection only when no byte of
					// the reply reached it.
					if tt.at < 16 || tt.command == "hello" {
						if n != 0 || len(got) != 0 {
							t.Fatalf("%d bytes handed out with the timeout", len(got))
						}
					}
				}
			}
			if timeouts != 2 || !bytes.Equal(got, tt.msg) || state.refusal() != nil || s.isClosed() {
				t.Fatalf("%d timeouts, refusal %v", timeouts, state.refusal())
			}
		})
	}
	// Any other error ends the connection, though data follows it, and is
	// no refusal of the call.
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, errors.New("reset"), &net.OpError{Op: "read", Err: errors.New("closed")}} {
		state := newWireState()
		g, _ := newGuard(state, find[:7], err, find[7:])
		g.Write(msgRequest(requestDoc("find")))
		for range 3 {
			if n, got := g.Read(make([]byte, 16)); n != 0 || got != err {
				t.Fatalf("%v: %d %v", err, n, got)
			}
		}
		if state.refusal() != nil {
			t.Fatal(state.refusal())
		}
		g, _ = newGuard(state, find[:20], err, find[20:])
		g.Write(msgRequest(requestDoc("find")))
		if n, got := io.ReadFull(g, make([]byte, 20)); n != 20 || got != nil {
			t.Fatal(got)
		}
		for range 2 {
			if n, got := g.Read(make([]byte, 16)); n != 0 || got != err {
				t.Fatalf("body %v: %d %v", err, n, got)
			}
		}
	}
}

// Hello replies, as the driver reads them, may list at most 64 distinct
// servers in one call, over all its connections.
func TestHelloServers(t *testing.T) {
	list := func(key string, hosts ...string) func([]byte) []byte {
		return func(b []byte) []byte {
			idx, b := bsoncore.AppendArrayElementStart(b, key)
			for i, h := range hosts {
				b = bsoncore.AppendStringElement(b, strconv.Itoa(i), h)
			}
			b, _ = bsoncore.AppendArrayEnd(b, idx)
			return b
		}
	}
	names := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = prefix + strconv.Itoa(i) + ".test:27017"
		}
		return out
	}
	read := func(state *wireState, reply []byte) error {
		g, _ := newGuard(state, reply)
		g.Write(msgRequest(requestDoc("hello")))
		_, err := readReply(g)
		return err
	}
	state := newWireState()
	if err := read(state, msgReply(helloOf(list("hosts", names("a", 64)...)))); err != nil {
		t.Fatal(err)
	}
	// The same servers again, spelled as the driver would canonicalize them.
	same := slices.Clone(names("A", 64))
	for i := range same {
		same[i] = strings.TrimSuffix(same[i], ":27017")
	}
	if err := read(state, msgReply(helloOf(list("passives", same...)))); err != nil || len(state.servers) != 64 {
		t.Fatal(err, len(state.servers))
	}
	// Another connection's hello adds a 65th.
	if err := read(state, msgReply(helloOf(func(b []byte) []byte { return bsoncore.AppendStringElement(b, "primary", "b.test") }))); err != errTopology || state.refusal() != errTopology || len(state.servers) != 64 {
		t.Fatal(err, len(state.servers))
	}
	for _, tt := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"hosts", msgReply(helloOf(list("hosts", names("h", 65)...))), errTopology},
		{"passives", msgReply(helloOf(list("passives", names("p", 65)...))), errTopology},
		{"arbiters", msgReply(helloOf(list("arbiters", names("a", 65)...))), errTopology},
		{"all together", msgReply(helloOf(func(b []byte) []byte {
			b = list("hosts", names("h", 30)...)(b)
			b = list("passives", names("p", 30)...)(b)
			b = list("arbiters", names("a", 4)...)(b)
			return bsoncore.AppendStringElement(b, "primary", "primary.test")
		})), errTopology},
		{"64 with a primary among them", msgReply(helloOf(func(b []byte) []byte {
			return bsoncore.AppendStringElement(list("hosts", names("h", 64)...)(b), "primary", "h0.test")
		})), nil},
		{"duplicate fields", msgReply(helloOf(func(b []byte) []byte {
			return list("hosts", names("h", 40)...)(list("hosts", names("g", 40)...)(b))
		})), errTopology},
		{"other strings", msgReply(helloOf(func(b []byte) []byte {
			b = bsoncore.AppendStringElement(b, "me", "x.test")
			b = bsoncore.AppendStringElement(b, "setName", "x")
			return list("tags", names("t", 100)...)(b)
		})), nil},
		{"not strings", msgReply(helloOf(func(b []byte) []byte {
			idx, b := bsoncore.AppendArrayElementStart(b, "hosts")
			for i := range 100 {
				b = bsoncore.AppendInt32Element(b, strconv.Itoa(i), int32(i))
			}
			b, _ = bsoncore.AppendArrayEnd(b, idx)
			return bsoncore.AppendInt32Element(b, "primary", 1)
		})), nil},
		{"legacy reply", opReplyMessage(1, helloOf(list("hosts", names("h", 65)...))), errTopology},
		// The driver reads the last body section of an OP_MSG.
		{"last body section", func() []byte {
			b := header(0, 1, fakeMsg)
			b = binary.LittleEndian.AppendUint32(b, 0)
			b = append(append(b, 0), helloOf(nil)...)
			b = append(append(b, 0), helloOf(list("hosts", names("h", 65)...))...)
			return withLength(b)
		}(), errTopology},
		{"first body section", func() []byte {
			b := header(0, 1, fakeMsg)
			b = binary.LittleEndian.AppendUint32(b, 0)
			b = append(append(b, 0), helloOf(list("hosts", names("h", 65)...))...)
			b = append(append(b, 0), helloOf(nil)...)
			return withLength(b)
		}(), nil},
	} {
		state := newWireState()
		if err := read(state, tt.reply); err != tt.want || state.refusal() != tt.want || len(state.servers) > maxServers {
			t.Errorf("%s: %v, %d servers", tt.name, err, len(state.servers))
		}
	}
	// A guard reading other replies counts no servers.
	state = newWireState()
	g, _ := newGuard(state, msgReply(helloOf(list("hosts", names("h", 65)...))))
	g.Write(msgRequest(requestDoc("ping")))
	if _, err := readReply(g); err != nil || len(state.servers) != 0 {
		t.Fatal(err)
	}
}

// Hello and authentication replies that the driver would refuse are refused
// as malformed.
func TestMalformedWholeReplies(t *testing.T) {
	sections := func(parts ...[]byte) []byte {
		b := binary.LittleEndian.AppendUint32(header(0, 1, fakeMsg), 0)
		for _, p := range parts {
			b = append(b, p...)
		}
		return withLength(b)
	}
	reply := func(flags uint32, returned uint32, docs ...[]byte) []byte {
		b := binary.LittleEndian.AppendUint32(header(0, 1, fakeReply), flags)
		b = binary.LittleEndian.AppendUint64(b, 0)
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint32(b, returned)
		for _, doc := range docs {
			b = append(b, doc...)
		}
		return withLength(b)
	}
	hello := helloOf(nil)
	seq := append([]byte{1}, binary.LittleEndian.AppendUint32(nil, uint32(4+2+len(hello)))...)
	seq = append(append(seq, 'x', 0), hello...)
	for _, tt := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"no body section", sections(seq), errMalformed},
		{"a sequence and a body", sections(seq, append([]byte{0}, hello...)), nil},
		{"unknown section", sections(append([]byte{2}, hello...)), errMalformed},
		{"truncated document", sections(append([]byte{0}, hello[:len(hello)-1]...)), errMalformed},
		{"trailing byte", sections(append([]byte{0}, hello...), []byte{0}), errMalformed},
		{"checksum", withLength(append(sections(append([]byte{0}, hello...)), 1, 2, 3, 4)), errMalformed},
		{"no flags", withLength(append(header(0, 1, fakeMsg), 0, 0, 0, 0, 0)[:20]), errReply},
		{"document not ending in zero", sections(append([]byte{0}, append(slices.Clone(hello[:len(hello)-1]), 1)...)), errMalformed},
		{"too deep", sections(append([]byte{0}, document(element(0x03, "x", nested(201, false)), okElement)...)), errNested},
		{"legacy", reply(0, 1, hello), nil},
		{"legacy, two documents", reply(0, 2, hello, hello), errMalformed},
		{"legacy, count off", reply(0, 1, hello, hello), errMalformed},
		{"legacy, count over", reply(0, 2, hello), errMalformed},
		{"legacy, none", reply(0, 0), errMalformed},
		{"legacy, query failure", reply(2, 1, hello), errMalformed},
		{"legacy, cursor not found", reply(1, 1, hello), errMalformed},
		{"legacy, short", withLength(append(header(0, 1, fakeReply), make([]byte, 10)...)), errMalformed},
	} {
		for _, command := range []string{"hello", "saslStart"} {
			state := newWireState()
			g, _ := newGuard(state, tt.reply)
			g.Write(msgRequest(requestDoc(command)))
			if _, err := readReply(g); err != tt.want || state.refusal() != tt.want {
				t.Errorf("%s, %s: %v", tt.name, command, err)
			}
		}
	}
}

// The guard refuses a SCRAM server-first message that asks for more than
// 10,000,000 iterations, read as the driver and xdg-go/scram read it.
func TestSCRAMIterations(t *testing.T) {
	step := func(payload any) []byte {
		return marshal(t, add(add(add(d("conversationId", int32(1)), "done", false), "payload", payload), "ok", 1.0))
	}
	first := func(i string) bson.Binary {
		return bson.Binary{Data: []byte("r=abcdef,s=c2FsdHNhbHQ=,i=" + i)}
	}
	for _, tt := range []struct {
		name string
		doc  []byte
		want error
	}{
		{"default", step(first("15000")), nil},
		{"the cap", step(first("10000000")), nil},
		{"over the cap", step(first("10000001")), errIterations(10000001)},
		{"2^31-1", step(first("2147483647")), errIterations(2147483647)},
		{"largest int", step(first(strconv.Itoa(math.MaxInt))), errIterations(math.MaxInt)},
		{"signed", step(first("+20000000")), errIterations(20000000)},
		{"leading zeros", step(first("00020000000")), errIterations(20000000)},
		{"overflow", step(first("99999999999999999999")), nil},
		{"not a number", step(first("lots")), nil},
		{"empty", step(first("")), nil},
		{"more fields", step(bson.Binary{Data: []byte("r=a,s=b,i=20000000,x=y")}), errIterations(20000000)},
		{"two fields", step(bson.Binary{Data: []byte("r=a,i=20000000")}), nil},
		{"one field", step(bson.Binary{Data: []byte("i=20000000")}), nil},
		{"iterations second", step(bson.Binary{Data: []byte("r=a,i=20000000,s=b")}), nil},
		{"no prefix", step(bson.Binary{Data: []byte("r=a,s=b,20000000")}), nil},
		{"a string payload", step("r=a,s=b,i=20000000"), errIterations(20000000)},
		{"old binary", step(bson.Binary{Subtype: 2, Data: []byte("r=a,s=b,i=20000000")}), errIterations(20000000)},
		{"server final", step(bson.Binary{Data: []byte("v=c2lnbmF0dXJl")}), nil},
		{"a number payload", step(int32(5)), nil},
		{"no payload", marshal(t, d("ok", 1.0)), nil},
		// Of duplicate fields, the driver's decoder keeps the last.
		{"last of two", marshal(t, add(add(d("payload", first("1")), "payload", first("20000000")), "ok", 1.0)), errIterations(20000000)},
		{"first of two", marshal(t, add(add(d("payload", first("20000000")), "payload", first("1")), "ok", 1.0)), nil},
	} {
		if err := checkIterations(tt.doc); err != tt.want {
			t.Errorf("%s: %v", tt.name, err)
		}
		for _, command := range []string{"saslStart", "saslContinue"} {
			state := newWireState()
			g, _ := newGuard(state, msgReply(tt.doc))
			g.Write(msgRequest(requestDoc(command)))
			if _, err := readReply(g); err != tt.want || state.refusal() != tt.want {
				t.Errorf("%s, %s: %v", tt.name, command, err)
			}
		}
		// The same reply to another command is not authentication.
		g, _ := newGuard(newWireState(), msgReply(tt.doc))
		g.Write(msgRequest(requestDoc("find")))
		if _, err := readReply(g); err != nil {
			t.Errorf("%s, find: %v", tt.name, err)
		}
	}
	if got := errIterations(2147483647).Error(); !strings.Contains(got, "2,147,483,647 SCRAM iterations") {
		t.Fatal(got)
	}
	for n, want := range map[int]string{1: "1", 999: "999", 1000: "1,000", 10000001: "10,000,001", 123456789: "123,456,789"} {
		if got := grouped(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
	// A hello's speculative authentication is checked as well, the first
	// such field as the driver reads it.
	speculative := func(fields ...[]byte) []byte {
		return msgReply(helloOf(func(b []byte) []byte {
			for _, f := range fields {
				b = bsoncore.AppendDocumentElement(b, "speculativeAuthenticate", f)
			}
			return b
		}))
	}
	for _, tt := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"over the cap", speculative(step(first("2147483647"))), errIterations(2147483647)},
		{"under", speculative(step(first("15000"))), nil},
		{"first of two", speculative(step(first("15000")), step(first("2147483647"))), nil},
		{"not a document", msgReply(helloOf(func(b []byte) []byte {
			return bsoncore.AppendStringElement(b, "speculativeAuthenticate", "r=a,s=b,i=2147483647")
		})), nil},
	} {
		for _, command := range []string{"hello", "isMaster"} {
			state := newWireState()
			g, _ := newGuard(state, tt.reply)
			g.Write(msgRequest(requestDoc(command)))
			if _, err := readReply(g); err != tt.want || state.refusal() != tt.want {
				t.Errorf("%s, %s: %v", tt.name, command, err)
			}
		}
	}
}

// A panic in the guard, which runs in the driver's goroutines, becomes a
// refusal and a closed connection.
func TestWirePanics(t *testing.T) {
	state := newWireState()
	g, s := newGuard(state)
	s.panics = true
	if n, err := g.Read(make([]byte, 4)); n != 0 || err != errGuard || state.refusal() != errGuard || !s.isClosed() {
		t.Fatal(n, err)
	}
	s.panics = false
	s.add(msgReply(helloOf(nil)))
	if _, err := g.Read(make([]byte, 4)); err != errGuard {
		t.Fatal(err)
	}
	state = newWireState()
	g, s = newGuard(state)
	s.panics = true
	if n, err := g.Write(msgRequest(requestDoc("find"))); n != 0 || err != errGuard || state.refusal() != errGuard || !s.isClosed() {
		t.Fatal(n, err)
	}
	// A panic in the TLS handshake of a dial.
	state = newWireState()
	raw := &script{panics: true}
	d := dialer{wire: state, tls: &tls.Config{MinVersion: tls.VersionTLS12}}
	d.Dial = func(context.Context, string) (net.Conn, error) { return raw, nil }
	if conn, err := d.DialContext(t.Context(), "tcp", "db.test:27017"); conn != nil || err != errGuard || state.refusal() != errGuard || !raw.isClosed() {
		t.Fatal(conn, err)
	}
}
