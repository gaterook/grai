package mongodb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/address"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// The driver trusts what a server announces. It allocates the length in a
// reply's header before reading the reply, up to the maxMessageSizeBytes the
// server's own hello claims, as much as 2 GiB. It decompresses an
// OP_COMPRESSED reply to whatever size the reply claims, whether or not
// compression was negotiated. It starts a monitor, an RTT monitor and a pool
// for every server a hello reply lists, and it runs as many SCRAM iterations
// as the server asks for, without checking the context. The wire guard reads
// each reply's header, and hello and authentication replies whole, before the
// driver sees any byte of them, and refuses what exceeds these limits.
const (
	// maxReply is the longest reply, header included: a 16 MiB document,
	// the largest MongoDB stores or puts in a batch, and room for the
	// cursor around it.
	maxReply = 16<<20 + 64<<10
	// maxWhole is the longest hello or authentication reply. Real ones are
	// under 2 KiB, and the guard reads them whole to check them.
	maxWhole = 64 << 10
	// minReply is the shortest reply: a header, OP_MSG flags and a section
	// kind.
	minReply = 21
	// allowance is the reply bytes that one call reads in all, over every
	// connection of its client: pools, monitors and RTT monitors. It is
	// reserved at each header and never renewed.
	allowance = 64<<20 + 1<<20
	// maxServers caps the distinct servers that the hello replies of one
	// call list. A replica set has at most 50 members.
	maxServers = 64
	// maxIterations caps the SCRAM iterations a server may ask for. Servers
	// use 10,000 to 15,000 by default. PBKDF2 takes about 100 ns for each,
	// so the cap costs about a second, where 2^31-1 would cost four minutes
	// of CPU that the call's time limit does not stop.
	maxIterations = 10_000_000
)

const opQuery = 2004

// The kinds of request the guard tells apart. The reply to a request is read
// as the request's kind says, until the next request: a streaming monitor
// receives hello replies without writing a request for each.
const (
	plainRequest int32 = iota
	helloRequest       // hello or isMaster: the reply is read whole and its servers counted
	saslRequest        // saslStart or saslContinue: the reply is read whole and its SCRAM iterations checked
)

var (
	errReply      = worker.PublicError("MongoDB sent a reply larger than GRAI reads: 16 MiB, or 64 KiB for a handshake or authentication reply.")
	errAllowance  = worker.PublicError("MongoDB sent more than GRAI reads in one call: 64 MiB of replies in all. Ask for fewer or smaller documents.")
	errCompressed = worker.PublicError("MongoDB sent a compressed or unknown kind of reply. GRAI reads only uncompressed OP_MSG and OP_REPLY replies.")
	errTopology   = worker.PublicError("MongoDB's hello replies list more than 64 servers, more than GRAI connects to.")
	errGuard      = worker.PublicError("GRAI could not check a reply from MongoDB and closed the connection.")
)

func errIterations(n int) error {
	return worker.PublicError(fmt.Sprintf("MongoDB asked for %s SCRAM iterations to authenticate, more than GRAI computes (10,000,000).", grouped(n)))
}

// grouped writes a positive number with thousands separators.
func grouped(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// wireState is what the guards of one call share.
type wireState struct {
	mu      sync.Mutex
	left    int64
	servers map[string]struct{}
	reason  error
	// commands counts the requests written other than handshakes and
	// authentication, so that a caller can tell whether its write was sent.
	commands atomic.Int64
}

func newWireState() *wireState { return &wireState{left: allowance} }

// refuse records why a reply was refused. The first reason stays.
func (s *wireState) refuse(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason == nil {
		s.reason = err
	}
	return err
}

// refusal returns the first reason a reply was refused in the call, or nil.
func (s *wireState) refusal() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

// reserve takes n bytes from the call's allowance. Once a reply does not
// fit, the allowance is spent and every later reply is refused.
func (s *wireState) reserve(n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.left {
		s.left = 0
		return errAllowance
	}
	s.left -= n
	return nil
}

// announce adds the servers that a hello reply lists to the call's set:
// every string of its hosts, passives and arbiters arrays and its primary,
// as the driver reads them, with the last of duplicate fields counted too.
// Addresses are compared as the driver compares them: lowercase, with the
// default port. The set never holds more than maxServers.
func (s *wireState) announce(hello bsoncore.Document) error {
	elements, err := hello.Elements()
	if err != nil {
		return errMalformed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	add := func(v bsoncore.Value) error {
		host, ok := v.StringValueOK()
		if !ok {
			return nil
		}
		host = address.Address(host).String()
		if _, ok := s.servers[host]; ok {
			return nil
		}
		if len(s.servers) == maxServers {
			return errTopology
		}
		if s.servers == nil {
			s.servers = map[string]struct{}{}
		}
		s.servers[host] = struct{}{}
		return nil
	}
	for _, e := range elements {
		switch e.Key() {
		case "hosts", "passives", "arbiters":
			list, ok := e.Value().ArrayOK()
			if !ok {
				continue
			}
			values, err := list.Values()
			if err != nil {
				return errMalformed
			}
			for _, v := range values {
				if err := add(v); err != nil {
					return err
				}
			}
		case "primary":
			if err := add(e.Value()); err != nil {
				return err
			}
		}
	}
	return nil
}

// wireGuard is the connection the driver reads MongoDB through, above TLS.
// It reads each reply's 16-byte header before handing the driver any byte of
// the reply, and refuses a reply whose length or opcode exceeds the limits or
// that does not fit the call's allowance. Hello and authentication replies are
// read whole and checked before the driver reads them. A read deadline that
// passes in the middle of a header or of a reply read whole keeps what was
// read, so the driver can wait for the rest. Any other error, and every
// refusal, ends the connection: each later read returns the same error.
type wireGuard struct {
	net.Conn
	state *wireState
	kind  atomic.Int32 // the kind of the last request written
	head  [16]byte     // the header being read
	have  int          // header bytes read
	whole []byte       // a reply being read whole
	got   int          // bytes of whole read
	asked int32        // the kind of request whole answers
	out   []byte       // checked bytes the driver has not taken yet
	body  int64        // bytes of the current reply still to pass through
	err   error
}

// Write notes the kind of each request. The driver writes a request whole,
// with one Write.
func (g *wireGuard) Write(p []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			// The read side fails on the closed connection.
			logPanic(r)
			g.Conn.Close()
			n, err = 0, g.state.refuse(errGuard)
		}
	}()
	kind := requestKind(p)
	g.kind.Store(kind)
	if kind == plainRequest {
		g.state.commands.Add(1)
	}
	return g.Conn.Write(p)
}

func (g *wireGuard) Read(p []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, g.fail(r)
		}
	}()
	if g.err != nil {
		return 0, g.err
	}
	if len(g.out) == 0 && g.body == 0 {
		if err := g.next(); err != nil {
			return 0, err
		}
	}
	if len(g.out) > 0 {
		n = copy(p, g.out)
		g.out = g.out[n:]
		return n, nil
	}
	if int64(len(p)) > g.body {
		p = p[:g.body]
	}
	n, err = g.Conn.Read(p)
	g.body -= int64(n)
	if err != nil && !timeout(err) {
		g.err = err
	}
	return n, err
}

// next reads and checks the next reply's header, and the whole reply when
// the request asked for a hello or an authentication step.
func (g *wireGuard) next() error {
	if g.whole == nil {
		if err := g.fill(g.head[:], &g.have); err != nil {
			return err
		}
		size := int64(int32(binary.LittleEndian.Uint32(g.head[0:])))
		op := wiremessage.OpCode(binary.LittleEndian.Uint32(g.head[12:]))
		kind := g.kind.Load()
		limit := int64(maxReply)
		if kind != plainRequest {
			limit = maxWhole
		}
		if op != wiremessage.OpMsg && op != wiremessage.OpReply {
			return g.refuse(errCompressed)
		}
		if size < minReply || size > limit {
			return g.refuse(errReply)
		}
		if err := g.state.reserve(size); err != nil {
			return g.refuse(err)
		}
		g.have = 0
		if kind == plainRequest {
			g.out, g.body = g.head[:], size-16
			return nil
		}
		g.whole = make([]byte, size)
		g.got = copy(g.whole, g.head[:])
		g.asked = kind
	}
	if err := g.fill(g.whole, &g.got); err != nil {
		return err
	}
	if err := g.check(g.whole, g.asked); err != nil {
		return g.refuse(err)
	}
	g.out, g.whole = g.whole, nil
	return nil
}

// fill reads into b from b[*have:] until b is full. After a timeout the
// bytes read stay for the next call. Any other error ends the connection.
func (g *wireGuard) fill(b []byte, have *int) error {
	for *have < len(b) {
		n, err := g.Conn.Read(b[*have:])
		*have += n
		if err != nil {
			if !timeout(err) {
				g.err = err
			}
			return err
		}
	}
	return nil
}

// check checks a hello or authentication reply read whole: the document
// the driver takes from it, the servers a hello lists, and the SCRAM
// iterations an authentication step, or a hello's speculative one, asks for.
func (g *wireGuard) check(msg []byte, asked int32) error {
	doc, ok := replyDocument(msg)
	if !ok {
		return errMalformed
	}
	if err := checkDoc(doc); err != nil {
		return err
	}
	if asked == saslRequest {
		return checkIterations(doc)
	}
	if err := g.state.announce(doc); err != nil {
		return err
	}
	if first, ok := doc.Lookup("speculativeAuthenticate").DocumentOK(); ok {
		return checkIterations(first)
	}
	return nil
}

// refuse ends the connection and records why for the call.
func (g *wireGuard) refuse(err error) error {
	g.err = g.state.refuse(err)
	g.Conn.Close()
	return err
}

// fail turns a panic in the guard into a refusal. The guard runs in the
// driver's own goroutines, the monitors' among them, where a panic would end
// the worker and every call it serves.
func (g *wireGuard) fail(r any) error {
	logPanic(r)
	return g.refuse(errGuard)
}

func logPanic(r any) {
	stack := debug.Stack()
	// Standard error is a pipe that the core reads: a write to it can wait.
	go log.Printf("mongodb: the wire guard recovered from a panic (%T)\n%s", r, stack)
}

func timeout(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

// replyDocument returns the document that the driver takes from a reply:
// the last body section of an OP_MSG, or the only document of an OP_REPLY.
// It returns false for a reply that the driver would refuse.
func replyDocument(msg []byte) (bsoncore.Document, bool) {
	_, _, _, op, rem, ok := wiremessage.ReadHeader(msg)
	if !ok {
		return nil, false
	}
	switch op {
	case wiremessage.OpMsg:
		if _, rem, ok = wiremessage.ReadMsgFlags(rem); !ok {
			return nil, false
		}
		var doc bsoncore.Document
		for len(rem) > 0 {
			var kind wiremessage.SectionType
			if kind, rem, ok = wiremessage.ReadMsgSectionType(rem); !ok {
				return nil, false
			}
			switch kind {
			case wiremessage.SingleDocument:
				doc, rem, ok = wiremessage.ReadMsgSectionSingleDocument(rem)
			case wiremessage.DocumentSequence:
				_, _, rem, ok = wiremessage.ReadMsgSectionRawDocumentSequence(rem)
			default:
				ok = false
			}
			if !ok {
				return nil, false
			}
		}
		return doc, doc != nil
	case wiremessage.OpReply:
		// Flags, a cursor id, a starting position, the number of documents
		// and as many documents as can be read, of which the driver needs
		// exactly one.
		var flags wiremessage.ReplyFlag
		var returned int32
		flags, rem, ok = wiremessage.ReadReplyFlags(rem)
		if ok {
			_, rem, ok = wiremessage.ReadReplyCursorID(rem)
		}
		if ok {
			_, rem, ok = wiremessage.ReadReplyStartingFrom(rem)
		}
		if ok {
			returned, rem, ok = wiremessage.ReadReplyNumberReturned(rem)
		}
		if !ok || flags&(wiremessage.QueryFailure|wiremessage.CursorNotFound) != 0 || returned != 1 {
			return nil, false
		}
		docs, _, _ := wiremessage.ReadReplyDocuments(rem)
		if len(docs) != 1 {
			return nil, false
		}
		return docs[0], true
	}
	return nil, false
}

// requestKind tells a hello or authentication request from the others by its
// command name, the first key of its body: the OP_MSG body section, or the
// query of the legacy OP_QUERY handshake, also inside a $query wrapper.
func requestKind(p []byte) int32 {
	_, _, _, op, rem, ok := wiremessage.ReadHeader(p)
	if !ok {
		return plainRequest
	}
	var doc []byte
	switch op {
	case wiremessage.OpMsg:
		if len(rem) < 5 || rem[4] != byte(wiremessage.SingleDocument) {
			return plainRequest
		}
		doc = rem[5:]
	case opQuery:
		// Flags, a full collection name, numberToSkip and numberToReturn.
		if len(rem) < 4 {
			return plainRequest
		}
		end := bytes.IndexByte(rem[4:], 0)
		if end < 0 || len(rem) < 4+end+1+8 {
			return plainRequest
		}
		doc = rem[4+end+1+8:]
	default:
		return plainRequest
	}
	name, kind, value := firstElement(doc)
	if name == "$query" && kind == byte(bsoncore.TypeEmbeddedDocument) {
		name, _, _ = firstElement(value)
	}
	switch strings.ToLower(name) {
	case "hello", "ismaster":
		return helloRequest
	case "saslstart", "saslcontinue":
		return saslRequest
	}
	return plainRequest
}

// firstElement returns the name, type and following bytes of a document's
// first element, without reading the document further.
func firstElement(doc []byte) (string, byte, []byte) {
	if len(doc) < 6 {
		return "", 0, nil
	}
	end := bytes.IndexByte(doc[5:], 0)
	if end < 0 {
		return "", 0, nil
	}
	return string(doc[5 : 5+end]), doc[4], doc[5+end+1:]
}

// checkIterations refuses a SCRAM server-first message that asks for more
// than maxIterations iterations. It reads the payload as the driver does, and
// the count as xdg-go/scram does: the third comma-separated field, "i=" and
// a decimal integer.
func checkIterations(doc bsoncore.Document) error {
	var step struct {
		Payload []byte `bson:"payload"`
	}
	if bson.Unmarshal(doc, &step) != nil {
		// The driver cannot read it either.
		return nil
	}
	_, rest, ok := strings.Cut(string(step.Payload), ",")
	if !ok {
		return nil
	}
	_, rest, ok = strings.Cut(rest, ",")
	if !ok {
		return nil
	}
	field, _, _ := strings.Cut(rest, ",")
	value, ok := strings.CutPrefix(field, "i=")
	if !ok {
		return nil
	}
	if n, err := strconv.Atoi(value); err == nil && n > maxIterations {
		return errIterations(n)
	}
	return nil
}

// dialer opens the driver's connections through the session, which applies
// the egress grant, does their TLS handshakes, and puts a wire guard on
// each. The driver gets no TLS configuration and sees plaintext.
type dialer struct {
	worker.Session
	tls  *tls.Config
	wire *wireState
}

func (d dialer) DialContext(ctx context.Context, _ string, address string) (conn net.Conn, err error) {
	var raw net.Conn
	defer func() {
		if r := recover(); r != nil {
			logPanic(r)
			if raw != nil {
				raw.Close()
			}
			conn, err = nil, d.wire.refuse(errGuard)
		}
	}()
	raw, err = d.Dial(ctx, address)
	if err != nil {
		return nil, err
	}
	conn = raw
	if d.tls != nil {
		// What the driver did: the configuration cloned for each
		// connection, and the server name, when the configuration has
		// none, taken from the dialed address up to its last colon. The
		// address is the driver's canonical one: lowercase, with a port.
		config := d.tls.Clone()
		if config.ServerName == "" {
			config.ServerName = address
			if i := strings.LastIndex(address, ":"); i >= 0 {
				config.ServerName = address[:i]
			}
		}
		client := tls.Client(raw, config)
		if err := client.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		conn = client
	}
	return &wireGuard{Conn: conn, state: d.wire}, nil
}
