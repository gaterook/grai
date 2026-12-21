package mongodb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// Wire opcodes the fake server reads and writes.
const (
	fakeReply      = 1
	fakeQuery      = 2004
	fakeCompressed = 2012
	fakeMsg        = 2013
)

// request is a request the fake server received.
type request struct {
	conn, seq int // connection number, from 1, and message number on it, from 1
	id        int32
	op        int32
	name      string // the command name, lowercase
	cmd       bson.Raw
	server    string // the server name of the connection's TLS handshake
}

// fake is a scriptable MongoDB server on a loopback listener, so that closing
// a socket with unread data resets it as a real server's does. It answers the
// driver's handshakes and GRAI's commands as a standalone server does, and a
// test replaces any reply with bytes of its own, hostile ones included. Its
// session dials it for the seed db.test:27017 and for every address in
// reachable, and refuses any other address, as GRAI's egress grant does.
type fake struct {
	t testing.TB
	// tls makes the listener speak only TLS.
	tls *tls.Config
	// hello extends the standalone hello reply, for example with members.
	hello func(b []byte, r request) []byte
	// answer writes its own reply to r and returns true, or returns false
	// for the default reply. It may write partial or hostile bytes, wait or
	// close the connection.
	answer func(c net.Conn, r request) bool
	// batches are the documents find and aggregate return, one batch per
	// reply: getMore returns the next batch.
	batches [][]bson.Raw
	// reachable lists other addresses the session dials to this server.
	reachable []string

	addr     string
	conns    atomic.Int32
	mu       sync.Mutex
	requests []request
	names    []string // the server name of each TLS handshake
}

func (f *fake) start() {
	if f.addr != "" {
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	done := make(chan struct{})
	f.t.Cleanup(func() { close(done); listener.Close() })
	f.addr = listener.Addr().String()
	var config *tls.Config
	if f.tls != nil {
		config = f.tls.Clone()
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			f.mu.Lock()
			f.names = append(f.names, hello.ServerName)
			f.mu.Unlock()
			return nil, nil
		}
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if config != nil {
				conn = tls.Server(conn, config)
			}
			n := int(f.conns.Add(1))
			go func() { <-done; conn.Close() }()
			go f.serve(conn, n)
		}
	}()
}

// session dials the fake server for db.test:27017 and the reachable
// addresses.
func (f *fake) session() worker.Session {
	f.start()
	return worker.Session{Dial: func(ctx context.Context, address string) (net.Conn, error) {
		if address != "db.test:27017" && !slices.Contains(f.reachable, address) {
			return nil, errDial
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", f.addr)
	}}
}

func (f *fake) received() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// count returns how many requests named name the server received.
func (f *fake) count(name string) int {
	n := 0
	for _, r := range f.received() {
		if r.name == name {
			n++
		}
	}
	return n
}

func (f *fake) serverNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.names)
}

func (f *fake) serve(conn net.Conn, n int) {
	defer conn.Close()
	for seq := 1; ; seq++ {
		head := make([]byte, 16)
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		size := int(binary.LittleEndian.Uint32(head))
		if size < 21 || size > 48<<20 {
			return
		}
		msg := make([]byte, size)
		copy(msg, head)
		if _, err := io.ReadFull(conn, msg[16:]); err != nil {
			return
		}
		r := parseRequest(msg)
		r.conn, r.seq = n, seq
		if c, ok := conn.(*tls.Conn); ok {
			r.server = c.ConnectionState().ServerName
		}
		f.mu.Lock()
		f.requests = append(f.requests, r)
		f.mu.Unlock()
		if f.answer != nil && f.answer(conn, r) {
			continue
		}
		doc := f.reply(r)
		if doc == nil {
			return
		}
		if _, err := conn.Write(frame(r, doc)); err != nil {
			return
		}
	}
}

func parseRequest(msg []byte) request {
	r := request{id: int32(binary.LittleEndian.Uint32(msg[4:])), op: int32(binary.LittleEndian.Uint32(msg[12:]))}
	body := msg[16:]
	switch r.op {
	case fakeQuery:
		body = body[4:]
		if i := bytes.IndexByte(body, 0); i >= 0 && len(body) >= i+9 {
			r.cmd = bson.Raw(body[i+9:])
		}
	case fakeMsg:
		if len(body) > 5 && body[4] == 0 {
			r.cmd = bson.Raw(body[5:])
		}
	}
	if len(r.cmd) >= 5 {
		r.cmd = r.cmd[:min(len(r.cmd), int(binary.LittleEndian.Uint32(r.cmd)))]
		if e, err := r.cmd.IndexErr(0); err == nil {
			r.name = strings.ToLower(e.Key())
		}
	}
	return r
}

// frame wraps a reply document in the framing the request used: OP_REPLY
// for OP_QUERY, OP_MSG otherwise.
func frame(r request, doc []byte) []byte {
	if r.op == fakeQuery {
		return opReplyMessage(r.id, doc)
	}
	return opMsgMessage(r.id, doc)
}

func opReplyMessage(to int32, docs ...[]byte) []byte {
	b := header(0, to, fakeReply)
	b = binary.LittleEndian.AppendUint32(b, 0) // responseFlags
	b = binary.LittleEndian.AppendUint64(b, 0) // cursorID
	b = binary.LittleEndian.AppendUint32(b, 0) // startingFrom
	b = binary.LittleEndian.AppendUint32(b, uint32(len(docs)))
	for _, doc := range docs {
		b = append(b, doc...)
	}
	return withLength(b)
}

func opMsgMessage(to int32, doc []byte) []byte {
	b := header(0, to, fakeMsg)
	b = binary.LittleEndian.AppendUint32(b, 0) // flagBits
	b = append(b, 0)                           // a body section
	return withLength(append(b, doc...))
}

func header(length, to, op int32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(length))
	b = binary.LittleEndian.AppendUint32(b, 7)
	b = binary.LittleEndian.AppendUint32(b, uint32(to))
	return binary.LittleEndian.AppendUint32(b, uint32(op))
}

func withLength(b []byte) []byte {
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

// lengthOnly is a reply header that announces n bytes, with nothing after it.
func lengthOnly(to int32, n uint32, op int32) []byte {
	b := header(0, to, op)
	binary.LittleEndian.PutUint32(b, n)
	return b
}

// compressedMessage is an OP_COMPRESSED reply with the given announced
// uncompressed size, compressor and payload.
func compressedMessage(to int32, original int32, uncompressed uint32, compressor byte, payload []byte) []byte {
	b := header(0, to, fakeCompressed)
	b = binary.LittleEndian.AppendUint32(b, uint32(original))
	b = binary.LittleEndian.AppendUint32(b, uncompressed)
	b = append(b, compressor)
	return withLength(append(b, payload...))
}

func marshal(t testing.TB, doc bson.D) bson.Raw {
	b, err := bson.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// helloReply is the hello reply of a standalone server, extended by extra.
func helloReply(conn int, extra func(b []byte) []byte) []byte {
	idx, b := bsoncore.AppendDocumentStart(nil)
	b = bsoncore.AppendBooleanElement(b, "ismaster", true)
	b = bsoncore.AppendBooleanElement(b, "isWritablePrimary", true)
	b = bsoncore.AppendBooleanElement(b, "helloOk", true)
	b = bsoncore.AppendInt32Element(b, "maxBsonObjectSize", 16<<20)
	b = bsoncore.AppendInt32Element(b, "maxMessageSizeBytes", 48000000)
	b = bsoncore.AppendInt32Element(b, "maxWriteBatchSize", 100000)
	b = bsoncore.AppendDateTimeElement(b, "localTime", time.Now().UnixMilli())
	b = bsoncore.AppendInt32Element(b, "logicalSessionTimeoutMinutes", 30)
	b = bsoncore.AppendInt32Element(b, "connectionId", int32(conn))
	b = bsoncore.AppendInt32Element(b, "minWireVersion", 0)
	b = bsoncore.AppendInt32Element(b, "maxWireVersion", 21)
	if extra != nil {
		b = extra(b)
	}
	b = bsoncore.AppendDoubleElement(b, "ok", 1)
	b, _ = bsoncore.AppendDocumentEnd(b, idx)
	return b
}

func (f *fake) reply(r request) []byte {
	ok := func(doc bson.D) []byte { return marshal(f.t, add(doc, "ok", 1.0)) }
	cursor := func(key string, id int64, docs []bson.Raw) []byte {
		batch := make(bson.A, len(docs))
		for i, doc := range docs {
			batch[i] = doc
		}
		return ok(d("cursor", add(add(d("id", id), "ns", "store.items"), key, batch)))
	}
	switch r.name {
	case "hello", "ismaster":
		return helloReply(r.conn, func(b []byte) []byte {
			if f.hello != nil {
				b = f.hello(b, r)
			}
			return b
		})
	case "ping", "endsessions", "killcursors":
		return ok(bson.D{})
	case "buildinfo":
		return ok(d("version", "8.0.1"))
	case "connectionstatus":
		return ok(d("authInfo", add(d("authenticatedUsers", bson.A{add(d("user", "guest"), "db", "admin")}), "authenticatedUserPrivileges", bson.A{d("actions", bson.A{"find"})})))
	case "listdatabases":
		return ok(d("databases", bson.A{d("name", "store")}))
	case "listcollections":
		return cursor("firstBatch", 0, []bson.Raw{marshal(f.t, add(d("name", "items"), "type", "collection"))})
	case "find", "aggregate", "getmore":
		key, i := "firstBatch", 0
		if r.name == "getmore" {
			key = "nextBatch"
			n, _ := r.cmd.Lookup("getMore").Int64OK()
			i = int(n)
		}
		if i >= len(f.batches) {
			return cursor(key, 0, nil)
		}
		// The cursor id is the number of the next batch, 0 after the last.
		id := int64(i + 1)
		if id == int64(len(f.batches)) {
			id = 0
		}
		return cursor(key, id, f.batches[i])
	case "count":
		return ok(d("n", int32(3)))
	case "insert", "update", "delete":
		return ok(add(d("n", int32(1)), "nModified", int32(1)))
	}
	f.t.Errorf("unexpected command %q", r.name)
	return nil
}

// replicaSet makes the hello reply describe the primary of a replica set
// that lists n other members, which the session cannot reach.
func replicaSet(n int) func([]byte, request) []byte {
	return func(b []byte, _ request) []byte {
		b = bsoncore.AppendStringElement(b, "setName", "rs0")
		b = bsoncore.AppendInt32Element(b, "setVersion", 1)
		b = bsoncore.AppendStringElement(b, "primary", "db.test:27017")
		b = bsoncore.AppendStringElement(b, "me", "db.test:27017")
		idx, b := bsoncore.AppendArrayElementStart(b, "hosts")
		b = bsoncore.AppendStringElement(b, "0", "db.test:27017")
		for i := 1; i <= n; i++ {
			b = bsoncore.AppendStringElement(b, strconv.Itoa(i), "m"+strconv.Itoa(i)+".invalid:27017")
		}
		b, _ = bsoncore.AppendArrayEnd(b, idx)
		return b
	}
}

// measure runs fn and reports the bytes the process allocated meanwhile, the
// most goroutines that ran beside it, and how long it took. Allocation is
// counted as TotalAlloc, not resident memory, which overcommit hides.
func measure(fn func()) (allocated uint64, goroutines int, took time.Duration) {
	runtime.GC()
	before := runtime.NumGoroutine()
	stop := make(chan struct{})
	peak := make(chan int)
	go func() {
		most := runtime.NumGoroutine()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				peak <- most
				return
			case <-tick.C:
				most = max(most, runtime.NumGoroutine())
			}
		}
	}()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	start := time.Now()
	fn()
	took = time.Since(start)
	runtime.ReadMemStats(&b)
	close(stop)
	// The sampler itself is one goroutine.
	return b.TotalAlloc - a.TotalAlloc, <-peak - before - 1, took
}

// fakeConfig is the test connection to db.test with extra connection
// settings.
func fakeConfig(extra object) gpp.ConnectionConfig {
	cfg := config
	conn := object{"host": "db.test", "databases": []string{"store"}}
	for k, v := range extra {
		conn[k] = v
	}
	cfg.Config = raw(object{"connection": conn, "advanced": object{"namespaceAllowlist": []string{"store.items"}, "serverSelectionTimeoutMs": 1000}})
	return cfg
}
