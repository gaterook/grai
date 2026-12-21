package mongodb

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// findOn runs mongo_find on the fake server with room for many documents.
func findOn(ctx context.Context, f *fake, cfg gpp.ConnectionConfig) (gpp.ToolResult, error) {
	return execute(ctx, f.session(), gpp.ExecuteParams{Connection: cfg, Tool: "mongo_find", Arguments: json.RawMessage(`{"collection":"items","limit":1000}`),
		Limits: gpp.Limits{MaxRows: 1000, MaxCellChars: 256, MaxResponseBytes: 1 << 20, StatementTimeoutMs: 30000}})
}

type findResult struct {
	Returned        int
	TruncatedReason string
	Warnings        []string
}

func findOut(t *testing.T, res gpp.ToolResult) findResult {
	t.Helper()
	var out findResult
	if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// scramConfig is the test connection with a SCRAM-SHA-256 login, and a
// session for it that supplies the password.
func scramConfig(f *fake) (gpp.ConnectionConfig, worker.Session) {
	cfg := fakeConfig(nil)
	cfg.SecretFields = []string{"/credentials/password"}
	cfg.Config = raw(object{"connection": object{"host": "db.test", "databases": []string{"store"}}, "credentials": object{"user": "reader", "mechanism": "SCRAM-SHA-256"},
		"advanced": object{"namespaceAllowlist": []string{"store.items"}, "serverSelectionTimeoutMs": 1000}})
	w := f.session()
	w.Secret = func(context.Context, string) (string, error) { return "pw", nil }
	return cfg, w
}

// serverFirst is a SCRAM server-first message that extends the client
// nonce of a saslStart request, or of a hello's speculative one, and asks
// for the given iterations.
func serverFirst(r request, iterations int) []byte {
	doc := r.cmd
	if r.name == "hello" || r.name == "ismaster" {
		doc = r.cmd.Lookup("speculativeAuthenticate").Document()
	}
	_, payload := doc.Lookup("payload").Binary()
	_, nonce, _ := strings.Cut(string(payload), ",r=")
	return []byte(fmt.Sprintf("r=%sserver,s=%s,i=%d", nonce, base64.StdEncoding.EncodeToString([]byte("salt and pepper!")), iterations))
}

// The guard leaves legitimate sessions alone: a replica set with members the
// session cannot reach, a reply of 10 MiB, a find over several batches, and
// a URI that asks for compression, which is never negotiated.
func TestGuardedSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	t.Run("unreachable members", func(t *testing.T) {
		f := &fake{t: t, hello: replicaSet(40)}
		res := probe(ctx, f.session(), gpp.TestParams{Connection: fakeConfig(nil)})
		if !res.OK || !strings.Contains(string(res.Details), `"topology":"replicaSet"`) {
			t.Fatalf("%+v %s", res.Error, res.Details)
		}
	})
	t.Run("10 MiB reply", func(t *testing.T) {
		f := &fake{t: t, batches: [][]bson.Raw{{marshal(t, add(d("_id", int32(1)), "s", strings.Repeat("x", 10<<20)))}}}
		res, err := findOn(ctx, f, fakeConfig(nil))
		if out := findOut(t, res); err != nil || out.Returned != 1 || out.TruncatedReason != "" {
			t.Fatalf("%v %+v", err, out)
		}
	})
	t.Run("batches", func(t *testing.T) {
		f := &fake{t: t}
		for b := range 3 {
			var batch []bson.Raw
			for i := range 30 {
				batch = append(batch, marshal(t, d("_id", int32(b*30+i))))
			}
			f.batches = append(f.batches, batch)
		}
		res, err := findOn(ctx, f, fakeConfig(nil))
		if out := findOut(t, res); err != nil || out.Returned != 90 || out.TruncatedReason != "" || f.count("getmore") != 2 {
			t.Fatalf("%v %+v %d", err, out, f.count("getmore"))
		}
	})
	t.Run("compressors in the URI", func(t *testing.T) {
		f := &fake{t: t}
		cfg := fakeConfig(nil)
		cfg.Config = raw(object{"connection": object{"uri": "mongodb://db.test:27017/?compressors=zstd,zlib,snappy&zlibCompressionLevel=9", "databases": []string{"store"}},
			"advanced": object{"namespaceAllowlist": []string{"store.items"}, "serverSelectionTimeoutMs": 1000}})
		res := probe(ctx, f.session(), gpp.TestParams{Connection: cfg})
		if !res.OK {
			t.Fatalf("%+v", res.Error)
		}
		hellos := 0
		for _, r := range f.received() {
			if r.name == "hello" || r.name == "ismaster" {
				hellos++
				// The driver sends an empty list.
				if v, err := r.cmd.LookupErr("compression"); err == nil {
					list, ok := v.ArrayOK()
					if values, err := list.Values(); !ok || err != nil || len(values) != 0 {
						t.Fatalf("compression offered: %s", r.cmd)
					}
				}
			}
		}
		if hellos == 0 {
			t.Fatal("no hello")
		}
	})
	// Over TLS the guard reads above the handshake.
	t.Run("TLS", func(t *testing.T) {
		ca := newIssuer(t, "draft CA")
		f := &fake{t: t, tls: &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, []string{"db.test"}, nil, time.Now().Add(time.Hour))}}}
		f.answer = func(c net.Conn, r request) bool {
			if r.name == "ping" {
				c.Write(lengthOnly(r.id, 20000000, fakeMsg))
				return true
			}
			return false
		}
		res := probe(ctx, f.session(), gpp.TestParams{Connection: fakeConfig(object{"tls": true, "caCertificate": ca.pem})})
		if res.OK || res.Error.Message != errReply.Error() {
			t.Fatalf("%+v", res.Error)
		}
	})
}

// A read whose reply the guard refuses fails with the refusal's own message
// when no document was read.
func TestGuardedReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, tt := range []struct{ command, tool, args string }{
		{"find", "mongo_find", `{"collection":"items"}`},
		{"count", "mongo_count", `{"collection":"items","estimate":true}`},
		{"aggregate", "mongo_count", `{"collection":"items","filter":{"x":1}}`},
	} {
		f := &fake{t: t}
		f.answer = func(c net.Conn, r request) bool {
			if r.name == tt.command {
				c.Write(lengthOnly(r.id, 20000000, fakeMsg))
				return true
			}
			return false
		}
		_, err := execute(ctx, f.session(), gpp.ExecuteParams{Connection: fakeConfig(nil), Tool: tt.tool, Arguments: json.RawMessage(tt.args), Limits: limits})
		if err != errReply || f.count(tt.command) != 1 {
			t.Fatalf("%s: %v", tt.command, err)
		}
	}
}

// A change whose reply never arrives, or arrives refused, has an unknown
// outcome. A refusal before the change was sent says why it was not.
func TestGuardedWrites(t *testing.T) {
	update := gpp.ToolCall{Tool: "mongo_update", Arguments: json.RawMessage(`{"collection":"items","filter":{"x":1},"update":{"$set":{"x":2}}}`)}
	insert := gpp.ToolCall{Tool: "mongo_insert", Arguments: json.RawMessage(`{"collection":"items","documents":[{"x":1}]}`)}
	change := func(t *testing.T, f *fake, call gpp.ToolCall, cfg gpp.ConnectionConfig, w worker.Session) error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		p, err := prepare(ctx, w, gpp.PrepareParams{Connection: cfg, Call: call, Limits: limits})
		if err != nil || p.Preview == nil {
			t.Fatal(err)
		}
		_, err = execute(ctx, w, gpp.ExecuteParams{Connection: cfg, Tool: call.Tool, Limits: limits, Approved: true, ApprovedPayload: p.Preview.Payload})
		return err
	}
	for _, tt := range []struct {
		name   string
		call   gpp.ToolCall
		answer func(c net.Conn, r request)
		want   error
	}{
		{"update reply too large", update, func(c net.Conn, r request) { c.Write(lengthOnly(r.id, 20000000, fakeMsg)) }, errUncertain},
		{"update reply compressed", update, func(c net.Conn, r request) { c.Write(compressedMessage(r.id, fakeMsg, 20, 1, []byte{20, 0})) }, errUncertain},
		{"update connection closed", update, func(c net.Conn, r request) { c.Close() }, errUncertain},
		{"update rejected", update, func(c net.Conn, r request) {
			c.Write(frame(r, marshal(t, add(add(d("ok", 0.0), "code", int32(11000)), "errmsg", "duplicate"))))
		}, worker.PublicError("MongoDB rejected the command (code 11000).")},
		{"insert reply too large", insert, func(c net.Conn, r request) { c.Write(lengthOnly(r.id, 20000000, fakeMsg)) }, errUncertain},
		{"insert connection closed", insert, func(c net.Conn, r request) { c.Close() }, errUncertain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fake{t: t}
			command := strings.TrimPrefix(tt.call.Tool, "mongo_")
			f.answer = func(c net.Conn, r request) bool {
				if r.name == command {
					tt.answer(c, r)
					return true
				}
				return false
			}
			if err := change(t, f, tt.call, fakeConfig(nil), f.session()); err != tt.want || f.count(command) != 1 {
				t.Fatalf("%v, %d sent", err, f.count(command))
			}
		})
	}
	// The authentication step of the connection the update needed was
	// refused, so the update was never sent.
	f := &fake{t: t}
	f.answer = func(c net.Conn, r request) bool {
		if r.name == "saslstart" {
			c.Write(frame(r, marshal(t, add(d("pad", strings.Repeat("x", 70<<10)), "ok", 1.0))))
			return true
		}
		return false
	}
	cfg, w := scramConfig(f)
	if err := change(t, f, update, cfg, w); err != errReply || f.count("update") != 0 {
		t.Fatalf("%v, %d sent", err, f.count("update"))
	}
}

// A reply that misses the operation's deadline in the middle of its header
// is read to its end by the driver's pool afterwards, through the guard,
// and the connection serves the next command. Without the partial header
// kept, the guard would read the rest as a new header.
func TestReplyAfterDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	f := &fake{t: t}
	release := make(chan struct{})
	var findConn atomic.Int32
	f.answer = func(c net.Conn, r request) bool {
		if r.name != "find" {
			return false
		}
		findConn.Store(int32(r.conn))
		msg := frame(r, f.reply(r))
		c.Write(msg[:7])
		<-release
		c.Write(msg[7:])
		return true
	}
	cfg := fakeConfig(nil)
	cfg.Config = raw(object{"connection": object{"host": "db.test", "databases": []string{"store"}},
		"advanced": object{"namespaceAllowlist": []string{"store.items"}, "serverSelectionTimeoutMs": 2000, "poolSize": 1}})
	s, err := parseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := s.open(ctx, f.session(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(ctx)
	if err := client.Database("store").RunCommand(ctx, d("ping", 1)).Err(); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	err = client.Database("store").RunCommand(short, d("find", "items")).Err()
	stop()
	close(release)
	if !mongo.IsTimeout(err) {
		t.Fatal(err)
	}
	if err := client.Database("store").RunCommand(ctx, d("ping", 1)).Err(); err != nil {
		t.Fatal(err)
	}
	var conns []int
	for _, r := range f.received() {
		if r.name == "ping" || r.name == "find" {
			conns = append(conns, r.conn)
		}
	}
	if same := slices.Compact(slices.Clone(conns)); len(conns) != 3 || len(same) != 1 || same[0] != int(findConn.Load()) || s.refusal() != nil {
		t.Fatalf("connections %v, refusal %v", conns, s.refusal())
	}
}

// helloWith is a hello reply extended by extra, for an answer hook.
func helloWith(r request, extra func([]byte) []byte) []byte {
	return frame(r, helloReply(r.conn, extra))
}

// shortHosts makes a hello reply list n servers with short names, so that
// thousands fit a reply of 64 KiB.
func shortHosts(n int) func([]byte) []byte {
	return func(b []byte) []byte {
		b = bsoncore.AppendStringElement(b, "setName", "rs0")
		b = bsoncore.AppendStringElement(b, "primary", "db.test:27017")
		idx, b := bsoncore.AppendArrayElementStart(b, "hosts")
		b = bsoncore.AppendStringElement(b, "0", "db.test:27017")
		for i := 1; i < n; i++ {
			b = bsoncore.AppendStringElement(b, fmt.Sprint(i), fmt.Sprintf("h%d", i))
		}
		b, _ = bsoncore.AppendArrayEnd(b, idx)
		return b
	}
}

// Every reply the call's client reads draws from the call's allowance, the
// heartbeats of its monitors included.
func TestHeartbeatsDrawFromAllowance(t *testing.T) {
	const pad = 32 << 10
	f := &fake{t: t, hello: func(b []byte, _ request) []byte {
		return bsoncore.AppendStringElement(b, "pad", strings.Repeat("x", pad))
	}}
	cfg := fakeConfig(object{"host": "", "uri": "mongodb://db.test:27017/?heartbeatFrequencyMS=500"})
	s, err := parseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, err := s.open(ctx, f.session(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	hellos := func() map[int]int {
		n := map[int]int{}
		for _, r := range f.received() {
			if r.name == "hello" || r.name == "ismaster" {
				n[r.conn]++
			}
		}
		return n
	}
	most := func() int {
		m := 0
		for _, n := range hellos() {
			m = max(m, n)
		}
		return m
	}
	// Wait for the monitor's third hello: its handshake and two heartbeats.
	for ctx.Err() == nil && most() < 3 {
		time.Sleep(50 * time.Millisecond)
	}
	client.Disconnect(ctx)
	// A connection sends a hello only once it read the reply to the one
	// before, so all but the last reply on each connection were read.
	read := 0
	for _, n := range hellos() {
		read += n - 1
	}
	s.wire.mu.Lock()
	spent := allowance - s.wire.left
	s.wire.mu.Unlock()
	if ctx.Err() != nil || read < 2 || spent < int64(read*pad) {
		t.Fatalf("%v: %d hello replies read, %d bytes spent", ctx.Err(), read, spent)
	}
}

// When the guard refuses the reply to the connection test's hello, the test
// reports why and sends no isMaster after it.
func TestProbeHelloRefused(t *testing.T) {
	f := &fake{t: t}
	f.answer = func(c net.Conn, r request) bool {
		// The handshakes carry the client's metadata; the test's own hello
		// does not.
		if r.name != "hello" || r.cmd.Lookup("client").Type != 0 {
			return false
		}
		c.Write(lengthOnly(r.id, 100<<10, fakeMsg))
		return true
	}
	res := probe(t.Context(), f.session(), gpp.TestParams{Connection: fakeConfig(nil)})
	if res.OK || res.Error.Message != errReply.Error() {
		t.Fatalf("%+v", res.Error)
	}
	for _, r := range f.received() {
		if r.name == "ismaster" && r.op == fakeMsg {
			t.Fatal("isMaster sent after the refusal")
		}
	}
}
