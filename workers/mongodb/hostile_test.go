package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

const hostileChild = "GRAI_MONGO_HOSTILE_CHILD"

// hostileCase is a server that attacks the driver, and what the worker must
// do about it.
type hostileCase struct {
	name string
	run  func(t *testing.T)
}

// The hostile servers run in child processes. A regression would have the
// driver allocate what a server announces, start goroutines for thousands
// of servers, spend minutes of CPU in PBKDF2, or panic in one of its own
// goroutines, which no recover in the worker reaches. The child then fails,
// or a watchdog ends it, and the test run goes on. Each child reports what
// its case allocated, how many goroutines ran beside it and how long it took.
func TestHostileServers(t *testing.T) {
	if os.Getenv(hostileChild) != "" {
		t.Skip("in a child")
	}
	for _, c := range hostileCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHostileChild$/^"+c.name+"$", "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(), hostileChild+"=1")
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("--- PASS: TestHostileChild/"+c.name+" ")) {
				t.Fatalf("%v\n%s", err, out[max(0, len(out)-8<<10):])
			}
			for line := range strings.SplitSeq(string(out), "\n") {
				if _, measured, ok := strings.Cut(line, "measured: "); ok {
					t.Log(measured)
				}
			}
		})
	}
}

func TestHostileChild(t *testing.T) {
	if os.Getenv(hostileChild) == "" {
		t.Skip("run by TestHostileServers")
	}
	// No case needs a fraction of this. A regression that does ends the
	// child here, before it holds the machine's memory.
	go func() {
		for {
			time.Sleep(50 * time.Millisecond)
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if g := runtime.NumGoroutine(); m.HeapAlloc > 1<<30 || g > 2000 {
				fmt.Printf("watchdog: %d MiB of heap, %d goroutines\n", m.HeapAlloc>>20, g)
				os.Exit(3)
			}
		}
	}()
	for _, c := range hostileCases() {
		t.Run(c.name, func(t *testing.T) {
			// A regression that computes or waits where it should refuse
			// ends the child here.
			timer := time.AfterFunc(30*time.Second, func() {
				fmt.Printf("watchdog: %s ran for 30 s\n", c.name)
				os.Exit(4)
			})
			defer timer.Stop()
			c.run(t)
		})
	}
}

// expect runs fn, and checks that it failed with want within the bounds.
func expect(t *testing.T, fn func() error, want error, maxAlloc uint64, maxGoroutines int, maxTime time.Duration) {
	t.Helper()
	var err error
	alloc, goroutines, took := measure(func() { err = fn() })
	fmt.Printf("measured: allocated %.1f MiB, %+d goroutines, %v: %v\n", float64(alloc)/(1<<20), goroutines, took.Round(time.Millisecond), err)
	if err != want || alloc > maxAlloc || goroutines > maxGoroutines || took > maxTime {
		t.Fatalf("%v, allocated %d, %d goroutines, %v", err, alloc, goroutines, took)
	}
}

// probeErr runs a connection test and returns its error, which compares
// equal to the public error of the same message.
func probeErr(ctx context.Context, w worker.Session, cfg gpp.ConnectionConfig) error {
	res := probe(ctx, w, gpp.TestParams{Connection: cfg})
	if res.OK {
		return nil
	}
	return worker.PublicError(res.Error.Message)
}

// replyOp is the opcode of a reply to r.
func replyOp(r request) int32 {
	if r.op == fakeQuery {
		return fakeReply
	}
	return fakeMsg
}

// cursorReplies answers find and getMore with n replies of a cursor, each
// with the batch docs and a field of pad bytes, the last closing the cursor.
// The replies are built beforehand, so that what a case allocates is the
// worker's.
func cursorReplies(t *testing.T, n int, docs bson.A, pad int) func(net.Conn, request) bool {
	var replies [][]byte
	for i := range n {
		id, key := int64(i+1), "nextBatch"
		if i == n-1 {
			id = 0
		}
		if i == 0 {
			key = "firstBatch"
		}
		cursor := add(add(d("id", id), "ns", "store.items"), key, docs)
		replies = append(replies, marshal(t, add(add(d("cursor", cursor), "pad", strings.Repeat("x", pad)), "ok", 1.0)))
	}
	return func(c net.Conn, r request) bool {
		i := 0
		switch r.name {
		case "find":
		case "getmore":
			id, _ := r.cmd.Lookup("getMore").Int64OK()
			i = int(id)
		default:
			return false
		}
		head := binary.LittleEndian.AppendUint32(header(int32(21+len(replies[i])), r.id, fakeMsg), 0)
		c.Write(append(head, 0))
		c.Write(replies[i])
		return true
	}
}

// panicky is a connection that panics on its next read once a write matched.
type panicky struct {
	net.Conn
	match func(p []byte) bool
	armed atomic.Bool
}

func (c *panicky) Write(p []byte) (int, error) {
	if c.match(p) {
		c.armed.Store(true)
	}
	return c.Conn.Write(p)
}

func (c *panicky) Read(p []byte) (int, error) {
	if c.armed.Load() {
		panic("hostile test")
	}
	return c.Conn.Read(p)
}

func hostileCases() []hostileCase {
	const mib = 1 << 20
	every := func(match func(r request) bool, reply func(r request) []byte) func(*fake) {
		return func(f *fake) {
			f.answer = func(c net.Conn, r request) bool {
				if match(r) {
					c.Write(reply(r))
					return true
				}
				return false
			}
		}
	}
	isHello := func(r request) bool { return r.name == "hello" || r.name == "ismaster" }
	isPing := func(r request) bool { return r.name == "ping" }
	// The hello claims messages of 2^31-1 bytes, and the reply to a ping
	// announces size bytes. Without the guard the driver allocates them.
	afterHello := func(size uint32) func(*fake) {
		return func(f *fake) {
			f.hello = func(b []byte, _ request) []byte {
				return bsoncore.AppendInt32Element(b, "maxMessageSizeBytes", 1<<31-1)
			}
			every(isPing, func(r request) []byte { return lengthOnly(r.id, size, fakeMsg) })(f)
		}
	}
	// The handshake fails, and probe returns when server selection gives
	// up after a second.
	failing := func(name string, setup func(*fake), want error) hostileCase {
		return hostileCase{name, func(t *testing.T) {
			f := &fake{t: t}
			setup(f)
			expect(t, func() error { return probeErr(t.Context(), f.session(), fakeConfig(nil)) }, want, 8*mib, 50, 5*time.Second)
		}}
	}
	compressed := map[string]func(r request) []byte{
		// A snappy block announces its length first.
		"snappy": func(r request) []byte {
			return compressedMessage(r.id, replyOp(r), 100000000, 1, append(binary.AppendUvarint(nil, 100000000), 0xff, 0xff, 0xff, 0xff))
		},
		"zlib": func(r request) []byte {
			return compressedMessage(r.id, replyOp(r), 100000000, 2, []byte{0x78, 0x9c, 0x33, 0x30})
		},
		// A zstd frame header with a content size.
		"zstd": func(r request) []byte {
			return compressedMessage(r.id, replyOp(r), 100000000, 3, binary.LittleEndian.AppendUint64([]byte{0x28, 0xB5, 0x2F, 0xFD, 0xC0, 0x00}, 100000000))
		},
	}
	cases := []hostileCase{
		failing("handshake_header", every(isHello, func(r request) []byte { return lengthOnly(r.id, 48000000, replyOp(r)) }), errReply),
		failing("header_after_hello_100M", afterHello(100000000), errReply),
		failing("header_after_hello_2G", afterHello(1<<31-1), errReply),
		failing("padded_hello", every(isHello, func(r request) []byte {
			return helloWith(r, func(b []byte) []byte { return bsoncore.AppendStringElement(b, "pad", strings.Repeat("x", 100<<10)) })
		}), errReply),
		{"members_2000", func(t *testing.T) {
			f := &fake{t: t, hello: func(b []byte, _ request) []byte { return shortHosts(2000)(b) }}
			expect(t, func() error { return probeErr(t.Context(), f.session(), fakeConfig(nil)) }, errTopology, 8*mib, 50, 5*time.Second)
		}},
		// Five replies of 16 MiB: the call reads four, 64 MiB, and returns
		// their documents. The replies are built beforehand, so that what
		// the case allocates is the worker's.
		{"five_16MiB_replies", func(t *testing.T) {
			s := marshal(t, add(d("_id", int32(1)), "s", strings.Repeat("x", 4*mib-64)))
			f := &fake{t: t, answer: cursorReplies(t, 5, bson.A{s, s, s, s}, 0)}
			var out findResult
			expect(t, func() error {
				res, err := findOn(t.Context(), f, fakeConfig(nil))
				if err == nil {
					out = findOut(t, res)
				}
				return err
			}, nil, 200*mib, 50, 20*time.Second)
			if out.Returned != 16 || out.TruncatedReason != "size_limit" || f.count("getmore") != 4 || len(out.Warnings) != 2 || !strings.Contains(out.Warnings[1], "64 MiB of replies") {
				t.Fatalf("%+v, %d getMore", out, f.count("getmore"))
			}
		}},
		// Replies of 16 MiB without a document: the call fails once they
		// spend its allowance.
		{"allowance_without_documents", func(t *testing.T) {
			f := &fake{t: t, answer: cursorReplies(t, 5, bson.A{}, 16*mib-128)}
			expect(t, func() error {
				_, err := findOn(t.Context(), f, fakeConfig(nil))
				return err
			}, errAllowance, 200*mib, 50, 20*time.Second)
			if f.count("getmore") != 4 {
				t.Fatalf("%d getMore", f.count("getmore"))
			}
		}},
		// The server asks for 2^31-1 iterations, which take PBKDF2 four
		// minutes that no context stops.
		{"scram_speculative", func(t *testing.T) {
			f := &fake{t: t}
			f.answer = func(c net.Conn, r request) bool {
				if !isHello(r) || r.cmd.Lookup("speculativeAuthenticate").Type == 0 {
					return false
				}
				first := marshal(t, add(add(d("conversationId", int32(1)), "done", false), "payload", bson.Binary{Data: serverFirst(r, 1<<31-1)}))
				c.Write(helloWith(r, func(b []byte) []byte { return bsoncore.AppendDocumentElement(b, "speculativeAuthenticate", first) }))
				return true
			}
			cfg, w := scramConfig(f)
			expect(t, func() error { return probeErr(t.Context(), w, cfg) }, errIterations(1<<31-1), 8*mib, 50, time.Second)
		}},
		{"scram_sasl_start", func(t *testing.T) {
			f := &fake{t: t}
			f.answer = func(c net.Conn, r request) bool {
				if r.name != "saslstart" {
					return false
				}
				c.Write(frame(r, marshal(t, add(add(add(d("conversationId", int32(1)), "done", false), "payload", bson.Binary{Data: serverFirst(r, 1<<31-1)}), "ok", 1.0))))
				return true
			}
			cfg, w := scramConfig(f)
			expect(t, func() error { return probeErr(t.Context(), w, cfg) }, errIterations(1<<31-1), 8*mib, 50, time.Second)
		}},
		// Panics in the driver's goroutines: the monitor's, the pool's that
		// opens and authenticates a connection, and a TLS handshake in a
		// monitor's dial.
		{"panic_monitor", func(t *testing.T) {
			f := &fake{t: t}
			w := f.session()
			dial := w.Dial
			w.Dial = func(ctx context.Context, address string) (net.Conn, error) {
				conn, err := dial(ctx, address)
				return &panicky{Conn: conn, match: func([]byte) bool { return true }}, err
			}
			if err := probeErr(t.Context(), w, fakeConfig(nil)); err != errGuard {
				t.Fatal(err)
			}
		}},
		{"panic_pool", func(t *testing.T) {
			f := &fake{t: t}
			cfg, w := scramConfig(f)
			dial := w.Dial
			w.Dial = func(ctx context.Context, address string) (net.Conn, error) {
				conn, err := dial(ctx, address)
				auth := func(p []byte) bool {
					return bytes.Contains(p, []byte("speculativeAuthenticate")) || bytes.Contains(p, []byte("saslStart"))
				}
				return &panicky{Conn: conn, match: auth}, err
			}
			if err := probeErr(t.Context(), w, cfg); err != errGuard {
				t.Fatal(err)
			}
		}},
		{"panic_tls", func(t *testing.T) {
			ca := newIssuer(t, "draft CA")
			f := &fake{t: t}
			w := f.session()
			dial := w.Dial
			w.Dial = func(ctx context.Context, address string) (net.Conn, error) {
				conn, err := dial(ctx, address)
				return &panicky{Conn: conn, match: func([]byte) bool { return true }}, err
			}
			if err := probeErr(t.Context(), w, fakeConfig(object{"tls": true, "caCertificate": ca.pem})); err != errGuard {
				t.Fatal(err)
			}
		}},
	}
	for _, name := range []string{"snappy", "zlib", "zstd"} {
		cases = append(cases,
			failing("compressed_hello_"+name, every(isHello, compressed[name]), errCompressed),
			failing("compressed_ping_"+name, every(isPing, compressed[name]), errCompressed))
	}
	return cases
}
