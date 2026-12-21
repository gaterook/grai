package redis

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// journal records the commands a fake server receives.
type journal struct {
	mu   sync.Mutex
	cmds []string
}

func (j *journal) add(args []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cmds = append(j.cmds, strings.Join(args, " "))
}

// count returns how many commands began with prefix.
func (j *journal) count(prefix string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	n := 0
	for _, c := range j.cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// lrange answers LRANGE or ZRANGE of values, as Redis does.
func lrange(values []string, args []string) string {
	start, _ := strconv.Atoi(args[2])
	stop, _ := strconv.Atoi(args[3])
	stop = min(stop, len(values)-1)
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(max(0, stop-start+1)) + "\r\n")
	for i := start; i <= stop; i++ {
		b.WriteString(respBulk(values[i]))
	}
	return b.String()
}

// abc is a server like Redis 7.4 that holds the list l of the values a, b
// and c. It answers what calls send besides their own commands.
func abc(args []string) string {
	switch args[0] {
	case "HELLO":
		return hello2
	case "PING":
		return "+PONG\r\n"
	case "CLIENT":
		return "+OK\r\n"
	case "ACL":
		return respBulk("default")
	case "DBSIZE":
		return respInt(1)
	case "CONFIG":
		return respArray(respBulk("databases"), respBulk("16"))
	case "INFO":
		return respBulk("# Server\r\nredis_version:7.4.1\r\n")
	case "TYPE":
		if args[1] == "l" {
			return "+list\r\n"
		}
		return "+none\r\n"
	case "PTTL":
		return respInt(-1)
	case "MEMORY":
		return respInt(64)
	case "LLEN":
		return respInt(3)
	case "LRANGE":
		return lrange([]string{"a", "b", "c"}, args)
	}
	return ""
}

// outcome returns the error of a call to f through test, the connection test
// of the core, or through execute, which reads the list l with redis_get. A
// test that fails for a refused reply returns the refusal itself.
func outcome(t *testing.T, f *fakeRedis, path string) error {
	t.Helper()
	if path == "execute" {
		_, err := f.run(t, "redis_get", obj{"key": "l"}, gpp.Limits{})
		return err
	}
	res := test(t.Context(), f.session(), gpp.TestParams{Connection: f.config()})
	f.conns.Wait()
	switch {
	case res.Error == nil && res.OK:
		return nil
	case res.Error == nil:
		return fmt.Errorf("the test failed without an error")
	case res.Error.Code == "redis.reply":
		return worker.PublicError(res.Error.Message)
	}
	return fmt.Errorf("%s: %s", res.Error.Code, res.Error.Message)
}

// hostile is a reply of a server GRAI may reach, the command it answers, and
// the limit the guard refuses it for.
type hostile struct {
	name, command, reply string
	err                  error
	// limit is the most a call may allocate while it refuses the reply.
	limit uint64
}

func hostileReplies() []hostile {
	// Six arrays of 200,000 integers: the sixth passes 1,048,576 elements.
	tiny := "*6\r\n" + strings.Repeat("*200000\r\n"+strings.Repeat(":1\r\n", 200_000), 6)
	return []hostile{
		{"HELLO answered with a map of 1e6", "HELLO", "%1000000\r\n", replyType, 16 << 20},
		{"HELLO answered with an array of 2e6", "HELLO", "*2000000\r\n", replyElements, 16 << 20},
		{"PING answered with an array of 1e6", "PING", "*1000000\r\n", replyAhead, 16 << 20},
		{"PING answered with a set of 1e6", "PING", "~1000000\r\n", replyType, 16 << 20},
		{"ten nested arrays of 200,000", "PING", strings.Repeat("*200000\r\n", 10), replyAhead, 16 << 20},
		{"a bulk of 100 MB without its body", "PING", "$100000000\r\n", replyBytes, 16 << 20},
		{"a status line of 100 KiB", "PING", "+" + strings.Repeat("a", 100<<10) + "\r\n", replyLine, 16 << 20},
		{"depth 40", "PING", strings.Repeat("*1\r\n", 40) + ":1\r\n", replyDepth, 16 << 20},
		{"1.2 million tiny elements", "PING", tiny, replyElements, 64 << 20},
	}
}

// refusing returns a server that answers command with reply and then hangs
// up, and answers the rest as abc does, and the commands it receives. A call
// through execute sends no PING: its first command, TYPE, takes the reply
// instead.
func refusing(tc hostile, path string) (*fakeRedis, *journal) {
	command := tc.command
	if path == "execute" && command == "PING" {
		command = "TYPE"
	}
	seen := &journal{}
	return &fakeRedis{tcp: true, reply: func(args []string) string {
		seen.add(args)
		if args[0] == command {
			return tc.reply + hangUp
		}
		return abc(args)
	}}, seen
}

// A server that GRAI reaches over loopback TCP answers the HELLO that go-redis
// sends first on each connection, or a command of GRAI, with a reply that
// announces far more than it sends. The connection test and the tool both
// fail with the limit that the reply passed, and allocate little.
func TestHostileRepliesAreRefused(t *testing.T) {
	for _, tc := range hostileReplies() {
		for _, path := range []string{"test", "execute"} {
			f, seen := refusing(tc, path)
			var err error
			n := allocated(func() { err = outcome(t, f, path) })
			t.Logf("%s, through %s: %v; %d KiB allocated", tc.name, path, err, n>>10)
			if err != tc.err {
				t.Errorf("%s, through %s: %v", tc.name, path, err)
			}
			if n > tc.limit {
				t.Errorf("%s, through %s: allocated %d MiB", tc.name, path, n>>20)
			}
			// The call sends nothing after the refused reply, on a new
			// connection or otherwise.
			if last := seen.cmds[len(seen.cmds)-1]; !strings.HasPrefix(last, tc.command) && !(path == "execute" && strings.HasPrefix(last, "TYPE")) || seen.count("HELLO") != 1 {
				t.Errorf("%s, through %s: sent %q", tc.name, path, seen.cmds)
			}
		}
	}
}

// selfSigned returns the TLS configuration of a server named host, and its
// certificate in PEM, which signs itself.
func selfSigned(t *testing.T, host string) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The guard reads above the TLS that GRAI runs itself: a server it trusts
// through caCertificate is read as one without TLS is.
func TestTLSRepliesPassTheGuard(t *testing.T) {
	server, ca := selfSigned(t, "redis.test")
	secure := func(f *fakeRedis) *fakeRedis {
		f.secure = server
		f.connection = obj{"host": "redis.test", "tls": true, "caCertificate": ca}
		return f
	}
	for _, path := range []string{"test", "execute"} {
		if err := outcome(t, secure(&fakeRedis{tcp: true, reply: abc}), path); err != nil {
			t.Fatalf("through %s: %v", path, err)
		}
	}
	res := test(t.Context(), secure(&fakeRedis{reply: abc}).session(), gpp.TestParams{Connection: secure(&fakeRedis{reply: abc}).config()})
	if !res.OK || !strings.Contains(string(res.Details), `"tls":true`) {
		t.Fatalf("%+v", res)
	}
	for _, tc := range hostileReplies()[:3] {
		for _, path := range []string{"test", "execute"} {
			f, _ := refusing(tc, path)
			f = secure(f)
			var err error
			n := allocated(func() { err = outcome(t, f, path) })
			if err != tc.err || n > tc.limit {
				t.Errorf("%s over TLS, through %s: %v after %d KiB", tc.name, path, err, n>>10)
			}
		}
	}
}

// Replies a real server sends pass the guard as they are: HELLO 2 and PING, a
// page of 1,000 values of 1 KiB, and a list element of 48 MiB, whether the
// server writes them whole, 7 bytes or a byte at a time, over a pipe or a TCP
// socket, and from a server that does not know HELLO, as Redis 5 does not.
func TestRealRepliesPassTheGuard(t *testing.T) {
	values := make([]string, 1000)
	for i := range values {
		values[i] = fmt.Sprintf("%04d", i) + strings.Repeat("v", 1020)
	}
	big := respArray(respBulk(strings.Repeat("b", 48<<20)))
	server := func(hello string) func([]string) string {
		return func(args []string) string {
			switch {
			case args[0] == "HELLO":
				return hello
			case args[0] == "TYPE" && args[1] == "big":
				return "+list\r\n"
			case args[0] == "LLEN" && args[1] == "big":
				return respInt(1)
			case args[0] == "LLEN":
				return respInt(len(values))
			case args[0] == "LRANGE" && args[1] == "big":
				return big
			case args[0] == "LRANGE":
				return lrange(values, args)
			}
			return abc(args)
		}
	}
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20}
	for _, tc := range []struct {
		name  string
		f     *fakeRedis
		limit int
		big   bool
	}{
		{"whole replies", &fakeRedis{reply: server(hello2)}, 1000, true},
		{"over TCP", &fakeRedis{tcp: true, reply: server(hello2)}, 1000, false},
		{"7 bytes at a time", &fakeRedis{chunk: 7, reply: server(hello2)}, 1000, false},
		{"a byte at a time", &fakeRedis{chunk: 1, reply: server(hello2)}, 100, false},
		{"without HELLO", &fakeRedis{reply: server("-ERR unknown command 'HELLO', with args beginning with: '2'\r\n")}, 1000, false},
	} {
		if err := outcome(t, tc.f, "test"); err != nil {
			t.Fatalf("%s: test: %v", tc.name, err)
		}
		res, err := tc.f.run(t, "redis_get", obj{"key": "l", "limit": tc.limit}, limits)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		out := decoded(t, res)
		page := out["value"].([]any)
		if len(page) != tc.limit || page[0] != values[0] || page[tc.limit-1] != values[tc.limit-1] {
			t.Fatalf("%s: %d values", tc.name, len(page))
		}
		if !tc.big {
			continue
		}
		res, err = tc.f.run(t, "redis_get", obj{"key": "big"}, limits)
		if err != nil {
			t.Fatalf("%s: 48 MiB: %v", tc.name, err)
		}
		want := strings.Repeat("b", 8192) + fmt.Sprintf("…‹truncated %d bytes›", 48<<20-8192)
		if out := decoded(t, res); out["returned"] != 1.0 || out["truncated"] != true || out["value"].([]any)[0] != want {
			t.Fatalf("%s: 48 MiB: %v %v", tc.name, out["returned"], out["truncated"])
		}
	}
}

// A change whose reply the guard refuses, or that never arrives, may have been
// made: the worker says that Redis did not confirm it, naming what to check.
// A reply refused before the change goes out, to HELLO or to the PING that
// goes first on a connection that has not answered yet, fails the change
// with the limit, and the change is not sent. An error of Redis is a refusal.
func TestChangesWithRefusedRepliesAreUnconfirmed(t *testing.T) {
	set := obj{"key": "k", "value": "v"}
	pop := obj{"key": "l", "count": 2}
	xadd := obj{"key": "x", "fields": obj{"f": "v"}}
	for _, tc := range []struct {
		name, tool string
		args       obj
		// command takes answer; NO-TOUCH is not known when old is set, so
		// that the change waits for PING.
		command, answer string
		old             bool
		err             error
		sent            int
	}{
		{"SET answered with a map", "redis_set", set, "SET", "%1\r\n+a\r\n+b\r\n", false, unconfirmed, 1},
		{"SET answered with a line of 100 KiB", "redis_set", set, "SET", "+" + strings.Repeat("a", 100<<10) + "\r\n", false, unconfirmed, 1},
		{"SET without an answer", "redis_set", set, "SET", hangUp, false, unconfirmed, 1},
		{"LPOP answered with an array of 1e6", "redis_lpop", pop, "LPOP", "*1000000\r\n", false, unconfirmedList, 1},
		{"RPOP without an answer", "redis_rpop", pop, "RPOP", hangUp, false, unconfirmedList, 1},
		{"XADD answered with a set", "redis_xadd", xadd, "XADD", "~1\r\n+a\r\n", false, unconfirmedStream, 1},
		{"SET answered with an error", "redis_set", set, "SET", "-ERR no\r\n", false, refused, 1},
		{"HELLO answered with a map", "redis_set", set, "HELLO", "%1\r\n+a\r\n+b\r\n", false, replyType, 0},
		{"HELLO answered with a map, NO-TOUCH unknown", "redis_set", set, "HELLO", "%1\r\n+a\r\n+b\r\n", true, replyType, 0},
		{"PING answered with an array of 1e6", "redis_set", set, "PING", "*1000000\r\n", true, replyAhead, 0},
		{"PING without an answer", "redis_set", set, "PING", hangUp, true, refused, 0},
		{"PING answered with an error", "redis_set", set, "PING", "-NOPERM no\r\n", true, nil, 1},
		{"SET answered", "redis_set", set, "SET", "+OK\r\n", false, nil, 1},
		{"SET answered, NO-TOUCH unknown", "redis_set", set, "SET", "+OK\r\n", true, nil, 1},
	} {
		var seen journal
		command := strings.Fields(strings.ToUpper(tc.tool[len("redis_"):]))[0]
		f := &fakeRedis{tcp: true, reply: func(args []string) string {
			seen.add(args)
			switch {
			case args[0] == tc.command:
				return tc.answer
			case args[0] == "CLIENT" && tc.old:
				return "-ERR unknown subcommand 'NO-TOUCH'\r\n"
			case args[0] == "SET":
				return "+OK\r\n"
			}
			return abc(args)
		}}
		_, err := f.run(t, tc.tool, tc.args, gpp.Limits{})
		if err != tc.err || seen.count(command) != tc.sent {
			t.Errorf("%s: %v, sent %d times", tc.name, err, seen.count(command))
		}
		// The PING goes first only where no command was answered before.
		if ping := seen.count("PING"); ping != 0 && !tc.old || tc.old && tc.command != "HELLO" && ping != 1 {
			t.Errorf("%s: PING sent %d times", tc.name, ping)
		}
	}
}

// A read whose reply GRAI sizes itself, refused for its size, is sent again,
// once, for a tenth of the count: a page of a list, a sorted set or a stream
// is shorter and has a cursor to the rest, and a hash, a set or a scan reads
// on in batches of a tenth. A reply refused again, as a set in a compact
// encoding sends whatever COUNT says, fails the read with the limit.
func TestReadsAskForATenthOfARefusedCount(t *testing.T) {
	values := make([]string, 1000)
	for i := range values {
		values[i] = strconv.Itoa(i)
	}
	// A hash of 150 fields: a batch of n fields from a cursor.
	batch := func(args []string, total int) string {
		at, _ := strconv.Atoi(args[2])
		n, _ := strconv.Atoi(args[4])
		end := min(total, at+n)
		next := strconv.Itoa(end)
		if end == total {
			next = "0"
		}
		rows := []string{}
		for i := at; i < end; i++ {
			rows = append(rows, respBulk("f"+strconv.Itoa(i)))
			if args[0] == "HSCAN" {
				rows = append(rows, respBulk("v"))
			}
		}
		return respArray(respBulk(next), respArray(rows...))
	}
	entries := func(n int) string {
		rows := []string{}
		for i := n; i > 0; i-- {
			rows = append(rows, respArray(respBulk(fmt.Sprintf("%d-0", i)), respArray(respBulk("f"), respBulk("v"))))
		}
		return respArray(rows...)
	}
	for _, tc := range []struct {
		name, tool string
		args       obj
		// command is the sized command; refused is its reply to a count of
		// 1,000, or to every count when always is set.
		command, refused string
		always           bool
		err              error
		// returned is how many elements the read returns, and next whether
		// it has a cursor to the rest.
		returned int
		next     bool
		// counts are the counts the command asked for, in order.
		counts []string
	}{
		{"list", "redis_get", obj{"key": "list", "limit": 1000}, "LRANGE", "*1000000\r\n", false, nil, 100, true, []string{"999", "99"}},
		{"sorted set", "redis_get", obj{"key": "zset", "limit": 1000}, "ZRANGE", "*2000\r\n$100000000\r\n", false, nil, 100, true, []string{"999", "99"}},
		{"stream", "redis_get", obj{"key": "stream", "limit": 1000}, "XREVRANGE", "*1000000\r\n", false, nil, 100, true, []string{"1001", "101"}},
		{"hash", "redis_get", obj{"key": "hash", "limit": 1000}, "HSCAN", "*2\r\n$1\r\n0\r\n*2000000\r\n", false, nil, 150, false, []string{"1000", "100", "90"}},
		{"set", "redis_get", obj{"key": "set", "limit": 1000}, "SSCAN", "*2\r\n$1\r\n0\r\n*300000\r\n", false, nil, 150, false, []string{"1000", "100", "90"}},
		{"set in a compact encoding", "redis_get", obj{"key": "set", "limit": 1000}, "SSCAN", "*2\r\n$1\r\n0\r\n*300000\r\n", true, replyAhead, 0, false, []string{"1000", "100"}},
		{"scan", "redis_scan", obj{"pattern": "*", "count": 1000, "details": false}, "SCAN", "*2\r\n$1\r\n0\r\n*1000000\r\n", false, nil, 100, false, []string{"1000", "100"}},
		{"a count of one", "redis_get", obj{"key": "list", "limit": 1}, "LRANGE", "*1000000\r\n", true, replyAhead, 0, false, []string{"0"}},
	} {
		var seen journal
		counts := []string{}
		var mu sync.Mutex
		f := &fakeRedis{tcp: true, reply: func(args []string) string {
			seen.add(args)
			if args[0] == tc.command {
				count := args[len(args)-1]
				switch args[0] {
				case "LRANGE":
					count = args[3]
				case "ZRANGE":
					count = args[3]
				case "SCAN":
					count = args[5]
				}
				mu.Lock()
				counts = append(counts, count)
				mu.Unlock()
				if tc.always || count == "1000" || count == "999" || count == "1001" || tc.command == "LRANGE" && count == "0" {
					return tc.refused
				}
			}
			switch args[0] {
			case "TYPE":
				return "+" + args[1] + "\r\n"
			case "LLEN", "ZCARD", "XLEN":
				return respInt(1000)
			case "HLEN", "SCARD":
				return respInt(150)
			case "LRANGE":
				return lrange(values, args)
			case "ZRANGE":
				stop, _ := strconv.Atoi(args[3])
				rows := []string{}
				for i := 0; i <= stop; i++ {
					rows = append(rows, respBulk(values[i]), respBulk("1"))
				}
				return respArray(rows...)
			case "XREVRANGE":
				n, _ := strconv.Atoi(args[5])
				return entries(n)
			case "HSCAN", "SSCAN":
				return batch(args, 150)
			case "SCAN":
				keys := []string{}
				for i := range 100 {
					keys = append(keys, respBulk("k"+strconv.Itoa(i)))
				}
				return respArray(respBulk("0"), respArray(keys...))
			}
			return abc(args)
		}}
		res, err := f.run(t, tc.tool, tc.args, gpp.Limits{MaxResponseBytes: 4 << 20})
		if err != tc.err || fmt.Sprint(counts) != fmt.Sprint(tc.counts) {
			t.Errorf("%s: %v, counts %v", tc.name, err, counts)
			continue
		}
		if err != nil {
			continue
		}
		out := decoded(t, res)
		returned := out["returned"]
		if tc.tool == "redis_scan" {
			returned = float64(len(out["keys"].([]any)))
		}
		if returned != float64(tc.returned) || (out["nextCursor"] != nil) != tc.next || tc.next && out["truncated"] != true {
			t.Errorf("%s: returned %v, truncated %v, cursor %v", tc.name, returned, out["truncated"], out["nextCursor"])
		}
		// Each refused reply ends its connection: the read asked again on
		// a new one, which begins with HELLO.
		if hello := seen.count("HELLO"); hello != 2 {
			t.Errorf("%s: %d connections", tc.name, hello)
		}
	}
}

// A refused reply fails a call even where the call does without the answer:
// the connection test with ACL WHOAMI, the health check with PING, the
// suggestions with CONFIG GET and INFO, and redis_info with DBSIZE.
func TestRefusedRepliesFailTheCall(t *testing.T) {
	server := func(command string) *fakeRedis {
		return &fakeRedis{reply: func(args []string) string {
			if args[0] == command {
				return "%1\r\n+a\r\n+b\r\n"
			}
			return abc(args)
		}}
	}
	res := test(t.Context(), server("ACL").session(), gpp.TestParams{Connection: server("ACL").config()})
	if res.OK || res.Error == nil || res.Error.Code != "redis.reply" || res.Error.Message != replyType.Error() {
		t.Fatalf("test: %+v", res)
	}
	checked := health(t.Context(), server("PING").session(), gpp.TestParams{Connection: server("PING").config()})
	if checked.State != "UNREACHABLE" || checked.Message != replyType.Error() {
		t.Fatalf("health: %+v", checked)
	}
	if checked := health(t.Context(), server("").session(), gpp.TestParams{Connection: server("").config()}); checked.State != "HEALTHY" {
		t.Fatalf("health: %+v", checked)
	}
	f := server("CONFIG")
	suggested := suggest(t.Context(), f.session(), gpp.SuggestParams{Scope: gpp.SuggestScopeService, Connection: f.config()})
	if len(suggested.Fields) != 0 {
		t.Fatalf("suggest: %+v", suggested)
	}
	f = server("")
	if suggested := suggest(t.Context(), f.session(), gpp.SuggestParams{Scope: gpp.SuggestScopeService, Connection: f.config()}); len(suggested.Fields) != 1 {
		t.Fatalf("suggest: %+v", suggested)
	}
	if _, err := server("DBSIZE").run(t, "redis_info", obj{"sections": []any{"server"}}, gpp.Limits{}); err != replyType {
		t.Fatalf("redis_info: %v", err)
	}
	// FT.INFO reads the version of Redis first: a refused reply to it is
	// that refusal, not a tool that is not available.
	if _, err := server("INFO").run(t, "redis_search_info", obj{"index": "idx"}, gpp.Limits{}); err != replyType {
		t.Fatalf("redis_search_info: %v", err)
	}
	f = server("SCAN")
	if _, err := describe(t.Context(), f.session(), gpp.DescribeConnectionParams{Connection: f.config()}); err != replyType {
		t.Fatalf("describe: %v", err)
	}
	f.conns.Wait()
}

// goroutinesChild is set in the process that TestGoRedisGoroutinesKeepTheWorker
// starts.
const goroutinesChild = "GRAI_REDIS_GOROUTINES_CHILD"

// go-redis dials in goroutines of its own, which no recover of the worker
// reaches, and after a dial fails it dials again in one that recovers no
// panic; it reads the reply to HELLO in the goroutine of the call. A child
// process runs a Dial that fails once and then panics in that goroutine, and
// hostile replies to HELLO, and must exit 0: a panic in such a goroutine would
// end the worker and every call it serves.
func TestGoRedisGoroutinesKeepTheWorker(t *testing.T) {
	if os.Getenv(goroutinesChild) == "1" {
		goroutines(t)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestGoRedisGoroutinesKeepTheWorker$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), goroutinesChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestGoRedisGoroutinesKeepTheWorker")) || !bytes.Contains(out, []byte("dials: ")) {
		t.Fatalf("the child ended with %v:\n%s", err, out[max(0, len(out)-4096):])
	}
}

// goroutines runs the cases of TestGoRedisGoroutinesKeepTheWorker in the child.
func goroutines(t *testing.T) {
	var dials atomic.Int32
	f := &fakeRedis{reply: abc}
	s := f.session()
	s.Dial = func(context.Context, string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return nil, errors.New("no route")
		}
		panic("dial")
	}
	c, err := settings(f.config())
	if err != nil {
		t.Fatal(err)
	}
	ch, err := c.open(t.Context(), s, f.config())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.do("PING"); err != refused {
		t.Fatalf("PING: %v", err)
	}
	// The failed dial starts the goroutine that dials again at once, and
	// every second until the client closes: its Dial panics.
	for deadline := time.Now().Add(5 * time.Second); dials.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	ch.client.Close()
	t.Logf("dials: %d", dials.Load())
	if dials.Load() < 2 {
		t.Fatal("go-redis did not dial again")
	}
	for _, tc := range hostileReplies()[:2] {
		for _, path := range []string{"test", "execute"} {
			f, _ := refusing(tc, path)
			if err := outcome(t, f, path); err != tc.err {
				t.Fatalf("%s, through %s: %v", tc.name, path, err)
			}
		}
	}
}
