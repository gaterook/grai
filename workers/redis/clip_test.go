package redis

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func TestClip(t *testing.T) {
	for _, tc := range []struct {
		s    string
		n    int
		want string
	}{
		{"hello", 3, "hel"},
		{"hello", 5, "hello"},
		{"hello", 10, "hello"},
		{"hello", 0, ""},
		{"hello", -1, ""},
		{"héllo", 2, "h"},
		{"héllo", 3, "hé"},
		{"日本語", 4, "日"},
		{"日本語", 6, "日本"},
		{"😀x", 3, ""},
		{"😀x", 4, "😀"},
		// Not UTF-8: look back at most three bytes.
		{"\x80\x80\x80\x80\x80\x80", 5, "\x80\x80"},
	} {
		if got := clip(tc.s, tc.n); got != tc.want {
			t.Errorf("clip(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
		}
	}
	s := strings.Repeat("a", 64)
	if got := clip(s, 16); unsafe.StringData(got) == unsafe.StringData(s) {
		t.Fatal("clip returned a view of its input")
	}
}

// heap returns the live heap after a collection.
func heap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Each name comes from its own large string, as go-redis returns each bulk
// string as a view of its own buffer. Kept views would hold every buffer.
// Strings of 512 KiB keep the test within about 512 MiB of allocations, and a
// regression would still hold 500 MiB instead of 1 MiB.
func TestClippedNamesReleaseTheirReplies(t *testing.T) {
	const names, size, n = 1000, 512 << 10, 1024
	filler := strings.Repeat("x", size)
	before := heap()
	kept := make([]string, 0, names)
	for i := range names {
		var b strings.Builder
		b.Grow(size)
		b.WriteString(strings.Repeat(string(rune('a'+i%26)), n))
		b.WriteString(filler[n:])
		kept = append(kept, clip(b.String(), n))
		// Stop early on a regression, before it holds hundreds of MiB.
		if i%50 == 49 {
			if grown := heap() - before; grown > 32<<20 {
				t.Fatalf("%d clipped names hold %d MiB", i+1, grown>>20)
			}
		}
	}
	grown := heap() - before
	if grown > 3<<20 {
		t.Fatalf("%d clipped names hold %d KiB, want about %d KiB", names, grown>>10, names*n>>10)
	}
	for i, s := range kept {
		if s != strings.Repeat(string(rune('a'+i%26)), n) {
			t.Fatalf("name %d: %.20q", i, s)
		}
	}
	runtime.KeepAlive(kept)
}

// fakeRedis answers RESP2 commands on in-memory connections. reply returns the
// raw answer to a command, or "" for an unknown command. An answer that ends
// in hangUp closes the connection after the rest of it.
type fakeRedis struct {
	reply func(args []string) string
	// connection and advanced replace the default connection settings when
	// set.
	connection, advanced obj
	// chunk, when set, is the most bytes the server writes at once, so that a
	// reply reaches the client in pieces of that size.
	chunk int
	// secure, when set, has the server speak TLS with it.
	secure *tls.Config
	// tcp has the connections go over loopback TCP sockets instead.
	tcp   bool
	conns sync.WaitGroup
}

// hangUp ends an answer that closes the connection after it.
const hangUp = "\x00hang up"

func (f *fakeRedis) config() gpp.ConnectionConfig {
	c := f.connection
	if c == nil {
		c = obj{"host": "redis.test", "tls": false}
	}
	settings := obj{"connection": c}
	if f.advanced != nil {
		settings["advanced"] = f.advanced
	}
	return gpp.ConnectionConfig{ID: "fake", Type: "redis", Name: "Fake Redis", Config: raw(settings)}
}

// run calls a tool through execute, as the core does, with a change approved
// as a person approves it.
func (f *fakeRedis) run(t *testing.T, tool string, args obj, limits gpp.Limits) (gpp.ToolResult, error) {
	t.Helper()
	p := gpp.ExecuteParams{Connection: f.config(), Tool: tool, Arguments: raw(args), Limits: limits}
	if r, err := parse(f.config(), tool, raw(args), limits); err == nil && r.write {
		p.Approved, p.ApprovalID, p.ApprovedPayload = true, "approved", raw(r.payload)
	}
	res, err := execute(t.Context(), f.session(), p)
	f.conns.Wait()
	return res, err
}

// allocated returns the bytes allocated while fn runs, by every goroutine.
func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// peakHeap returns about the most bytes of heap objects, live or not yet
// collected, while fn runs. It samples, so it can only miss a peak, never
// report one that was not there.
func peakHeap(fn func()) uint64 {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	stop, done := make(chan struct{}), make(chan uint64)
	go func() {
		most := uint64(0)
		tick := time.NewTicker(100 * time.Microsecond)
		defer tick.Stop()
		for {
			metrics.Read(sample)
			most = max(most, sample[0].Value.Uint64())
			select {
			case <-stop:
				done <- most
				return
			case <-tick.C:
			}
		}
	}()
	fn()
	close(stop)
	return <-done
}
func (f *fakeRedis) session() worker.Session {
	var mu sync.Mutex
	sealed := map[string]json.RawMessage{}
	return worker.Session{
		Dial: func(context.Context, string) (net.Conn, error) {
			if f.tcp {
				return f.loopback()
			}
			client, server := net.Pipe()
			f.conns.Add(1)
			go f.serve(server)
			return client, nil
		},
		Seal: func(_ context.Context, kind string, b json.RawMessage, _ int64) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			k := strconv.Itoa(len(sealed))
			sealed[kind+k] = b
			return k, nil
		},
		Open: func(_ context.Context, kind, k string) (json.RawMessage, error) {
			mu.Lock()
			defer mu.Unlock()
			return sealed[kind+k], nil
		},
	}
}

// loopback returns a TCP connection to a server of its own on the loopback
// interface.
func (f *fakeRedis) loopback() (net.Conn, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		return nil, err
	}
	server, err := l.Accept()
	if err != nil {
		client.Close()
		return nil, err
	}
	f.conns.Add(1)
	go f.serve(server)
	return client, nil
}
func (f *fakeRedis) serve(conn net.Conn) {
	defer f.conns.Done()
	defer conn.Close()
	if f.secure != nil {
		conn = tls.Server(conn, f.secure)
		defer conn.Close()
	}
	r := bufio.NewReader(conn)
	// Answers go out through a buffer of their own, so that sending one
	// allocates nothing.
	buf := make([]byte, 64<<10)
	if f.chunk > 0 {
		buf = buf[:min(len(buf), f.chunk)]
	}
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		args[0] = strings.ToUpper(args[0])
		out := f.reply(args)
		if out == "" {
			out = "-ERR unknown command\r\n"
		}
		out, end := strings.CutSuffix(out, hangUp)
		for len(out) > 0 {
			n := copy(buf, out)
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
			out = out[n:]
		}
		if end {
			return
		}
	}
}
func readCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "*") {
		return nil, io.EOF
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil || n < 1 {
		return nil, io.EOF
	}
	args := make([]string, n)
	for i := range args {
		if line, err = r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "$") {
			return nil, io.EOF
		}
		size, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || size < 0 {
			return nil, io.EOF
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		args[i] = string(b[:size])
	}
	return args, nil
}

func respBulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }
func respInt(n int) string     { return ":" + strconv.Itoa(n) + "\r\n" }
func respArray(items ...string) string {
	return "*" + strconv.Itoa(len(items)) + "\r\n" + strings.Join(items, "")
}

// open parses a call and connects it to the fake server.
func (f *fakeRedis) open(t *testing.T, tool string, args obj, limits gpp.Limits) (request, channel, worker.Session) {
	t.Helper()
	r, err := parse(f.config(), tool, raw(args), limits)
	if err != nil {
		t.Fatal(err)
	}
	s := f.session()
	ch, err := r.open(t.Context(), s, f.config())
	if err != nil {
		t.Fatal(err)
	}
	return r, ch, s
}

// close ends the connections, so that the live heap holds only the result.
func (f *fakeRedis) close(ch channel) {
	ch.client.Close()
	f.conns.Wait()
}

func TestTestResultStaysShort(t *testing.T) {
	big := strings.Repeat("v", 1<<20)
	modules := []string{}
	for i := range 100 {
		modules = append(modules, respArray(respBulk("name"), respBulk(fmt.Sprintf("m%d-%s", i, strings.Repeat("n", 4096))), respBulk("ver"), respInt(1)))
	}
	hello := respArray(respBulk("server"), respBulk("s"+big), respBulk("version"), respBulk(big), respBulk("proto"), respInt(2),
		respBulk("mode"), respBulk("m"+big), respBulk("role"), respBulk("r"+big), respBulk("modules"), respArray(modules...))
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "HELLO":
			return hello
		case "PING":
			return "+PONG\r\n"
		case "ACL":
			return respBulk("w" + big)
		case "DBSIZE":
			// A count is an integer; text here is not kept.
			return respBulk("12" + big)
		}
		return ""
	}}
	res := test(t.Context(), f.session(), gpp.TestParams{Connection: f.config()})
	if !res.OK {
		t.Fatal(res.Error)
	}
	if len(res.Identity) != maxLabel || len(res.ServerVersion) != maxLabel {
		t.Fatalf("identity %d bytes, version %d bytes", len(res.Identity), len(res.ServerVersion))
	}
	var m struct {
		Server, Version, Role, Mode string
		Modules                     []string
		Keys                        any
	}
	if json.Unmarshal(res.MetadataUpdate, &m) != nil || m.Keys != nil || len(m.Modules) != maxModules {
		t.Fatalf("metadata: %d modules, keys %v", len(m.Modules), m.Keys)
	}
	for _, s := range append([]string{m.Server, m.Version, m.Role, m.Mode}, m.Modules...) {
		if len(s) == 0 || len(s) > maxLabel {
			t.Fatalf("label of %d bytes", len(s))
		}
	}
	if len(res.MetadataUpdate) > 200<<10 || len(res.Details) > 200<<10 {
		t.Fatalf("metadata %d bytes, details %d bytes", len(res.MetadataUpdate), len(res.Details))
	}
	f.conns.Wait()
}

func TestHashFieldNamesAreCut(t *testing.T) {
	const fields = 16
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+hash\r\n"
		case "PTTL":
			return respInt(-1)
		case "MEMORY":
			return respInt(100)
		case "HLEN":
			return respInt(fields)
		case "HSCAN":
			rows := []string{}
			for i := range fields {
				rows = append(rows, respBulk(fmt.Sprintf("f%02d%s", i, strings.Repeat("n", 1<<20))), respBulk("small"))
			}
			return respArray(respBulk("0"), respArray(rows...))
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, s := f.open(t, "redis_get", obj{"key": "h"}, limits)
	before := heap()
	out, err := r.get(ch, s, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	if grown := heap() - before; grown > 4<<20 {
		t.Fatalf("the result holds %d MiB", grown>>20)
	}
	value := out["value"].(obj)
	if len(value) != fields || !flag(out["truncated"]) || out["ttlMs"] != nil || !flag(out["persistent"]) || out["memoryBytes"] != int64(100) {
		t.Fatalf("%d fields, truncated %v, ttl %v, memory %v", len(value), out["truncated"], out["ttlMs"], out["memoryBytes"])
	}
	for k, v := range value {
		if len(k) > 1100 || !strings.HasSuffix(k, fmt.Sprintf("…‹truncated %d bytes›", 3+1<<20-1024)) || v != "small" {
			t.Fatalf("field %.40q… of %d bytes = %v", k, len(k), v)
		}
	}
	runtime.KeepAlive(out)
}

func TestScoresAndStreamIDsAreCut(t *testing.T) {
	long := strings.Repeat("9", 1<<20) + "x"
	f := &fakeRedis{reply: func(args []string) string {
		switch {
		case args[0] == "TYPE" && args[1] == "z":
			return "+zset\r\n"
		case args[0] == "TYPE":
			return "+stream\r\n"
		case args[0] == "PTTL":
			return respInt(-1)
		case args[0] == "ZCARD", args[0] == "XLEN":
			return respInt(2)
		case args[0] == "ZRANGE":
			return respArray(respBulk("a"), respBulk(long), respBulk("b"), respBulk("1.5"))
		case args[0] == "XREVRANGE":
			return respArray(respArray(respBulk(long), respArray(respBulk("n"+long), respBulk("v"))))
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	marker := fmt.Sprintf("…‹truncated %d bytes›", len(long)-1024)
	r, ch, s := f.open(t, "redis_get", obj{"key": "z"}, limits)
	out, err := r.get(ch, s, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	items := out["value"].([]any)
	if score := text(items[0].(obj)["score"]); len(score) > 1100 || !strings.HasSuffix(score, marker) || items[1].(obj)["score"] != 1.5 || !flag(out["truncated"]) {
		t.Fatalf("zset: %.60v", out)
	}
	r, ch, s = f.open(t, "redis_get", obj{"key": "x"}, limits)
	out, err = r.get(ch, s, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	entry := out["value"].([]any)[0].(obj)
	id := text(entry["id"])
	fields := entry["fields"].(obj)
	if len(id) > 1100 || !strings.HasSuffix(id, marker) || len(fields) != 1 || !flag(out["truncated"]) {
		t.Fatalf("stream: id of %d bytes, %d fields", len(id), len(fields))
	}
	for k, v := range fields {
		if len(k) > 1100 || !strings.Contains(k, "‹truncated") || v != "v" {
			t.Fatalf("stream field %.40q of %d bytes", k, len(k))
		}
	}
}

func TestOddKeyRepliesAreNotKept(t *testing.T) {
	big := strings.Repeat("t", 1<<20)
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return respBulk(big)
		case "PTTL":
			return respBulk(strings.Repeat("0", 1<<20) + "123")
		case "MEMORY":
			return respBulk("4096")
		}
		return ""
	}}
	r, ch, s := f.open(t, "redis_get", obj{"key": "k"}, gpp.Limits{})
	out, err := r.get(ch, s, r.cell(gpp.Limits{}), responseBudget(gpp.Limits{}))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(text(out["type"])) != maxLabel || out["ttlMs"] != nil || !flag(out["persistent"]) || out["memoryBytes"] != nil || flag(out["supported"]) {
		t.Fatalf("type of %d bytes, ttl %.20v, memory %v, supported %v", len(text(out["type"])), out["ttlMs"], out["memoryBytes"], out["supported"])
	}
}

func TestScanKeepsShortKeys(t *testing.T) {
	const batches = 32
	key := func(i int) string { return fmt.Sprintf("k%02d:%s", i, strings.Repeat("x", 256<<10)) }
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "SCAN":
			i, _ := strconv.Atoi(args[1])
			next := strconv.Itoa(i + 1)
			if i+1 == batches {
				next = "0"
			}
			return respArray(respBulk(next), respArray(respBulk(key(i))))
		case "TYPE":
			return respBulk(strings.Repeat("t", 256<<10))
		case "PTTL":
			return respBulk(strings.Repeat("0", 256<<10) + "5")
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, s := f.open(t, "redis_scan", obj{}, limits)
	before := heap()
	out, err := r.scan(ch, s, r.cell(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	if grown := heap() - before; grown > 4<<20 {
		t.Fatalf("the result holds %d MiB", grown>>20)
	}
	keys := arr(out["keys"])
	notes, _ := out["notes"].([]string)
	if len(keys) != batches || !flag(out["truncated"]) || len(notes) != 1 || !strings.Contains(notes[0], "longer than 1024 bytes") {
		t.Fatalf("%d keys, truncated %v, notes %v", len(keys), out["truncated"], out["notes"])
	}
	for i, k := range keys {
		row := k.(obj)
		want := key(i)
		if row["key"] != want[:1024] || row["truncatedBytes"] != len(want)-1024 || len(text(row["type"])) != maxLabel || row["ttlMs"] != nil {
			t.Fatalf("row %d: key of %d bytes, %v bytes left out, type of %d bytes, ttl %.20v", i, len(text(row["key"])), row["truncatedBytes"], len(text(row["type"])), row["ttlMs"])
		}
	}
	runtime.KeepAlive(out)
}

func TestInfoCopiesItsFields(t *testing.T) {
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			// A long comment line makes each reply large, while every field
			// GRAI keeps is short: kept views would hold every reply.
			return respBulk("# " + args[1] + "\r\n#" + strings.Repeat("c", 1<<20) + "\r\nfield_a:1\r\nfield_b:hello\r\ndb0:keys=1,expires=0,avg_ttl=0\r\n")
		case "DBSIZE":
			return respInt(1)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_info", obj{"sections": sections}, limits)
	before := heap()
	out, err := r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	if grown := heap() - before; grown > 2<<20 {
		t.Fatalf("the result holds %d MiB", grown>>20)
	}
	data := out["sections"].(obj)
	server := data["server"].(obj)
	if len(data) != len(sections) || server["field_b"] != "hello" || server["field_a"] != int64(1) || data["keyspace"].(obj)["db0"].(obj)["keys"] != int64(1) {
		t.Fatalf("info: %v", out)
	}
	runtime.KeepAlive(out)
}

func TestStreamIDOfAChangeIsCut(t *testing.T) {
	f := &fakeRedis{reply: func(args []string) string {
		if args[0] == "XADD" {
			return respBulk(strings.Repeat("1", 1<<20) + "-0")
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_xadd", obj{"key": "x", "fields": obj{"f": "v"}}, limits)
	out, err := r.change(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	if id := text(out["id"]); len(id) > 1100 || !strings.Contains(id, "‹truncated") || !flag(out["truncated"]) {
		t.Fatalf("id of %d bytes, truncated %v", len(id), out["truncated"])
	}
}
