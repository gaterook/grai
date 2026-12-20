package redis

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// executor answers connector/execute as the worker host does: a public error
// of the worker becomes a connector error with its message.
type executor struct{ f *fakeRedis }

func (executor) HandleNotification(string, json.RawMessage) {}
func (h executor) HandleRequest(ctx context.Context, method string, b json.RawMessage) (any, error) {
	var p gpp.ExecuteParams
	if method != gpp.MethodConnectorExecute || json.Unmarshal(b, &p) != nil {
		return nil, &gpp.RPCError{Code: gpp.ErrCodeInvalidParams, Message: "Invalid request."}
	}
	res, err := execute(ctx, h.f.session(), p)
	var public worker.PublicError
	if errors.As(err, &public) {
		return nil, &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: string(public)}
	}
	if err != nil {
		return nil, &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: "Connector operation failed."}
	}
	return res, nil
}

// call sends one connector/execute request from a core peer to a worker peer,
// as the core sends it, so that the frame limit applies to the answer.
func (f *fakeRedis) call(t *testing.T, p gpp.ExecuteParams) (json.RawMessage, error) {
	t.Helper()
	a, b := net.Pipe()
	worker := gpp.NewPeer(a, a, executor{f}, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16}).Start()
	core := gpp.NewPeer(b, b, executor{f}, gpp.PeerOptions{}).Start()
	// A minute bounds a hang, the defect it would be; a call takes well
	// under a second.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	res, err := core.Call(ctx, gpp.MethodConnectorExecute, p)
	cancel()
	core.Close()
	worker.Close()
	f.conns.Wait()
	return res, err
}

// document returns a small JSON document of about size bytes, as applications
// often keep in Redis: many short quoted names and values.
func document(i, size int) string {
	var b strings.Builder
	b.WriteString(`{"id":` + strconv.Itoa(i))
	for n := 0; b.Len() < size-2; n++ {
		b.WriteString(`,"k` + strconv.Itoa(n) + `":"v"`)
	}
	b.WriteString("}")
	return b.String()
}

// A result is measured as json.Marshal writes it, and framed counts exactly
// what it adds to its frame: the result, and the result again as a JSON
// string. json.Marshal leaves nothing in a result that the string must escape
// but quotes and backslashes, whatever bytes Redis sent.
func TestFramedCountsTheFrame(t *testing.T) {
	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	empty, err := json.Marshal(gpp.ToolResult{StructuredContent: json.RawMessage("0"), Content: []gpp.Content{gpp.TextContent("")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{
		obj{},
		obj{"value": string(every), "name": "\u2028\u2029<>&é😀\"\\"},
		obj{"values": []any{document(1, 300), strings.Repeat("\x01", 1000), obj{"$base64": "/w=="}}, "returned": 3},
	} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		whole, err := json.Marshal(gpp.ToolResult{StructuredContent: b, Content: []gpp.Content{gpp.TextContent(string(b))}})
		if err != nil {
			t.Fatal(err)
		}
		// The empty result holds 0 as content and "" as text.
		n := measure(v)
		if got, want := n.framed(), int64(len(whole)-len(empty)+3); n.bytes != int64(len(b)) || got != want {
			t.Fatalf("measured %d bytes framed in %d, encoded in %d and the frame grows by %d for %.60s", n.bytes, got, len(b), want, b)
		}
	}
}

// listOf answers a list read with answer, a list of length elements.
func listOf(answer string, length int) *fakeRedis {
	return &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+list\r\n"
		case "PTTL":
			return respInt(-1)
		case "LLEN":
			return respInt(length)
		case "LRANGE":
			return answer
		}
		return ""
	}}
}

// A result within the response budget can still pass the frame limit, as it
// travels twice: as structured content, and as text in which each quote is
// escaped again. A list of JSON documents, which are mostly quotes, is the
// common case. Such a result is refused with an error of its own, not lost in
// the generic error of a frame too large, and so is one that fits the frame
// only without the envelope around it. The reserve for the envelope is small:
// an answer that comes within 4 KiB of the frame limit arrives whole, where a
// reserve of 64 KiB refused it.
func TestResultsBeyondTheFrameAreRefused(t *testing.T) {
	plain := func(size, last int) func(int) string {
		return func(i int) string {
			if i == 999 {
				return strings.Repeat("a", last)
			}
			return strings.Repeat("a", size)
		}
	}
	for _, tc := range []struct {
		name        string
		value       func(int) string
		fits, close bool
	}{
		{"documents of 2000 bytes", func(i int) string { return document(i, 2000) }, true, false},
		{"documents of 2600 bytes", func(i int) string { return document(i, 2600) }, false, false},
		{"values of 4189 bytes", plain(4189, 4189), true, true},
		// The result takes 8,388,530 bytes of the frame, and the envelope
		// and the other fields of the tool result take about 140 more.
		{"values of 4190 bytes and one of 4240", plain(4190, 4240), false, false},
	} {
		values := make([]string, 1000)
		for i := range values {
			values[i] = respBulk(tc.value(i))
		}
		f := listOf(respArray(values...), 1000)
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 8 << 20, MaxRows: 1000}
		args := raw(obj{"key": "docs", "limit": 1000})
		res, err := f.call(t, gpp.ExecuteParams{Connection: f.config(), Tool: "redis_get", Arguments: args, Limits: limits})
		if !tc.fits {
			var rpc *gpp.RPCError
			if !errors.As(err, &rpc) || rpc.Code != gpp.ErrCodeConnectorError || rpc.Message != frameTooLarge.Error() {
				t.Fatalf("%s: %v", tc.name, err)
			}
			continue
		}
		var got gpp.ToolResult
		if err != nil || json.Unmarshal(res, &got) != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var out obj
		if err := json.Unmarshal(got.StructuredContent, &out); err != nil || out["returned"] != 1000.0 || *got.Content[0].Text != string(got.StructuredContent) {
			t.Fatalf("%s: returned %v", tc.name, out["returned"])
		}
		if tc.close && len(res) < gpp.MaxFrameBytes-4<<10 {
			t.Fatalf("%s: the answer takes %d bytes, not within 4 KiB of the frame limit", tc.name, len(res))
		}
	}
}

// The frame carries a result inside a tool result and a JSON-RPC envelope.
// What those add, with the longest request ID, fits the reserve that
// frameRoom leaves.
func TestFrameReserveCoversTheEnvelope(t *testing.T) {
	res, err := json.Marshal(gpp.ToolResult{StructuredContent: json.RawMessage("0"), Content: []gpp.Content{gpp.TextContent("")}, Truncated: true, TruncatedReason: "partial"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []gpp.RequestID{gpp.NumID(math.MinInt64), gpp.StrID("h9223372036854775807")} {
		env, err := json.Marshal(gpp.Envelope{JSONRPC: "2.0", ID: &id, Result: res})
		if err != nil {
			t.Fatal(err)
		}
		// framed counts the result, here 0, and the quotes of its text.
		if extra := len(env) - 3; extra > gpp.MaxFrameBytes-frameRoom || extra < 100 {
			t.Fatalf("the envelope and the other fields take %d bytes, the reserve is %d", extra, gpp.MaxFrameBytes-frameRoom)
		}
	}
}

// measure counts what json.Marshal writes for each kind of value a result
// holds, without writing it and without allocating: every byte alone,
// characters that JSON escapes, bytes that are not UTF-8, numbers in every
// form, and nested objects and lists.
func TestMeasureCountsAsMarshal(t *testing.T) {
	values := []any{
		nil, true, false, "", 0, -1, int64(math.MinInt64), int64(math.MaxInt64),
		0.0, math.Copysign(0, -1), 1.5, -2.25, 1e-6, 9.99e-7, 1e-7, 1e21, 9.99e20, 5e-324, math.MaxFloat64, 123456789.125,
		json.Number(""), json.Number("12345"), json.Number("-1.5e10"),
		obj{}, obj(nil), []any{}, []any(nil), []string{}, []string(nil), []string{"a", "<"},
		obj{"a": []any{obj{"b": nil}, "c", int64(3), 2.5}, "\u2028": "\xff\xfe", "": []string{"\x00"}},
		"\u2028\u2029<>&é😀\"\\\x7f\ufffd\U0010ffff", "\xed\xa0\x80", "\xc0\x80", "\xf4\x90\x80\x80", "\xe2\x80", "abc\xe2\x80\xa8",
	}
	for c := range 256 {
		values = append(values, string([]byte{byte(c)}))
	}
	random := rand.New(rand.NewPCG(1, 2))
	chars := []rune{'a', '"', '\\', '<', '\x01', '\n', 'é', '日', '😀', '\u2028', '\ufffd'}
	for range 2000 {
		if f := math.Float64frombits(random.Uint64()); finite(f) {
			values = append(values, f)
		}
		var b []byte
		for range random.IntN(12) {
			if random.IntN(2) == 0 {
				b = append(b, byte(random.IntN(256)))
			} else {
				b = utf8.AppendRune(b, chars[random.IntN(len(chars))])
			}
		}
		values = append(values, string(b))
	}
	for _, v := range values {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		want := size{int64(len(b)), int64(bytes.Count(b, []byte{'"'}) + bytes.Count(b, []byte{'\\'}))}
		if got := measure(v); got != want {
			t.Fatalf("measure(%#v) = %+v, json.Marshal wrote %+v: %s", v, got, want, b)
		}
	}
	result := obj{"key": "k", "value": []any{"a\x01<", int64(-5), 2.5, nil, true, obj{"member": "m", "score": 1e-9}, json.Number("7")}, "notes": []string{"n"}, "returned": 7}
	if n := testing.AllocsPerRun(10, func() { measure(result) }); n != 0 {
		t.Fatalf("measure allocated %v times", n)
	}
}

// A result far over the limit is known to pass it after reading at most the
// limit's bytes of it: measuring every byte of a hostile search answer of
// 1000 keys of 64 KiB cost about eight times the CPU of the check it
// replaced. A key that alone would pass what is left is counted by its length
// without being read, and no element is measured once the count has passed
// the limit. A result within the limit is measured exactly.
func TestMeasureStopsPastTheLimit(t *testing.T) {
	const most = 512 << 10
	for _, char := range []string{"a", "\x01", "é", "\xff"} {
		keys := make([]any, 1000)
		names := make([]string, 1000)
		fields := obj{}
		for i := range keys {
			keys[i] = strings.Repeat(char, 64<<10/len(char))
			names[i] = keys[i].(string)
			fields[strconv.Itoa(i)] = keys[i]
		}
		long := strings.Repeat(char, 8<<20/len(char))
		for _, v := range []any{obj{"database": 0, "keys": keys}, names, fields, obj{"keys": []any{long}}, obj{long: 1}} {
			m := meter{most: most}
			m.add(v)
			if m.bytes <= most || m.read > most {
				t.Fatalf("%T of %q: %d bytes counted, %d bytes read", v, char, m.bytes, m.read)
			}
		}
	}
	written := 0
	for _, v := range []any{[]any{large{&written}, large{&written}, large{&written}}, obj{"a": large{&written}, "b": large{&written}, "c": large{&written}}} {
		written = 0
		if n := measureTo(v, most); n.bytes <= most || written != 1 {
			t.Fatalf("%T: %d bytes counted, %d elements written", v, n.bytes, written)
		}
		if measure(v); written != 4 {
			t.Fatalf("%T: %d elements written in all", v, written)
		}
	}
	random := rand.New(rand.NewPCG(3, 4))
	chars := []string{"a", `"`, "\x01", "<", "é", "\u2028", "\xff"}
	text := func() string {
		var b strings.Builder
		for range random.IntN(40) {
			b.WriteString(chars[random.IntN(len(chars))])
		}
		return b.String()
	}
	for range 500 {
		v := obj{"n": random.Int64(), "f": random.Float64(), "s": text()}
		list, names := []any{}, []string{}
		for range random.IntN(20) {
			list = append(list, obj{text(): text(), "x": []any{text(), nil, true}})
			names = append(names, text())
		}
		v["list"], v["names"] = list, names
		exact := measure(v)
		for _, most := range []int64{exact.bytes, exact.bytes + 1, math.MaxInt64} {
			if got := measureTo(v, most); got != exact {
				t.Fatalf("within %d bytes: measured %+v, exactly %+v", most, got, exact)
			}
		}
		for _, most := range []int64{0, exact.bytes / 2, exact.bytes - 1} {
			if got := measureTo(v, most); got.bytes <= most {
				t.Fatalf("a result of %d bytes measured at %d within %d", exact.bytes, got.bytes, most)
			}
		}
	}
}

// large is written by json.Marshal as a string of 1 MiB, and counts how many
// times it is written: measure writes a type that results do not hold.
type large struct{ written *int }

func (l large) MarshalJSON() ([]byte, error) {
	*l.written++
	return []byte(`"` + strings.Repeat("a", 1<<20) + `"`), nil
}

// encode measures a result only up to the budget: nothing after the keys that
// pass it is read, and the result is refused.
func TestEncodeReadsAboutTheBudget(t *testing.T) {
	written := 0
	keys := make([]any, 0, 1001)
	for range 1000 {
		keys = append(keys, strings.Repeat("a", 64<<10))
	}
	out := obj{"keys": append(keys, large{&written})}
	if _, err := (request{}).encode(out, 512<<10); err != tooLarge || written != 0 {
		t.Fatalf("%v, the last element written %d times", err, written)
	}
	if measure(out); written != 1 {
		t.Fatal("measure did not write the last element")
	}
}

// A result whose bytes fit the budget can take six times as much once JSON
// escapes them. It is measured before it is encoded, so such a result is
// refused without json.Marshal copying it: a list of control characters just
// under the budget allocated 159 MiB a call, and one of "<" 36 MiB. At 4 MiB
// the budget is also the most a call returns, and the error says so.
func TestEscapedResultsAreRefusedBeforeEncoding(t *testing.T) {
	for _, tc := range []struct {
		kb   int64
		char string
		err  error
	}{{4096, "\x01", callTooLarge}, {4096, "<", callTooLarge}, {512, "\x01", tooLarge}} {
		n := int(tc.kb<<10)/(8192+3) - 2
		values := make([]string, n)
		for i := range values {
			values[i] = respBulk(strings.Repeat(tc.char, 8192))
		}
		f := listOf(respArray(values...), n)
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: tc.kb << 10, MaxRows: 1000}
		var err error
		used := allocated(func() { _, err = f.run(t, "redis_get", obj{"key": "x", "limit": 1000}, limits) })
		if err != tc.err {
			t.Fatalf("maxResponseKb %d, %d values of %q: %v", tc.kb, n, tc.char, err)
		}
		// go-redis and the values kept take about three times the bytes
		// received.
		if most := uint64(6 * tc.kb << 10); used > most {
			t.Fatalf("maxResponseKb %d, %d values of %q: one call allocated %d KiB", tc.kb, n, tc.char, used>>10)
		}
	}
}

// A call returns at most 4 MiB whatever the configured limit. A result over
// that but within a higher configured limit was refused as over the
// configured limit, which would not help if raised; it is refused with an
// error that names the 4 MiB, and so is one under a configured limit of
// 4 MiB, which both limits refuse. Under a lower configured limit, the error
// names that limit. Values of 4,192 bytes are refused once measured, values
// of 4,300 while they are read.
func TestResultsBeyondTheCallLimitSaySo(t *testing.T) {
	for _, size := range []int{4192, 4300} {
		values := make([]string, 1000)
		for i := range values {
			values[i] = respBulk(strings.Repeat("a", size))
		}
		f := listOf(respArray(values...), len(values))
		for _, tc := range []struct {
			kb  int64
			err error
		}{{8192, callTooLarge}, {16384, callTooLarge}, {4096, callTooLarge}, {4095, tooLarge}, {2048, tooLarge}} {
			limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: tc.kb << 10, MaxRows: 1000}
			if tc.kb != 8192 {
				if _, err := f.run(t, "redis_get", obj{"key": "x", "limit": 1000}, limits); err != tc.err {
					t.Fatalf("values of %d bytes, maxResponseKb %d: %v", size, tc.kb, err)
				}
				continue
			}
			// The message reaches the core.
			args := raw(obj{"key": "x", "limit": 1000})
			_, err := f.call(t, gpp.ExecuteParams{Connection: f.config(), Tool: "redis_get", Arguments: args, Limits: limits})
			var rpc *gpp.RPCError
			if !errors.As(err, &rpc) || rpc.Code != gpp.ErrCodeConnectorError || rpc.Message != "Redis response exceeds 4 MiB, the most a Redis tool returns in one call, whatever the configured limit." {
				t.Fatalf("values of %d bytes, maxResponseKb %d: %v", size, tc.kb, err)
			}
		}
	}
}

// approved returns the parameters of a change approved as a person approves it.
func (f *fakeRedis) approved(t *testing.T, tool string, args obj, limits gpp.Limits) gpp.ExecuteParams {
	t.Helper()
	r, err := parse(f.config(), tool, raw(args), limits)
	if err != nil {
		t.Fatal(err)
	}
	return gpp.ExecuteParams{Connection: f.config(), Tool: tool, Arguments: raw(args), Approved: true, ApprovalID: "approved", ApprovedPayload: raw(r.payload), Limits: limits}
}

// poppedAnswer is the answer to an LPOP or RPOP.
type poppedAnswer struct {
	Popped    int
	Values    []json.RawMessage
	Truncated bool
}

// Popped values are gone from Redis, so the answer to an approved LPOP must
// reach the core whatever the values hold. Values are cut only as far as the
// answer needs to fit the response budget and the frame, where each byte of
// control characters takes thirteen bytes: values of bytes that JSON writes
// as six arrive with the rest, cut, and values that fit stay whole. LPOP is
// sent once. Two answers go through the peers. The others, kept out of the
// peers to keep the test small, show that no answer is refused: encode
// refuses any answer that would pass the frame.
func TestPoppedValuesFitTheFrame(t *testing.T) {
	for _, tc := range []struct {
		kb          int64
		value, key  string
		size        int
		limits      gpp.Limits
		peers, cuts bool
	}{
		{512, "\x01", "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, true, true},
		{4096, "\x01", "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, true, true},
		{8192, "<", "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, false, true},
		{4096, "\u2028", "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, false, false},
		{4096, `\`, "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, false, false},
		{4096, "\xff", "jobs", 8192, gpp.Limits{MaxCellChars: 8192}, false, false},
		// The longest key, of bytes that JSON writes as six bytes.
		{4096, "\x01", strings.Repeat("\x01", 1024), 8192, gpp.Limits{MaxCellChars: 8192}, false, true},
		// Within the budget, but not within the frame.
		{4096, "\x01", "jobs", 6700, gpp.Limits{MaxCellChars: 8192}, false, true},
		// Shown in base64 and cut, with a cell of 64 KiB.
		{4096, "\xff", "jobs", 65536, gpp.Limits{}, false, true},
	} {
		var pops atomic.Int32
		values := make([]string, 100)
		for i := range values {
			values[i] = respBulk(strings.Repeat(tc.value, tc.size/len(tc.value)))
		}
		answer := respArray(values...)
		f := &fakeRedis{reply: func(args []string) string {
			if args[0] == "LPOP" {
				pops.Add(1)
				return answer
			}
			return ""
		}}
		limits := tc.limits
		limits.MaxResponseBytes, limits.MaxRows = tc.kb<<10, 1000
		p := f.approved(t, "redis_lpop", obj{"key": tc.key, "count": 100}, limits)
		var content json.RawMessage
		if tc.peers {
			res, err := f.call(t, p)
			var got struct{ StructuredContent json.RawMessage }
			if err != nil || json.Unmarshal(res, &got) != nil {
				t.Fatalf("maxResponseKb %d, values of %d x %q: %v", tc.kb, tc.size, tc.value, err)
			}
			content = got.StructuredContent
		} else {
			res, err := execute(t.Context(), f.session(), p)
			f.conns.Wait()
			if err != nil {
				t.Fatalf("maxResponseKb %d, values of %d x %q: %v", tc.kb, tc.size, tc.value, err)
			}
			content = res.StructuredContent
		}
		var out poppedAnswer
		if err := json.Unmarshal(content, &out); err != nil || out.Popped != 100 || len(out.Values) != 100 || out.Truncated != tc.cuts || pops.Load() != 1 {
			t.Fatalf("maxResponseKb %d, values of %d x %q: popped %d, truncated %v, %d LPOP commands", tc.kb, tc.size, tc.value, out.Popped, out.Truncated, pops.Load())
		}
	}
}

// Popped values are cut only when the answer would not fit, and then by what
// JSON writes for them: plain values that fit easily stay whole, and values
// within an equal share of the room stay whole while the others take the
// room they leave, even when a short value comes before the values that make
// room for it.
func TestPoppedValuesAreCutOnlyToFit(t *testing.T) {
	pop := func(values []string, kb int64) (poppedAnswer, int) {
		t.Helper()
		answer := make([]string, len(values))
		for i, v := range values {
			answer[i] = respBulk(v)
		}
		f := &fakeRedis{reply: func(args []string) string {
			if args[0] == "LPOP" {
				return respArray(answer...)
			}
			return ""
		}}
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: kb << 10, MaxRows: 1000}
		res, err := execute(t.Context(), f.session(), f.approved(t, "redis_lpop", obj{"key": "jobs", "count": len(values)}, limits))
		f.conns.Wait()
		var out poppedAnswer
		if err != nil || json.Unmarshal(res.StructuredContent, &out) != nil || out.Popped != len(values) || len(out.Values) != len(values) {
			t.Fatalf("%d values at maxResponseKb %d: %v", len(values), kb, err)
		}
		if len(res.StructuredContent) > int(kb<<10) {
			t.Fatalf("%d values at maxResponseKb %d: %d bytes", len(values), kb, len(res.StructuredContent))
		}
		return out, len(res.StructuredContent)
	}
	// whole reports whether value i of the answer is values[i] as it is.
	whole := func(out poppedAnswer, values []string, i int) bool {
		return string(out.Values[i]) == strconv.Quote(values[i])
	}
	for _, kb := range []int64{4096, 8192} {
		for _, n := range []int{6400, 6900} {
			values := make([]string, 100)
			for i := range values {
				values[i] = strings.Repeat("a", n)
			}
			out, _ := pop(values, kb)
			if out.Truncated || !whole(out, values, 0) || !whole(out, values, 99) {
				t.Fatalf("maxResponseKb %d, values of %d bytes: truncated %v, %.20s", kb, n, out.Truncated, out.Values[0])
			}
		}
	}
	// One long value after short ones: the first value fits an equal share
	// only once the others are whole.
	values := make([]string, 100)
	values[0] = strings.Repeat("a", 500)
	for i := 1; i < 99; i++ {
		values[i] = strings.Repeat("a", 100)
	}
	values[99] = strings.Repeat("\x01", 8192)
	out, n := pop(values, 32)
	var last string
	if err := json.Unmarshal(out.Values[99], &last); err != nil || !out.Truncated || !whole(out, values, 0) || !whole(out, values, 98) {
		t.Fatalf("%d bytes, truncated %v: %.20s, %v", n, out.Truncated, out.Values[0], err)
	}
	// An equal share of the budget would keep about 50 of its bytes, and one
	// that left out the first value about 1,900.
	if kept := strings.Count(last, "\x01"); kept < 3500 || !strings.Contains(last, "‹truncated") {
		t.Fatalf("the long value keeps %d bytes in an answer of %d bytes", kept, n)
	}
	// Values of 1000 bytes fit an equal share, values of 1100 do not, and
	// those take what the others leave, about 1,020 bytes each.
	for i := range values {
		values[i] = strings.Repeat("a", 1000+i%2*100)
	}
	out, n = pop(values, 99)
	for i := range values {
		var v string
		if err := json.Unmarshal(out.Values[i], &v); err != nil || whole(out, values, i) != (i%2 == 0) || i%2 == 1 && strings.Count(v, "a") < 950 {
			t.Fatalf("value %d in an answer of %d bytes: %.30q", i, n, v)
		}
	}
}

// popAt returns the answer to an approved LPOP of values within a response
// budget of budget bytes, its size, and how many LPOP commands Redis received.
func popAt(t *testing.T, values []string, budget int64) (poppedAnswer, int, int32, error) {
	t.Helper()
	answer := make([]string, len(values))
	for i, v := range values {
		answer[i] = respBulk(v)
	}
	var pops atomic.Int32
	f := &fakeRedis{reply: func(args []string) string {
		if args[0] == "LPOP" {
			pops.Add(1)
			return respArray(answer...)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: budget, MaxRows: 1000}
	res, err := execute(t.Context(), f.session(), f.approved(t, "redis_lpop", obj{"key": "jobs", "count": len(values)}, limits))
	f.conns.Wait()
	var out poppedAnswer
	if err == nil {
		err = json.Unmarshal(res.StructuredContent, &out)
	}
	return out, len(res.StructuredContent), pops.Load(), err
}

// Values that are not UTF-8 are cut in base64, which takes four bytes for
// each three bytes kept. An answer of such values is cut to fit at every
// budget from 64 to 128 KiB, and at up to three bytes more; keeping a byte
// too many for the base64 that fits refused half of these answers after the
// pop. Two of them go through execute: LPOP is sent once and the answer
// arrives.
func TestPoppedBinaryValuesFitEveryBudget(t *testing.T) {
	list := make([]string, 100)
	for i := range list {
		list[i] = strings.Repeat("\xff", 8192)
	}
	for kb := int64(64); kb <= 128; kb++ {
		for extra := range int64(4) {
			budget := kb<<10 + extra
			out := obj{"database": 0, "key": "jobs", "popped": len(list)}
			out["values"], out["truncated"] = popped(out, list, 8192, budget)
			if b, err := (request{write: true}).encode(out, budget); err != nil || int64(len(b)) > budget {
				t.Fatalf("budget %d: %v", budget, err)
			}
		}
	}
	for _, budget := range []int64{66_560, 67_584} {
		out, size, pops, err := popAt(t, list, budget)
		if err != nil || pops != 1 || out.Popped != 100 || len(out.Values) != 100 || !out.Truncated || int64(size) > budget {
			t.Fatalf("budget %d: %v, %d LPOP commands, %d bytes", budget, err, pops, size)
		}
		var v struct {
			Base64         string `json:"$base64"`
			TruncatedBytes int
		}
		if err := json.Unmarshal(out.Values[99], &v); err != nil {
			t.Fatal(err)
		}
		kept, err := base64.StdEncoding.DecodeString(v.Base64)
		if err != nil || len(kept) == 0 || strings.Trim(string(kept), "\xff") != "" || len(kept)+v.TruncatedBytes != 8192 {
			t.Fatalf("budget %d: %d bytes kept, %d left out, %v", budget, len(kept), v.TruncatedBytes, err)
		}
	}
}

// A value whose marker alone passes an equal share of the room takes its
// marker, and the others share what it leaves, so the answer is refused only
// when every value at its least form, whole or its marker alone, would not
// fit. Each of the first two answers was refused after the pop, the values
// gone from Redis: markers of values of 100,000 bytes take two bytes more
// than those of values of 2,000; values of 28 bytes kept whole take a byte
// more than their markers and left too little for the markers of the others.
// Where the room allows, long values still keep what short ones leave.
func TestPoppedValuesTakeTheirLeastForm(t *testing.T) {
	values := func(sizes ...int) []string {
		out := []string{}
		for i := 0; i < len(sizes); i += 2 {
			for range sizes[i] {
				out = append(out, strings.Repeat("a", sizes[i+1]))
			}
		}
		return out
	}
	alternate := []string{}
	for range 15 {
		alternate = append(alternate, strings.Repeat("a", 100_000), strings.Repeat("a", 2000))
	}
	for _, tc := range []struct {
		name   string
		values []string
		// The 69 or 70 bytes around the values, the commas between them, and
		// the room they take: 15 markers of 33 bytes and 15 of 31; 30
		// markers of 29 bytes and 10 of 33; 90 values of 3 bytes, which
		// leave the others 60 bytes each.
		budget int64
		// The least number of bytes each value of 100,000 bytes keeps.
		keeps int
	}{
		{"markers of two sizes", alternate, 69 + 29 + 960, 0},
		{"short values and long ones", values(30, 28, 10, 100_000), 69 + 39 + 1200, 0},
		{"many short values and long ones", values(90, 1, 10, 100_000), 70 + 99 + 870, 20},
	} {
		out, size, pops, err := popAt(t, tc.values, tc.budget)
		if err != nil || pops != 1 || out.Popped != len(tc.values) || len(out.Values) != len(tc.values) || !out.Truncated || int64(size) > tc.budget {
			t.Fatalf("%s: %v, %d LPOP commands, %d bytes", tc.name, err, pops, size)
		}
		for i, v := range out.Values {
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				t.Fatal(err)
			}
			kept := len(s)
			if i := strings.Index(s, "…‹"); i >= 0 {
				kept = i
			}
			marker := fmt.Sprintf("…‹truncated %d bytes›", len(tc.values[i])-kept)
			if s != tc.values[i] && s != strings.Repeat("a", kept)+marker || len(tc.values[i]) == 100_000 && kept < tc.keeps {
				t.Fatalf("%s: value %d of %d bytes shown as %.40q", tc.name, i, len(tc.values[i]), s)
			}
		}
	}
}

// Random answers at small budgets, where the markers of cut values matter:
// an answer whose values fit at their least forms arrives, and an answer
// whose values fit as cut to the cell is not cut further.
func TestPoppedAnswersFitAtTheirLeastForms(t *testing.T) {
	random := rand.New(rand.NewPCG(5, 6))
	chars := []string{"a", "\x01", `"`, `\`, "é", "😀", "\xff"}
	arrived, refused := 0, 0
	for range 1500 {
		list := make([]string, 1+random.IntN(100))
		mixed := random.IntN(2) == 0
		for i := range list {
			n := random.IntN([]int{40, 2000}[random.IntN(2)])
			c := chars[random.IntN(len(chars))]
			var b strings.Builder
			for b.Len() < n {
				if mixed {
					c = chars[random.IntN(len(chars))]
				}
				b.WriteString(c)
			}
			list[i] = b.String()
		}
		cell := []int{100, 1024, 8192}[random.IntN(3)]
		budget := 1024 + random.Int64N(4096)
		out := obj{"database": 0, "key": "jobs", "popped": len(list)}
		out["values"], out["truncated"] = popped(out, list, cell, budget)
		b, err := (request{write: true}).encode(out, budget)
		// The answer with each value as cut to the cell, and with each value
		// at its least form.
		cells, least := make([]any, len(list)), make([]any, len(list))
		for i, s := range list {
			var c bool
			cells[i] = shown(s, cell, &c)
			least[i] = cells[i]
			if m, n := measure(shown(s, 0, &c)), measure(cells[i]); m.bytes < n.bytes && m.framed() < n.framed() {
				least[i] = shown(s, 0, &c)
			}
		}
		fits := func(values []any) bool {
			n := measure(obj{"database": 0, "key": "jobs", "popped": len(list), "truncated": false, "values": values})
			return n.bytes <= budget && n.framed() <= frameRoom
		}
		if err != nil && fits(least) {
			t.Fatalf("%d values within %d bytes, cell %d: %v", len(list), budget, cell, err)
		}
		if fits(cells) {
			want, _ := json.Marshal(cells)
			if got, _ := json.Marshal(out["values"]); string(got) != string(want) {
				t.Fatalf("%d values within %d bytes, cell %d: cut although they fit", len(list), budget, cell)
			}
		}
		if err == nil && int64(len(b)) <= budget {
			arrived++
		} else {
			refused++
		}
	}
	// Both kinds of answer occur, so both properties are tried.
	if arrived < 100 || refused < 100 {
		t.Fatalf("%d answers arrived, %d refused", arrived, refused)
	}
}

// A budget too small to hold even the marker of each cut value cannot show
// the popped values, which are gone from Redis, so the answer is refused with
// the error that says the change may have been applied.
func TestPoppedValuesBeyondTheirMarkersAreRefused(t *testing.T) {
	for _, value := range []string{strings.Repeat("a", 100), strings.Repeat("\xff", 100)} {
		answer := make([]string, 100)
		for i := range answer {
			answer[i] = respBulk(value)
		}
		f := &fakeRedis{reply: func(args []string) string {
			if args[0] == "LPOP" {
				return respArray(answer...)
			}
			return ""
		}}
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 1 << 10, MaxRows: 1000}
		_, err := execute(t.Context(), f.session(), f.approved(t, "redis_lpop", obj{"key": "jobs", "count": 100}, limits))
		f.conns.Wait()
		if err != answeredTooLarge {
			t.Fatalf("values of %.1q: %v", value, err)
		}
	}
}
