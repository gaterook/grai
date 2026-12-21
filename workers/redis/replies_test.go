package redis

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// decoded returns the structured content of a result.
func decoded(t *testing.T, res gpp.ToolResult) obj {
	t.Helper()
	var out obj
	if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestElementKeepsOnlyStringsNilsAndIntegers(t *testing.T) {
	cut := false
	for _, v := range []any{"text", nil, int64(7)} {
		if got, err := element(v, 8, &cut); err != nil || got != v {
			t.Fatalf("element(%#v) = %#v, %v", v, got, err)
		}
	}
	if cut {
		t.Fatal("a short element is marked as cut")
	}
	if got, err := element(strings.Repeat("a", 20), 8, &cut); err != nil || got != "aaaaaaaa…‹truncated 12 bytes›" || !cut {
		t.Fatalf("long element: %#v, %v, cut %v", got, err, cut)
	}
	for _, v := range []any{[]any{"a"}, errors.New("ERR x"), 1.5, math.NaN(), map[any]any{"a": "b"}, true, big.NewInt(5), 1} {
		if got, err := element(v, 8, &cut); err != mismatch || got != nil {
			t.Fatalf("element(%#v) = %#v, %v", v, got, err)
		}
	}
}

// RESP2 sends a score as text and RESP3 as a double; JSON holds neither an
// infinity nor NaN as a number.
func TestScoresKeepNumbersAndInfinities(t *testing.T) {
	cut := false
	for _, tc := range []struct{ in, want any }{
		{"1.5", 1.5}, {"inf", "inf"}, {"-inf", "-inf"}, {1.5, 1.5}, {math.Inf(1), "inf"}, {math.Inf(-1), "-inf"}, {int64(3), int64(3)},
	} {
		if got, err := score(tc.in, 8, &cut); err != nil || got != tc.want {
			t.Fatalf("score(%#v) = %#v, %v", tc.in, got, err)
		}
	}
	for _, v := range []any{math.NaN(), []any{}, true} {
		if _, err := score(v, 8, &cut); err != mismatch {
			t.Fatalf("score(%#v): %v", v, err)
		}
	}
}

// Real servers answer the reads of redis_get with strings. Any other element,
// such as a nested array or an error, is refused rather than kept whole or
// lost. RESP3 types, which go-redis would read even on a RESP2 connection, and
// lines longer than GRAI reads are refused by the guard before go-redis reads
// them.
func TestReadsRefuseRepliesOfOtherShapes(t *testing.T) {
	for _, tc := range []struct {
		name, typ, answer string
		err               error
	}{
		{"nested list element", "list", respArray(respBulk("a"), respArray(respBulk("b"))), mismatch},
		{"error element", "list", respArray(respBulk("a"), "-ERR "+strings.Repeat("e", 1000)+"\r\n"), mismatch},
		{"long error element", "list", respArray(respBulk("a"), "-ERR "+strings.Repeat("e", 100_000)+"\r\n"), replyLine},
		{"double", "list", respArray(",nan\r\n"), replyType},
		{"map", "list", respArray("%1\r\n+a\r\n+b\r\n"), replyType},
		{"boolean", "list", respArray("#t\r\n"), replyType},
		{"big number", "list", respArray("(12345678901234567890\r\n"), replyType},
		{"nested hash value", "hash", respArray(respBulk("0"), respArray(respBulk("f"), respArray(respBulk("v")))), mismatch},
		{"hash field that is a number", "hash", respArray(respBulk("0"), respArray(respInt(5), respBulk("v"))), mismatch},
		{"nested set member", "set", respArray(respBulk("0"), respArray(respArray())), mismatch},
		{"score that is NaN", "zset", respArray(respBulk("m"), ",nan\r\n"), replyType},
		{"score that is a double", "zset", respArray(respBulk("m"), ",1.5\r\n"), replyType},
		{"stream field that is a number", "stream", respArray(respArray(respBulk("1-0"), respArray(respInt(1), respBulk("v")))), mismatch},
		{"nested stream value", "stream", respArray(respArray(respBulk("1-0"), respArray(respBulk("f"), respArray()))), mismatch},
		{"nested stream ID", "stream", respArray(respArray(respArray(), respArray(respBulk("f"), respBulk("v")))), mismatch},
	} {
		f := &fakeRedis{reply: func(args []string) string {
			switch args[0] {
			case "TYPE":
				return "+" + tc.typ + "\r\n"
			case "PTTL":
				return respInt(-1)
			case "LLEN", "HLEN", "SCARD", "ZCARD", "XLEN":
				return respInt(2)
			case "LRANGE", "HSCAN", "SSCAN", "ZRANGE", "XREVRANGE":
				return tc.answer
			}
			return ""
		}}
		if _, err := f.run(t, "redis_get", obj{"key": "k"}, gpp.Limits{}); err != tc.err {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// Strings, and the scores of a RESP2 sorted set, which are text, are read
	// as before.
	f := &fakeRedis{reply: func(args []string) string {
		switch {
		case args[0] == "TYPE" && args[1] == "z":
			return "+zset\r\n"
		case args[0] == "TYPE":
			return "+list\r\n"
		case args[0] == "PTTL":
			return respInt(-1)
		case args[0] == "LLEN", args[0] == "ZCARD":
			return respInt(3)
		case args[0] == "LRANGE":
			return respArray(respBulk("a"), respBulk("b"), respBulk(""))
		case args[0] == "ZRANGE":
			return respArray(respBulk("m1"), respBulk("1.5"), respBulk("m2"), respBulk("inf"), respBulk("m3"), respBulk("-inf"))
		}
		return ""
	}}
	res, err := f.run(t, "redis_get", obj{"key": "l"}, gpp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out := decoded(t, res); fmt.Sprint(out["value"]) != "[a b ]" || out["returned"] != 3.0 {
		t.Fatalf("list: %v", out)
	}
	res, err = f.run(t, "redis_get", obj{"key": "z"}, gpp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out := decoded(t, res); fmt.Sprint(out["value"]) != "[map[member:m1 score:1.5] map[member:m2 score:inf] map[member:m3 score:-inf]]" {
		t.Fatalf("sorted set: %v", out)
	}
}

// A read whose elements pass the response budget stops there: its result
// would be refused anyway. A hash stops issuing HSCAN at once. A stream page
// stops there too, and ends with its first entry instead, which a later page
// could not show; its cursor reads the entries after it. What lies past the
// budget is not read: there, fields and IDs that do not match the command
// would refuse the read.
func TestReadsStopAtTheResponseBudget(t *testing.T) {
	value := strings.Repeat("v", 8000)
	page, entries := []string{}, []string{}
	for i := range 100 {
		page = append(page, respBulk(value))
		id, fields := respBulk(fmt.Sprintf("%d-0", 1000-i)), []string{respBulk("f"), respBulk(value)}
		// About 8 KB an entry: the budget of 256 KiB passes at the first
		// field of the 33rd entry. Past it, fields and IDs do not match the
		// command.
		if i >= 32 {
			fields = append(fields, respArray(), respBulk(value))
		}
		if i >= 33 {
			id = respArray()
		}
		entries = append(entries, respArray(id, respArray(fields...)))
	}
	scans := 0
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+" + args[1] + "\r\n"
		case "PTTL":
			return respInt(-1)
		case "HLEN", "LLEN", "ZCARD", "XLEN":
			return respInt(100_000)
		case "HSCAN":
			scans++
			i, _ := strconv.Atoi(args[2])
			rows := []string{}
			for j := range 10 {
				rows = append(rows, respBulk(fmt.Sprintf("f%05d", i*10+j)), respBulk(value))
			}
			return respArray(respBulk(strconv.Itoa(i+1)), respArray(rows...))
		case "LRANGE":
			return respArray(page...)
		case "ZRANGE":
			rows := []string{}
			for i := range 100 {
				rows = append(rows, respBulk(value), respBulk(strconv.Itoa(i)))
			}
			return respArray(rows...)
		case "XREVRANGE":
			return respArray(entries...)
		}
		return ""
	}}
	// Entries without fields count by their IDs.
	ids := []string{}
	for range 100 {
		ids = append(ids, respArray(respBulk(strings.Repeat("1", 8000)), respArray()))
	}
	// The budget passes at the ID of the 33rd entry.
	ids[33] = respArray(respArray(), respArray())
	types := map[string]string{"ids": "+stream\r\n"}
	reply := f.reply
	f.reply = func(args []string) string {
		switch {
		case args[0] == "TYPE" && types[args[1]] != "":
			return types[args[1]]
		case args[0] == "XREVRANGE" && args[1] == "ids":
			return respArray(ids...)
		}
		return reply(args)
	}
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 256 << 10}
	for _, typ := range []string{"hash", "list", "zset", "stream", "ids"} {
		r, ch, s := f.open(t, "redis_get", obj{"key": typ, "limit": 1000}, limits)
		out, err := r.get(ch, s, r.cell(limits), responseBudget(limits))
		f.close(ch)
		if typ == "stream" || typ == "ids" {
			if err == nil {
				_, err = r.encode(out, responseBudget(limits))
			}
			want, fields := "1000-0", 1
			if typ == "ids" {
				want, fields = strings.Repeat("1", 8000), 0
			}
			if items, _ := out["value"].([]any); err != nil || len(items) != 1 || items[0].(obj)["id"] != want || len(shownFields(out)) != fields || out["nextCursor"] == nil || out["truncated"] != true || out["notes"] != nil {
				t.Fatalf("%s: %v, %d entries, nextCursor %v, truncated %v, notes %v", typ, err, len(items), out["nextCursor"], out["truncated"], out["notes"])
			}
			continue
		}
		if err != tooLarge {
			t.Fatalf("%s: %v", typ, err)
		}
	}
	// About 8 KB a field: the budget of 256 KiB passes at field 33, on the
	// fourth page. Without the count, it took 50 pages.
	if scans != 4 {
		t.Fatalf("%d HSCAN commands", scans)
	}
}

// A scan can return a field twice; it is shown once and counted once. A field
// that is not UTF-8 is another field than one named like its base64 form.
func TestHashFieldsSentTwiceAreShownOnce(t *testing.T) {
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+hash\r\n"
		case "PTTL":
			return respInt(-1)
		case "HLEN":
			return respInt(3)
		case "HSCAN":
			if args[1] == "encoded" {
				return respArray(respBulk("0"), respArray(respBulk("\xff"), respBulk("x"), respBulk("base64:/w=="), respBulk("y")))
			}
			if args[2] == "0" {
				return respArray(respBulk("7"), respArray(respBulk("f1"), respBulk("v1"), respBulk("f2"), respBulk("v2")))
			}
			return respArray(respBulk("0"), respArray(respBulk("f2"), respBulk("v2"), respBulk("f3"), respBulk("v3")))
		}
		return ""
	}}
	res, err := f.run(t, "redis_get", obj{"key": "h"}, gpp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// A field sent again is not numbered, so the result has no notes.
	if out := decoded(t, res); fmt.Sprint(out["value"]) != "map[f1:v1 f2:v2 f3:v3]" || out["returned"] != 3.0 || out["truncated"] != false || out["notes"] != nil {
		t.Fatalf("%v", out)
	}
	res, err = f.run(t, "redis_get", obj{"key": "encoded"}, gpp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out := decoded(t, res); fmt.Sprint(out["value"]) != "map[base64:/w==:x base64:/w==‹#2›:y]" || out["returned"] != 2.0 || fmt.Sprint(out["notes"]) != fmt.Sprint([]any{numberedNote}) {
		t.Fatalf("%v", out)
	}
}

// Two names longer than the cell that share their first cell bytes read the
// same once cut. The later one is numbered in its marker, so neither value is
// lost, returned counts the fields shown, and a note says what the numbers
// mean. A name=value list of INFO keeps the first of two such names: real
// servers send short, distinct names there, and telling cut ones apart would
// cost more than the list.
func TestLongNamesStayApart(t *testing.T) {
	shared := strings.Repeat("n", 8192)
	first, second := shared+"1234567", shared+"7654321"
	one, two := shared+"…‹truncated 7 bytes›", shared+"…‹truncated 7 bytes, #2›"
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+" + args[1] + "\r\n"
		case "PTTL":
			return respInt(-1)
		case "HLEN":
			return respInt(2)
		case "XLEN":
			return respInt(1)
		case "HSCAN":
			// The same long name again is the same field.
			return respArray(respBulk("0"), respArray(respBulk(first), respBulk("a"), respBulk(second), respBulk("b"), respBulk(first), respBulk("a")))
		case "XREVRANGE":
			// A stream entry keeps a name given twice, as Redis does.
			return respArray(respArray(respBulk("1-0"), respArray(respBulk(first), respBulk("a"), respBulk(second), respBulk("b"), respBulk("f"), respBulk("x"), respBulk("f"), respBulk("y"))))
		case "INFO":
			return respBulk("# Section\r\n" + first + ":1\r\n" + second + ":2\r\ndb0:" + first + "=1," + second + "=2\r\n")
		case "DBSIZE":
			return respInt(1)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 8192}
	var shown []string
	for range 2 {
		res, err := f.run(t, "redis_get", obj{"key": "hash"}, limits)
		if err != nil {
			t.Fatal(err)
		}
		out := decoded(t, res)
		value := out["value"].(obj)
		if len(value) != 2 || value[one] != "a" || value[two] != "b" || out["returned"] != 2.0 || out["truncated"] != true || fmt.Sprint(out["notes"]) != fmt.Sprint([]any{numberedNote}) {
			t.Fatalf("hash: %d fields, returned %v, notes %v", len(value), out["returned"], out["notes"])
		}
		// The time taken may differ between the runs under load; the rest
		// of the result may not.
		delete(out, "elapsedMs")
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		shown = append(shown, string(b))
	}
	if shown[0] != shown[1] {
		t.Fatal("the numbers of two runs differ")
	}
	res, err := f.run(t, "redis_get", obj{"key": "stream"}, limits)
	if err != nil {
		t.Fatal(err)
	}
	out := decoded(t, res)
	fields := out["value"].([]any)[0].(obj)["fields"].(obj)
	if len(fields) != 4 || fields[one] != "a" || fields[two] != "b" || fields["f"] != "x" || fields["f‹#2›"] != "y" || fmt.Sprint(out["notes"]) != fmt.Sprint([]any{numberedNote}) {
		t.Fatalf("stream: %d fields, notes %v", len(fields), out["notes"])
	}
	res, err = f.run(t, "redis_info", obj{"sections": []any{"server", "keyspace"}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	out = decoded(t, res)
	data := out["sections"].(obj)
	server, db0 := data["server"].(obj), data["keyspace"].(obj)["db0"].(obj)
	if server[one] != 1.0 || server[two] != 2.0 || len(db0) != 1 || db0[one] != 1.0 || fmt.Sprint(out["notes"]) != fmt.Sprint([]any{numberedNote}) {
		t.Fatalf("INFO: %d fields, db0 with %d items, notes %v", len(server), len(db0), out["notes"])
	}
}

// Names given many times get their numbers in one pass: trying every number
// from 2 for each of them took millions of allocations here.
func TestManyFieldsOfOneNameCostLittle(t *testing.T) {
	const n = 3000
	rows := []string{}
	for i := range n {
		rows = append(rows, respBulk("f"), respBulk(strconv.Itoa(i)))
	}
	answer := respArray(respArray(respBulk("1-0"), respArray(rows...)))
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			return respInt(1)
		case "XREVRANGE":
			return answer
		}
		return ""
	}}
	r, ch, s := f.open(t, "redis_get", obj{"key": "x"}, gpp.Limits{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out, err := r.get(ch, s, r.cell(gpp.Limits{}), responseBudget(gpp.Limits{}))
	runtime.ReadMemStats(&after)
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	fields := out["value"].([]any)[0].(obj)["fields"].(obj)
	if len(fields) != n || fields["f"] != "0" || fields["f‹#2›"] != "1" || fields[fmt.Sprintf("f‹#%d›", n)] != strconv.Itoa(n-1) {
		t.Fatalf("%d fields", len(fields))
	}
	if mallocs := after.Mallocs - before.Mallocs; mallocs > 400_000 {
		t.Fatalf("%d fields of one name took %d allocations", n, mallocs)
	}
}

// A field kept costs a map entry and its key, many times the few bytes an
// empty field takes in JSON, so the first entry of a page keeps at most
// maxEntryFields fields. An entry with more shows its first ones, numbered in
// the order Redis sent them, and says how many it has and that the rest
// cannot be read. The guard lets an entry hold at most 131,072 fields, the
// 262,144 elements it accepts ahead of a reply; an entry of 300,000 fields is
// refused before go-redis reads it.
func TestStreamEntriesKeepABoundedNumberOfFields(t *testing.T) {
	const entryFields = maxReplyAhead / 2
	rows := make([]string, 0, 2*300_000)
	for range 300_000 {
		rows = append(rows, respBulk(""), respBulk(""))
	}
	answer := respArray(respArray(respBulk("1-0"), respArray(rows[:2*entryFields]...)))
	refused := respArray(respArray(respBulk("1-0"), respArray(rows...)))
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			return respInt(1)
		case "XREVRANGE":
			return answer
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20}
	var res gpp.ToolResult
	var err error
	n := allocated(func() { res, err = f.run(t, "redis_get", obj{"key": "x"}, limits) })
	if err != nil {
		t.Fatal(err)
	}
	out := decoded(t, res)
	entries := out["value"].([]any)
	fields := entries[0].(obj)["fields"].(obj)
	last := fmt.Sprintf("‹#%d›", maxEntryFields)
	want := []any{fmt.Sprintf("A stream entry has %d fields; only the first 65536 are shown, and redis_get cannot read the rest.", entryFields), numberedNote}
	if len(entries) != 1 || len(fields) != maxEntryFields || fields[""] != "" || fields[last] != "" || out["truncated"] != true || out["nextCursor"] != nil || fmt.Sprint(out["notes"]) != fmt.Sprint(want) {
		t.Fatalf("%d entries, %d fields, truncated %v, notes %v", len(entries), len(fields), out["truncated"], out["notes"])
	}
	// go-redis keeps the reply of 1.6 MB as 262,144 strings, about 6 MiB,
	// and the fields kept take about 22 MiB more; numbering every field of
	// an entry of 300,000 allocated 82 MiB.
	if n > 64<<20 {
		t.Fatalf("one call allocated %d MiB", n>>20)
	}
	answer = refused
	n = allocated(func() { _, err = f.run(t, "redis_get", obj{"key": "x"}, limits) })
	if err != replyAhead || n > 8<<20 {
		t.Fatalf("an entry of 300,000 fields: %v after %d MiB", err, n>>20)
	}
}

// A page of many entries ends before the entry whose fields would pass
// maxStreamFields, and nextCursor reads on from there. A page that fills the
// allowance exactly is whole.
func TestStreamPagesEndBeforeTheEntryThatDoesNotFit(t *testing.T) {
	const width = 1024
	pairs := make([]string, 0, 2*width)
	for i := range width {
		pairs = append(pairs, respBulk("f"+strconv.Itoa(i)), respBulk("v"))
	}
	fields := respArray(pairs...)
	entries := make([]string, 0, 101)
	for i := range 101 {
		entries = append(entries, respArray(respBulk(fmt.Sprintf("%d-0", 1000-i)), fields))
	}
	answer := respArray(entries...)
	ends := []string{}
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			return respInt(1000)
		case "XREVRANGE":
			ends = append(ends, args[2])
			return answer
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20, MaxRows: 1000}
	kept := maxStreamFields / width
	short := []string{fmt.Sprintf("A page of a stream keeps at most %d fields, unless its first entry alone holds more, so this one ends early; nextCursor reads the next entries.", maxStreamFields)}
	r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": 100}, limits)
	defer f.close(ch)
	// A limit above the entries Redis sends ends the page early all the same.
	for _, tc := range []struct {
		limit int
		notes []string
	}{{kept, nil}, {100, short}, {200, short}} {
		r.limit = tc.limit
		out, err := r.get(ch, s, r.cell(limits), responseBudget(limits))
		if err != nil {
			t.Fatal(err)
		}
		items := out["value"].([]any)
		notes, _ := out["notes"].([]string)
		if len(items) != kept || out["returned"] != kept || len(items[kept-1].(obj)["fields"].(obj)) != width || out["truncated"] != true || out["nextCursor"] == nil || !slices.Equal(notes, tc.notes) {
			t.Fatalf("limit %d: %d entries, returned %v, truncated %v, notes %q", tc.limit, len(items), out["returned"], out["truncated"], notes)
		}
		// The next page starts after the last entry shown.
		next, err := parse(f.config(), "redis_get", raw(obj{"key": "x", "limit": 100, "cursor": out["nextCursor"]}), limits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := next.get(ch, s, next.cell(limits), responseBudget(limits)); err != nil {
			t.Fatal(err)
		}
	}
	last := fmt.Sprintf("(%d-0", 1000-kept+1)
	if want := []string{"+", last, "+", last, "+", last}; !slices.Equal(ends, want) {
		t.Fatalf("XREVRANGE from %q, want %q", ends, want)
	}
}

// The first entry of a page may hold more fields than a page keeps, so that
// a wide entry is shown whole: the next page starts after it, so no later
// page could show the rest.
func TestWideFirstEntryIsShownWhole(t *testing.T) {
	const width = 20_000
	pairs := make([]string, 0, 2*width)
	for i := range width {
		pairs = append(pairs, respBulk(fmt.Sprintf("f%05d", i)), respBulk("v"))
	}
	wide := respArray(respBulk("2-0"), respArray(pairs...))
	small := respArray(respBulk("1-0"), respArray(respBulk("a"), respBulk("b"), respBulk("c"), respBulk("d")))
	ends := []string{}
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			return respInt(2)
		case "XREVRANGE":
			ends = append(ends, args[2])
			if args[2] == "(2-0" {
				return respArray(small)
			}
			return respArray(wide, small)
		}
		return ""
	}}
	// The entry takes about 260 KB of JSON, within a budget of 256 KiB.
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 256 << 10, MaxRows: 1000}
	r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": 10}, limits)
	defer f.close(ch)
	out, err := r.get(ch, s, r.cell(limits), responseBudget(limits))
	if err != nil {
		t.Fatal(err)
	}
	items := out["value"].([]any)
	notes, _ := out["notes"].([]string)
	short := []string{fmt.Sprintf("A page of a stream keeps at most %d fields, unless its first entry alone holds more, so this one ends early; nextCursor reads the next entries.", maxStreamFields)}
	if len(items) != 1 || len(items[0].(obj)["fields"].(obj)) != width || items[0].(obj)["fields"].(obj)["f19999"] != "v" || out["nextCursor"] == nil || !slices.Equal(notes, short) {
		t.Fatalf("%d entries, nextCursor %v, notes %q", len(items), out["nextCursor"], notes)
	}
	next, err := parse(f.config(), "redis_get", raw(obj{"key": "x", "limit": 10, "cursor": out["nextCursor"]}), limits)
	if err != nil {
		t.Fatal(err)
	}
	out, err = next.get(ch, s, next.cell(limits), responseBudget(limits))
	if err != nil {
		t.Fatal(err)
	}
	items = out["value"].([]any)
	if len(items) != 1 || items[0].(obj)["id"] != "1-0" || len(items[0].(obj)["fields"].(obj)) != 2 || out["nextCursor"] != nil || out["notes"] != nil || out["truncated"] != false {
		t.Fatalf("second page: %d entries, nextCursor %v, notes %v", len(items), out["nextCursor"], out["notes"])
	}
	if !slices.Equal(ends, []string{"+", "(2-0"}) {
		t.Fatalf("XREVRANGE from %q", ends)
	}
}

// A first entry that alone passes the response budget shows the fields that
// fit, in the order Redis sent them, and says how many it has: the next page
// starts after it, so no page could show the rest. An entry of 20,000 fields,
// about 280 KB of JSON, was refused at the default budget of 256 KiB. The
// room kept for the cursor, the notes and the elapsed time is small, and an
// entry with nothing after it gives the fields the room of the cursor too.
// The cursor sealed to measure the room is the one returned, and a field left
// out does not count as a numbered name. Fields of quotes, which the frame
// escapes again, stop where the frame is full, before a budget of 4 MiB.
func TestWideFirstEntryStopsAtTheBudget(t *testing.T) {
	const width = 20_000
	entry := func(names []string, value string) string {
		pairs := make([]string, 0, 2*len(names))
		for _, n := range names {
			pairs = append(pairs, respBulk(n), respBulk(value))
		}
		return respArray(respBulk("2-0"), respArray(pairs...))
	}
	names := make([]string, width)
	for i := range names {
		names[i] = fmt.Sprintf("f%05d", i)
	}
	small := respArray(respBulk("1-0"), respArray(respBulk("a"), respBulk("b")))
	// read returns the first page of a stream of wide, followed by small
	// unless alone, with its size in JSON and in the frame, after checking
	// the page and the page its cursor reads.
	read := func(wide, value string, alone bool, kb int64) (obj, size) {
		t.Helper()
		ends := []string{}
		f := &fakeRedis{reply: func(args []string) string {
			switch args[0] {
			case "TYPE":
				return "+stream\r\n"
			case "PTTL":
				return respInt(-1)
			case "XLEN":
				return respInt(2)
			case "XREVRANGE":
				ends = append(ends, args[2])
				switch {
				case args[2] == "(2-0":
					return respArray(small)
				case alone:
					return respArray(wide)
				}
				return respArray(wide, small)
			}
			return ""
		}}
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: kb << 10, MaxRows: 1000}
		budget := responseBudget(limits)
		r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": 10}, limits)
		defer f.close(ch)
		// A real cursor takes several hundred bytes.
		pad := strings.Repeat("c", 600)
		seals, seal, open := 0, s.Seal, s.Open
		s.Seal = func(ctx context.Context, kind string, b json.RawMessage, ttl int64) (string, error) {
			seals++
			h, err := seal(ctx, kind, b, ttl)
			return h + pad, err
		}
		s.Open = func(ctx context.Context, kind, h string) (json.RawMessage, error) {
			return open(ctx, kind, strings.TrimSuffix(h, pad))
		}
		out, err := r.get(ch, s, r.cell(limits), budget)
		if err != nil {
			t.Fatalf("maxResponseKb %d: %v", kb, err)
		}
		if _, err := r.encode(out, budget); err != nil {
			t.Fatalf("maxResponseKb %d: %v", kb, err)
		}
		items := out["value"].([]any)
		fields := items[0].(obj)["fields"].(obj)
		n := len(fields)
		for i := range n {
			if fields[names[i]] != value {
				t.Fatalf("maxResponseKb %d: field %d of %d not shown", kb, i, n)
			}
		}
		notes, _ := out["notes"].([]string)
		if len(items) != 1 || n == 0 || n == width || out["truncated"] != true || !slices.Equal(notes, []string{wideNote(width, n)}) {
			t.Fatalf("maxResponseKb %d: %d entries, %d fields, notes %q", kb, len(items), n, notes)
		}
		if want := map[bool]int{false: 1, true: 0}[alone]; (out["nextCursor"] == nil) != alone || seals != want {
			t.Fatalf("maxResponseKb %d, alone %v: nextCursor %v, %d cursors sealed", kb, alone, out["nextCursor"], seals)
		}
		if !alone {
			next, err := parse(f.config(), "redis_get", raw(obj{"key": "x", "limit": 10, "cursor": out["nextCursor"]}), limits)
			if err != nil {
				t.Fatal(err)
			}
			after, err := next.get(ch, s, next.cell(limits), budget)
			if err != nil {
				t.Fatal(err)
			}
			items := after["value"].([]any)
			if len(items) != 1 || items[0].(obj)["id"] != "1-0" || after["nextCursor"] != nil || after["truncated"] != false || !slices.Equal(ends, []string{"+", "(2-0"}) {
				t.Fatalf("maxResponseKb %d, second page: %d entries, nextCursor %v, XREVRANGE from %q", kb, len(items), after["nextCursor"], ends)
			}
		}
		return out, measure(out)
	}
	shown := func(out obj) int { return len(out["value"].([]any)[0].(obj)["fields"].(obj)) }
	for _, kb := range []int64{256, 16} {
		budget := kb << 10
		counts := map[bool]int{}
		for _, alone := range []bool{false, true} {
			out, n := read(entry(names, "vv"), "vv", alone, kb)
			if n.bytes > budget || n.bytes < budget-512 {
				t.Fatalf("maxResponseKb %d: %d bytes", kb, n.bytes)
			}
			counts[alone] = shown(out)
		}
		if counts[true] <= counts[false] {
			t.Fatalf("maxResponseKb %d: %d fields shown with an entry after, %d without", kb, counts[false], counts[true])
		}
		renamed := slices.Clone(names)
		renamed[counts[false]] = names[0]
		if out, _ := read(entry(renamed, "vv"), "vv", false, kb); shown(out) != counts[false] {
			t.Fatalf("maxResponseKb %d: %d fields shown, %d with the next one renamed", kb, counts[false], shown(out))
		}
	}
	quotes := strings.Repeat(`"`, 100)
	if _, n := read(entry(names, quotes), quotes, false, 4096); n.bytes > 3<<20 || n.framed() < frameRoom-2048 {
		t.Fatalf("%d bytes, %d in the frame", n.bytes, n.framed())
	}
}

// The answer to a change keeps the shape Redis gives it: the ID of a new
// stream entry, or the values popped from a list. Anything else is refused
// with an error that says to check the data, since the change may have been
// applied, and the change is sent once.
func TestChangesKeepTheirAnswerShape(t *testing.T) {
	stream := "Redis did not confirm the change. Check the stream before submitting another request."
	list := "Redis did not confirm the change. Check the list before submitting another request."
	xadd := obj{"key": "s", "fields": obj{"f": "v"}}
	pop := obj{"key": "l", "count": 2}
	for _, tc := range []struct {
		tool, answer, err, want string
		args                    obj
	}{
		{"redis_xadd", respArray(respBulk(strings.Repeat("x", 5<<20))), stream, "", xadd},
		{"redis_xadd", respInt(1), stream, "", xadd},
		{"redis_xadd", respBulk("1700000000000-0"), "", `"id":"1700000000000-0"`, xadd},
		{"redis_lpop", "*-1\r\n", "", `"popped":0,"truncated":false,"values":[]`, pop},
		{"redis_lpop", respArray(respBulk("a"), respBulk("b")), "", `"popped":2,"truncated":false,"values":["a","b"]`, pop},
		{"redis_lpop", respArray(respBulk("a"), respArray(respBulk("b"))), list, "", pop},
		{"redis_lpop", respBulk("a"), list, "", pop},
		{"redis_lpop", respArray(respBulk("a"), respBulk("b"), respBulk("c")), list, "", pop},
		{"redis_rpop", respArray(respBulk("a"), respInt(5)), list, "", pop},
	} {
		sent := 0
		f := &fakeRedis{reply: func(args []string) string {
			switch args[0] {
			case "XADD", "LPOP", "RPOP":
				sent++
				return tc.answer
			}
			return ""
		}}
		res, err := f.run(t, tc.tool, tc.args, gpp.Limits{})
		switch {
		case sent != 1:
			t.Errorf("%s %.20q: sent %d times", tc.tool, tc.answer, sent)
		case tc.err != "" && (err == nil || err.Error() != tc.err):
			t.Errorf("%s %.20q: %v", tc.tool, tc.answer, err)
		case tc.err == "" && (err != nil || !strings.Contains(string(res.StructuredContent), tc.want)):
			t.Errorf("%s %.20q: %v %s", tc.tool, tc.answer, err, res.StructuredContent)
		}
	}
}

// The answer to a change stays within the response budget. Popped values get
// an equal share of what the key and the other fields leave, so a key of
// control characters, six times longer in JSON, still fits; an answer that
// cannot fit is refused with an error that says to check the data, rather
// than lost past the frame limit.
func TestChangeAnswersStayWithinTheBudget(t *testing.T) {
	pops := 0
	f := &fakeRedis{reply: func(args []string) string {
		if args[0] != "LPOP" {
			return ""
		}
		pops++
		n, _ := strconv.Atoi(args[2])
		size := 100
		if n == 1 {
			size = 1 << 20
		}
		values := []string{}
		for range n {
			values = append(values, respBulk(strings.Repeat("\x01", size)))
		}
		return respArray(values...)
	}}
	limits := gpp.Limits{MaxResponseBytes: 32 << 10}
	res, err := f.run(t, "redis_lpop", obj{"key": strings.Repeat("\x01", 1024)}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if out := decoded(t, res); len(res.StructuredContent) > 32<<10 || out["popped"] != 1.0 || out["truncated"] != true {
		t.Fatalf("%d bytes, popped %v", len(res.StructuredContent), out["popped"])
	}

	_, err = f.run(t, "redis_lpop", obj{"key": "l", "count": 100}, gpp.Limits{MaxResponseBytes: 1024})
	if err == nil || err.Error() != "Redis answered the change, but the answer is too large to return. Check the data before submitting another request." || pops != 2 {
		t.Fatalf("%v after %d pops", err, pops)
	}
}

// A value that JSON cannot hold fails the request instead of passing for an
// empty answer, and a result is measured before it is encoded: past the
// budget, or past the frame once its quotes are escaped again in its text, it
// is refused, with an error that says a change may have been applied.
func TestEncodingFailuresAreNotHidden(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("raw encoded NaN")
			}
		}()
		raw(math.NaN())
	}()
	read, write := request{}, request{write: true}
	// 4 MiB less 92 bytes of JSON, and 10 MiB in the frame.
	quoted := strings.Repeat(`"`, 1<<20) + strings.Repeat("a", 2<<20-100)
	for _, tc := range []struct {
		r      request
		out    obj
		budget int64
		err    error
	}{
		{read, obj{"v": math.NaN()}, 1 << 20, mismatch},
		{write, obj{"v": math.NaN()}, 1 << 20, unconfirmed},
		{read, obj{"v": strings.Repeat("a", 100)}, 64, tooLarge},
		{write, obj{"v": strings.Repeat("a", 100)}, 64, answeredTooLarge},
		// Within the budget by its least size, over it once escaped.
		{read, obj{"v": strings.Repeat("<", 20)}, 64, tooLarge},
		{write, obj{"v": strings.Repeat("<", 20)}, 64, answeredTooLarge},
		{read, obj{"v": quoted}, 4 << 20, frameTooLarge},
		{write, obj{"v": quoted}, 4 << 20, answeredTooLarge},
		// 8,291,478 bytes in the frame.
		{read, obj{"v": quoted[:1<<20+1_000_000]}, 4 << 20, nil},
	} {
		if _, err := tc.r.encode(tc.out, tc.budget); err != tc.err {
			t.Fatalf("encode(%.20v, %d): %v, want %v", tc.out, tc.budget, err, tc.err)
		}
	}
	if b, err := read.encode(obj{"v": "ok"}, 10); err != nil || string(b) != `{"v":"ok"}` {
		t.Fatalf("%s, %v", b, err)
	}
}

// weight never exceeds the encoded size, so nothing that fits is refused, and
// it is exact for text without escapes, so reads stop near the budget.
func TestWeightIsALowerBound(t *testing.T) {
	for _, v := range []any{nil, true, false, "", "plain", "<>&", "\x01\x02", "日本", "\u2028", "\xff\xfe", int64(-12345), 1.5, json.Number("12345"),
		obj{}, obj{"a": "b"}, []any{}, []any{"a", nil, obj{"k": []string{"x", "y"}}}, []string{}, []string{"a"}, obj(nil), []any(nil), []string(nil)} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if w := weight(v); w > len(b) {
			t.Errorf("weight(%#v) = %d, encoded in %d bytes", v, w, len(b))
		}
	}
	v := obj{"a": "b", "c": []any{"d", nil, true}, "e": []string{"f"}}
	if w, b := weight(v), raw(v); w != len(b) {
		t.Fatalf("weight %d, encoded in %d bytes: %s", w, len(b), b)
	}
}

// Counts are kept only as integers, and names and IDs are cut to the cell,
// so no part of a reply passes whole into a result.
func TestInspectKeepsCountsAndCutsNames(t *testing.T) {
	long := strings.Repeat("n", 1<<20)
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			return respBulk("# Server\r\nredis_version:8.10.3\r\n")
		case "FT.SEARCH":
			if args[1] == "counted" {
				return respArray(respInt(3), respBulk("k1"), respBulk("k2"))
			}
			return respArray(respBulk("3"), respBulk("k1"))
		case "XPENDING":
			return respArray(respArray(respBulk("1-0"), respBulk(long), respBulk("5"), respInt(2)), respArray(respBulk("2-0"), respBulk("c"), respInt(7), respInt(1)))
		case "XINFO":
			return respArray(respArray(respBulk("name"), respBulk(long), respBulk("consumers"), respInt(1), respBulk("pending"), respInt(0),
				respBulk("last-delivered-id"), respBulk(long), respBulk("entries-read"), respInt(5), respBulk("lag"), respInt(0)))
		case "FT.INFO":
			typ := respBulk("TEXT")
			if args[1] == "odd" {
				typ = respArray(respBulk("TEXT"))
			}
			return respArray(respBulk("index_name"), respBulk(args[1]), respBulk("num_docs"), respInt(7),
				respBulk("attributes"), respArray(respArray(respBulk("identifier"), respBulk("$.a"), respBulk("attribute"), respBulk(long), respBulk("type"), typ)))
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	cut := strings.Repeat("n", 1024) + fmt.Sprintf("…‹truncated %d bytes›", len(long)-1024)
	check := func(tool string, args obj, want string) {
		t.Helper()
		res, err := f.run(t, tool, args, limits)
		if err != nil {
			t.Fatal(err)
		}
		out := decoded(t, res)
		delete(out, "elapsedMs")
		if got := strings.ReplaceAll(string(raw(out)), cut, "CUT"); got != want {
			t.Fatalf("%s:\ngot  %s\nwant %s", tool, got, want)
		}
	}
	check("redis_search", obj{"index": "counted", "query": "*"}, `{"database":0,"keys":["k1","k2"],"matches":3}`)
	check("redis_search", obj{"index": "texted", "query": "*"}, `{"database":0,"keys":["k1"]}`)
	check("redis_stream_pending", obj{"key": "s", "group": "g"}, `{"database":0,"entries":[{"consumer":"CUT","deliveries":2,"id":"1-0","idleMs":null},{"consumer":"c","deliveries":1,"id":"2-0","idleMs":7}]}`)
	// No more entries than asked for are kept.
	check("redis_stream_pending", obj{"key": "s", "group": "g", "limit": 1}, `{"database":0,"entries":[{"consumer":"CUT","deliveries":2,"id":"1-0","idleMs":null}]}`)
	check("redis_stream_groups", obj{"key": "s"}, `{"database":0,"groups":[{"consumers":1,"lag":0,"lastDeliveredId":"CUT","name":"CUT","pending":0}],"truncated":true}`)
	check("redis_search_info", obj{"index": "idx"}, `{"database":0,"documents":7,"fields":[{"name":"CUT","type":"TEXT"}],"index":"idx","truncated":true}`)
	if _, err := f.run(t, "redis_search_info", obj{"index": "odd"}, limits); err != mismatch {
		t.Fatalf("attribute type of another shape: %v", err)
	}
}

// Search returns whole keys. A result surely over the budget is refused by its
// least size, before json.Marshal writes six bytes for each control character.
// Without a configured limit, the budget is the most a call returns.
func TestSearchKeysAreWeighedBeforeEncoding(t *testing.T) {
	rows := []string{respInt(20)}
	for range 20 {
		rows = append(rows, respBulk(strings.Repeat("\x01", 400<<10)))
	}
	answer := respArray(rows...)
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			return respBulk("# Server\r\nredis_version:8.10.3\r\n")
		case "FT.SEARCH":
			return answer
		}
		return ""
	}}
	var err error
	n := allocated(func() {
		_, err = f.run(t, "redis_search", obj{"index": "idx", "query": "*", "limit": 20}, gpp.Limits{})
	})
	if err != callTooLarge {
		t.Fatal(err)
	}
	// go-redis and the in-memory connection copy the 8 MiB answer about
	// twice; encoding it first wrote 48 MiB and more.
	if n > 40<<20 {
		t.Fatalf("refusing %d bytes of keys allocated %d MiB", len(answer), n>>20)
	}
}

// A string longer than MaxValueKB is read three bytes further, so text is cut
// before a character that does not fit and stays text. Other bytes are shown
// in base64 as before.
func TestStringValuesStayText(t *testing.T) {
	const limit = 64 << 10
	values := map[string]string{
		"text":   strings.Repeat("日本語", 24_000),
		"binary": strings.Repeat("\xff", 100_000),
		"short":  "hello",
		"grown":  "hello",
	}
	var ends []string
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return respInt(-1)
		case "STRLEN":
			return respInt(len(values[args[1]]))
		case "GETRANGE":
			ends = append(ends, args[3])
			switch args[1] {
			case "grown":
				// The value grew after STRLEN, or the server ignored the range.
				return respBulk(strings.Repeat("a", 70_000))
			case "odd":
				return respArray(respBulk("a"))
			}
			end, _ := strconv.Atoi(args[3])
			v := values[args[1]]
			return respBulk(v[:min(len(v), end+1)])
		}
		return ""
	}}
	get := func(key string) (obj, error) {
		r, ch, s := f.open(t, "redis_get", obj{"key": key}, gpp.Limits{})
		defer f.close(ch)
		return r.get(ch, s, r.cell(gpp.Limits{}), responseBudget(gpp.Limits{}))
	}
	out, err := get("text")
	if v, ok := out["value"].(string); err != nil || !ok || v != values["text"][:limit-1] || out["truncated"] != true || out["returned"] != 1 {
		t.Fatalf("text: %v, %.40v", err, out["value"])
	}
	out, err = get("binary")
	encoded, _ := out["value"].(obj)
	if b, _ := base64.StdEncoding.DecodeString(text(encoded["$base64"])); err != nil || string(b) != values["binary"][:limit] || out["truncated"] != true {
		t.Fatalf("binary: %v, %d bytes", err, len(b))
	}
	out, err = get("short")
	if err != nil || out["value"] != "hello" || out["truncated"] != false {
		t.Fatalf("short: %v, %v", err, out)
	}
	out, err = get("grown")
	if err != nil || out["value"] != strings.Repeat("a", limit) || out["truncated"] != true {
		t.Fatalf("grown: %v, %.40v", err, out["value"])
	}
	if want := []string{"65538", "65538", "65535", "65535"}; !slices.Equal(ends, want) {
		t.Fatalf("GETRANGE ends %v, want %v", ends, want)
	}
	if _, err := get("odd"); err != mismatch {
		t.Fatalf("an answer of another shape: %v", err)
	}
}

// Module names are kept as text: a name that is not UTF-8 or not a string is
// left out, as before.
func TestModulesKeepTextNames(t *testing.T) {
	hello := respArray(respBulk("server"), respBulk("redis"), respBulk("version"), respBulk("8.10.3"), respBulk("modules"), respArray(
		respArray(respBulk("name"), respBulk("search"), respBulk("ver"), respInt(1)),
		respArray(respBulk("name"), respBulk("\xff"), respBulk("ver"), respInt(1)),
		respArray(respBulk("name"), respInt(5)),
		respArray(respBulk("ver"), respInt(1), respBulk("name"), respBulk("ReJSON")),
	))
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "HELLO":
			return hello
		case "PING":
			return "+PONG\r\n"
		case "DBSIZE":
			return respInt(2)
		}
		return ""
	}}
	res := test(t.Context(), f.session(), gpp.TestParams{Connection: f.config()})
	f.conns.Wait()
	var m struct {
		Modules []string
		Keys    any
	}
	if !res.OK || json.Unmarshal(res.MetadataUpdate, &m) != nil || !slices.Equal(m.Modules, []string{"search", "ReJSON"}) || m.Keys != 2.0 {
		t.Fatalf("%+v: %+v", res, m)
	}
}
