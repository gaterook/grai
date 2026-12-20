package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// longCursors seals cursors about as long as real ones, some 320
// characters, around a fake session, and counts them in seals.
func longCursors(s worker.Session, seals *int) worker.Session {
	pad := strings.Repeat("c", 315)
	seal, open := s.Seal, s.Open
	s.Seal = func(ctx context.Context, kind string, b json.RawMessage, ttl int64) (string, error) {
		*seals++
		h, err := seal(ctx, kind, b, ttl)
		return h + pad, err
	}
	s.Open = func(ctx context.Context, kind, h string) (json.RawMessage, error) {
		return open(ctx, kind, strings.TrimSuffix(h, pad))
	}
	return s
}

// fieldNames returns n distinct field names in the order Redis sends them.
func fieldNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("f%05d", i)
	}
	return names
}

// streamOf answers a stream read with the entry 2-0, whose fields have these
// names and each hold value, followed by the entry 1-0 unless alone. A read
// from after 2-0 gets 1-0.
func streamOf(names []string, value string, alone bool) *fakeRedis {
	pairs := make([]string, 0, 2*len(names))
	for _, n := range names {
		pairs = append(pairs, respBulk(n), respBulk(value))
	}
	first := respArray(respBulk("2-0"), respArray(pairs...))
	small := respArray(respBulk("1-0"), respArray(respBulk("a"), respBulk("b")))
	return &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			if alone {
				return respInt(1)
			}
			return respInt(2)
		case "XREVRANGE":
			switch {
			case args[2] == "(2-0":
				return respArray(small)
			case alone:
				return respArray(first)
			}
			return respArray(first, small)
		}
		return ""
	}}
}

// streamLimits are the limits stream pages are read with; the budget of each
// read is given to get.
var streamLimits = gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20, MaxRows: 1000}

// streamPage reads the first page of the stream f answers, with this limit of
// entries and this budget, as encode sends it. It returns the page, its size
// in bytes and how many cursors it sealed; when follow is set and the page
// has a cursor, also the page that cursor reads.
func streamPage(t *testing.T, f *fakeRedis, limit int, budget int64, follow bool) (page obj, size, sealed int, next obj) {
	t.Helper()
	r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": limit}, streamLimits)
	defer f.close(ch)
	seals := 0
	s = longCursors(s, &seals)
	page, err := r.get(ch, s, r.cell(streamLimits), budget)
	if err != nil {
		t.Fatalf("limit %d, budget %d: %v", limit, budget, err)
	}
	b, err := r.encode(page, budget)
	if err != nil {
		t.Fatalf("limit %d, budget %d: %v", limit, budget, err)
	}
	sealed = seals
	if follow && page["nextCursor"] != nil {
		after, err := parse(f.config(), "redis_get", raw(obj{"key": "x", "limit": limit, "cursor": page["nextCursor"]}), streamLimits)
		if err != nil {
			t.Fatal(err)
		}
		if next, err = after.get(ch, s, after.cell(streamLimits), budget); err != nil {
			t.Fatalf("limit %d, budget %d, next page: %v", limit, budget, err)
		}
	}
	return page, len(b), sealed, next
}

// readsTheLastEntry reports whether a page holds the entry 1-0 alone and
// nothing after it.
func readsTheLastEntry(page obj) bool {
	items, _ := page["value"].([]any)
	return len(items) == 1 && items[0].(obj)["id"] == "1-0" && page["nextCursor"] == nil
}

// shownFields returns the fields of the first entry of a page.
func shownFields(page obj) obj {
	return page["value"].([]any)[0].(obj)["fields"].(obj)
}

// elapsedDigits returns how many digits the elapsed time of a page takes.
func elapsedDigits(page obj) int {
	return len(strconv.FormatInt(page["elapsedMs"].(int64), 10))
}

// pageShape is how a stream is read: with its first entry alone or followed
// by another, and with this limit of entries.
type pageShape struct {
	alone bool
	limit int
}

// everyShape reads a stream alone and followed, with a limit of ten entries
// and of one, where a page that shows the first entry ends with it.
var everyShape = []pageShape{{true, 10}, {false, 10}, {true, 1}, {false, 1}}

// A first entry whose page fits the budget when it shows the entry whole is
// shown whole, even when it fits by a single byte: no later page can show the
// fields a cut leaves out. This holds alone, followed by an entry that fits
// the same page, followed by one that the page leaves to the next because of
// maxStreamFields, with a limit of one entry, where the page carries a cursor
// of real length, past maxEntryFields, where the page says how many fields it
// shows, and with names that repeat, where it says they are numbered. The
// page is measured with room for an elapsed time of six digits, so that a
// slow run cannot make it pass the budget, and a cursor is sealed only for a
// page that carries one.
func TestFirstEntryThatFitsIsShownWhole(t *testing.T) {
	for _, tc := range []struct {
		names  []string
		value  string
		shapes []pageShape
	}{
		{fieldNames(20_000), "vv", everyShape},
		{fieldNames(2_000), strings.Repeat("v", 120), everyShape},
		{fieldNames(100), strings.Repeat("v", 120), everyShape},
		{fieldNames(10), strings.Repeat("v", 50), everyShape},
		{fieldNames(3), "vv", everyShape},
		// With the entry that follows, the page holds maxStreamFields
		// fields, or would hold one more and ends before it.
		{fieldNames(maxStreamFields - 1), "vv", []pageShape{{false, 10}}},
		{fieldNames(maxStreamFields), "vv", []pageShape{{false, 10}}},
		{fieldNames(maxEntryFields + 1), "vv", []pageShape{{true, 10}}},
		{slices.Repeat([]string{"f"}, 2_000), "vv", everyShape},
	} {
		shown := min(len(tc.names), maxEntryFields)
		for _, sh := range tc.shapes {
			f := streamOf(tc.names, tc.value, sh.alone)
			whole, size, _, _ := streamPage(t, f, sh.limit, 4<<20, false)
			if len(shownFields(whole)) != shown {
				t.Fatalf("%d fields, %+v: %d shown at 4 MiB", len(tc.names), sh, len(shownFields(whole)))
			}
			if len(tc.names) <= 100 {
				// The budget of the page itself, with an elapsed time of one
				// digit, as a read of a few fields takes: the page fits to
				// the byte. A read that takes 10 ms or more makes the page a
				// byte longer, and the entry is then cut, which says nothing
				// here.
				exact := int64(size + 1 - elapsedDigits(whole))
				out, n, _, _ := streamPage(t, f, sh.limit, exact, false)
				if elapsedDigits(out) == 1 && (int64(n) != exact || len(shownFields(out)) != shown) {
					t.Fatalf("%d fields, %+v, budget %d: %d shown in %d bytes", len(tc.names), sh, exact, len(shownFields(out)), n)
				}
			}
			size += 6 - elapsedDigits(whole)
			for _, d := range []int{1, 64, 800} {
				budget := int64(size + d)
				out, n, seals, next := streamPage(t, f, sh.limit, budget, d == 1)
				name := fmt.Sprintf("%d fields, %+v, budget %d", len(tc.names), sh, budget)
				entries := len(out["value"].([]any))
				if n > int(budget) || len(shownFields(out)) != shown || entries != len(whole["value"].([]any)) {
					t.Fatalf("%s: %d of %d fields, %d entries, %d bytes", name, len(shownFields(out)), shown, entries, n)
				}
				if fmt.Sprint(out["notes"]) != fmt.Sprint(whole["notes"]) || out["truncated"] != whole["truncated"] || (out["nextCursor"] == nil) != (whole["nextCursor"] == nil) {
					t.Fatalf("%s: notes %v, truncated %v, nextCursor %v; at 4 MiB %v, %v, %v", name, out["notes"], out["truncated"], out["nextCursor"], whole["notes"], whole["truncated"], whole["nextCursor"])
				}
				if want := map[bool]int{false: 0, true: 1}[out["nextCursor"] != nil]; seals != want {
					t.Fatalf("%s: %d cursors sealed", name, seals)
				}
				if d == 1 && out["nextCursor"] != nil && !readsTheLastEntry(next) {
					t.Fatalf("%s: the cursor reads %v", name, next["value"])
				}
			}
		}
	}
}

// A first entry whose page passes the budget when it shows the entry whole is
// cut, by about as few fields as it takes. The page shows the first fields in
// the order Redis sent them, says how many the entry has and shows, and that
// names are numbered when a name shown is, ends with the entry, and carries a
// cursor that reads the next entry when one follows. The budgets lie under the
// least size of that whole page, with an elapsed time of one digit; when an
// entry that fits follows on the same page, under the page of the first entry
// alone, as the page is decided at that entry. The page that would show the
// entry whole may carry the short note, a cursor, the wide note or the
// numbered note, and its size counts each.
func TestFirstEntryPastTheBudgetIsCut(t *testing.T) {
	for _, tc := range []struct {
		names  []string
		value  string
		shapes []pageShape
	}{
		{fieldNames(20_000), "vv", everyShape},
		{fieldNames(2_000), strings.Repeat("v", 120), everyShape},
		{fieldNames(100), strings.Repeat("v", 120), everyShape},
		{fieldNames(maxStreamFields), "vv", []pageShape{{false, 10}}},
		{fieldNames(maxEntryFields + 1), "vv", []pageShape{{true, 10}}},
		{slices.Repeat([]string{"f"}, 2_000), "vv", everyShape},
	} {
		ks := keptFields(tc.names, slices.Repeat([]string{tc.value}, len(tc.names)))
		for _, sh := range tc.shapes {
			f := streamOf(tc.names, tc.value, sh.alone)
			whole, size, _, _ := streamPage(t, f, sh.limit, 4<<20, false)
			if !sh.alone && sh.limit > 1 && whole["nextCursor"] == nil {
				whole, size, _, _ = streamPage(t, streamOf(tc.names, tc.value, true), sh.limit, 4<<20, false)
			}
			least := size + 1 - elapsedDigits(whole)
			for _, d := range []int{1, 7, 64, 800} {
				budget := int64(least - d)
				out, n, seals, next := streamPage(t, f, sh.limit, budget, true)
				name := fmt.Sprintf("%d fields, %+v, budget %d", len(tc.names), sh, budget)
				fields := shownFields(out)
				k := len(fields)
				if k >= len(tc.names) {
					t.Fatalf("%s: all %d fields shown", name, k)
				}
				for _, f := range ks[:k] {
					if fields[f.key] != tc.value {
						t.Fatalf("%s: %q not among the first %d fields", name, f.key, k)
					}
				}
				want := []string{wideNote(len(tc.names), k)}
				if slices.ContainsFunc(ks[:k], func(f keptField) bool { return f.numbered }) {
					want = append(want, numberedNote)
				}
				notes, _ := out["notes"].([]string)
				if n > int(budget) || len(out["value"].([]any)) != 1 || out["truncated"] != true || fmt.Sprint(notes) != fmt.Sprint(want) {
					t.Fatalf("%s: %d fields, %d entries, %d bytes, notes %q", name, k, len(out["value"].([]any)), n, notes)
				}
				// One more field would pass the budget, but for the room kept
				// for the elapsed time and the digits of the count.
				if k+1 < len(tc.names) {
					room := fieldSize(ks[k].key, ks[k].value).bytes + 16
					if ks[k].numbered {
						// Showing it would add the numbered note too.
						room += int64(len(numberedNote)) + 3
					}
					if budget-int64(n) >= room {
						t.Fatalf("%s: %d fields in %d bytes", name, k, n)
					}
				}
				if (out["nextCursor"] != nil) == sh.alone || seals != map[bool]int{false: 1, true: 0}[sh.alone] || !sh.alone && !readsTheLastEntry(next) {
					t.Fatalf("%s: nextCursor %v, %d cursors sealed, the cursor reads %v", name, out["nextCursor"], seals, next)
				}
			}
		}
	}
}

// A cut first entry whose names repeat carries the numbered note beside the
// wide one, and the room of its fields leaves space for both. An entry of
// 20,000 fields of one name, cut at 16, 64 and 256 KiB, alone and followed
// by an entry, arrives with both notes within the budget, and within a field
// of it. The numbered note takes room only once a name shown is numbered: in
// an entry of distinct names but one, which repeats the first, every budget
// around the cut at that name gives a page within the budget, with the
// numbered note exactly when the name is shown.
func TestCutFirstEntryKeepsRoomForTheNumberedNote(t *testing.T) {
	same := make([]string, 20_000)
	for i := range same {
		same[i] = "f"
	}
	for _, kb := range []int64{16, 64, 256} {
		budget := kb << 10
		for _, alone := range []bool{true, false} {
			out, n, _, _ := streamPage(t, streamOf(same, "vv", alone), 10, budget, false)
			fields := shownFields(out)
			k := len(fields)
			last := fmt.Sprintf("f‹#%d›", k)
			notes, _ := out["notes"].([]string)
			if n > int(budget) || k == 0 || k >= len(same) || fields["f"] != "vv" || fields[last] != "vv" || fmt.Sprint(notes) != fmt.Sprint([]string{wideNote(len(same), k), numberedNote}) {
				t.Fatalf("%d KiB, alone %v: %d fields in %d bytes, notes %q", kb, alone, k, n, notes)
			}
			if need := fieldSize(fmt.Sprintf("f‹#%d›", k+1), "vv").bytes; budget-int64(n) >= need+16 {
				t.Fatalf("%d KiB, alone %v: %d fields in %d bytes", kb, alone, k, n)
			}
		}
	}
	names := fieldNames(100)
	names[50] = names[0]
	value := strings.Repeat("v", 40)
	f := streamOf(names, value, true)
	_, whole, _, _ := streamPage(t, f, 10, 4<<20, false)
	need := int(fieldSize(names[1], value).bytes)
	seen := map[bool]bool{}
	for budget := whole - 60*need; budget < whole-40*need; budget += 4 {
		out, n, _, _ := streamPage(t, f, 10, int64(budget), false)
		k := len(shownFields(out))
		want := []string{wideNote(len(names), k)}
		if k > 50 {
			want = append(want, numberedNote)
		}
		if notes, _ := out["notes"].([]string); n > budget || fmt.Sprint(notes) != fmt.Sprint(want) {
			t.Fatalf("budget %d: %d fields in %d bytes, notes %q", budget, k, n, notes)
		}
		seen[k > 50] = true
	}
	if !seen[false] || !seen[true] {
		t.Fatalf("the budgets show the repeated name %v", seen)
	}
}

// keptField is a field of a stream entry as get keeps it, and whether its
// name is the first of the entry to get a number.
type keptField struct {
	key      string
	value    any
	numbered bool
}

// keptFields returns the fields of an entry with these names and values as
// get keeps them.
func keptFields(names, values []string) []keptField {
	cut := false
	ks := keys{cell: 8192, repeats: true}
	out := make([]keptField, len(names))
	for i, n := range names {
		was := ks.numbered
		key, _ := ks.key(n, &cut)
		value, _ := element(values[i], 8192, &cut)
		out[i] = keptField{key, value, ks.numbered && !was}
	}
	return out
}

// pageSize returns the size of a page that shows these fields of the entry
// 2-0, in a result that holds o so far.
func pageSize(o obj, fs []keptField, cursor any, truncated bool, notes []string, elapsed int64) size {
	m := obj{}
	for _, f := range fs {
		m[f.key] = f.value
	}
	page := maps.Clone(o)
	page["value"] = []any{obj{"id": "2-0", "fields": m}}
	page["returned"], page["supported"], page["truncated"] = 1, true, truncated
	page["nextCursor"], page["elapsedMs"] = cursor, elapsed
	if len(notes) > 0 {
		page["notes"] = notes
	}
	return measure(page)
}

// fill keeps the fields in a new room as get does, and returns the room, the
// fields kept and whether every field was kept.
func fill(o obj, fs []keptField, budget int64) (entryRoom, obj, bool) {
	room := streamRoom(o, "2-0", len(fs), budget)
	m := make(obj, len(fs))
	for _, f := range fs {
		if !room.take(f.key, f.value, f.numbered) {
			return room, m, false
		}
		m[f.key] = f.value
	}
	return room, m, true
}

// The room measures a page as encode does. whole says that a page shows an
// entry whole exactly when that page, built and measured, fits the budget and
// the frame, to the byte, with names that repeat, quotes that the frame
// escapes again and bytes that are not UTF-8. cut keeps the first fields that
// fit the page that ends with the entry, with the numbered note once a name
// shown is numbered, so that one more field would pass the budget with the
// room kept for the elapsed time and the count; it leaves out at least one
// field even when the budget would hold them all, so that the wide note is
// true. This holds with a cursor of real length and with the longest a call
// accepts, for which least is the room of that page, and when a long field
// passes least before short ones that fit. The tail of fields that a cut may
// leave out stays short.
func TestEntryRoomMeasuresThePage(t *testing.T) {
	o := obj{"key": "x", "type": "stream", "exists": true, "ttlMs": nil, "memoryBytes": nil, "length": 2, "returned": 0, "truncated": false, "nextCursor": nil, "persistent": true}
	usual := "rgc." + strings.Repeat("c", 320)
	longest := "rgc." + strings.Repeat("c", maxCursor-4)
	plain := fieldNames(300)
	mixed := fieldNames(300)
	values := make([]string, 300)
	for i := range values {
		values[i] = strings.Repeat("v", 40)
		if i%7 == 0 {
			mixed[i] = "f"
			values[i] = `say "hi" \ ` + "\xff\x01"
		}
	}
	// Fields of seven bytes, as short as fields get, so that the room kept
	// for the elapsed time matters by a field or two; the fourth repeats the
	// first name.
	var tiny []string
	for c := byte('#'); c <= '~'; c++ {
		if c != '\\' {
			tiny = append(tiny, string(c))
		}
	}
	tiny[3] = tiny[0]
	for _, fs := range [][]keptField{keptFields(plain, values), keptFields(mixed, values), keptFields(tiny, make([]string, len(tiny)))} {
		for _, p := range []struct {
			cursor    any
			truncated bool
			notes     []string
		}{{nil, false, nil}, {nil, true, nil}, {usual, true, []string{shortNote}}, {nil, true, []string{wideNote(300, 300), numberedNote}}} {
			exact := pageSize(o, fs, p.cursor, p.truncated, p.notes, 7)
			for _, budget := range []int64{exact.bytes - 1, exact.bytes, exact.bytes + 1} {
				room, _, all := fill(o, fs, budget)
				if got := all && room.whole(p.cursor, p.truncated, p.notes, 7); got != (exact.bytes <= budget) {
					t.Fatalf("page of %d bytes, notes %d, budget %d: whole %v", exact.bytes, len(p.notes), budget, got)
				}
			}
		}
		numbered := func(n int) []string {
			notes := []string{wideNote(len(fs), n)}
			if slices.ContainsFunc(fs[:n], func(f keptField) bool { return f.numbered }) {
				notes = append(notes, numberedNote)
			}
			return notes
		}
		for _, cursor := range []string{usual, longest} {
			// The page that cuts the entry with the room it keeps: the count
			// of every field and the longest elapsed time.
			measured := map[int]size{}
			kept := func(n int) size {
				if s, ok := measured[n]; ok {
					return s
				}
				notes := numbered(n)
				notes[0] = wideNote(len(fs), len(fs))
				measured[n] = pageSize(o, fs[:n], cursor, true, notes, elapsedRoom)
				return measured[n]
			}
			whole := pageSize(o, fs, cursor, true, nil, 7).bytes
			for budget := max(whole-1000, kept(0).bytes); budget < whole+400; budget++ {
				room, m, _ := fill(o, fs, budget)
				k := room.cut(m, cursor, len(fs))
				if page := kept(k); len(m) != k || k >= len(fs) || page.bytes > budget || page.framed() > frameRoom {
					t.Fatalf("cursor of %d, budget %d: %d fields kept, %d shown in %d bytes", len(cursor), budget, len(m), k, page.bytes)
				}
				for _, f := range fs[:k] {
					if _, ok := m[f.key]; !ok {
						t.Fatalf("cursor of %d, budget %d: %q left out of the first %d fields", len(cursor), budget, f.key, k)
					}
				}
				if k+1 < len(fs) && kept(k+1).bytes <= budget {
					t.Fatalf("cursor of %d, budget %d: %d fields shown, %d would fit", len(cursor), budget, k, k+1)
				}
			}
		}
	}

	// A page whose frame, where quotes are escaped again, is the limit, while
	// its bytes are well within the budget of 4 MiB: the last value, of 'a'
	// and at most one control character, sets the frame to the byte.
	quotes := strings.Repeat(`"`, 100)
	one := fieldSize("f00000", quotes)
	names := fieldNames(int((frameRoom - 8192) / (2*one.bytes + one.marks)))
	vals := slices.Repeat([]string{quotes}, len(names))
	vals[len(vals)-1] = ""
	base := pageSize(o, keptFields(names, vals), nil, false, nil, 7)
	for _, target := range []int64{frameRoom - 1, frameRoom, frameRoom + 1} {
		gap := target - base.framed()
		if gap < 13 || gap > 16000 {
			t.Fatalf("the page takes %d of the frame", base.framed())
		}
		last := strings.Repeat("a", int(gap/2))
		if gap%2 == 1 {
			last = "\x01" + strings.Repeat("a", int(gap-13)/2)
		}
		vals[len(vals)-1] = last
		fs := keptFields(names, vals)
		exact := pageSize(o, fs, nil, false, nil, 7)
		room, _, all := fill(o, fs, 4<<20)
		if exact.framed() != target || exact.bytes > 3<<20 || !all || room.whole(nil, false, nil, 7) != (target <= frameRoom) {
			t.Fatalf("frame %d of %d, %d bytes: whole %v", exact.framed(), frameRoom, exact.bytes, all && room.whole(nil, false, nil, 7))
		}
	}

	// A long field that passes the least room, between short ones, with the
	// longest cursor: the cut ends before it.
	long := fieldNames(401)
	longValues := slices.Repeat([]string{strings.Repeat("v", 40)}, len(long))
	longValues[200] = strings.Repeat("v", 4000)
	fs := keptFields(long, longValues)
	for budget := pageSize(o, fs[:200], longest, true, []string{wideNote(401, 401)}, elapsedRoom).bytes; budget < pageSize(o, fs[:201], longest, true, nil, 0).bytes; budget += 50 {
		room, m, _ := fill(o, fs, budget)
		k := room.cut(m, longest, len(fs))
		if shown := pageSize(o, fs[:k], longest, true, []string{wideNote(401, k)}, 7); k != 200 || len(m) != 200 || shown.bytes > budget {
			t.Fatalf("budget %d: %d fields shown in %d bytes", budget, k, shown.bytes)
		}
	}

	// The room kept for the elapsed time covers a stream read whose five
	// commands each run into the longest command timeout a connection
	// accepts, 30 s.
	if elapsedRoom < 5*30_000 {
		t.Fatalf("room for an elapsed time of %d ms", elapsedRoom)
	}

	// Short fields up to the most room leave a short tail: the two rooms
	// differ by about maxCursor and the notes, and a field takes 6 bytes or
	// more, so the fields after the first that passes least take less than
	// that difference.
	room := streamRoom(o, "2-0", maxEntryFields, 256<<10)
	apart := room.most.json - room.least.json
	i := 0
	for i < maxEntryFields && room.take(strconv.Itoa(i), "", false) {
		i++
	}
	if i == maxEntryFields || room.count != i || int64(len(room.tail)) > apart/6+2 {
		t.Fatalf("%d fields kept, a tail of %d for rooms %d bytes apart", room.count, len(room.tail), apart)
	}
}

// streamEntry is an entry of a stream as Redis sends it: its ID and the reply
// that holds it.
type streamEntry struct{ id, reply string }

// entryOf returns the entry with this ID whose fields have these names and
// each hold value.
func entryOf(id string, names []string, value string) streamEntry {
	return entryWith(id, names, slices.Repeat([]string{value}, len(names)))
}

// entryWith returns the entry with this ID whose fields have these names and
// these values.
func entryWith(id string, names, values []string) streamEntry {
	pairs := make([]string, 0, 2*len(names))
	for i, n := range names {
		pairs = append(pairs, respBulk(n), respBulk(values[i]))
	}
	return streamEntry{id, respArray(respBulk(id), respArray(pairs...))}
}

// smallEntries returns k entries of one short field, with IDs from first
// down.
func smallEntries(first, k int) []streamEntry {
	out := make([]streamEntry, k)
	for i := range out {
		out[i] = entryOf(fmt.Sprintf("%d-0", first-i), []string{"a"}, "b")
	}
	return out
}

// streamFrom answers stream reads with these entries, newest first: a read
// gets at most COUNT of them, from the first or from after the entry its
// cursor names.
func streamFrom(entries ...streamEntry) *fakeRedis {
	return &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "TYPE":
			return "+stream\r\n"
		case "PTTL":
			return respInt(-1)
		case "XLEN":
			return respInt(len(entries))
		case "XREVRANGE":
			rest := entries
			if from, ok := strings.CutPrefix(args[2], "("); ok {
				rest = entries[slices.IndexFunc(entries, func(e streamEntry) bool { return e.id == from })+1:]
			}
			count, _ := strconv.Atoi(args[5])
			parts := []string{}
			for _, e := range rest[:min(count, len(rest))] {
				parts = append(parts, e.reply)
			}
			return respArray(parts...)
		}
		return ""
	}}
}

// firstID returns the ID of the first entry of a page, or nil when it has
// none.
func firstID(page obj) any {
	if items, _ := page["value"].([]any); len(items) > 0 {
		return items[0].(obj)["id"]
	}
	return nil
}

// A page that goes on past a first entry it shows whole ends with that entry
// instead when the entries after it, or the cursor it then carries, would
// pass the budget, and the call is not refused: the page is then the one
// that limit 1 reads. It shows the entry whole, with a cursor, when that page
// fits, and cut by about as few fields as it takes otherwise, and its cursor
// reads the next entry. The budgets run from under the page of the first
// entry alone to over the whole page, with limit 10 and one or fifteen
// entries after the first, the default limit of 100 and 200 entries after
// it, names that repeat in the first entry, a last name that repeats the
// first, which a cut leaves out with the numbered note, and a first entry of
// one field.
// Each page is measured with an elapsed time of one digit, as a read of the
// fake server takes; a slower read only skips the checks to the byte, and the
// budgets 8 bytes over a page leave room for one of up to nine digits. The
// page that goes on seals its cursor only when it fits without one.
func TestPageThatGoesOnEndsWithTheFirstEntry(t *testing.T) {
	v120 := strings.Repeat("v", 120)
	for _, tc := range []struct {
		names        []string
		value        string
		after, limit int
		// step is the distance between two budgets of the sweep.
		step int
	}{
		{fieldNames(2_000), v120, 1, 10, 19},
		{fieldNames(2_000), v120, 15, 10, 83},
		{fieldNames(200), v120, 1, 10, 5},
		{fieldNames(200), v120, 15, 10, 11},
		{fieldNames(100), v120, 200, 100, 61},
		{slices.Repeat([]string{"f"}, 100), v120, 15, 10, 13},
		{append(fieldNames(199), "f00000"), v120, 15, 10, 11},
		{[]string{"payload"}, strings.Repeat("v", 4_000), 15, 10, 13},
	} {
		entries := append([]streamEntry{entryOf("5000-0", tc.names, tc.value)}, smallEntries(4999, tc.after)...)
		f := streamFrom(entries...)
		total := len(tc.names)
		ks := keptFields(tc.names, slices.Repeat([]string{tc.value}, total))
		// The page that goes on, the page that ends with the first entry
		// whole, as limit 1 reads it, and the page of the first entry alone,
		// each with an elapsed time of one digit; and the page that goes on
		// with null in place of its cursor.
		goes, w, _, _ := streamPage(t, f, tc.limit, 4<<20, false)
		ends, e, _, _ := streamPage(t, f, 1, 4<<20, false)
		alone, a, _, _ := streamPage(t, streamFrom(entries[0]), tc.limit, 4<<20, false)
		w, e, a = w+1-elapsedDigits(goes), e+1-elapsedDigits(ends), a+1-elapsedDigits(alone)
		on := len(goes["value"].([]any))
		if len(shownFields(goes)) != total || len(shownFields(ends)) != total || on != min(tc.limit, len(entries)) || ends["nextCursor"] == nil {
			t.Fatalf("%d fields, %d after: at 4 MiB %d entries, %d and %d fields", total, tc.after, on, len(shownFields(goes)), len(shownFields(ends)))
		}
		bare := w
		if c, ok := goes["nextCursor"].(string); ok {
			bare = w - len(c) - 2 + 4
		}
		budgets := []int{a - 1, a, e - 1, e, e + 8, bare - 1, bare, w - 1, w, w + 8}
		for b := a - 150; b <= w+8; b += tc.step {
			budgets = append(budgets, b)
		}
		kinds := map[string]int{}
		for _, b := range budgets {
			name := fmt.Sprintf("%d fields, %d after, limit %d, budget %d", total, tc.after, tc.limit, b)
			out, n, seals, next := streamPage(t, f, tc.limit, int64(b), true)
			one := elapsedDigits(out) == 1
			items := out["value"].([]any)
			k := len(shownFields(out))
			if len(items) == on {
				if k != total || fmt.Sprint(out["notes"]) != fmt.Sprint(goes["notes"]) || (out["nextCursor"] == nil) != (goes["nextCursor"] == nil) || seals != map[bool]int{false: 0, true: 1}[goes["nextCursor"] != nil] {
					t.Fatalf("%s: %d fields, notes %v, nextCursor %v, %d cursors sealed", name, k, out["notes"], out["nextCursor"], seals)
				}
				kinds["goes on"]++
				continue
			}
			// The page that goes on does not fit: the page ends with the
			// first entry.
			if len(items) != 1 || out["truncated"] != true || out["nextCursor"] == nil || firstID(next) != entries[1].id || one && b >= w {
				t.Fatalf("%s: %d entries, truncated %v, nextCursor %v, the cursor reads %v", name, len(items), out["truncated"], out["nextCursor"], firstID(next))
			}
			if k == total {
				if fmt.Sprint(out["notes"]) != fmt.Sprint(ends["notes"]) {
					t.Fatalf("%s: whole, notes %v", name, out["notes"])
				}
				kinds["ends whole"]++
			} else {
				want := []string{wideNote(total, k)}
				if slices.ContainsFunc(ks[:k], func(f keptField) bool { return f.numbered }) {
					want = append(want, numberedNote)
				}
				if notes, _ := out["notes"].([]string); fmt.Sprint(notes) != fmt.Sprint(want) || one && b >= e {
					t.Fatalf("%s: %d of %d fields, notes %q", name, k, total, notes)
				}
				// One more field would pass the budget, but for the room kept
				// for the elapsed time and the digits of the count.
				if k+1 < total {
					room := fieldSize(ks[k].key, ks[k].value).bytes + 16
					if ks[k].numbered {
						room += int64(len(numberedNote)) + 3
					}
					if int64(b-n) >= room {
						t.Fatalf("%s: %d fields in %d bytes", name, k, n)
					}
				}
				kinds["cut"]++
			}
			if alt, _, _, _ := streamPage(t, f, 1, int64(b), false); one && elapsedDigits(alt) == 1 && (len(shownFields(alt)) != k || fmt.Sprint(alt["notes"]) != fmt.Sprint(out["notes"])) {
				t.Fatalf("%s: %d fields, notes %v; limit 1 reads %d, %v", name, k, out["notes"], len(shownFields(alt)), alt["notes"])
			}
			// Two cursors when the page that goes on fits without its own.
			want := 1
			if goes["nextCursor"] != nil && b >= bare {
				want = 2
				kinds["two cursors"]++
			}
			if one && seals != want {
				t.Fatalf("%s: %d cursors sealed", name, seals)
			}
		}
		if kinds["cut"] == 0 || kinds["goes on"] == 0 || (kinds["ends whole"] == 0) != (e >= w) || (kinds["two cursors"] == 0) != (goes["nextCursor"] == nil) {
			t.Fatalf("%d fields, %d after: alone %d, ends %d, goes on %d bytes; pages %v", total, tc.after, a, e, w, kinds)
		}
	}
}

// A page that goes on past the first entry ends with it when the page would
// pass the frame, where each quote counts once more, even well within the
// budget; it goes on when it fits the frame, to the byte, with the cursor it
// carries. A field of 8,000 quotes takes about 16 KB of the budget and 48 KB
// of the frame, so a first entry of 120 such fields and a second of 20 fit
// the frame of 8 MiB, and with a second of 60 they do not. The page that goes
// on seals no cursor when it passes the frame without one.
func TestPageThatGoesOnEndsWithTheFirstEntryAtTheFrame(t *testing.T) {
	quotes := strings.Repeat(`"`, 8_000)
	first, last := entryOf("3-0", fieldNames(120), quotes), entryOf("1-0", []string{"a"}, "b")
	for _, after := range []int{20, 60} {
		out, n, seals, next := streamPage(t, streamFrom(first, entryOf("2-0", fieldNames(after), quotes), last), 2, 4<<20, true)
		entries, reads := 2, "1-0"
		if after == 60 {
			entries, reads = 1, "2-0"
		}
		if n > 3<<20 || len(out["value"].([]any)) != entries || len(shownFields(out)) != 120 || out["notes"] != nil || seals != 1 || firstID(next) != reads {
			t.Fatalf("%d fields after: %d bytes, %d entries, %d fields, notes %v, %d cursors sealed, the cursor reads %v", after, n, len(out["value"].([]any)), len(shownFields(out)), out["notes"], seals, firstID(next))
		}
	}

	// With a second entry of 54 such fields and one more, the last field
	// takes the frame of the page to the limit, a byte under it and a byte
	// over it: a quote takes 6 bytes of the frame, a letter 2 and a control
	// character 13. The server takes over 10 ms to answer, so that the
	// elapsed time, which takes the place of 0 once the page that goes on is
	// measured, takes two digits or more. The targets allow for the digits
	// of the elapsed time of the first read, which the others about match;
	// each read is checked against the frame its own elapsed time gives the
	// page.
	names := append(fieldNames(54), "z")
	values := append(slices.Repeat([]string{quotes}, 54), "")
	read := func() (obj, int, obj) {
		f := streamFrom(first, entryWith("2-0", names, values), last)
		answer := f.reply
		f.reply = func(args []string) string {
			if args[0] == "XREVRANGE" {
				time.Sleep(15 * time.Millisecond)
			}
			return answer(args)
		}
		out, _, seals, next := streamPage(t, f, 2, 4<<20, true)
		return out, seals, next
	}
	base, _, _ := read()
	frame := measure(base).framed()
	if len(base["value"].([]any)) != 2 || frame > frameRoom-1000 {
		t.Fatalf("%d entries in a frame of %d", len(base["value"].([]any)), frame)
	}
	for _, delta := range []int64{-1, 0, 1} {
		gap := frameRoom + delta - frame
		filler := ""
		if gap%2 != 0 {
			filler, gap = "\x01", gap-13
		}
		values[len(values)-1] = filler + strings.Repeat(`"`, int(gap/6)) + strings.Repeat("a", int(gap%6/2))
		out, seals, next := read()
		// The frame of the page that goes on with the elapsed time of this
		// read.
		goes := frameRoom + delta + 2*int64(elapsedDigits(out)-elapsedDigits(base))
		items := out["value"].([]any)
		switch {
		case len(items) == 2 && measure(out).framed() == goes && seals == 1 && firstID(next) == "1-0":
		case len(items) == 1 && goes > frameRoom && len(shownFields(out)) == 120 && seals == 2 && firstID(next) == "2-0":
		default:
			t.Fatalf("a frame of %d: %d entries, %d fields in a frame of %d, %d cursors sealed, the cursor reads %v", goes, len(items), len(shownFields(out)), measure(out).framed(), seals, firstID(next))
		}
	}
}

// A page that goes on past its first entry carries the notes of the entries
// after it: here the second entry repeats a name, and the page ends before a
// third that would pass maxStreamFields. When that page passes the budget as
// measured, though its fields counted by their least size do not, it ends
// with the first entry instead and carries neither note: the first entry
// repeats no name, and the entry after it fits a page.
func TestPageThatEndsWithTheFirstEntryDropsTheNotesOfTheRest(t *testing.T) {
	f := streamFrom(entryOf("3-0", []string{"a"}, "b"), entryOf("2-0", slices.Repeat([]string{"f"}, 10_000), "v"), entryOf("1-0", fieldNames(10_000), "v"))
	out, n, _, next := streamPage(t, f, 3, 4<<20, true)
	notes, _ := out["notes"].([]string)
	if len(out["value"].([]any)) != 2 || fmt.Sprint(notes) != fmt.Sprint([]string{shortNote, numberedNote}) || firstID(next) != "1-0" {
		t.Fatalf("at 4 MiB: %d entries, notes %q, the cursor reads %v", len(out["value"].([]any)), notes, firstID(next))
	}
	// 10 bytes under that page, whatever digits its elapsed time takes.
	out, _, seals, next := streamPage(t, f, 3, int64(n-10), true)
	if len(out["value"].([]any)) != 1 || len(shownFields(out)) != 1 || out["truncated"] != true || out["notes"] != nil || seals != 2 || firstID(next) != "2-0" {
		t.Fatalf("10 bytes under: %d entries, %d fields, truncated %v, notes %v, %d cursors sealed, the cursor reads %v", len(out["value"].([]any)), len(shownFields(out)), out["truncated"], out["notes"], seals, firstID(next))
	}
}

// A first entry whose ID alone passes the budget leaves no page that shows
// it, so the read is refused rather than ending with the entry.
func TestFirstEntryWhoseIDPassesTheBudgetIsRefused(t *testing.T) {
	f := streamFrom(entryOf(strings.Repeat("1", 5_000), []string{"a"}, "b"), entryOf("1-0", []string{"a"}, "b"))
	r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": 10}, streamLimits)
	defer f.close(ch)
	if _, err := r.get(ch, s, r.cell(streamLimits), 4<<10); err != tooLarge {
		t.Fatal(err)
	}
}

// A first entry of one field whose value, even cut to the cell, does not fit
// the budget shows none of its fields: the page says that the entry has one
// field and shows none, is truncated, and carries a cursor that reads the
// next entry when one follows. A value within the cell that passes the
// budget is cut alike.
func TestFirstEntryOfOneFieldPastTheBudgetIsCut(t *testing.T) {
	for _, value := range []string{strings.Repeat("v", 3*8192), strings.Repeat("v", 6_000)} {
		for _, sh := range everyShape {
			out, n, seals, next := streamPage(t, streamOf([]string{"payload"}, value, sh.alone), sh.limit, 4<<10, true)
			name := fmt.Sprintf("value of %d bytes, %+v", len(value), sh)
			notes, _ := out["notes"].([]string)
			if n > 4<<10 || len(out["value"].([]any)) != 1 || len(shownFields(out)) != 0 || out["truncated"] != true || fmt.Sprint(notes) != fmt.Sprint([]string{wideNote(1, 0)}) {
				t.Fatalf("%s: %d bytes, %d entries, %d fields, truncated %v, notes %q", name, n, len(out["value"].([]any)), len(shownFields(out)), out["truncated"], notes)
			}
			if (out["nextCursor"] != nil) == sh.alone || seals != map[bool]int{false: 1, true: 0}[sh.alone] || !sh.alone && !readsTheLastEntry(next) {
				t.Fatalf("%s: nextCursor %v, %d cursors sealed, the cursor reads %v", name, out["nextCursor"], seals, next["value"])
			}
		}
	}
}
