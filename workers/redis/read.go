package redis

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"github.com/gaterook/grai/internal/worker"
	"maps"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// element returns a reply element for a result: a string cut to cell bytes,
// nil or an integer. The commands whose elements a result shows answer with
// strings, so any other shape, such as a nested array, an error or a map, is
// refused rather than kept whole.
func element(v any, cell int, cut *bool) (any, error) {
	switch x := v.(type) {
	case string:
		return shown(x, cell, cut), nil
	case nil, int64:
		return x, nil
	}
	return nil, mismatch
}

// shown returns a reply string for a result, cut to cell bytes. A kept string
// is always a copy, because it may be part of a larger reply, such as a field
// of an INFO answer.
func shown(s string, cell int, cut *bool) any {
	if len(s) <= cell {
		return rawValue(clip(s, cell))
	}
	*cut = true
	if !utf8.ValidString(s) {
		return obj{"$base64": base64.StdEncoding.EncodeToString([]byte(s[:cell])), "truncatedBytes": len(s) - cell}
	}
	n := keep(s, cell)
	return fmt.Sprintf("%s…‹truncated %d bytes›", s[:n], len(s)-n)
}

// score returns a sorted-set score: a number, or text such as inf that JSON
// cannot hold as a number. RESP2 sends a score as text, RESP3 as a double.
func score(v any, cell int, cut *bool) (any, error) {
	switch x := v.(type) {
	case string:
		if f, err := strconv.ParseFloat(x, 64); err == nil && finite(f) {
			return f, nil
		}
		return shown(x, cell, cut), nil
	case float64:
		switch {
		case math.IsNaN(x):
			return nil, mismatch
		case math.IsInf(x, 1):
			return "inf", nil
		case math.IsInf(x, -1):
			return "-inf", nil
		}
		return x, nil
	}
	return element(v, cell, cut)
}

// keys gives each name of one object, such as a hash, an INFO section or the
// fields of a stream entry, a key of its own. A name longer than cell is cut
// like a value, so the names held while a read goes on stay small, and two
// names can then read the same: the later one gets a number in its cut
// marker, as in "…‹truncated 7 bytes, #2›", so that no value is lost. The
// numbers depend only on the order of the names in the result.
type keys struct {
	cell int
	// repeats keeps a name sent twice as two fields, as a stream entry holds
	// them; elsewhere the second one is the same field again, as a scan may
	// return it, and is skipped.
	repeats bool
	// numbered reports that a name got a number, so that the result can say
	// what the numbers mean: a key such as "f‹#2›" could be a name of its own.
	numbered bool
	taken    map[string]bool
	seen     map[ident]bool
	next     map[string]int
}

// numberedNote says what the numbers that keys gives mean.
const numberedNote = "A name that reads the same as an earlier name of the same object is numbered in the order Redis sent them: ‹#2›, ‹#3› and so on after a whole name, \", #2\" and so on inside the marker of a cut one."

// ident tells one name from another with the same key: a whole name by its
// encoding, a cut one by a digest of all of it, which is never shown.
type ident struct {
	key     string
	encoded bool
	sum     [sha256.Size]byte
}

// key returns the key for name s, or true for a name already given when
// repeats are skipped.
func (k *keys) key(s string, cut *bool) (string, bool) {
	enc := !utf8.ValidString(s)
	id := ident{key: nameKey(s, k.cell, enc, 1), encoded: enc}
	if len(s) > k.cell {
		*cut = true
		id.sum = digest(s)
	}
	if !k.repeats {
		if k.seen[id] {
			return "", true
		}
		if k.seen == nil {
			k.seen = map[ident]bool{}
		}
		k.seen[id] = true
	}
	if k.taken == nil {
		k.taken = map[string]bool{}
	}
	key := id.key
	if k.taken[key] {
		// Numbers already given to this key are skipped at once, so many
		// names with one key cost no more than as many distinct names.
		if k.next == nil {
			k.next = map[string]int{}
		}
		nth := max(k.next[id.key], 2)
		key = nameKey(s, k.cell, enc, nth)
		for k.taken[key] {
			nth++
			key = nameKey(s, k.cell, enc, nth)
		}
		k.next[id.key] = nth + 1
		k.numbered = true
	}
	k.taken[key] = true
	return key, false
}

// nameKey renders name s as an object key: in base64 when it is not UTF-8,
// cut like a value when it is longer than cell, and with its number when an
// earlier name took the same key.
func nameKey(s string, cell int, encoded bool, nth int) string {
	if len(s) <= cell {
		key := strings.Clone(s)
		if encoded {
			key = "base64:" + base64.StdEncoding.EncodeToString([]byte(s))
		}
		if nth > 1 {
			key += fmt.Sprintf("‹#%d›", nth)
		}
		return key
	}
	number := ""
	if nth > 1 {
		number = fmt.Sprintf(", #%d", nth)
	}
	if encoded {
		return fmt.Sprintf("base64:%s…‹truncated %d bytes%s›", base64.StdEncoding.EncodeToString([]byte(s[:cell])), len(s)-cell, number)
	}
	n := keep(s, cell)
	return fmt.Sprintf("%s…‹truncated %d bytes%s›", s[:n], len(s)-n, number)
}

// digest returns the SHA-256 of a name, read in pieces so that a long name is
// not copied whole.
func digest(s string) [sha256.Size]byte {
	h := sha256.New()
	var buf [4096]byte
	for s != "" {
		n := copy(buf[:], s)
		h.Write(buf[:n])
		s = s[n:]
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// millis returns a PTTL reply that is a remaining time, and nil for a key
// without expiry, a missing key or a reply that is not an integer.
func millis(v any) any {
	if n, ok := v.(int64); ok && n >= 0 {
		return n
	}
	return nil
}
func field(v any) string {
	s := text(v)
	if !utf8.ValidString(s) {
		return "base64:" + base64.StdEncoding.EncodeToString([]byte(s))
	}
	return s
}

func (r request) cursor(ch channel, s worker.Session, typ string, next string) (string, error) {
	prefix, purpose, key, hashField, position := "rgc.", "redis.get", r.key, "k", "o"
	if r.tool == "redis_scan" {
		prefix, purpose, key, hashField, position = "rsc.", "redis.scan", text(r.payload["pattern"]), "p", "r"
	}
	hash := sha256.Sum256([]byte(key))
	binding := obj{"v": 1, "c": fmt.Sprintf("%s/database/%d", r.conn.ID, r.Connection.Database), hashField: fmt.Sprintf("%x", hash[:8])}
	if typ != "" {
		binding["t"] = typ
	}
	if next != "" {
		binding[position] = next
		h, e := s.Seal(ch.ctx, purpose, raw(binding), 86400)
		if e != nil {
			return "", bad
		}
		return prefix + h, nil
	}
	if r.args["cursor"] == nil {
		return "", nil
	}
	data, e := s.Open(ch.ctx, purpose, strings.TrimPrefix(text(r.args["cursor"]), prefix))
	var d obj
	if e != nil || decode(data, &d) != nil {
		return "", bad
	}
	pos := text(d[position])
	delete(d, position)
	if pos == "" || string(raw(d)) != string(raw(binding)) {
		return "", bad
	}
	return pos, nil
}

func (r request) get(ch channel, s worker.Session, cell int, budget int64) (obj, error) {
	start := time.Now()
	return r.getWithElapsed(ch, s, cell, budget, func() int64 { return time.Since(start).Milliseconds() })
}

func (r request) getWithElapsed(ch channel, s worker.Session, cell int, budget int64, elapsed func() int64) (obj, error) {
	k := r.key
	v, e := ch.do("TYPE", k)
	if e != nil {
		return nil, e
	}
	typ := clip(text(v), maxLabel)
	pos, e := r.cursor(ch, s, typ, "")
	if e != nil {
		return nil, e
	}
	o := obj{"key": r.payload["key"], "type": typ, "exists": typ != "none", "ttlMs": nil, "memoryBytes": nil, "length": nil, "returned": 0, "truncated": false, "nextCursor": nil}
	if r.payload["encoding"] == "base64" {
		o["encoding"] = "base64"
	}
	if len(r.Connection.Databases) > 0 {
		o["database"] = r.Connection.Database
	}
	if typ == "none" {
		o["elapsedMs"] = elapsed()
		return o, nil
	}
	ttl, e := ch.do("PTTL", k)
	if e != nil {
		return nil, e
	}
	o["ttlMs"] = millis(ttl)
	o["persistent"] = o["ttlMs"] == nil
	// Keep only an integer: the answer is held while the read goes on.
	mem, _ := ch.do("MEMORY", "USAGE", k)
	if n, ok := mem.(int64); ok {
		o["memoryBytes"] = n
	}
	lengthOp := map[string]string{"string": "STRLEN", "hash": "HLEN", "list": "LLEN", "set": "SCARD", "zset": "ZCARD", "stream": "XLEN"}[typ]
	length := 0
	if lengthOp != "" {
		n, e := ch.do(lengthOp, k)
		if e != nil {
			return nil, e
		}
		length = number(n, 0)
		o["length"] = length
	}
	n := r.limit
	next := ""
	// A cursor sealed early, while the page was read, and the position it
	// reads on from.
	early, earlyAt := "", ""
	measuredMs := int64(-1)
	cut, numbered := false, false
	notes := []string{}
	count := 0
	items := []any{}
	fields := obj{}
	limit := r.Advanced.MaxValueKB * 1024
	// The elements kept so far, by their least size in JSON: a read that
	// passes the budget would be refused anyway, so it stops there.
	used := tally{budget: budget}
	switch typ {
	case "string":
		end := limit - 1
		if length > limit {
			// Three bytes more let the cut end before a character that does
			// not fit, rather than inside it.
			end = limit + 2
		}
		value, e := ch.do("GETRANGE", k, 0, end)
		if e != nil {
			return nil, e
		}
		switch x := value.(type) {
		case nil:
		case string:
			if len(x) > limit {
				// Text stays text when cut at a character; other bytes are
				// shown in base64, where any cut will do.
				value = x[:limit]
				if t := clip(x, limit); utf8.ValidString(t) {
					value = t
				}
				cut = true
			}
		default:
			return nil, mismatch
		}
		o["value"] = rawValue(value)
		cut = cut || length > limit
		count = 1
	case "hash", "set":
		if pos == "" {
			pos = "0"
		}
		verb := "SSCAN"
		step := 1
		if typ == "hash" {
			verb = "HSCAN"
			step = 2
		}
		names := keys{cell: cell}
		for i := 0; i < 50 && count < n; i++ {
			// COUNT is a hint, so a batch cut to a tenth of it reads on from
			// its cursor as any batch does. A small hash or set in a compact
			// encoding comes whole whatever it says.
			reply, _, e := ch.sized(max(1, n-count), func(hint int) []any { return []any{verb, k, pos, "COUNT", hint} })
			if e != nil {
				return nil, e
			}
			parts := arr(reply)
			if len(parts) != 2 {
				return nil, refused
			}
			pos = text(parts[0])
			rows := arr(parts[1])
			for len(rows) >= step {
				if count == n {
					cut = true
					break
				}
				size := 0
				if step == 2 {
					f, ok := rows[0].(string)
					if !ok {
						return nil, mismatch
					}
					// A scan may return a field twice: it is shown once.
					if key, again := names.key(f, &cut); !again {
						value, e := element(rows[1], cell, &cut)
						if e != nil {
							return nil, e
						}
						fields[key] = value
						count++
						size = len(key) + 3 + weight(value)
					}
				} else {
					value, e := element(rows[0], cell, &cut)
					if e != nil {
						return nil, e
					}
					items = append(items, value)
					count++
					size = weight(value)
				}
				if e := used.add(size); e != nil {
					return nil, e
				}
				rows = rows[step:]
			}
			if pos == "0" {
				break
			}
		}
		if pos != "0" {
			next = pos
		}
		numbered = names.numbered
		if typ == "hash" {
			o["value"] = fields
		} else {
			o["value"] = items
		}
	case "list", "zset":
		offset := 0
		if pos != "" {
			offset, e = strconv.Atoi(pos)
			if e != nil || offset < 0 || offset > 1<<60 {
				return nil, bad
			}
		}
		// A page cut to a tenth of the elements ends with a cursor to the
		// next one, as any page that does not reach the end of the key does.
		reply, _, e := ch.sized(n, func(n int) []any {
			if typ == "zset" {
				return []any{"ZRANGE", k, offset, offset + n - 1, "WITHSCORES"}
			}
			return []any{"LRANGE", k, offset, offset + n - 1}
		})
		if e != nil {
			return nil, e
		}
		rows := arr(reply)
		for len(rows) > 0 {
			val, e := element(rows[0], cell, &cut)
			if e != nil {
				return nil, e
			}
			rows = rows[1:]
			if typ == "zset" {
				if len(rows) == 0 {
					return nil, refused
				}
				number, e := score(rows[0], cell, &cut)
				if e != nil {
					return nil, e
				}
				val = obj{"member": val, "score": number}
				rows = rows[1:]
			}
			items = append(items, val)
			if e := used.add(weight(val)); e != nil {
				return nil, e
			}
		}
		count = len(items)
		o["value"] = items
		if count > 0 && offset+count < length {
			next = strconv.Itoa(offset + count)
		}
	case "stream":
		// Return the time used to size the selected page. Sampling it again
		// after the fit check can add a digit and push the page over budget.
		measureElapsed := func() int64 {
			measuredMs = elapsed()
			return measuredMs
		}
		end := "+"
		if pos != "" {
			if !streamID.MatchString(pos) {
				return nil, bad
			}
			end = "(" + pos
		}
		// One entry more than the page shows tells whether entries follow. A
		// page cut to a tenth of the entries is the page of that limit.
		reply, asked, e := ch.sized(n, func(n int) []any { return []any{"XREVRANGE", k, end, "-", "COUNT", n + 1} })
		if e != nil {
			return nil, e
		}
		n = asked
		rows := arr(reply)
		more, short, wide, full := len(rows) > n, false, false, false
		// The fields kept on this page. The first entry may hold more than
		// the page keeps, up to maxEntryFields, as a page starts at an entry
		// and a later page could not show the rest. For the same reason, the
		// first entry is shown whole whenever a page that shows it whole fits
		// the response budget and the frame: the page goes on past the entry
		// when the entries it would hold after it fit as well, and ends with
		// it otherwise. Only when no such page fits is the entry cut where its
		// fields stop fitting, and the page ends with it.
		kept, firstTotal, firstKept := 0, 0, 0
		var room entryRoom
		// What the page needs to end with the first entry after all, should
		// the entries after it pass the budget or the frame: the fields and
		// the ID of that entry, and whether its names are numbered.
		var firstFields obj
		firstID, firstNumbered, dropped := "", false, false
	entries:
		for _, v := range rows[:min(n, len(rows))] {
			entry := arr(v)
			if len(entry) != 2 {
				return nil, refused
			}
			vals := arr(entry[1])
			first := len(items) == 0
			if !first && kept+len(vals)/2 > maxStreamFields {
				// The page ends before an entry whose fields do not fit, and
				// the next page starts with it.
				more, short = true, true
				break
			}
			id, e := element(entry[0], cell, &cut)
			if e != nil {
				return nil, e
			}
			// {"fields":,"id":} around the fields and the ID. Once the
			// entries after the first pass the budget, the page ends with
			// the first entry instead.
			if e := used.add(weight(id) + 17); e != nil {
				if first {
					return nil, e
				}
				dropped = true
				break
			}
			if first {
				firstTotal = len(vals) / 2
				room = streamRoom(o, id, firstTotal, budget)
			}
			// An entry keeps every field it was given, even under one name.
			names := keys{cell: cell, repeats: true}
			// Sized at once: a map of tens of thousands of fields that grows
			// copies itself several times.
			m := make(obj, min(len(vals)/2, maxEntryFields))
			stopped := false
			for ; len(vals) > 1; vals = vals[2:] {
				if kept == maxEntryFields {
					// Only a first entry gets here: a later one fits the page.
					cut, wide = true, true
					break
				}
				f, ok := vals[0].(string)
				if !ok {
					return nil, mismatch
				}
				was := names.numbered
				key, _ := names.key(f, &cut)
				value, e := element(vals[1], cell, &cut)
				if e != nil {
					return nil, e
				}
				if first && !room.take(key, value, names.numbered && !was) {
					// No page can show this field, so the entry is cut, and
					// the cut says whether a name it shows is numbered.
					stopped = true
					break
				}
				kept++
				m[key] = value
				if e := used.add(len(key) + 3 + weight(value)); e != nil {
					if first {
						return nil, e
					}
					dropped = true
					break entries
				}
			}
			if first && firstTotal > 0 {
				// A page that shows this entry whole ends with it when it
				// shows one entry, or when the next entry would pass
				// maxStreamFields, which the short note then says; it then
				// carries a cursor when entries follow. A page that cuts the
				// entry ends with it too. Otherwise the entry is kept whole
				// when the page that shows it alone, with no cursor, fits, as
				// every other page that shows it whole is longer; when entries
				// follow, the page then goes on past it, and ends with it
				// after all should they not fit.
				over := n > 1 && len(rows) > 1 && kept+entryFields(rows[1]) > maxStreamFields
				ends := len(rows) > 1 && (n == 1 || over)
				carried := []string{}
				if over {
					carried = append(carried, shortNote)
				}
				if wide {
					carried = append(carried, wideNote(firstTotal, kept))
				}
				if names.numbered {
					carried = append(carried, numberedNote)
				}
				// The cursor is sealed only for a page that carries it.
				whole := !stopped
				if whole && !ends {
					whole = room.whole(nil, cut, carried, measureElapsed())
				}
				var c any
				if len(rows) > 1 && (ends || !whole) {
					if early, e = r.cursor(ch, s, typ, text(entry[0])); e != nil {
						return nil, e
					}
					c, earlyAt = early, text(entry[0])
				}
				if whole && ends {
					whole = room.whole(c, true, carried, measureElapsed())
				}
				if !whole {
					kept = room.cut(m, c, firstTotal)
					names.numbered = room.numbered >= 0 && room.numbered < kept
					cut, wide, full = true, true, true
				}
			}
			if first {
				firstKept, firstFields, firstID, firstNumbered = kept, m, text(entry[0]), names.numbered
			}
			numbered = numbered || names.numbered
			items = append(items, obj{"id": id, "fields": m})
			pos = text(entry[0])
			if full {
				more = len(rows) > 1
				break
			}
		}
		if len(items) > 1 && !dropped {
			// The page goes on past the first entry: it is measured as the
			// call returns it, within the budget. It is measured first with
			// null for the cursor and no time taken, as a sealed cursor and
			// the time taken only make it longer, so that a cursor is sealed
			// only for a page that fits without one. The cursor and the time
			// taken by then take their places once it is measured, as
			// measuring a long page takes a while.
			page := maps.Clone(o)
			page["value"], page["returned"], page["supported"] = items, len(items), true
			page["truncated"], page["nextCursor"], page["elapsedMs"] = cut || more, nil, int64(0)
			carried := []string{}
			if short {
				carried = append(carried, shortNote)
			}
			if numbered {
				carried = append(carried, numberedNote)
			}
			if len(carried) > 0 {
				page["notes"] = carried
			}
			measured := measureTo(page, budget)
			if more && measured.bytes <= budget && measured.framed() <= frameRoom {
				if early, e = r.cursor(ch, s, typ, pos); e != nil {
					return nil, e
				}
				earlyAt = pos
				measured = instead(measured, nil, early)
			}
			measured = instead(measured, int64(0), measureElapsed())
			dropped = measured.bytes > budget || measured.framed() > frameRoom
		}
		if dropped {
			// The entries after the first pass the budget or the frame, so
			// the page ends with the first entry, decided as on any page that
			// ends with it, the page that limit 1 reads: it carries the
			// cursor that reads the next entry, and shows the entry whole
			// when it fits, cut otherwise.
			items, pos, more, short, numbered = items[:1], firstID, true, false, firstNumbered
			if early, e = r.cursor(ch, s, typ, pos); e != nil {
				return nil, e
			}
			earlyAt = pos
			carried := []string{}
			if numbered {
				carried = append(carried, numberedNote)
			}
			if firstTotal > 0 && !room.whole(early, true, carried, measureElapsed()) {
				firstKept = room.cut(firstFields, early, firstTotal)
				numbered = room.numbered >= 0 && room.numbered < firstKept
				cut, wide = true, true
			}
		}
		if more {
			next = pos
		}
		if short {
			notes = append(notes, shortNote)
		}
		if wide {
			notes = append(notes, wideNote(firstTotal, firstKept))
		}
		count = len(items)
		o["value"] = items
	case "ReJSON-RL":
		if number(o["memoryBytes"], 0) > limit {
			cut = true
			break
		}
		value, e := ch.do("JSON.GET", k)
		if e != nil {
			return nil, e
		}
		if len(text(value)) > limit {
			cut = true
			break
		}
		if value != nil {
			if decode([]byte(text(value)), &value) != nil {
				return nil, refused
			}
			count = 1
		}
		o["value"] = value
	}
	switch {
	case next != "" && next == earlyAt:
		o["nextCursor"] = early
	case next != "":
		o["nextCursor"], e = r.cursor(ch, s, typ, next)
		if e != nil {
			return nil, e
		}
	}
	_, o["supported"] = o["value"]
	o["returned"] = count
	o["truncated"] = cut || next != ""
	if numbered {
		notes = append(notes, numberedNote)
	}
	if len(notes) > 0 {
		o["notes"] = notes
	}
	if measuredMs < 0 {
		measuredMs = elapsed()
	}
	o["elapsedMs"] = measuredMs
	return o, nil
}

func (r request) scan(ch channel, s worker.Session, cell int) (obj, error) {
	start := time.Now()
	pos, e := r.cursor(ch, s, text(r.payload["type"]), "")
	if e != nil {
		return nil, e
	}
	if pos == "" {
		pos = "0"
	}
	keys := []any{}
	iterations := 0
	cut, shortened := false, false
	for iterations < 50 && time.Since(start) < 2*time.Second {
		iterations++
		r.cmd[1] = pos
		// r.cmd is SCAN cursor MATCH pattern COUNT hint, then TYPE and a type
		// at times; a batch cut to a tenth of the hint reads on from its
		// cursor as any batch does.
		reply, _, e := ch.sized(r.limit, func(hint int) []any { r.cmd[5] = hint; return r.cmd })
		if e != nil {
			return nil, e
		}
		parts := arr(reply)
		if len(parts) != 2 {
			return nil, refused
		}
		pos = text(parts[0])
		for _, v := range arr(parts[1]) {
			key, ok := v.(string)
			if !ok || !r.allowed(key) {
				continue
			}
			if len(keys) == r.limit {
				cut = true
				break
			}
			// The rows hold a copy of at most cell bytes of each key, so the
			// keys of earlier batches do not keep their replies alive.
			shown := clip(key, cell)
			row := obj{"key": shown}
			if !utf8.ValidString(key) {
				row["encoding"] = "base64"
				row["key"] = base64.StdEncoding.EncodeToString([]byte(shown))
			}
			if len(shown) < len(key) {
				row["truncatedBytes"] = len(key) - len(shown)
				shortened = true
			}
			if flag(r.payload["details"]) {
				t, e := ch.do("TYPE", key)
				if e != nil {
					return nil, e
				}
				row["type"] = label(t)
				ttl, e := ch.do("PTTL", key)
				if e != nil {
					return nil, e
				}
				row["ttlMs"] = millis(ttl)
			}
			keys = append(keys, row)
		}
		if pos == "0" || len(keys) >= r.limit {
			break
		}
	}
	out := obj{"pattern": r.payload["pattern"], "type": r.payload["type"], "keys": keys, "returned": len(keys), "iterations": iterations, "nextCursor": nil, "complete": pos == "0" && !cut, "keyListsApply": r.filters(), "elapsedMs": time.Since(start).Milliseconds()}
	if len(r.Connection.Databases) > 0 {
		out["database"] = r.Connection.Database
	}
	if pos != "0" {
		out["nextCursor"], e = r.cursor(ch, s, text(r.payload["type"]), pos)
	}
	notes := []string{}
	if cut {
		notes = append(notes, "The server returned more keys in one batch than the current limit.")
	}
	if shortened {
		notes = append(notes, fmt.Sprintf("Key names longer than %d bytes are cut; truncatedBytes counts the bytes left out.", cell))
	}
	if len(notes) > 0 {
		out["truncated"] = true
		out["notes"] = notes
	}
	return out, e
}

const (
	// maxInfoFields bounds the fields kept from one INFO section; a real
	// section holds about a hundred at most.
	maxInfoFields = 1024
	// maxInfoItems bounds the items kept from one name=value list, such as
	// keys=3,expires=0 of a db line; a real list holds a few.
	maxInfoItems = 64
	// maxInfoLists bounds the replica lines of the replication section read
	// as name=value lists; later ones stay text. Keyspace has one line per
	// selected database, and maxInfoFields bounds those.
	maxInfoLists = 64
	// maxInfoListItems bounds the name=value items one redis_info call keeps
	// in lists. Real servers write a few items per database and replica, so
	// all 1024 databases with their replicas stay well within it.
	maxInfoListItems = 16384
	// maxStreamFields bounds the fields one page of a stream keeps across its
	// entries, unless its first entry alone holds more, as maxEntryFields
	// allows. A kept field costs a map entry and its key, many times the few
	// bytes a short field takes in JSON, so the response budget alone lets a
	// page of small fields cost tens of times its size.
	maxStreamFields = 16384
	// maxEntryFields bounds the fields of the first entry of a page, which may
	// pass maxStreamFields so that a wide entry is still shown whole. Fields
	// past it cannot be read, so it is far above what applications write. The
	// fields of an entry that holds this many take about 20 MiB, and a whole
	// call, with the reply go-redis keeps, allocates about 27 to 44 MiB.
	maxEntryFields = 65536
	// maxCursor is the longest cursor a call accepts.
	maxCursor = 8192
)

// shortNote says that a page of a stream ends before an entry whose fields
// do not fit what the page keeps.
var shortNote = fmt.Sprintf("A page of a stream keeps at most %d fields, unless its first entry alone holds more, so this one ends early; nextCursor reads the next entries.", maxStreamFields)

// wideNote says that the first entry of a page shows only some of its fields.
func wideNote(fields, kept int) string {
	return fmt.Sprintf("A stream entry has %d fields; only the first %d are shown, and redis_get cannot read the rest.", fields, kept)
}

// longestCursor takes as much room as the longest cursor a later call
// accepts.
var longestCursor = strings.Repeat("c", maxCursor)

// elapsedRoom is the elapsed time that a page cutting a stream entry keeps
// room for. It is far longer than a call takes, as each Redis command times
// out within 30 seconds; a call that took longer would be refused by encode,
// never sent past the budget.
const elapsedRoom int64 = 999_999_999

// entryFields returns how many fields a stream entry of a reply holds, or 0
// when it is not an entry, which the read then refuses.
func entryFields(v any) int {
	if entry := arr(v); len(entry) == 2 {
		return len(arr(entry[1])) / 2
	}
	return 0
}

// fieldSize returns what a field takes in an object: its name and its value,
// a colon and a comma. The name is measured as text, not as a value, so that
// it is not copied to the heap.
func fieldSize(key string, value any) size {
	m := meter{most: math.MaxInt64}
	m.text(key)
	m.add(value)
	return size{m.bytes + 2, m.marks}
}

// instead returns the size of a value that measured s once v takes the place
// of was in it.
func instead(s size, was, v any) size {
	a, b := measure(was), measure(v)
	return size{s.bytes - a.bytes + b.bytes, s.marks - a.marks + b.marks}
}

// entryRoom decides how many fields of the first entry of a stream page are
// shown within the response budget and the frame. A later page cannot show
// the rest, so the entry is shown whole whenever a page that shows it whole
// fits, whether that page goes on past the entry or ends with it, and cut
// only when none does. Its fields are read while they fit the most room any
// page gives them, so that what is kept stays within the budget, and the
// decision is taken once they are all read; a page that goes on decides
// again, for the page that ends with the entry, when the entries after it
// do not fit.
type entryRoom struct {
	// page is the page without the fields of the entry, measured with the
	// cursor, notes and elapsed time of each page it may become.
	page   obj
	budget int64
	// most is what the fields kept leave of the room on a page with no note
	// and no cursor, the most a page gives them. least is what they leave of
	// the room on a page that cuts the entry with both of its notes, the
	// longest cursor and elapsedRoom, which no page that cuts the entry has
	// less of; past is set once a field does not fit it.
	most, least share
	past        bool
	// sum is the size of the fields kept, and count their number.
	sum   size
	count int
	// tail lists the last field kept within least and every field kept after
	// it: the fields that a page cutting the entry may leave out. It stays
	// short, as the two rooms differ by about maxCursor and the notes.
	tail []entryField
	// numbered is how many fields were kept before the first whose name got a
	// number, or -1.
	numbered int
}

// entryField is a field of the tail: its key and what it takes in the page.
type entryField struct {
	key  string
	size size
}

// streamRoom returns the room of the fields of the first entry of a page,
// with this ID and this many fields, in a result that holds o so far.
func streamRoom(o obj, id any, fields int, budget int64) entryRoom {
	page := maps.Clone(o)
	page["value"] = []any{obj{"id": id, "fields": obj{}}}
	page["returned"], page["truncated"], page["supported"] = 1, true, true
	page["elapsedMs"], page["nextCursor"] = int64(0), nil
	e := entryRoom{page: page, budget: budget, numbered: -1}
	e.most = e.room()
	page["elapsedMs"], page["nextCursor"] = elapsedRoom, longestCursor
	page["notes"] = []string{wideNote(fields, fields), numberedNote}
	e.least = e.room()
	return e
}

// room returns the room that the page as it stands leaves the fields of the
// entry. The fields hold one comma fewer than fieldSize counts, so an entry
// with fields takes one byte less than their sizes add up to.
func (e *entryRoom) room() share {
	n := measure(e.page)
	return share{e.budget - n.bytes + 1, frameRoom - n.framed() + 2}
}

// take keeps a field of the entry, whose name is the first of the entry to
// get a number when numbered is set. It reports false, keeping nothing, when
// the field does not fit the most room, as no page can then show it.
func (e *entryRoom) take(key string, value any, numbered bool) bool {
	need := fieldSize(key, value)
	if !e.most.holds(need) {
		return false
	}
	e.most = e.most.less(need)
	f := entryField{key, need}
	if !e.past && e.least.holds(need) {
		e.least = e.least.less(need)
		e.tail = append(e.tail[:0], f)
	} else {
		e.past = true
		e.tail = append(e.tail, f)
	}
	if numbered {
		e.numbered = e.count
	}
	e.sum = size{e.sum.bytes + need.bytes, e.sum.marks + need.marks}
	e.count++
	return true
}

// whole reports whether the page shows every field kept when it carries this
// cursor, truncation, notes and elapsed time.
func (e *entryRoom) whole(cursor any, truncated bool, notes []string, elapsed int64) bool {
	e.page["nextCursor"], e.page["truncated"], e.page["elapsedMs"] = cursor, truncated, elapsed
	delete(e.page, "notes")
	if len(notes) > 0 {
		e.page["notes"] = notes
	}
	return e.room().holds(e.sum)
}

// cut removes from m the fields kept that a page ending with the cut entry
// has no room for, and returns how many fields it shows. That page carries
// this cursor, the wide note, the numbered note once a name it shows is
// numbered, and room for elapsedRoom. The fields before the tail fit it, as
// they fit least, and at least one of the fields of the entry is left out, so
// that the wide note is true.
func (e *entryRoom) cut(m obj, cursor any, fields int) int {
	e.page["nextCursor"], e.page["truncated"], e.page["elapsedMs"] = cursor, true, elapsedRoom
	e.page["notes"] = []string{wideNote(fields, fields)}
	plain := e.room()
	e.page["notes"] = []string{wideNote(fields, fields), numberedNote}
	numbered := e.room()
	k, sum := e.count-len(e.tail), e.sum
	for _, f := range e.tail {
		sum = size{sum.bytes - f.size.bytes, sum.marks - f.size.marks}
	}
	tail := e.tail
	for ; len(tail) > 0 && k+1 < fields; tail = tail[1:] {
		room := plain
		if e.numbered >= 0 && e.numbered <= k {
			room = numbered
		}
		next := size{sum.bytes + tail[0].size.bytes, sum.marks + tail[0].size.marks}
		if !room.holds(next) {
			break
		}
		k, sum = k+1, next
	}
	for _, f := range tail {
		delete(m, f.key)
	}
	return k
}

// infoField returns the value of one field of an INFO answer, or "".
func infoField(s, name string) string {
	for s != "" {
		var line string
		line, s, _ = strings.Cut(s, "\n")
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), name+":"); ok {
			return v
		}
	}
	return ""
}

// database returns the database of a keyspace line, written as Redis writes
// it: db0 to db1023, with no sign and no leading zero, so that each database
// has one line.
func database(k string) (int, bool) {
	d, ok := strings.CutPrefix(k, "db")
	if !ok || d == "" || len(d) > 4 || len(d) > 1 && d[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return 0, false
		}
		n = n*10 + int(d[i]-'0')
	}
	return n, n < 1024
}

func scalar(v string) any {
	if n, e := strconv.ParseInt(v, 10, 64); e == nil {
		if n >= -9007199254740991 && n <= 9007199254740991 {
			return n
		}
		return v
	}
	if strings.Contains(v, ".") {
		if f, e := strconv.ParseFloat(v, 64); e == nil && finite(f) {
			return f
		}
	}
	return v
}

// infoValue returns an INFO value as a number when it is one, and otherwise
// as text cut to cell bytes.
func infoValue(v string, cell int, cut *bool) any {
	x := scalar(v)
	if s, ok := x.(string); ok {
		return shown(s, cell, cut)
	}
	return x
}

// listed reports whether field k of an INFO section is where real servers
// write a name=value list: a database line of keyspace, such as
// db0:keys=3,expires=0, or a replica line of replication, such as
// slave0:ip=10.0.0.2,port=6380,state=online. Such text elsewhere stays text,
// so that a server cannot turn every line of every section into a list.
func listed(section, k string) bool {
	switch section {
	case "keyspace":
		_, ok := database(k)
		return ok
	case "replication":
		n, ok := strings.CutPrefix(k, "slave")
		return ok && n != "" && strings.Trim(n, "0123456789") == ""
	}
	return false
}

// items reads a name=value list, such as keys=3,expires=0 of a db line. It
// returns the least size of the list in JSON, and whether the list holds
// more items than it keeps.
func items(v string, cell int, cut *bool) (obj, int, bool) {
	list := obj{}
	size, read := 2, 0
	for v != "" {
		var item string
		item, v, _ = strings.Cut(v, ",")
		n, x, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if read == maxInfoItems {
			return list, size, true
		}
		read++
		// Real servers send a few short, distinct names, so the key of a name
		// alone tells a repeat, and its first value is kept: a map of the
		// names seen would cost more than the list. Two long names that read
		// the same once cut, or a name that is not UTF-8 and one written like
		// its base64 form, count as one.
		if len(n) > cell {
			*cut = true
		}
		key := nameKey(n, cell, !utf8.ValidString(n), 1)
		if _, again := list[key]; again {
			continue
		}
		value := infoValue(x, cell, cut)
		list[key] = value
		size += len(key) + 3 + weight(value)
	}
	return list, size, false
}

// infoCall is what the sections of one redis_info call share.
type infoCall struct {
	// used adds up the fields kept so far by their least size in JSON: once
	// they pass the budget, the result would be refused, so no more sections
	// are read.
	used tally
	// items is how many more name=value items the lists of the call keep. An
	// item costs a map entry and its key, many times its few bytes of JSON,
	// so once they are spent, later lists are shown as text.
	items         int
	cut, numbered bool
	notes         []string
}

// section reads the fields of one INFO answer line by line. A slice of its
// lines, or a map of all its fields first, would cost many times the answer
// when it holds many short lines.
func (r request) section(section, s string, cell int, c *infoCall) (obj, error) {
	var selected [1024]bool
	selected[r.Connection.Database] = true
	for _, db := range r.Connection.Databases {
		selected[db] = true
	}
	m := obj{}
	names := keys{cell: cell}
	read, lists, long, more := 0, 0, false, false
	// A section reads only as many lists as a real server writes there.
	most := maxInfoLists
	if section == "keyspace" {
		most = maxInfoFields
	}
	for s != "" {
		var line string
		line, s, _ = strings.Cut(s, "\n")
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if section == "keyspace" {
			if db, ok := database(k); !ok || !selected[db] {
				continue
			}
		}
		if read == maxInfoFields {
			c.cut = true
			c.notes = append(c.notes, fmt.Sprintf("INFO %s has more than %d fields; only the first %d are shown.", section, maxInfoFields, maxInfoFields))
			break
		}
		read++
		key, again := names.key(k, &c.cut)
		if again {
			continue
		}
		var value any
		size := 0
		if listed(section, k) && strings.Contains(v, "=") {
			// A list is read only while a whole one still fits the items left.
			if lists == most || c.items < maxInfoItems {
				more = true
			} else if list, n, over := items(v, cell, &c.cut); len(list) > 0 {
				value, size = list, n
				long = long || over
				lists++
				c.items -= len(list)
			}
		}
		if value == nil {
			value = infoValue(v, cell, &c.cut)
			size = weight(value)
		}
		m[key] = value
		if e := c.used.add(len(key) + 3 + size); e != nil {
			return nil, e
		}
	}
	if long {
		c.cut = true
		c.notes = append(c.notes, fmt.Sprintf("INFO %s has name=value lists of more than %d items; only the first %d of each are shown.", section, maxInfoItems, maxInfoItems))
	}
	if more {
		c.notes = append(c.notes, fmt.Sprintf("INFO %s has more name=value lists than are read as objects; the rest are shown as text.", section))
	}
	c.numbered = c.numbered || names.numbered
	return m, nil
}

func (r request) info(ch channel, cell int, budget int64) (obj, error) {
	start := time.Now()
	data := obj{}
	c := infoCall{used: tally{budget: budget}, items: maxInfoListItems, notes: []string{}}
	for _, v := range arr(r.payload["sections"]) {
		section := text(v)
		reply, e := ch.do("INFO", section)
		if e != nil {
			return nil, e
		}
		m, e := r.section(section, text(reply), cell, &c)
		if e != nil {
			return nil, e
		}
		data[section] = m
	}
	if c.numbered {
		c.notes = append(c.notes, numberedNote)
	}
	// DBSIZE is a count: it is kept only as an integer, and keys is null
	// when the server does not allow or does not give one.
	out := obj{"database": r.Connection.Database, "sections": data, "keys": nil}
	if n, e := ch.do("DBSIZE"); e == nil {
		if keys, ok := n.(int64); ok {
			out["keys"] = keys
		}
	}
	if c.cut {
		out["truncated"] = true
	}
	if len(c.notes) > 0 {
		out["notes"] = c.notes
	}
	out["elapsedMs"] = time.Since(start).Milliseconds()
	return out, nil
}
