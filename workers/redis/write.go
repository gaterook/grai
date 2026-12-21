package redis

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var streamID = regexp.MustCompile("^[0-9]{1,20}-[0-9]{1,20}$")

func (r request) check(fields string) error {
	allowed := strings.Fields("connection tool note database " + fields)
	for name := range r.args {
		if !slices.Contains(allowed, name) {
			return bad
		}
	}
	if tool, ok := r.args["tool"]; ok && tool != r.tool {
		return bad
	}
	return nil
}
func (r *request) planWrite() error {
	a, p := r.args, r.payload
	verb := strings.ToUpper(strings.TrimPrefix(r.tool, "redis_"))
	r.cmd = []any{verb, r.key}
	fields := "key encoding "
	size := r.Advanced.MaxValueKB * 1024
	if v, ok := a["encoding"]; ok && v != "base64" && v != "utf8" {
		return bad
	}
	if p["encoding"] == "utf8" {
		delete(p, "encoding")
	}
	ttl := number(a["ttlMs"], 0)
	if a["ttlMs"] != nil && (ttl < 1 || ttl > 2147483647000) {
		return bad
	}
	for _, k := range []string{"ttlMs", "maxLen", "by", "count"} {
		if x, ok := a[k]; ok {
			if _, yes := x.(json.Number); !yes {
				return bad
			}
		}
	}
	switch verb {
	case "RENAME":
		fields += "destination"
		dest, e := r.keyFor(text(a["destination"]))
		if e != nil {
			return e
		}
		if dest == r.key {
			return bad
		}
		r.cmd = []any{"RENAMENX", r.key, dest}
	case "SET", "PUBLISH":
		field := "value"
		fields += "value valueEncoding condition keepTtl ttlMs"
		if verb == "PUBLISH" {
			field = "message"
			fields = "channel encoding message messageEncoding"
		}
		enc := field + "Encoding"
		if _, ok := a[enc]; !ok {
			p[enc] = "utf8"
		} else if a[enc] != "utf8" && a[enc] != "base64" {
			return bad
		}
		s, ok := a[field].(string)
		if !ok {
			return bad
		}
		val, e := binary(s, text(p[enc]))
		if e != nil || len(val) > size {
			return bad
		}
		r.cmd = append(r.cmd, val)
		if verb == "SET" {
			if _, ok := p["condition"]; !ok {
				p["condition"] = "always"
			}
			switch p["condition"] {
			case "always":
			case "NX", "XX":
				r.cmd = append(r.cmd, p["condition"])
			default:
				return bad
			}
			if v, ok := a["keepTtl"]; ok && v != true && v != false {
				return bad
			}
			if flag(a["keepTtl"]) {
				if ttl != 0 {
					return bad
				}
				r.cmd = append(r.cmd, "KEEPTTL")
			} else if ttl > 0 {
				r.cmd = append(r.cmd, "PX", ttl)
			}
			if !flag(a["keepTtl"]) {
				delete(p, "keepTtl")
			}
		}
	case "XADD", "HSET":
		fields += "fields"
		if verb == "XADD" {
			fields += " id maxLen"
			if _, ok := a["id"]; !ok {
				p["id"] = "*"
			}
			id := text(p["id"])
			if id != "*" {
				if !streamID.MatchString(id) {
					return bad
				}
				ms, seq, _ := strings.Cut(id, "-")
				m, e := strconv.ParseUint(ms, 10, 64)
				q, f := strconv.ParseUint(seq, 10, 64)
				if e != nil || f != nil || m == 0 && q == 0 {
					return bad
				}
			}
			if a["maxLen"] != nil {
				n := number(a["maxLen"], 0)
				if n < 1 {
					return bad
				}
				r.cmd = append(r.cmd, "MAXLEN", "~", n)
			}
			r.cmd = append(r.cmd, id)
		}
		pairs, _ := a["fields"].(obj)
		r.items = len(pairs)
		for _, k := range slices.Sorted(maps.Keys(pairs)) {
			v, ok := pairs[k].(string)
			if !ok || len(k) > size || len(v) > size {
				return bad
			}
			r.cmd = append(r.cmd, k, v)
		}
	case "ZADD":
		fields += "members"
		members := arr(a["members"])
		r.items = len(members)
		for _, v := range members {
			pair, _ := v.(obj)
			score, ok := pair["score"].(json.Number)
			s, yes := pair["value"].(string)
			if !ok || !yes || len(pair) != 2 || len(s) > size {
				return bad
			}
			if _, e := score.Float64(); e != nil {
				return bad
			}
			r.cmd = append(r.cmd, score.String(), s)
		}
	case "HDEL", "LPUSH", "RPUSH", "SADD", "SREM", "ZREM":
		name := "values"
		if verb == "HDEL" {
			name = "fields"
		}
		fields += name
		vals := arr(a[name])
		r.items = len(vals)
		for _, v := range vals {
			s, ok := v.(string)
			if !ok || len(s) > size {
				return bad
			}
			r.cmd = append(r.cmd, s)
		}
	case "DEL":
		fields = "keys encoding"
		keys := arr(a["keys"])
		r.items = len(keys)
		r.cmd = r.cmd[:1]
		seen := map[string]bool{}
		for i, v := range keys {
			k, e := r.keyFor(text(v))
			if e != nil {
				return e
			}
			if seen[k] {
				return bad
			}
			seen[k] = true
			if i == 0 {
				r.key = k
			}
			r.cmd = append(r.cmd, k)
		}
	case "EXPIRE":
		fields += "ttlMs persist"
		if a["persist"] == true && ttl == 0 {
			r.cmd[0] = "PERSIST"
		} else if a["persist"] == nil && ttl > 0 {
			r.cmd = []any{"PEXPIRE", r.key, ttl}
		} else {
			return bad
		}
	case "LPOP", "RPOP":
		fields += "count"
		r.items = number(a["count"], 1)
		if r.items > 100 {
			return bad
		}
		p["count"] = r.items
		r.cmd = append(r.cmd, r.items)
	case "INCRBY":
		fields += "by"
		by, e := strconv.ParseInt(fmt.Sprint(a["by"]), 10, 64)
		if e != nil {
			return bad
		}
		r.cmd = append(r.cmd, by)
	default:
		return bad
	}
	if r.items < 1 {
		return bad
	}
	return r.check(fields)
}
func (r request) change(ch channel, cell int, budget int64) (obj, error) {
	// The change goes out on a connection past its handshake, so that a
	// failure from then on is a failure of the change: the handshake of a new
	// connection, HELLO and the authentication with it, can fail, or have its
	// reply refused, before the change is sent. An answer of Redis to PING,
	// even an error, shows that the connection is past its handshake. After a
	// refused reply no connection waits, and PING fails with the refusal
	// without being sent.
	if !ch.replies.waiting() {
		if _, e := ch.send("PING"); e != nil && !answer(e) {
			return nil, ch.failure(e)
		}
	}
	v, e := ch.send(r.cmd...)
	switch {
	case answer(e):
		// Redis answered with an error, so it did not make the change.
		return nil, refused
	case e != nil:
		// The change was sent, and its reply was refused or did not arrive:
		// Redis may have made it.
		return nil, r.uncertain()
	}
	out := obj{"database": r.Connection.Database}
	for _, f := range []string{"encoding", "key", "channel", "destination"} {
		if x, ok := r.payload[f]; ok {
			out[f] = x
		}
	}
	n, _ := v.(int64)
	switch r.cmd[0] {
	case "RENAMENX":
		out["renamed"] = n == 1
	case "SET":
		out["applied"] = v != nil
	case "LPUSH", "RPUSH":
		out["length"] = n
	case "HSET", "SADD", "ZADD":
		out["added"] = n
	case "DEL":
		out["requested"] = r.items
		out["deleted"] = n
	case "PEXPIRE", "PERSIST":
		out["applied"] = n == 1
	case "HDEL", "SREM", "ZREM":
		out["removed"] = n
	case "LPOP", "RPOP":
		// With a count, Redis answers with the values it popped, at most that
		// many, or nil when the list is empty. They are gone from Redis once
		// popped, so an answer of another shape cannot be shown in part.
		list, ok := v.([]any)
		if (!ok && v != nil) || len(list) > r.items {
			return nil, unconfirmedList
		}
		vals := make([]string, len(list))
		for i, x := range list {
			if vals[i], ok = x.(string); !ok {
				return nil, unconfirmedList
			}
		}
		out["popped"] = len(vals)
		out["values"], out["truncated"] = popped(out, vals, cell, budget)
	case "INCRBY":
		if n < -9007199254740991 || n > 9007199254740991 {
			out["value"] = strconv.FormatInt(n, 10)
		} else {
			out["value"] = n
		}
	case "PUBLISH":
		out["receivers"] = n
	case "XADD":
		// Redis answers with the ID of the new entry, a few dozen bytes. The
		// answer must fit the response budget, so the ID is cut to the cell.
		id, ok := v.(string)
		if !ok {
			return nil, unconfirmedStream
		}
		cut := false
		out["id"] = shown(id, cell, &cut)
		if cut {
			out["truncated"] = true
		}
	}
	return out, nil
}

// uncertain returns the error for a change that Redis may have made without
// confirming it, naming what to check before asking for it again.
func (r request) uncertain() error {
	switch r.cmd[0] {
	case "LPOP", "RPOP":
		return unconfirmedList
	case "XADD":
		return unconfirmedStream
	}
	return unconfirmed
}

// share is what popped values may take: bytes of JSON, and bytes of the
// frame, where a value goes twice and its quotes and backslashes are escaped
// once more.
type share struct{ json, frame int64 }

func (l share) holds(s size) bool { return s.bytes <= l.json && 2*s.bytes+s.marks <= l.frame }

// within reports whether s fits an equal share of l among left values.
func (l share) within(s size, left int64) bool {
	return s.bytes*left <= l.json && (2*s.bytes+s.marks)*left <= l.frame
}

// less returns what is left of l once s is taken.
func (l share) less(s size) share { return share{l.json - s.bytes, l.frame - 2*s.bytes - s.marks} }

// popped shows the values an LPOP or RPOP took. They are gone from Redis, so
// the answer must fit the response budget and the frame whatever they hold.
// Each value is cut to the cell as usual. Only when the answer would still
// not fit, the values that fit an equal share of the room stay as they are,
// and the others are cut to an equal share of what those leave, measured as
// JSON writes them. A value whose least form, its marker alone or the value
// itself when that is smaller, passes the share takes that form, and the
// others share the rest, so the answer is refused only when the least forms
// of all the values do not fit.
func popped(out obj, list []string, cell int, budget int64) ([]any, bool) {
	cut := false
	vals := make([]any, len(list))
	sizes := make([]size, len(list))
	least := make([]size, len(list))
	for i, s := range list {
		vals[i] = shown(s, cell, &cut)
		sizes[i] = measure(vals[i])
		least[i] = sizes[i]
		var marked bool
		if m := measure(shown(s, 0, &marked)); m.bytes < least[i].bytes && 2*m.bytes+m.marks < 2*least[i].bytes+least[i].marks {
			least[i] = m
		}
	}
	// The room is what the rest of the answer leaves, less a comma between
	// two values.
	rest := maps.Clone(out)
	rest["values"], rest["truncated"] = []any{}, false
	fixed := measure(rest)
	gaps := int64(max(len(list)-1, 0))
	room := share{budget - fixed.bytes - gaps, frameRoom - fixed.framed() - 2*gaps}
	whole, small, each, ok := divide(sizes, least, room, false)
	if !ok {
		whole, small, each, _ = divide(sizes, least, room, true)
	}
	for i, s := range list {
		switch {
		case whole[i]:
		case small[i]:
			// The least form differs from the value cut to the cell only
			// when it is the marker alone.
			if least[i] != sizes[i] {
				vals[i] = shown(s, 0, &cut)
			}
		default:
			vals[i] = shown(s, fit(s, cell, each), &cut)
		}
	}
	return vals, cut
}

// divide decides which values stay whole and which take their least form,
// and the share each other value is cut to. A value within an equal share of
// the room stays whole, which leaves the others a share at least as large; a
// value whose least form passes the share takes that form, which leaves the
// others less. Each step repeats until no value changes. Whole values are
// decided first, unless leastFirst: values kept whole can leave too little
// for the least forms of the others, while least forms decided first always
// fit when all of them fit the room. ok reports whether the answer fits.
func divide(sizes, least []size, room share, leastFirst bool) (whole, small []bool, each share, ok bool) {
	whole, small = make([]bool, len(sizes)), make([]bool, len(sizes))
	left := int64(len(sizes))
	settle := func(forms []size, mark []bool, fits bool) {
		for more := true; more; {
			more = false
			for i, n := range forms {
				if !whole[i] && !small[i] && room.within(n, left) == fits {
					mark[i], more = true, true
					room, left = room.less(n), left-1
				}
			}
		}
	}
	if leastFirst {
		settle(least, small, false)
	}
	settle(sizes, whole, true)
	if !leastFirst {
		settle(least, small, false)
	}
	if left > 0 {
		each = share{room.json / left, room.frame / left}
	}
	return whole, small, each, room.json >= 0 && room.frame >= 0
}

// fit returns how many bytes of s, at most cell, shown keeps so that the
// value it writes stays within each. It counts what shown writes without
// writing it: whole characters of text before the marker, or bytes in base64,
// where three bytes take four characters that JSON writes as they are.
func fit(s string, cell int, each share) int {
	var cut bool
	// The value with nothing of s kept: the marker, or the base64 object with
	// its count of bytes left out, a count that only gets shorter.
	used := measure(shown(s, 0, &cut))
	if !utf8.ValidString(s) {
		n := min(each.json-used.bytes, (each.frame-2*used.bytes-used.marks)/2)
		return min(cell, len(s), int(max(n, 0)/4*3))
	}
	kept := 0
	for end := keep(s, cell); kept < end; {
		n, c := char(s[kept:])
		next := size{used.bytes + c.bytes, used.marks + c.marks}
		if !each.holds(next) {
			break
		}
		kept, used = kept+n, next
	}
	return kept
}
