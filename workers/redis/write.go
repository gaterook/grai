package redis

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
func (r request) change(ch channel, cell int) (obj, error) {
	v, e := ch.do(r.cmd...)
	if e != nil {
		return nil, e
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
		vals := []any{}
		cut := false
		for _, x := range arr(v) {
			vals = append(vals, element(x, cell, &cut))
		}
		out["popped"] = len(vals)
		out["values"] = vals
		out["truncated"] = cut
	case "INCRBY":
		if n < -9007199254740991 || n > 9007199254740991 {
			out["value"] = strconv.FormatInt(n, 10)
		} else {
			out["value"] = n
		}
	case "PUBLISH":
		out["receivers"] = n
	case "XADD":
		out["id"] = v
	}
	return out, nil
}
