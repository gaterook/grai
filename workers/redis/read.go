package redis

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"github.com/gaterook/grai/internal/worker"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func element(v any, cell int, cut *bool) any {
	s, ok := v.(string)
	if !ok || len(s) <= cell {
		return rawValue(v)
	}
	*cut = true
	if !utf8.ValidString(s) {
		return obj{"$base64": base64.StdEncoding.EncodeToString([]byte(s[:cell])), "truncatedBytes": len(s) - cell}
	}
	for cell > 0 && !utf8.RuneStart(s[cell]) {
		cell--
	}
	return fmt.Sprintf("%s…‹truncated %d bytes›", s[:cell], len(s)-cell)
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

func (r request) get(ch channel, s worker.Session, cell int) (obj, error) {
	start := time.Now()
	k := r.key
	v, e := ch.do("TYPE", k)
	if e != nil {
		return nil, e
	}
	typ := text(v)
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
		o["elapsedMs"] = time.Since(start).Milliseconds()
		return o, nil
	}
	ttl, e := ch.do("PTTL", k)
	if e != nil {
		return nil, e
	}
	o["persistent"] = number(ttl, -1) < 0
	if !flag(o["persistent"]) {
		o["ttlMs"] = ttl
	}
	o["memoryBytes"], _ = ch.do("MEMORY", "USAGE", k)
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
	cut := false
	count := 0
	items := []any{}
	fields := obj{}
	limit := r.Advanced.MaxValueKB * 1024
	switch typ {
	case "string":
		value, e := ch.do("GETRANGE", k, 0, limit-1)
		if e != nil {
			return nil, e
		}
		o["value"] = rawValue(value)
		cut = length > limit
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
		for i := 0; i < 50 && count < n; i++ {
			reply, e := ch.do(verb, k, pos, "COUNT", max(1, n-count))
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
				if step == 2 {
					fields[field(rows[0])] = element(rows[1], cell, &cut)
				} else {
					items = append(items, element(rows[0], cell, &cut))
				}
				rows = rows[step:]
				count++
			}
			if pos == "0" {
				break
			}
		}
		if pos != "0" {
			next = pos
		}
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
		cmd := []any{"LRANGE", k, offset, offset + n - 1}
		if typ == "zset" {
			cmd[0] = "ZRANGE"
			cmd = append(cmd, "WITHSCORES")
		}
		reply, e := ch.do(cmd...)
		if e != nil {
			return nil, e
		}
		rows := arr(reply)
		for len(rows) > 0 {
			val := element(rows[0], cell, &cut)
			rows = rows[1:]
			if typ == "zset" {
				if len(rows) == 0 {
					return nil, refused
				}
				score := text(rows[0])
				var number any = score
				if f, err := strconv.ParseFloat(score, 64); err == nil && raw(f) != nil {
					number = f
				}
				val = obj{"member": val, "score": number}
				rows = rows[1:]
			}
			items = append(items, val)
		}
		count = len(items)
		o["value"] = items
		if count > 0 && offset+count < length {
			next = strconv.Itoa(offset + count)
		}
	case "stream":
		end := "+"
		if pos != "" {
			if !streamID.MatchString(pos) {
				return nil, bad
			}
			end = "(" + pos
		}
		reply, e := ch.do("XREVRANGE", k, end, "-", "COUNT", n+1)
		if e != nil {
			return nil, e
		}
		rows := arr(reply)
		for _, v := range rows[:min(n, len(rows))] {
			entry := arr(v)
			if len(entry) != 2 {
				return nil, refused
			}
			vals := arr(entry[1])
			m := obj{}
			for len(vals) > 1 {
				m[field(vals[0])] = element(vals[1], cell, &cut)
				vals = vals[2:]
			}
			items = append(items, obj{"id": entry[0], "fields": m})
			pos = text(entry[0])
		}
		if len(rows) > n {
			next = pos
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
	if next != "" {
		o["nextCursor"], e = r.cursor(ch, s, typ, next)
		if e != nil {
			return nil, e
		}
	}
	_, o["supported"] = o["value"]
	o["returned"] = count
	o["truncated"] = cut || next != ""
	o["elapsedMs"] = time.Since(start).Milliseconds()
	return o, nil
}

func (r request) scan(ch channel, s worker.Session) (obj, error) {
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
	cut := false
	for iterations < 50 && time.Since(start) < 2*time.Second {
		iterations++
		r.cmd[1] = pos
		reply, e := ch.do(r.cmd...)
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
			row := obj{"key": key}
			if !utf8.ValidString(key) {
				row["encoding"] = "base64"
				row["key"] = base64.StdEncoding.EncodeToString([]byte(key))
			}
			if flag(r.payload["details"]) {
				row["type"], e = ch.do("TYPE", key)
				if e != nil {
					return nil, e
				}
				ttl, e := ch.do("PTTL", key)
				if e != nil {
					return nil, e
				}
				if number(ttl, -1) < 0 {
					ttl = nil
				}
				row["ttlMs"] = ttl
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
	if cut {
		out["truncated"] = true
		out["notes"] = []string{"The server returned more keys in one batch than the current limit."}
	}
	return out, e
}
func infoFields(s string) map[string]string {
	data := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if ok && !strings.HasPrefix(k, "#") {
			data[k] = v
		}
	}
	return data
}
func scalar(v string) any {
	if n, e := strconv.ParseInt(v, 10, 64); e == nil {
		if n >= -9007199254740991 && n <= 9007199254740991 {
			return n
		}
		return v
	}
	if strings.Contains(v, ".") {
		if f, e := strconv.ParseFloat(v, 64); e == nil && raw(f) != nil {
			return f
		}
	}
	return v
}
func (r request) info(ch channel, cell int) (obj, error) {
	start := time.Now()
	data := obj{}
	cut := false
	out := obj{"database": r.Connection.Database, "sections": data}
	for _, section := range arr(r.payload["sections"]) {
		reply, e := ch.do("INFO", section)
		if e != nil {
			return nil, e
		}
		m := obj{}
		for k, v := range infoFields(text(reply)) {
			if section == "keyspace" {
				if !strings.HasPrefix(k, "db") {
					continue
				}
				db, err := strconv.Atoi(k[2:])
				if err != nil || db != r.Connection.Database && !slices.Contains(r.Connection.Databases, db) {
					continue
				}
			}
			if strings.HasPrefix(k, "db") || strings.HasPrefix(k, "slave") && strings.Contains(v, "=") {
				list := obj{}
				for _, item := range strings.Split(v, ",") {
					name, x, ok := strings.Cut(item, "=")
					if ok {
						list[name] = element(scalar(x), cell, &cut)
					}
				}
				if len(list) > 0 {
					m[k] = list
					continue
				}
			}
			m[k] = element(scalar(v), cell, &cut)
		}
		data[text(section)] = m
	}
	if n, e := ch.do("DBSIZE"); e == nil {
		out["keys"] = n
	}
	if cut {
		out["truncated"] = true
	}
	out["elapsedMs"] = time.Since(start).Milliseconds()
	return out, nil
}
