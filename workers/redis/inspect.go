package redis

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var indexName = regexp.MustCompile("^[a-zA-Z0-9_:.-]{1,128}$")
var querySyntax = regexp.MustCompile("^([*]|[a-zA-Z0-9]{1,48}( [a-zA-Z0-9]{1,48}){0,9})$")
var pathSyntax = regexp.MustCompile("^[$]([.][a-zA-Z_][a-zA-Z0-9_]{0,63}|\\[[0-9]{1,6}\\])*$")
var simplePrefix = regexp.MustCompile("^[A-Za-z0-9_:./-]*[*]$")

func (r *request) planRead() error {
	a, p := r.args, r.payload
	if a["cursor"] != nil {
		prefix := "rgc."
		if r.tool == "redis_scan" {
			prefix = "rsc."
		}
		c := text(a["cursor"])
		if len(c) <= len(prefix) || len(c) > 8192 || !strings.HasPrefix(c, prefix) {
			return bad
		}
	}
	if p["encoding"] == "utf8" {
		delete(p, "encoding")
	}
	switch r.tool {
	case "redis_search", "redis_stream_pending", "redis_stream_groups":
		n := number(a["limit"], 20)
		if n < 1 || n > 100 {
			return bad
		}
		r.limit = min(n, r.limit)
		p["limit"] = n
	}
	switch r.tool {
	case "redis_get":
		p["limit"] = number(a["limit"], 100)
		r.cmd = []any{"TYPE", r.key}
		return r.check("key encoding limit cursor")
	case "redis_scan":
		if _, ok := p["pattern"]; !ok {
			p["pattern"] = "*"
		}
		pat := text(p["pattern"])
		if pat == "" || utf8.RuneCountInString(pat) > 256 || strings.IndexFunc(pat, unicode.IsControl) >= 0 {
			return bad
		}
		if t, ok := a["type"]; ok && !slices.Contains(strings.Fields("string hash list set zset stream"), text(t)) {
			return bad
		}
		if v, ok := a["details"]; !ok {
			p["details"] = true
		} else if v != true && v != false {
			return bad
		}
		p["count"] = number(a["count"], 100)
		r.cmd = []any{"SCAN", "0", "MATCH", pat, "COUNT", r.limit}
		if a["type"] != nil {
			r.cmd = append(r.cmd, "TYPE", a["type"])
		}
		return r.check("pattern type count cursor details")
	case "redis_info":
		if _, ok := a["sections"]; !ok {
			p["sections"] = []any{"server", "clients", "memory", "keyspace"}
		}
		list := arr(p["sections"])
		if len(list) == 0 || len(list) > len(sections) {
			return bad
		}
		for i, v := range list {
			if !slices.Contains(sections, text(v)) || slices.Contains(list[:i], v) {
				return bad
			}
		}
		r.cmd = []any{"INFO"}
		return r.check("sections")
	case "redis_json_get":
		if _, ok := p["path"]; !ok {
			p["path"] = "$"
		}
		if strings.Count(text(p["path"]), ".")+strings.Count(text(p["path"]), "[") > 16 || len(text(p["path"])) > 256 || !pathSyntax.MatchString(text(p["path"])) {
			return bad
		}
		r.cmd = []any{"JSON.GET", r.key, p["path"]}
		return r.check("key encoding path")
	case "redis_search", "redis_search_info":
		if r.Connection.Database != 0 || !indexName.MatchString(text(a["index"])) {
			return bad
		}
		if r.tool == "redis_search_info" {
			r.cmd = []any{"FT.INFO", a["index"]}
			return r.check("index")
		}
		if !querySyntax.MatchString(text(a["query"])) {
			return bad
		}
		r.cmd = []any{"FT.SEARCH", a["index"], a["query"], "NOCONTENT", "VERBATIM"}
		if keys, ok := a["keys"]; ok {
			if len(arr(keys)) < 1 || len(arr(keys)) > 50 {
				return bad
			}
			r.cmd = append(r.cmd, "INKEYS", len(arr(keys)))
			for _, v := range arr(keys) {
				key, e := r.keyFor(text(v))
				if e != nil {
					return e
				}
				r.cmd = append(r.cmd, key)
			}
		} else if r.filters() {
			return denied
		}
		r.cmd = append(r.cmd, "LIMIT", 0, r.limit, "TIMEOUT", 500, "DIALECT", 2)
		return r.check("index query keys limit")
	case "redis_stream_groups":
		r.cmd = []any{"XINFO", "GROUPS", r.key}
		return r.check("key encoding limit")
	case "redis_stream_pending":
		if !indexName.MatchString(text(a["group"])) {
			return bad
		}
		r.cmd = []any{"XPENDING", r.key, a["group"], "-", "+", r.limit}
		return r.check("key encoding group limit")
	}
	return bad
}

func pairs(v any) obj {
	rows := arr(v)
	out := obj{}
	for len(rows) >= 2 {
		out[text(rows[0])] = rawValue(rows[1])
		rows = rows[2:]
	}
	return out
}

// A filtered connection may see index statistics only if every indexed key
// belongs to the connection. Fail closed on ambiguous glob intersections.
func (r request) covers(prefix string) bool {
	if !utf8.ValidString(prefix) {
		return false
	}
	allow := r.Advanced.KeyAllowlist
	if len(allow) > 0 && !slices.ContainsFunc(allow, func(glob string) bool {
		return simplePrefix.MatchString(glob) && strings.HasPrefix(prefix, strings.TrimSuffix(glob, "*"))
	}) {
		return false
	}
	for _, glob := range r.Advanced.KeyDenylist {
		i := strings.IndexAny(glob, "*?[\\")
		if i < 0 {
			i = len(glob)
		}
		if strings.HasPrefix(glob[:i], prefix) || i < len(glob) && strings.HasPrefix(prefix, glob[:i]) {
			return false
		}
	}
	return true
}
func (r request) inspect(ch channel) (obj, error) {
	if r.cmd[0] == "FT.INFO" || r.cmd[0] == "FT.SEARCH" {
		server, e := ch.do("INFO", "server")
		major, _, _ := strings.Cut(infoFields(text(server))["redis_version"], ".")
		n, _ := strconv.Atoi(major)
		if e != nil || n < 8 {
			return nil, denied
		}
	}
	v, e := ch.do(r.cmd...)
	if e != nil {
		return nil, e
	}
	out := obj{"database": r.Connection.Database}
	rows := arr(v)
	items := []any{}
	switch r.cmd[0] {
	case "JSON.GET":
		if v != nil {
			if len(text(v)) > r.Advanced.MaxValueKB*1024 {
				return nil, refused
			}
			if decode([]byte(text(v)), &v) != nil {
				return nil, refused
			}
		}
		out["value"] = v
	case "FT.INFO":
		fields := pairs(v)
		if r.filters() {
			prefixes := arr(pairs(fields["index_definition"])["prefixes"])
			if len(prefixes) == 0 {
				return nil, denied
			}
			for _, v := range prefixes {
				if _, ok := v.(string); !ok || !r.covers(text(v)) {
					return nil, denied
				}
			}
		}
		out["index"] = r.args["index"]
		out["documents"] = number(fields["num_docs"], 0)
		attrs := arr(fields["attributes"])
		for _, row := range attrs[:min(len(attrs), r.limit)] {
			m := pairs(row)
			items = append(items, obj{"name": m["attribute"], "type": m["type"]})
		}
		out["fields"] = items
		out["truncated"] = len(attrs) > r.limit
	case "FT.SEARCH":
		if len(rows) == 0 {
			return nil, refused
		}
		if !r.filters() {
			out["matches"] = rows[0]
		}
		for _, v := range rows[1:] {
			k, ok := v.(string)
			if !ok || !r.allowed(k) || r.args["keys"] != nil && !slices.Contains(arr(r.args["keys"]), v) {
				return nil, denied
			}
			items = append(items, rawValue(k))
		}
		out["keys"] = items
	case "XINFO":
		for _, row := range rows[:min(len(rows), r.limit)] {
			p := pairs(row)
			o := obj{"name": p["name"], "lastDeliveredId": p["last-delivered-id"]}
			for _, f := range []string{"consumers", "pending", "lag"} {
				if x, ok := p[f].(int64); ok {
					o[f] = x
				}
			}
			items = append(items, o)
		}
		out["groups"] = items
		out["truncated"] = len(rows) > r.limit
	case "XPENDING":
		for _, row := range rows {
			q := arr(row)
			if len(q) == 4 {
				items = append(items, obj{"id": rawValue(q[0]), "consumer": rawValue(q[1]), "idleMs": q[2], "deliveries": q[3]})
			}
		}
		out["entries"] = items
	}
	return out, nil
}
