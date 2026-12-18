package redis

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func metadata(ch channel, c config) obj {
	v, _ := ch.do("HELLO", 2)
	m := pairs(v)
	mods := []string{}
	for _, row := range arr(m["modules"]) {
		if name := text(pairs(row)["name"]); name != "" {
			mods = append(mods, name)
		}
	}
	keys, _ := ch.do("DBSIZE")
	return obj{"server": m["server"], "version": m["version"], "role": m["role"], "mode": m["mode"], "modules": mods, "keys": keys, "database": c.Connection.Database}
}
func listing(ch channel, db int) ([]int, bool) {
	v, _ := ch.do("CONFIG", "GET", "databases")
	if n := number(pairs(v)["databases"], 0); n > 0 && n <= 1024 {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, true
	}
	ids := map[int]bool{db: true}
	v, _ = ch.do("INFO", "keyspace")
	for key := range infoFields(text(v)) {
		if strings.HasPrefix(key, "db") {
			if n, e := strconv.Atoi(key[2:]); e == nil && n >= 0 && n < 1024 {
				ids[n] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(ids)), false
}
func test(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	start := time.Now()
	c, e := settings(p.Connection)
	if e != nil {
		return gpp.TestResult{Error: &gpp.TestError{Code: "redis.config", Message: configErr.Error()}}
	}
	ch, e := c.open(ctx, s, p.Connection)
	if e == nil {
		defer ch.client.Close()
		_, e = ch.do("PING")
	}
	if e != nil {
		return gpp.TestResult{Error: &gpp.TestError{Code: "redis.connection", Message: missing.Error()}}
	}
	m := metadata(ch, c)
	dbs, complete := listing(ch, c.Connection.Database)
	who, _ := ch.do("ACL", "WHOAMI")
	details := obj{"database": c.Connection.Database, "databases": dbs, "discoveryComplete": complete, "modules": m["modules"], "keys": m["keys"], "tls": ch.tls}
	if c.Connection.TLS == "auto" {
		details["connectionType"] = "auto"
	}
	return gpp.TestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Identity: text(who), ServerVersion: text(m["version"]), MetadataUpdate: raw(m), Details: raw(details)}
}
func discover(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	return test(ctx, s, p)
}
func health(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	c, e := settings(p.Connection)
	if e == nil {
		var ch channel
		ch, e = c.open(ctx, s, p.Connection)
		if e == nil {
			defer ch.client.Close()
			_, e = ch.do("PING")
		}
	}
	if e != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: missing.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}
func suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope != gpp.SuggestScopeService {
		return gpp.Suggestions{}
	}
	c, e := settings(p.Connection)
	if e != nil {
		return gpp.Suggestions{}
	}
	ch, e := c.open(ctx, s, p.Connection)
	if e != nil {
		return gpp.Suggestions{}
	}
	defer ch.client.Close()
	if _, e := ch.do("PING"); e != nil {
		return gpp.Suggestions{}
	}
	dbs, complete := listing(ch, c.Connection.Database)
	opts := gpp.SuggestedField{Source: "the server", Complete: complete}
	for _, db := range dbs {
		opts.Options = append(opts.Options, gpp.SuggestedOption{Value: strconv.Itoa(db)})
	}
	return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/connection/database": opts}}
}
func describe(ctx context.Context, s worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	var zero gpp.DescribeConnectionResult
	c, e := settings(p.Connection)
	if e != nil {
		return zero, e
	}
	if len(c.Connection.Databases) > 1 {
		return gpp.DescribeConnectionResult{Value: raw(obj{"databaseRequired": true, "databases": c.Connection.Databases, "reads": "Pass database with every Redis tool to choose one of the selected databases."})}, nil
	}
	pat := p.Object
	if pat == "" {
		pat = "*"
	}
	r, e := parse(p.Connection, "redis_scan", raw(obj{"pattern": pat, "count": 500, "details": false}), p.Limits)
	if e != nil {
		return zero, e
	}
	ch, e := c.open(ctx, s, p.Connection)
	if e != nil {
		return zero, e
	}
	defer ch.client.Close()
	m := metadata(ch, c)
	scan, e := r.scan(ch, s)
	if e != nil {
		return zero, e
	}
	groups := map[string]int{}
	for _, entry := range arr(scan["keys"]) {
		row := entry.(obj)
		key := text(row["key"])
		if row["encoding"] == "base64" {
			key = "base64:" + key
		} else if n := strings.IndexByte(key, ':'); n >= 0 {
			key = key[:n+1]
		}
		groups[key]++
	}
	hist := []obj{}
	for _, k := range slices.Sorted(maps.Keys(groups)) {
		hist = append(hist, obj{"prefix": k, "keys": groups[k]})
	}
	slices.SortStableFunc(hist, func(a, b obj) int { return b["keys"].(int) - a["keys"].(int) })
	m["prefixes"] = hist[:min(len(hist), 50)]
	m["pattern"] = pat
	m["sampled"] = scan["returned"]
	if len(c.Advanced.KeyAllowlist) > 0 {
		m["keyAllowlist"] = c.Advanced.KeyAllowlist
	}
	if len(c.Advanced.KeyDenylist) > 0 {
		m["keyDenylist"] = c.Advanced.KeyDenylist
	}
	m["reads"] = strings.Join(reads, ", ")
	m["changes"] = strings.Join(changes, ", ")
	return gpp.DescribeConnectionResult{Value: raw(m)}, nil
}
