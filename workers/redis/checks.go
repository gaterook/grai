package redis

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	// maxLabel bounds each server name, version, role, mode, module name, key
	// type and identity GRAI keeps from a reply. Real ones are a few bytes.
	maxLabel = 1024
	// maxModules bounds the modules GRAI lists. A server loads a handful.
	maxModules = 64
)

// label returns a short text reply, clipped to maxLabel, or nil for a reply
// that is not text.
func label(v any) any {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	return rawValue(clip(s, maxLabel))
}
func metadata(ch channel, c config) obj {
	v, _ := ch.do("HELLO", 2)
	out := obj{"server": nil, "version": nil, "role": nil, "mode": nil, "modules": []string{}, "keys": nil, "database": c.Connection.Database}
	for rows := arr(v); len(rows) >= 2; rows = rows[2:] {
		switch key := text(rows[0]); key {
		case "server", "version", "role", "mode":
			out[key] = label(rows[1])
		case "modules":
			mods := []string{}
			list := arr(rows[1])
			for _, row := range list[:min(len(list), maxModules)] {
				if name := text(lookup(row, "name")); name != "" && utf8.ValidString(name) {
					mods = append(mods, clip(name, maxLabel))
				}
			}
			out["modules"] = mods
		}
	}
	keys, _ := ch.do("DBSIZE")
	if n, ok := keys.(int64); ok {
		out["keys"] = n
	}
	return out
}
func listing(ch channel, db int) ([]int, bool) {
	v, _ := ch.do("CONFIG", "GET", "databases")
	if n := number(lookup(v, "databases"), 0); n > 0 && n <= 1024 {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, true
	}
	// Only the names of the db lines matter: read them line by line.
	ids := map[int]bool{db: true}
	v, _ = ch.do("INFO", "keyspace")
	for s := text(v); s != ""; {
		var line string
		line, s, _ = strings.Cut(s, "\n")
		if key, _, ok := strings.Cut(line, ":"); ok {
			if n, ok := database(key); ok {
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
		return gpp.TestResult{Error: failed(ch)}
	}
	m := metadata(ch, c)
	dbs, complete := listing(ch, c.Connection.Database)
	who, _ := ch.do("ACL", "WHOAMI")
	if ch.replies.refused() != nil {
		// A refused reply fails the test even where the test does without
		// the answer, as with HELLO or ACL WHOAMI.
		return gpp.TestResult{Error: failed(ch)}
	}
	details := obj{"database": c.Connection.Database, "databases": dbs, "discoveryComplete": complete, "modules": m["modules"], "keys": m["keys"], "tls": ch.tls}
	if c.Connection.TLS == "auto" {
		details["connectionType"] = "auto"
	}
	return gpp.TestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Identity: clip(text(who), maxLabel), ServerVersion: text(m["version"]), MetadataUpdate: raw(m), Details: raw(details)}
}

// failed returns why a test of Redis failed: the limit that a refused reply
// passed, or that Redis could not be opened.
func failed(ch channel) *gpp.TestError {
	if e := ch.replies.refused(); e != nil {
		return &gpp.TestError{Code: "redis.reply", Message: e.Error()}
	}
	return &gpp.TestError{Code: "redis.connection", Message: missing.Error()}
}
func discover(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	return test(ctx, s, p)
}
func health(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	c, e := settings(p.Connection)
	var ch channel
	if e == nil {
		ch, e = c.open(ctx, s, p.Connection)
		if e == nil {
			defer ch.client.Close()
			_, e = ch.do("PING")
		}
	}
	if e != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: failed(ch).Message}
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
	if ch.replies.refused() != nil {
		return gpp.Suggestions{}
	}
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
	scan, e := r.scan(ch, s, c.cell(p.Limits))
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
