package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fixture(port int) gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "test", Type: "redis", Name: "Redis fixture", Config: raw(obj{"connection": obj{"host": "127.0.0.1", "port": port, "tls": "auto"}, "advanced": obj{"keyAllowlist": []string{"ok:*"}, "keyDenylist": []string{"ok:private*"}}})}
}
func TestRefusals(t *testing.T) {
	c := fixture(6379)
	for _, x := range []struct {
		tool string
		a    obj
	}{
		{"get", obj{"key": "no"}}, {"del", obj{"keys": []string{"ok:a", "ok:private"}}}, {"rename", obj{"key": "ok:a", "destination": "no"}},
		{"expire", obj{"key": "ok:a", "ttlMs": -1}}, {"publish", obj{"channel": "bad", "message": "x"}}, {"set", obj{"key": "ok:s", "value": "hello", "other": 1}},
		{"search", obj{"index": "idx", "query": "*"}}, {"json_get", obj{"key": "ok:a", "path": "$..*"}},
		{"get", obj{"key": "ok:a", "database": 1}}, {"get", obj{"key": "ok:a", "cursor": "rsc.123"}}, {"info", obj{"sections": []string{"everything"}}},
		{"lpop", obj{"key": "ok:l", "count": 110}}, {"zadd", obj{"key": "ok:z", "members": []any{obj{"score": "3", "value": "s"}}}},
	} {
		if _, e := parse(c, "redis_"+x.tool, raw(x.a), gpp.Limits{}); e == nil {
			t.Errorf("allowed %s %v", x.tool, x.a)
		}
	}
	p := gpp.ExecuteParams{Connection: c, Tool: "redis_set", Arguments: raw(obj{"key": "ok:a", "value": "x"})}
	if _, e := workertest.Track(Drivers())[c.Type].Execute(t.Context(), worker.Session{}, p); e == nil {
		t.Fatal("unapproved write")
	}
	p.Approved = true
	p.ApprovedPayload = raw(obj{"key": "ok:b", "value": "x", "database": 0, "tool": "redis_set"})
	if _, e := workertest.Track(Drivers())[c.Type].Execute(t.Context(), worker.Session{}, p); e == nil {
		t.Fatal("tampered approval")
	}
}
func TestRedisTools(t *testing.T) {
	if os.Getenv("GRAI_REDIS_DOCKER") != "1" {
		t.Skip("set GRAI_REDIS_DOCKER=1 to run the disposable Redis fixture")
	}
	docker := func(args ...string) string {
		t.Helper()
		b, e := exec.Command("docker", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%v %s", e, b)
		}
		return strings.TrimSpace(string(b))
	}
	id := docker("run", "--pull=never", "--rm", "-d", "-p", "127.0.0.1::6379", "redis:8.10.3-alpine")
	t.Cleanup(func() { docker("rm", "-f", id) })
	addr := docker("port", id, "6379/tcp")
	_, port, e := net.SplitHostPort(addr)
	if e != nil {
		t.Fatal(e)
	}
	n, _ := strconv.Atoi(port)
	c := fixture(n)
	d := workertest.Track(Drivers())[c.Type]
	ctx := t.Context()
	handles := map[string]json.RawMessage{}
	s := worker.Session{Dial: func(ctx context.Context, a string) (net.Conn, error) {
		if a != addr {
			return nil, denied
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", a)
	},
		Seal: func(_ context.Context, kind string, b json.RawMessage, ttl int64) (string, error) {
			if ttl != 86400 {
				t.Errorf("ttl: %d", ttl)
			}
			k := fmt.Sprint(len(handles))
			handles[kind+k] = b
			return k, nil
		},
		Open: func(_ context.Context, kind, k string) (json.RawMessage, error) { return handles[kind+k], nil }}
	for i := 0; i < 40; i++ {
		if d.Test(ctx, s, gpp.TestParams{Connection: c}).OK {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if v := d.DiscoverDatabases(ctx, s, gpp.TestParams{Connection: c}); !v.OK || !strings.Contains(string(v.Details), "discoveryComplete\":true") {
		t.Fatalf("test: %+v", v)
	}
	if h := d.Health(ctx, s, gpp.TestParams{Connection: c}); h.State != "HEALTHY" {
		t.Fatalf("health: %+v", h)
	}
	cfg, _ := settings(c)
	ch, e := cfg.open(ctx, s, c)
	if e != nil {
		t.Fatal(e)
	}
	defer ch.client.Close()
	seed := func(args ...any) {
		t.Helper()
		if _, e := ch.do(args...); e != nil {
			t.Fatalf("seed %v: %v", args, e)
		}
	}
	seed("SET", "ok:private", "hidden")
	seed("JSON.SET", "ok:json", "$", "{\"number\":42}")
	seed("FT.CREATE", "i", "ON", "HASH", "PREFIX", 1, "ok:doc:", "SCHEMA", "title", "TEXT")
	ran := map[string]bool{}
	run := func(tool string, a obj) obj {
		t.Helper()
		tool = "redis_" + tool
		call := gpp.ToolCall{Tool: tool, Arguments: raw(a)}
		cl := d.Classify(gpp.ClassifyParams{Connection: c, Call: call})
		p := gpp.ExecuteParams{Connection: c, Tool: tool, Arguments: call.Arguments}
		if slices.Contains(changes, tool) {
			if cl.Kind != gpp.ClassificationMutation {
				t.Fatalf("%s classification %+v", tool, cl)
			}
			prep, e := d.Prepare(ctx, s, gpp.PrepareParams{Connection: c, Call: call})
			if e != nil || prep.Outcome != gpp.PreparedApproval {
				t.Fatalf("prepare %s: %+v", tool, prep)
			}
			p.Approved = true
			p.ApprovalID = "approved"
			p.ApprovedPayload = prep.Preview.Payload
		} else if cl.Kind != gpp.ClassificationRead {
			t.Fatalf("read %s: %+v", tool, cl)
		}
		res, e := d.Execute(ctx, s, p)
		if e != nil || res.IsError {
			t.Fatalf("execute %s: %v %+v", tool, e, res.Content)
		}
		var m obj
		if decode(res.StructuredContent, &m) != nil || m == nil {
			t.Fatal("result")
		}
		switch tool {
		case "redis_set", "redis_expire":
			if !flag(m["applied"]) {
				t.Fatalf("%s did not apply: %v", tool, m)
			}
		case "redis_srem", "redis_zrem", "redis_hdel":
			if number(m["removed"], 0) != 1 {
				t.Fatalf("%s did not remove an item: %v", tool, m)
			}
		case "redis_hset", "redis_zadd", "redis_sadd":
			want := 1
			if tool == "redis_sadd" {
				want = 2
			}
			if number(m["added"], 0) != want {
				t.Fatalf("%s item count: %v", tool, m)
			}
		case "redis_lpush", "redis_rpush":
			want := 2
			if tool == "redis_rpush" {
				want = 4
			}
			if number(m["length"], 0) != want {
				t.Fatalf("%s length: %v", tool, m)
			}
		case "redis_xadd":
			if !strings.Contains(text(m["id"]), "-") {
				t.Fatalf("missing stream ID: %v", m)
			}
		case "redis_publish":
			if m["channel"] != "ok:channel" || number(m["receivers"], -1) != 0 {
				t.Fatalf("publish: %v", m)
			}
		}
		ran[tool] = true
		return m
	}
	run("set", obj{"key": "ok:s", "value": "1"})
	if v := run("incrby", obj{"key": "ok:s", "by": 2}); number(v["value"], 0) != 3 {
		t.Fatal(v)
	}
	run("expire", obj{"key": "ok:s", "ttlMs": 60000})
	if v := run("rename", obj{"key": "ok:s", "destination": "ok:t"}); !flag(v["renamed"]) {
		t.Fatal(v)
	}
	if v := run("get", obj{"key": "ok:t"}); v["value"] != "3" || number(v["ttlMs"], -1) < 1 {
		t.Fatal(v)
	}
	run("hset", obj{"key": "ok:doc:1", "fields": obj{"title": "hello"}})
	if v := run("search_info", obj{"index": "i"}); len(arr(v["fields"])) != 1 {
		t.Fatal(v)
	}
	if v := run("search", obj{"index": "i", "query": "hello", "keys": []string{"ok:doc:1"}}); len(arr(v["keys"])) != 1 || v["matches"] != nil {
		t.Fatal(v)
	}
	if v := run("json_get", obj{"key": "ok:json", "path": "$.number"}); string(raw(v["value"])) != "[42]" {
		t.Fatal(v)
	}
	for _, verb := range []string{"lpush", "rpush", "sadd"} {
		k := "ok:list"
		if verb == "sadd" {
			k = "ok:set"
		}
		run(verb, obj{"key": k, "values": []string{"a", "b"}})
	}
	v := run("get", obj{"key": "ok:list", "limit": 2})
	cur := text(v["nextCursor"])
	if cur == "" {
		t.Fatal(v)
	}
	if v := run("get", obj{"key": "ok:list", "limit": 2, "cursor": cur}); number(v["returned"], 0) != 2 || v["nextCursor"] != nil {
		t.Fatal(v)
	}
	if _, e := d.Execute(ctx, s, gpp.ExecuteParams{Tool: "redis_get", Connection: c, Arguments: raw(obj{"key": "ok:set", "cursor": cur})}); e == nil {
		t.Fatal("cursor crossed keys")
	}
	run("zadd", obj{"key": "ok:z", "members": []any{obj{"score": 1.5, "value": "a"}}})
	run("xadd", obj{"key": "ok:x", "fields": obj{"f": "v"}})
	seed("XGROUP", "CREATE", "ok:x", "group", 0)
	seed("XREADGROUP", "GROUP", "group", "c", "COUNT", 1, "STREAMS", "ok:x", ">")
	for _, k := range []string{"set", "z", "doc:1", "x", "json"} {
		if v := run("get", obj{"key": "ok:" + k}); number(v["returned"], 0) < 1 {
			t.Fatal(v)
		}
	}
	if v := run("stream_groups", obj{"key": "ok:x"}); len(arr(v["groups"])) != 1 {
		t.Fatal(v)
	}
	if v := run("stream_pending", obj{"key": "ok:x", "group": "group"}); len(arr(v["entries"])) != 1 {
		t.Fatal(v)
	}
	if v := run("scan", obj{}); strings.Contains(string(raw(v)), "private") || number(v["returned"], 0) != 7 {
		t.Fatal(v)
	}
	if v := run("info", obj{}); v["sections"] == nil {
		t.Fatal(v)
	}
	if v, e := d.Describe(ctx, s, gpp.DescribeConnectionParams{Connection: c}); e != nil || !strings.Contains(string(v.Value), "prefixes") {
		t.Fatal(v, e)
	}
	for _, verb := range []string{"lpop", "rpop"} {
		if v := run(verb, obj{"key": "ok:list", "count": 2}); number(v["popped"], 0) != 2 {
			t.Fatal(v)
		}
	}
	run("srem", obj{"key": "ok:set", "values": []string{"a"}})
	run("zrem", obj{"key": "ok:z", "values": []string{"a"}})
	run("hdel", obj{"key": "ok:doc:1", "fields": []string{"title"}})
	run("publish", obj{"channel": "ok:channel", "message": "message"})
	if v := run("del", obj{"keys": []string{"ok:t", "ok:x"}}); number(v["deleted"], 0) != 2 {
		t.Fatal(v)
	}
	for _, tool := range d.Tools {
		if !ran[tool] {
			t.Errorf("missing successful execution for %s", tool)
		}
	}
}
