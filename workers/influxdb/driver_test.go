package influxdb

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture(family, base string) gpp.ConnectionConfig {
	method := "none"
	if family == "2" {
		method = "token"
	}
	return gpp.ConnectionConfig{ID: "test", Type: "influxdb", Name: "test", Version: 2, Config: raw(obj{"url": base, "version": family, "organization": "fixture", "auth": obj{"method": method}, "databases": []string{"test*"}})}
}
func TestClassification(t *testing.T) {
	c := fixture("3", "http://127.0.0.1:8181")
	for _, m := range []struct {
		language string
		ok       bool
		queries  []string
	}{
		{"sql", true, []string{"SELECT 1", "WITH t AS (SELECT 1) SELECT * FROM t", "SELECT date_bin(INTERVAL '1 hour',time) FROM cpu", "EXPLAIN FORMAT tree SELECT 1", "SELECT 'DROP' FROM test -- ; DELETE"}},
		{"sql", false, []string{"SELECT 1; DELETE FROM cpu", "SELECT 1delete FROM cpu", "SELECT * FROM \"system\".queries", "SELECT 'a\\' OR 1=1 --'", "COPY (SELECT 1) TO 'data'", "WITH d AS (DELETE FROM x) SELECT * FROM d", "EXPLAIN VERBOSE ANALYZE SELECT * FROM x"}},
		{"influxql", true, []string{"SELECT * FROM cpu WHERE host=$host", "SELECT mean(value) FROM cpu WHERE time>now()-1h GROUP BY time(1m)", "SHOW DATABASES", "SHOW FIELD KEYS FROM cpu", "SHOW MEASUREMENTS ON testdb", "SELECT * FROM testdb..cpu"}},
		{"influxql", false, []string{"SELECT * FROM cpu; DROP DATABASE test", "SELECT mean(value) INTO copy FROM cpu", "SHOW USERS", "SELECT * FROM (SELECT * FROM other.rp.cpu)", "SHOW MEASUREMENTS ON denied", "DROP DATABASE test", "from(bucket: \"data\") |> range(start: -1h)"}},
	} {
		for _, q := range m.queries {
			_, e := build(c, query, raw(obj{"language": m.language, "database": "test", "query": q, "parameters": obj{"host": "host"}}), gpp.Limits{})
			if (e == nil) != m.ok {
				t.Errorf("%s %s: %v", m.language, q, e)
			}
		}
	}
	for _, lines := range []string{"", "bad", "m,t=a,t=b f=1", "m a=1,a=2", "m f=1i 999999999999999999999"} {
		if _, e := build(c, write, raw(obj{"database": "test", "lines": lines}), gpp.Limits{}); e == nil {
			t.Errorf("accepted %q", lines)
		}
	}
	for _, db := range []string{"bad", "_internal", "test\" db"} {
		if _, e := build(c, create, raw(obj{"database": db}), gpp.Limits{}); e == nil {
			t.Errorf("accepted %q", db)
		}
	}
}
func TestLive(t *testing.T) {
	if os.Getenv("GRAI_INFLUX_DOCKER") != "1" {
		t.Skip("set GRAI_INFLUX_DOCKER=1 for disposable InfluxDB 1/2/3 servers")
	}
	for _, ver := range []string{"1", "2", "3"} {
		t.Run(ver, func(t *testing.T) { live(t, ver) })
	}
}
func live(t *testing.T, ver string) {
	t.Helper()
	ctx := t.Context()
	docker := func(args ...string) string {
		t.Helper()
		out, e := exec.Command("docker", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%v %s", e, out)
		}
		return strings.TrimSpace(string(out))
	}
	port := "8086"
	if ver == "3" {
		port = "8181"
	}
	args := []string{"run", "--pull=never", "--rm", "-d", "-p", "127.0.0.1::" + port}
	const token = "fixture-only-influx-test-token"
	switch ver {
	case "1":
		args = append(args, "--platform", "linux/amd64", "-e", "INFLUXDB_REPORTING_DISABLED=true", "influxdb:1.8.10-alpine")
	case "2":
		args = append(args, "-e", "INFLUXD_REPORTING_DISABLED=true", "-e", "DOCKER_INFLUXDB_INIT_MODE=setup", "-e", "DOCKER_INFLUXDB_INIT_USERNAME=testadmin", "-e", "DOCKER_INFLUXDB_INIT_PASSWORD=fixture-only-password", "-e", "DOCKER_INFLUXDB_INIT_ORG=fixture", "-e", "DOCKER_INFLUXDB_INIT_BUCKET=initial", "-e", "DOCKER_INFLUXDB_INIT_ADMIN_TOKEN="+token, "influxdb:2.9.1")
	case "3":
		args = append(args, "influxdb:3.12.1-core", "influxdb3", "serve", "--node-id", "test", "--object-store", "memory", "--without-auth")
	}
	id := docker(args...)
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", id).Run() })
	addr := docker("port", id, port+"/tcp")
	base := "http://" + addr
	c := fixture(ver, base)
	d := workertest.Track(Drivers())[c.Type]
	cursors := map[string]json.RawMessage{}
	tr := &http.Transport{DisableKeepAlives: true}
	s := worker.Session{Do: tr.RoundTrip, Secret: func(_ context.Context, k string) (string, error) {
		if k != "/auth/token" {
			return "", invalid
		}
		return token, nil
	},
		Seal: func(_ context.Context, k string, b json.RawMessage, ttl int64) (string, error) {
			cursors[k] = b
			return "page", nil
		},
		Open: func(_ context.Context, k, h string) (json.RawMessage, error) {
			if h != "page" {
				return nil, invalid
			}
			return cursors[k], nil
		}}
	for i := 0; i < 180; i++ {
		v := d.Test(ctx, s, gpp.TestParams{Connection: c})
		if v.OK {
			break
		}
		if i == 179 {
			t.Fatalf("probe %v", v.Error)
		}
		time.Sleep(250 * time.Millisecond)
	}
	ran := map[string]bool{}
	run := func(tool string, a obj) gpp.ToolResult {
		t.Helper()
		p := gpp.ExecuteParams{Tool: tool, Connection: c, Arguments: raw(a)}
		call := gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}
		cl := d.Classify(gpp.ClassifyParams{Call: call, Connection: c})
		if cl.Kind == gpp.ClassificationDeny {
			t.Fatalf("%s denied: %v", tool, cl)
		}
		if slices.Contains([]string{write, create, remove}, tool) {
			if cl.Kind != gpp.ClassificationMutation {
				t.Fatal("mutation classified as read")
			}
			if _, e := d.Execute(ctx, s, p); e == nil {
				t.Fatal("missing approval")
			}
			prep, e := d.Prepare(ctx, s, gpp.PrepareParams{Connection: c, Call: call})
			if e != nil || prep.Outcome != gpp.PreparedApproval {
				t.Fatalf("prepare %s: %v %s", tool, e, prep.Message)
			}
			p.Approved = true
			p.ApprovalID = "fixture"
			p.ApprovedPayload = prep.Preview.Payload
		}
		v, e := d.Execute(ctx, s, p)
		// 1.8.10 rejects a retention policy in DELETE FROM. Removing the
		// qualifier would permit a broader deletion than the approved command.
		if ver == "1" && tool == remove {
			if e != failure {
				t.Fatalf("expected a scoped delete refusal on OSS 1.8.10, got %v", e)
			}
			return v
		}
		if e != nil || v.IsError {
			t.Fatalf("%s: %v %+v", tool, e, v.Content)
		}
		if cl.Kind == gpp.ClassificationMutation {
			var result obj
			if decode(v.StructuredContent, &result) != nil || result["database"] != a["database"] {
				t.Fatalf("%s target: %s", tool, v.StructuredContent)
			}
			if tool == write {
				if result["written"] != true || fmt.Sprint(result["points"]) != "3" {
					t.Fatalf("write: %s", v.StructuredContent)
				}
			} else if result["accepted"] != true {
				t.Fatalf("%s not accepted: %s", tool, v.StructuredContent)
			}
		}
		ran[tool] = true
		return v
	}
	db := "testdb"
	run(create, obj{"database": db})
	if v := run(listDB, obj{}); !strings.Contains(string(v.StructuredContent), db) || strings.Contains(string(v.StructuredContent), "initial") {
		t.Fatalf("databases %s", v.StructuredContent)
	}
	run(write, obj{"database": db, "lines": "cpu,host=web value=1i 1700000000\ncpu,host=web value=2i 1700000001\nmem,host=web value=1i 1700000000", "precision": "s"})
	v := run(listMeasurements, obj{"database": db, "limit": 1})
	var out obj
	decode(v.StructuredContent, &out)
	if out["nextCursor"] == nil {
		t.Fatalf("measurements %s", v.StructuredContent)
	}
	next := run(listMeasurements, obj{"database": db, "limit": 1, "cursor": out["nextCursor"]})
	if string(next.StructuredContent) == string(v.StructuredContent) {
		t.Fatal("page repeated")
	}
	v = run(describeMeasurement, obj{"database": db, "measurement": "cpu"})
	if !strings.Contains(string(v.StructuredContent), "value") {
		t.Fatalf("fields %s", v.StructuredContent)
	}
	a := obj{"database": db, "query": "SELECT * FROM cpu ORDER BY time ASC"}
	v = run(query, a)
	if v.Table == nil || len(v.Table.Rows) != 2 {
		t.Fatalf("query %+v", v)
	}
	a["limit"] = 1
	v = run(query, a)
	if len(v.Table.Rows) != 1 || !v.Truncated {
		t.Fatal("expected row limit")
	}
	if ver != "3" {
		del := obj{"database": db, "measurement": "cpu", "start": "2023-11-14T22:13:20Z", "stop": "2023-11-14T22:13:21Z", "tags": obj{"host": "web"}}
		if ver == "1" {
			del["retentionPolicy"] = "autogen"
		}
		run(remove, del)
		delete(a, "limit")
		v = run(query, a)
		if ver == "1" {
			if len(v.Table.Rows) != 2 {
				t.Fatalf("OSS 1.8.10 refusal changed data %v", v.Table.Rows)
			}
		} else if len(v.Table.Rows) != 1 || !strings.Contains(fmt.Sprint(v.Table.Rows), "2") {
			t.Fatalf("delete: %v", v.Table.Rows)
		}
	} else {
		if _, e := build(c, remove, raw(obj{"database": db}), gpp.Limits{}); e == nil {
			t.Fatal("unexpected Core delete")
		}
		a["language"] = "influxql"
		run(query, a)
	}
	for _, tool := range d.Tools {
		if tool == remove && ver != "2" {
			continue // Scoped deletion succeeds on 2.x. The version 1 route is tested separately.
		}
		if !ran[tool] {
			t.Errorf("missing successful execution for %s", tool)
		}
	}
}

func TestDeleteScope(t *testing.T) {
	var sent int
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent++
		if r.URL.Path != "/query" || r.Method != "POST" || r.FormValue("db") != "test" || r.FormValue("q") != `DELETE FROM "autogen"."ambient" WHERE time >= '2024-01-01T00:00:00Z' AND time < '2024-01-01T01:00:00Z' AND "room" = 'north'` {
			t.Errorf("unexpected command %v", r.Form)
		}
		fmt.Fprint(w, `{"results":[{"statement_id":0}]}`)
	}))
	defer h.Close()
	c := fixture("1", h.URL)
	d := workertest.Track(Drivers())[c.Type]
	a := raw(obj{"database": "test", "retentionPolicy": "autogen", "measurement": "ambient", "start": "2024-01-01T00:00:00Z", "stop": "2024-01-01T01:00:00Z", "tags": obj{"room": "north"}})
	ctx := t.Context()
	s := worker.Session{Do: h.Client().Do}
	prep, e := d.Prepare(ctx, s, gpp.PrepareParams{Connection: c, Call: gpp.ToolCall{Tool: remove, Arguments: a}})
	if e != nil || prep.Preview == nil {
		t.Fatal(e)
	}
	p := gpp.ExecuteParams{Tool: remove, Connection: c, Arguments: a, Approved: true, ApprovedPayload: prep.Preview.Payload}
	if _, e := d.Execute(ctx, s, p); e != approval {
		t.Fatal("human approval required")
	}
	p.ApprovalID = "test"
	if v, e := d.Execute(ctx, s, p); e != nil || v.IsError || !strings.Contains(string(v.StructuredContent), `"accepted":true`) {
		t.Fatalf("delete: %v %s", e, v.StructuredContent)
	}
	p.Connection.Version++
	if _, e := d.Execute(ctx, s, p); e != approval {
		t.Fatal("stale approval")
	}
	if sent != 1 {
		t.Fatal(sent)
	}
}

func TestWriteResult(t *testing.T) {
	const lines = "cpu value=1i\ncpu value=2i\nmem value=4i"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.URL.Path != "/write" || r.URL.Query().Get("db") != "test" || strings.TrimSpace(string(body)) != lines {
			t.Errorf("unexpected write: %s %s %q %v", r.Method, r.URL, body, err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	c := fixture("1", server.URL)
	driver := workertest.Track(Drivers())[c.Type]
	session := worker.Session{Do: server.Client().Do}
	call := gpp.ToolCall{Tool: write, Arguments: raw(obj{"database": "test", "lines": lines})}
	prep, err := driver.Prepare(t.Context(), session, gpp.PrepareParams{Connection: c, Call: call})
	if err != nil || prep.Preview == nil {
		t.Fatal(err, prep.Message)
	}
	p := gpp.ExecuteParams{Tool: write, Arguments: call.Arguments, Connection: c, Approved: true, ApprovalID: "fixture", ApprovedPayload: prep.Preview.Payload}
	v, err := driver.Execute(t.Context(), session, p)
	var out obj
	if err != nil || v.IsError || decode(v.StructuredContent, &out) != nil || out["database"] != "test" || out["written"] != true || fmt.Sprint(out["points"]) != "3" || string(raw(out["measurements"])) != `["cpu","mem"]` {
		t.Fatalf("unexpected write result: %v %s", err, v.StructuredContent)
	}
}
