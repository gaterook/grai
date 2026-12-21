package cassandra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// TestRealServer plays a short session through the guard with a disposable
// local Cassandra whose address GRAI_CASSANDRA_ADDR gives, such as one that
// `docker run --rm -d -p 127.0.0.1::9042 cassandra:5.0` starts: a schema
// change and its schema agreement, conditional inserts, the tools that read
// system tables, and a read of thousands of rows in pages. It creates the
// keyspace grai_guard and drops it at the end.
func TestRealServer(t *testing.T) {
	addr := os.Getenv("GRAI_CASSANDRA_ADDR")
	if addr == "" {
		t.Skip("set GRAI_CASSANDRA_ADDR to a disposable local Cassandra")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	admin := gocql.NewCluster(addr)
	admin.Logger = gocql.NewLogger(gocql.LogLevelNone)
	admin.Timeout = 30 * time.Second
	setup, err := admin.CreateSession()
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()
	if err := setup.Query("CREATE KEYSPACE IF NOT EXISTS grai_guard WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}").ExecContext(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setup.Query("DROP KEYSPACE IF EXISTS grai_guard").Exec() })
	if err := setup.Query("DROP TABLE IF EXISTS grai_guard.records").ExecContext(ctx); err != nil {
		t.Fatal(err)
	}

	cfg := gpp.ConnectionConfig{ID: "real", Type: "cassandra", Name: "Real", Version: 1, Env: gpp.EnvDev, Config: raw(object{"contactPoints": []string{addr}, "tls": false, "keyspaces": []string{"grai_guard"}, "keyspace": "grai_guard", "localDataCenter": "datacenter1"})}
	var mu sync.Mutex
	sealed := map[string]json.RawMessage{}
	w := worker.Session{
		Dial: func(ctx context.Context, a string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a)
		},
		Seal: func(_ context.Context, _ string, v json.RawMessage, _ int64) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			id := strconv.Itoa(len(sealed))
			sealed[id] = v
			return id, nil
		},
		Open: func(_ context.Context, _, id string) (json.RawMessage, error) {
			mu.Lock()
			defer mu.Unlock()
			if v, ok := sealed[id]; ok {
				return v, nil
			}
			return nil, errors.New("unknown cursor")
		},
	}
	d := Drivers()["cassandra"]
	limits := gpp.Limits{MaxRows: 1000, MaxCellChars: 4096, MaxResponseBytes: 1 << 20}
	run := func(tool string, args object) gpp.ToolResult {
		t.Helper()
		p := gpp.ExecuteParams{Connection: cfg, Tool: tool, Arguments: raw(args), Limits: limits}
		if tool == execute {
			prep, err := d.Prepare(ctx, w, gpp.PrepareParams{Connection: cfg, Call: gpp.ToolCall{Tool: tool, Arguments: p.Arguments}, Limits: limits})
			if err != nil || prep.Preview == nil {
				t.Fatal(prep, err)
			}
			p.Approved, p.ApprovalID, p.ApprovedPayload = true, "yes", prep.Preview.Payload
		}
		out, err := d.Execute(ctx, w, p)
		if err != nil || out.IsError {
			t.Fatalf("%s %v: %v %s", tool, args, err, out.StructuredContent)
		}
		return out
	}
	if r := d.Test(ctx, w, gpp.TestParams{Connection: cfg}); !r.OK {
		t.Fatal(r.Error)
	}
	out := run(execute, object{"statement": "CREATE TABLE grai_guard.records (id int PRIMARY KEY, name text, tags set<text>, payload blob)"})
	if !bytes.Contains(out.StructuredContent, []byte(`"committed":true`)) || !bytes.Contains(out.StructuredContent, []byte(`"schemaInAgreement":true`)) {
		t.Fatal(string(out.StructuredContent))
	}
	insert := object{"statement": "INSERT INTO grai_guard.records (id, name, tags) VALUES (?, ?, ?) IF NOT EXISTS", "values": []any{1, "Ada", []any{"x", "y"}}}
	if out := run(execute, insert); !bytes.Contains(out.StructuredContent, []byte(`"applied":true`)) {
		t.Fatal(string(out.StructuredContent))
	}
	if out := run(execute, insert); !bytes.Contains(out.StructuredContent, []byte(`"applied":false`)) || !bytes.Contains(out.StructuredContent, []byte(`"Ada"`)) {
		t.Fatal(string(out.StructuredContent))
	}
	// Rows of 4 KiB, written through the guard.
	s, err := parseSettings(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := open(ctx, w, cfg, s, limits, false)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xab}, 4<<10)
	for id := 2; id <= 2501; id++ {
		if err := c.session.Query("INSERT INTO grai_guard.records (id, name, payload) VALUES (?, ?, ?)", id, fmt.Sprint("n", id), payload).ExecContext(ctx); err != nil {
			t.Fatal(id, err)
		}
	}
	if err := c.watch.refusal(); err != nil {
		t.Fatal(err)
	}
	c.session.Close()
	seen := map[int]bool{}
	args := object{"statement": "SELECT id, name, payload FROM grai_guard.records", "limit": 1000}
	for calls := 0; ; calls++ {
		res := run(query, args)
		if res.Table == nil || calls > 100 {
			t.Fatal(res)
		}
		for _, row := range res.Table.Rows {
			id, err := strconv.Atoi(fmt.Sprint(row.([]any)[0]))
			if err != nil || seen[id] {
				t.Fatal(row, err)
			}
			seen[id] = true
		}
		if res.Table.NextCursor == "" {
			break
		}
		args["cursor"] = res.Table.NextCursor
	}
	if len(seen) != 2501 {
		t.Fatal(len(seen))
	}
	if out := run(describe, object{"table": "grai_guard.records"}); !bytes.Contains(out.StructuredContent, []byte("partitionKey")) {
		t.Fatal(string(out.StructuredContent))
	}
	if out := run(list, object{}); !bytes.Contains(out.StructuredContent, []byte("records")) {
		t.Fatal(string(out.StructuredContent))
	}
	if out := run(cluster, object{}); !bytes.Contains(out.StructuredContent, []byte("datacenter1")) {
		t.Fatal(string(out.StructuredContent))
	}
}
