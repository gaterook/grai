package neo4j

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

func demo() gpp.ConnectionConfig {
	return gpp.ConnectionConfig{Type: "neo4j", Name: "Demo", Config: json.RawMessage(`{"uri":"bolt://localhost","database":"demo","authentication":{"user":"tester"}}`)}
}
func TestClassifier(t *testing.T) {
	for _, tc := range []struct{ tool, q, rule string }{
		{query, "RETURN 'CREATE' AS value, n.delete, {remove:true}", ""},
		{query, "MATCH (n) SET n.a=1", "query-writes"},
		{execute, "MATCH (n) RETURN n", "execute-read"},
		{execute, "CREATE USER x", "admin"},
		{execute, "CREATE INDEX ON :Person(name)", ""},
		{query, "CALL db.labels()", ""},
		{query, "CALL db.schema.visualization()", ""},
		{query, "CALL apoc.cypher.run('text',{})", "procedure"},
		{query, "RETURN apoc.load.json('x')", "function"},
		{query, "RETURN vector.similarity.cosine($a,$b)", ""},
		{query, "RETURN x; RETURN y", "multiple-statements"},
		{query, "RETURN \\u0020", "unparsed"},
		{query, "/* unclosed", "unparsed"},
		{query, "USE system RETURN x", "use"},
		{query, "CALL { RETURN 1 } IN TRANSACTIONS", "in-transactions"},
		{query, "LOAD CSV FROM $file AS l RETURN l", "load-csv"},
		{query, "PROFILE RETURN 1", "query-options"},
		{query, "RETURN $v, \x60create\x60", ""},
		{explain, "CREATE (n)", "profile-writes"},
	} {
		p := gpp.ClassifyParams{Connection: demo(), Policy: gpp.PolicyView{RulePrefix: "n"}, Call: gpp.ToolCall{Tool: tc.tool, Arguments: raw(object{"cypher": tc.q, "profile": true})}}
		result := classify(p)
		if tc.rule == "" && result.Kind == gpp.ClassificationDeny || tc.rule != "" && result.RuleID != "n."+tc.rule {
			t.Fatalf("%s %+v", tc.q, result)
		}
	}
	for _, bad := range []string{`{"cypher":"RETURN $n","parameters":{"n":9223372036854775808}}`, `{"cypher":"RETURN 1","parameters":{"a-b":1}}`} {
		if _, rule := parse(demo(), query, []byte(bad)); rule != "bad-argument" {
			t.Fatal(rule)
		}
	}
}
func TestValues(t *testing.T) {
	b := budget{left: 100000, cell: 10}
	value, kind := b.value(bolt.Path{Nodes: []bolt.Node{{ElementId: "n", Labels: []string{"Person"}, Props: object{"big": int64(1 << 60), "point": bolt.Point2D{SpatialRefId: 4326}, "values": bolt.Vector[float64]{Elems: []float64{math.NaN()}}}}}, Relationships: []bolt.Relationship{{ElementId: "r", Type: "LINK", StartElementId: "n", EndElementId: "n"}}}, 0)
	if kind != "PATH" {
		t.Fatal(kind)
	}
	for _, want := range []string{"wgs-84", "NaN", `"1152921504606846976"`, `"startElementId":"n"`} {
		if !strings.Contains(string(raw(value)), want) {
			t.Fatal(value)
		}
	}
}
func TestRelayRejectsOtherClients(t *testing.T) {
	var dials atomic.Int32
	s, _ := parseSettings(demo())
	uri, _, _, stop, err := relay(t.Context(), s, worker.Session{Dial: func(context.Context, string) (net.Conn, error) { dials.Add(1); return nil, io.EOF }})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(uri, "bolt+s://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte("unauthenticated"))
	io.ReadAll(conn)
	if dials.Load() != 0 {
		t.Fatal("untrusted localhost client reached upstream")
	}
}

// Minimal PackStream fixture exercises the real driver, handshake, explicit
// transactions, EXPLAIN checks and the worker's gated transport.
func pack(v any) []byte {
	switch x := v.(type) {
	case int:
		return []byte{byte(x)}
	case bool:
		if x {
			return []byte{0xc3}
		}
		return []byte{0xc2}
	case string:
		if len(x) < 16 {
			return append([]byte{0x80 + byte(len(x))}, x...)
		}
		return append([]byte{0xd0, byte(len(x))}, x...)
	case []any:
		b := []byte{0x90 + byte(len(x))}
		for _, v := range x {
			b = append(b, pack(v)...)
		}
		return b
	case object:
		b := []byte{0xa0 + byte(len(x))}
		for k, v := range x {
			b = append(b, pack(k)...)
			b = append(b, pack(v)...)
		}
		return b
	}
	panic(fmt.Sprintf("unsupported type %T", v))
}
func packet(tag byte, v any) []byte {
	body := append([]byte{0xb1, tag}, pack(v)...)
	return append(append([]byte{byte(len(body) >> 8), byte(len(body))}, body...), 0, 0)
}

type fixture struct {
	mu         sync.Mutex
	commits    int
	statements []string
	badPlan    bool
}

func (f *fixture) connect(_ context.Context, addr string) (net.Conn, error) {
	if addr != "localhost:7687" {
		return nil, io.EOF
	}
	a, b := net.Pipe()
	go f.serve(b)
	return a, nil
}
func (f *fixture) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	var handshake [20]byte
	if _, err := io.ReadFull(c, handshake[:]); err != nil {
		return
	}
	c.Write([]byte{0, 0, 0, 5})
	var q string
	for {
		var msg []byte
		for {
			var n uint16
			if err := binary.Read(c, binary.BigEndian, &n); err != nil {
				return
			}
			if n == 0 {
				break
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(c, chunk); err != nil {
				return
			}
			msg = append(msg, chunk...)
		}
		if len(msg) < 2 {
			return
		}
		data := object{}
		var response []byte
		switch msg[1] {
		case 0x01:
			if !bytes.Contains(msg, []byte("fake-pass")) {
				return
			}
			data = object{"server": "Neo4j/5.12", "connection_id": "bolt-123"}
		case 0x02:
			return
		case 0x10:
			q = string(msg)
			f.mu.Lock()
			f.statements = append(f.statements, q)
			f.mu.Unlock()
			field := "name"
			if strings.Contains(q, "db.labels") {
				field = "label"
			}
			data = object{"fields": []any{field}}
		case 0x12:
			f.mu.Lock()
			f.commits++
			f.mu.Unlock()
		case 0x3f, 0x2f:
			data["type"] = "r"
			plan := object{"operatorType": "NodeIndexSeek", "args": object{"Details": "RANGE INDEX p:Person(name) WHERE name=$x", "EstimatedRows": 1}, "identifiers": []any{"p"}, "children": []any{}}
			switch {
			case strings.Contains(q, "EXPLAIN"):
				if strings.Contains(q, "CREATE") || f.badPlan {
					data["type"] = "w"
				}
				data["plan"] = plan
			case strings.Contains(q, "PROFILE"):
				plan["dbHits"] = 2
				plan["rows"] = 1
				data["profile"] = plan
			case strings.Contains(q, "CREATE"):
				data["type"] = "w"
				data["stats"] = object{"nodes-created": 1}
			default:
				if msg[1] == 0x3f {
					response = packet(0x71, []any{"Person"})
				}
			}
		}
		response = append(response, packet(0x70, data)...)
		if _, err := c.Write(response); err != nil {
			return
		}
	}
}
func TestNativeBolt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f := &fixture{}
	s := worker.Session{Secret: func(ctx context.Context, ptr string) (string, error) {
		if ptr != "/authentication/password" {
			t.Fatal(ptr)
		}
		return "fake-pass", nil
	}, Dial: f.connect}
	d := workertest.Track(Drivers())["neo4j"]
	cfg := demo()
	limits := gpp.Limits{MaxRows: 20, MaxCellChars: 256, MaxResponseBytes: 65536}
	for _, tool := range d.Tools {
		args := raw(object{"cypher": "MATCH (p:Person) RETURN p", "parameters": object{"x": "Ada"}, "kind": "procedure", "profile": true, "visualization": true})
		if tool == execute {
			args = raw(object{"cypher": "CREATE (:Person {name:$x})", "parameters": object{"x": "Ada"}})
		}
		p := gpp.ExecuteParams{Connection: cfg, Tool: tool, Limits: limits, Arguments: args}
		if tool == execute {
			if _, err := d.Execute(ctx, s, p); err == nil {
				t.Fatal("accepted unapproved write")
			}
		}
		action, err := d.Prepare(ctx, s, gpp.PrepareParams{Connection: cfg, Call: gpp.ToolCall{Tool: tool, Arguments: args}, Limits: limits})
		if err != nil || action.Preview == nil {
			t.Fatalf("%s prepare: %v %s", tool, err, action.Message)
		}
		p.Approved = true
		p.ApprovedPayload = action.Preview.Payload
		p.Arguments = raw(object{"cypher": "CREATE (:Other)"})
		result, err := d.Execute(ctx, s, p)
		if err != nil {
			t.Fatalf("%s %v", tool, err)
		}
		switch tool {
		case query, routines:
			if result.Table == nil || len(result.Table.Rows) != 1 {
				t.Fatal(result)
			}
		case schema:
			if !bytes.Contains(result.StructuredContent, []byte(`"labels":["Person"]`)) {
				t.Fatal(string(result.StructuredContent))
			}
		case execute:
			if !bytes.Contains(result.StructuredContent, []byte(`"nodesCreated":1`)) {
				t.Fatal(string(result.StructuredContent))
			}
		case explain:
			for _, want := range []string{`"dbHits":2`, `"labelOrType":"Person"`, `"profiled":true`} {
				if !strings.Contains(string(result.StructuredContent), want) {
					t.Fatal(string(result.StructuredContent))
				}
			}
		}
	}
	f.mu.Lock()
	if f.commits != 1 || strings.Contains(strings.Join(f.statements, " "), "Other") {
		t.Fatal("incorrect commit")
	}
	f.mu.Unlock()
	if r := d.Test(ctx, s, gpp.TestParams{Connection: cfg}); !r.OK {
		t.Fatal(r.Error)
	}
	if h := d.Health(ctx, s, gpp.TestParams{Connection: cfg}); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	if options := d.Suggest(ctx, s, gpp.SuggestParams{Connection: cfg, Scope: gpp.SuggestScopeService}); options.Fields["/database"].Options == nil {
		t.Fatal(options)
	}
	bad := &fixture{badPlan: true}
	s.Dial = bad.connect
	if _, err := d.Execute(ctx, s, gpp.ExecuteParams{Tool: query, Connection: cfg, Arguments: raw(object{"cypher": "RETURN 1"}), Limits: limits}); err == nil {
		t.Fatal("ran a write plan in READ mode")
	}
}
