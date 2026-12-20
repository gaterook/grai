package cassandra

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

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func demo() gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "db", Type: "cassandra", Name: "Demo", Version: 7, Env: gpp.EnvDev, Config: json.RawMessage(`{"contactPoints":["demo.example:9042"],"tls":false,"credentials":{"user":"demo"},"keyspaces":["demo","system"],"keyspace":"demo","localDataCenter":"dc1","advanced":{"connectTimeoutMs":1000}}`)}
}
func TestPolicy(t *testing.T) {
	for _, tc := range []struct{ tool, q, rule string }{
		{query, "SELECT * FROM demo.records WHERE name='; DROP TABLE'", ""},
		{query, "SELECT * FROM demo.records; DROP TABLE demo.records", "unparsed"},
		{query, "SELECT * FROM demo.records -- trailing comment", "unparsed"},
		{query, "SELECT * FROM demo.records ALLOW FILTERING", "allow-filtering"},
		{query, "SELECT system.now() FROM demo.records", ""},
		{query, "SELECT elsewhere.func() FROM demo.records", "keyspace-not-allowed"},
		{query, "SELECT * FROM system_auth.roles", "auth-tables"},
		{query, "SELECT * FROM system.role_members", "auth-tables"},
		{query, "SELECT * FROM elsewhere.records", "keyspace-not-allowed"},
		{query, "UPDATE demo.a SET x=1", "query-writes"},
		{execute, "SELECT x FROM demo.a", "execute-read"},
		{execute, "CREATE FUNCTION x", "server-code"},
		{execute, "GRANT SELECT ON ALL KEYSPACES TO x", "access-control"},
		{execute, "UPDATE system.local SET x=1", "system-keyspace"},
		{execute, "CREATE MATERIALIZED VIEW demo.v AS SELECT * FROM other.t", "keyspace-not-allowed"},
		{execute, "DROP KEYSPACE demo", "keyspace-change"},
		{execute, "CREATE CUSTOM INDEX IF NOT EXISTS x ON demo.records (name) USING 'custom'", ""},
		{execute, "CREATE TABLE IF NOT EXISTS demo.a (id text PRIMARY KEY)", ""},
		{execute, "BEGIN BATCH INSERT INTO a(x) VALUES (?); APPLY BATCH", "batch"},
		{execute, `UPDATE "demo"."Entries" SET name=:name WHERE id=? IF EXISTS`, ""},
	} {
		cl := classify(gpp.ClassifyParams{Policy: gpp.PolicyView{RulePrefix: "test"}, Connection: demo(), Call: gpp.ToolCall{Tool: tc.tool, Arguments: raw(object{"statement": tc.q})}})
		if tc.rule == "" && cl.Kind == gpp.ClassificationDeny || tc.rule != "" && cl.RuleID != "test."+tc.rule {
			t.Errorf("%s produced %+v", tc.q, cl)
		}
	}
	cfg := demo()
	args := raw(object{"statement": "SELECT name FROM demo.records LIMIT 2", "trace": true})
	p := gpp.ClassifyParams{Connection: cfg, Call: gpp.ToolCall{Tool: query, Arguments: args}}
	if got := classify(p); got.Kind != gpp.ClassificationMutation || !bytes.Contains(got.Facts, []byte("requiresHumanApproval")) {
		t.Fatal(got)
	}
	view := preview(gpp.DescribeActionParams{Connection: cfg, Call: p.Call})
	cfg.Version++
	if _, err := perform(t.Context(), worker.Session{}, gpp.ExecuteParams{Tool: query, Connection: cfg, Approved: true, ApprovalID: "x", ApprovedPayload: view.Payload}); err == nil || !strings.Contains(err.Error(), "approve") {
		t.Fatal(err)
	}
	for _, v := range []object{{"statement": "SELECT * FROM t WHERE name='secret'", "trace": true}, {"statement": "SELECT * FROM t", "traceId": "id"}, {"statement": "SELECT * FROM t", "trace": true, "values": []any{"v"}}} {
		if _, rule := parse(cfg, query, raw(v), cfg.Env); rule != "bad-argument" {
			t.Fatal(rule)
		}
	}
}
func TestValueBinding(t *testing.T) {
	types := []struct {
		typ  gocql.Type
		v    any
		want string
	}{
		{gocql.TypeText, "hello", "hello"},
		{gocql.TypeBigInt, json.Number("9223372036854775807"), "9223372036854775807"},
		{gocql.TypeBlob, "0x00ff", "0x00ff"},
		{gocql.TypeUUID, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000001"},
		{gocql.TypeDecimal, "12.123", "12.123"},
		{gocql.TypeDate, "2026-01-01", "2026-01-01"},
		{gocql.TypeTime, "01:02:03.123", "01:02:03.123"},
		{gocql.TypeDuration, "P1Y2M3DT1H", "14mo3d3600000000000ns"},
		{gocql.TypeVarint, "123456789123456789123456789", "123456789123456789123456789"},
		{gocql.TypeDouble, "Infinity", "Infinity"},
	}
	for _, tc := range types {
		info := gocql.NewNativeType(4, tc.typ, "")
		data, err := encode(info, tc.v, 0)
		if err != nil {
			t.Errorf("%v: %v", tc.v, err)
			continue
		}
		v, err := readValue(info, data, 100, 0)
		if err != nil || fmt.Sprint(v) != tc.want {
			t.Errorf("%v: %v %v", tc.v, v, err)
		}
	}
	columns := []gocql.ColumnInfo{{Name: "n", TypeInfo: gocql.NewNativeType(4, gocql.TypeInt, "")}}
	if _, err := bind(columns, object{"n": math.MaxInt64}); err == nil {
		t.Fatal("oversized int accepted")
	}
	if _, err := bind(columns, object{"n": 1, "other": 1}); err == nil {
		t.Fatal("unused marker")
	}
}
func TestCursor(t *testing.T) {
	var saved json.RawMessage
	c := client{ctx: t.Context(), cfg: demo(), limits: gpp.Limits{MaxResponseBytes: 4096}}
	c.w.Seal = func(_ context.Context, purpose string, v json.RawMessage, ttl int64) (string, error) {
		saved = v
		return "sealed", nil
	}
	c.w.Open = func(_ context.Context, purpose, id string) (json.RawMessage, error) { return saved, nil }
	a := action{args: object{}, text: "SELECT * FROM demo.test"}
	pos, _ := c.openCursor(a)
	var p page
	text := []gocql.ColumnInfo{{Name: "v", TypeInfo: gocql.NewNativeType(4, gocql.TypeText, "")}}
	if !p.add([]any{"a"}, text, c.budget()) || p.add([]any{strings.Repeat("b", 6000)}, text, c.budget()) || !p.full {
		t.Fatalf("%+v", p)
	}
	// The first row is kept whatever its size: whole if it fits the budget, of
	// at least 4,096 bytes, and otherwise cut as a later row would stop.
	var first page
	if !first.add([]any{strings.Repeat("b", 4000)}, text, c.budget()) || first.full || first.rows[0][0] != strings.Repeat("b", 4000) {
		t.Fatalf("%+v", first)
	}
	first = page{}
	if !first.add([]any{strings.Repeat("b", 6000)}, text, c.budget()) || !first.full || first.rows[0][0] != "…‹1 more cell›" {
		t.Fatalf("%+v", first)
	}
	res, err := c.tableResult(a, p, &cursor{Hash: pos.Hash, Skip: 1})
	if err != nil || res.Table.NextCursor != "cs1.sealed" || !res.Truncated || len(res.Table.Rows) != 1 {
		t.Fatal(res, err)
	}
	a.args["cursor"] = res.Table.NextCursor
	if pos, err := c.openCursor(a); err != nil || pos.Skip != 1 {
		t.Fatal(pos, err)
	}
	a.text = "SELECT * FROM demo.other"
	if _, err := c.openCursor(a); err == nil {
		t.Fatal("cursor crossed statements")
	}
}

// Protocol v4 fixture, using the real driver's client-side PREPARE and EXECUTE.
// A frame is the body of a response; warned marks one that starts with
// warnings, which its header must announce.
type frame struct {
	bytes.Buffer
	warned bool
}

// warn writes the warnings of a response, which come before the rest of it.
func (b *frame) warn(warnings ...string) {
	b.s(len(warnings))
	for _, w := range warnings {
		b.text(w)
	}
	b.warned = true
}

func (b *frame) i(n int)       { binary.Write(&b.Buffer, binary.BigEndian, int32(n)) }
func (b *frame) s(n int)       { binary.Write(&b.Buffer, binary.BigEndian, uint16(n)) }
func (b *frame) text(v string) { b.s(len(v)); b.WriteString(v) }
func (b *frame) column(name string, typ int) {
	b.text("demo")
	b.text("records")
	b.text(name)
	b.s(typ)
}
func (b *frame) rows(row map[string]string) {
	b.i(2)
	b.i(0)
	b.i(len(row))
	keys := []string{}
	for k := range row {
		b.column(k, 13)
		keys = append(keys, k)
	}
	if len(row) == 0 {
		b.i(0)
		return
	}
	b.i(1)
	for _, k := range keys {
		b.i(len(row[k]))
		b.WriteString(row[k])
	}
}

// replies keeps reply buffers across connections: pages of large rows take
// megabytes, and every call opens new connections.
var replies = sync.Pool{New: func() any { return new(frame) }}

type fixture struct {
	writes atomic.Int32
	// traced counts the statements sent with tracing on, and trace, when
	// set, is the id of the trace that the answer to each of them carries.
	traced atomic.Int32
	trace  []byte
	user   string
	// answer, when set, may answer a QUERY or EXECUTE in place of the
	// canned replies below.
	answer func(r asked, reply *frame) bool
}

// asked is what a QUERY or EXECUTE asks for: the statement, which the fixture
// also uses as the prepared ID, and the page.
type asked struct {
	q     string
	size  int
	state []byte
}

func parseAsked(op byte, data []byte) asked {
	var r asked
	if op == 10 {
		n := int(binary.BigEndian.Uint16(data))
		r.q, data = string(data[2:2+n]), data[2+n:]
	} else {
		n := int(binary.BigEndian.Uint32(data))
		r.q, data = string(data[4:4+n]), data[4+n:]
	}
	flags := data[2]
	data = data[3:]
	if flags&0x01 != 0 {
		count := int(binary.BigEndian.Uint16(data))
		data = data[2:]
		for range count {
			if flags&0x40 != 0 {
				data = data[2+int(binary.BigEndian.Uint16(data)):]
			}
			n := int(int32(binary.BigEndian.Uint32(data)))
			data = data[4+max(n, 0):]
		}
	}
	if flags&0x04 != 0 {
		r.size = int(int32(binary.BigEndian.Uint32(data)))
		data = data[4:]
	}
	if flags&0x08 != 0 {
		if n := int(int32(binary.BigEndian.Uint32(data))); n > 0 {
			r.state = bytes.Clone(data[4 : 4+n])
		}
	}
	return r
}

func (f *fixture) dial(_ context.Context, addr string) (net.Conn, error) {
	if addr != "demo.example:9042" {
		return nil, io.EOF
	}
	a, b := net.Pipe()
	go f.serve(b)
	return a, nil
}
func (f *fixture) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	reply := replies.Get().(*frame)
	defer replies.Put(reply)
	for {
		var header [9]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		data := make([]byte, int(binary.BigEndian.Uint32(header[5:])))
		if _, err := io.ReadFull(conn, data); err != nil {
			return
		}
		reply.Reset()
		reply.warned = false
		op := header[4]
		traced := (op == 7 || op == 10) && header[1]&0x02 != 0
		if traced {
			f.traced.Add(1)
		}
		header[0] = 0x84
		header[1] = 0
		header[4] = 8
		switch op {
		case 5:
			header[4] = 6
			reply.s(1)
			reply.text("CQL_VERSION")
			reply.s(1)
			reply.text("3.0.0")
		case 1:
			header[4] = 3
			reply.text("org.apache.cassandra.auth.PasswordAuthenticator")
		case 15:
			if !bytes.Contains(data, []byte("demo-password")) || f.user != "" && !bytes.Contains(data, []byte("\x00"+f.user+"\x00")) {
				return
			}
			header[4] = 16
			reply.i(0)
		case 11:
			header[4] = 2
		case 7, 9, 10:
			var q string
			if op == 10 {
				q = string(data[2 : 2+int(binary.BigEndian.Uint16(data))])
			} else {
				q = string(data[4 : 4+int(binary.BigEndian.Uint32(data))])
			}
			if op == 9 {
				reply.i(4)
				reply.text(q)
				reply.i(0)
				types := params(q)
				reply.i(len(types))
				reply.i(0)
				for _, typ := range types {
					reply.column("name", typ)
				}
				reply.i(0)
				reply.i(0)
			} else if f.answer != nil && f.answer(parseAsked(op, data), reply) {
			} else {
				switch {
				case strings.HasPrefix(q, "USE "):
					reply.i(3)
					reply.text("demo")
				case strings.Contains(q, "system.local"):
					if strings.HasPrefix(q, "SELECT data_center") {
						reply.rows(map[string]string{"data_center": "dc1"})
					} else {
						reply.rows(map[string]string{"data_center": "dc1", "release_version": "4.1.0", "cluster_name": "demo", "rack": "rack1", "host_id": "00000000-0000-0000-0000-000000000007"})
					}
				case strings.Contains(q, "system_schema.keyspaces"):
					reply.rows(map[string]string{"keyspace_name": "demo"})
				case strings.Contains(q, "system_schema.columns"):
					reply.rows(map[string]string{"column_name": "name", "type": "text", "kind": "partition_key", "position": "0"})
				case strings.Contains(q, "system_schema.tables") && !strings.Contains(q, "'versions'"):
					reply.rows(map[string]string{"keyspace_name": "demo", "table_name": "records"})
				case strings.Contains(q, "FROM demo.records"):
					reply.rows(map[string]string{"name": "Ada"})
				case strings.Contains(q, "INSERT"):
					if !bytes.Contains(data, []byte("Ada")) {
						return
					}
					f.writes.Add(1)
					reply.i(1)
				default:
					reply.rows(nil)
				}
			}
		default:
			return
		}
		if reply.warned {
			header[1] = 0x08
		}
		// The id of a trace comes first in the body, before the warnings.
		var trace []byte
		if traced && f.trace != nil {
			header[1] |= 0x02
			trace = f.trace
		}
		binary.BigEndian.PutUint32(header[5:], uint32(len(trace)+reply.Len()))
		if _, err := conn.Write(append(header[:], trace...)); err != nil {
			return
		}
		if reply.Len() == 0 {
			continue
		}
		if _, err := conn.Write(reply.Bytes()); err != nil {
			return
		}
	}
}

// params returns the types of the bind markers of q, as Cassandra prepares
// them: the uuid of a trace's session and the int of a LIMIT, which the
// worker binds to read a trace, and text for the others.
func params(q string) []int {
	var types []int
	for _, before := range strings.Split(q, "?")[:strings.Count(q, "?")] {
		switch {
		case strings.HasSuffix(before, "session_id = "):
			types = append(types, 0x0c)
		case strings.HasSuffix(before, "LIMIT "):
			types = append(types, 9)
		default:
			types = append(types, 13)
		}
	}
	return types
}
func TestNativeDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	server := &fixture{}
	w := worker.Session{Dial: server.dial, Secret: func(ctx context.Context, ptr string) (string, error) {
		if ptr != "/credentials/password" {
			t.Fatal(ptr)
		}
		return "demo-password", nil
	}}
	d := workertest.Track(Drivers())["cassandra"]
	cfg := demo()
	limits := gpp.Limits{MaxRows: 100, MaxCellChars: 4096, MaxResponseBytes: 65536}
	for _, tool := range d.Tools {
		args := object{}
		switch tool {
		case query:
			args = object{"statement": "SELECT * FROM demo.records WHERE name=?", "values": []any{"Ada"}}
		case describe:
			args = object{"table": "demo.records"}
		case execute:
			args = object{"statement": "/* test */ INSERT INTO demo.records (name) VALUES (?)", "values": []any{"Ada"}}
		}
		p := gpp.ExecuteParams{Connection: cfg, Tool: tool, Arguments: raw(args), Limits: limits}
		if tool == execute {
			if _, err := d.Execute(ctx, w, p); err == nil {
				t.Fatal("unapproved change")
			}
		}
		approved, err := d.Prepare(ctx, w, gpp.PrepareParams{Connection: cfg, Call: gpp.ToolCall{Tool: tool, Arguments: p.Arguments}, Limits: limits})
		if err != nil || approved.Preview == nil || server.writes.Load() != 0 {
			t.Fatalf("%s prepared %+v %v", tool, approved, err)
		}
		p.Approved = true
		p.ApprovedPayload = approved.Preview.Payload
		p.Arguments = raw(object{"statement": "DROP TABLE demo.records"})
		out, err := d.Execute(ctx, w, p)
		if err != nil {
			t.Fatalf("%s %v", tool, err)
		}
		want := map[string]string{list: "records", describe: "partitionKey", query: `"rows":1`, cluster: "dc1", execute: `"committed":true`}[tool]
		if !bytes.Contains(out.StructuredContent, []byte(want)) {
			t.Fatalf("%s %s", tool, out.StructuredContent)
		}
	}
	traceArgs := raw(object{"statement": "SELECT * FROM demo.records LIMIT 1", "trace": true})
	view := d.Preview(gpp.DescribeActionParams{Connection: cfg, Call: gpp.ToolCall{Tool: query, Arguments: traceArgs}})
	traced, err := d.Execute(ctx, w, gpp.ExecuteParams{Connection: cfg, Tool: query, Limits: limits, Approved: true, ApprovalID: "yes", ApprovedPayload: view.Payload})
	if err != nil || !bytes.Contains(traced.StructuredContent, []byte(`"recorded":false`)) {
		t.Fatal(string(traced.StructuredContent), err)
	}
	if server.writes.Load() != 1 {
		t.Fatal(server.writes.Load())
	}
	if r := d.Test(ctx, w, gpp.TestParams{Connection: cfg}); !r.OK {
		t.Fatal(r.Error)
	}
	if h := d.Health(ctx, w, gpp.TestParams{Connection: cfg}); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	if s := d.Suggest(ctx, w, gpp.SuggestParams{Connection: cfg, Scope: gpp.SuggestScopeService}); len(s.Fields["/keyspace"].Options) == 0 {
		t.Fatal(s)
	}
}

func TestLeasedCassandraCredentials(t *testing.T) {
	server := &fixture{user: "leased"}
	cfg := demo()
	cfg.SecretFields = []string{"/credentials/password", "/credentials/user"}
	cfg.Config = bytes.Replace(cfg.Config, []byte(`"user":"demo"`), []byte(`"user":""`), 1)
	calls := 0
	w := worker.Session{Dial: server.dial, Login: func(context.Context, string) (string, string, error) {
		calls++
		return server.user, "demo-password", nil
	}}
	if result := testConnection(t.Context(), w, gpp.TestParams{Connection: cfg}); !result.OK || result.Identity != server.user || calls != 1 {
		t.Fatalf("unexpected leased login: %v %s %d", result.Error, result.Identity, calls)
	}
	w.Login = func(context.Context, string) (string, string, error) { return "", "", io.ErrUnexpectedEOF }
	w.Dial = func(context.Context, string) (net.Conn, error) {
		t.Fatal("connected after failed login")
		return nil, io.EOF
	}
	if result := testConnection(t.Context(), w, gpp.TestParams{Connection: cfg}); result.OK {
		t.Fatal("accepted missing credentials")
	}
}
