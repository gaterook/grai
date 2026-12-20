package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"go.mongodb.org/mongo-driver/v2/bson"
)

var config = gpp.ConnectionConfig{ID: "sales", Name: "sales", Type: "mongodb", Config: json.RawMessage(`{"connection":{"host":"db.test","databases":["store"]},"advanced":{"namespaceAllowlist":["store.items","store.new"]}}`)}
var limits = gpp.Limits{MaxRows: 1, MaxCellChars: 256, MaxResponseBytes: 1 << 16, StatementTimeoutMs: 2000}

type server struct {
	t                  *testing.T
	mu                 sync.Mutex
	writes             []bson.D
	refuse, disconnect bool
	// raw holds whole reply documents by lowercase command name, for replies
	// a bson.D cannot express or that must not be built by recursion.
	raw map[string][]byte
	// setName makes hello describe a replica set primary of that name.
	setName string
}

func (s *server) session() worker.Session {
	return worker.Session{Dial: func(_ context.Context, address string) (net.Conn, error) {
		if address != "db.test:27017" {
			s.t.Errorf("unexpected dial %s", address)
			return nil, errDial
		}
		c, peer := net.Pipe()
		go s.serve(peer)
		return c, nil
	}}
}
func (s *server) commands() []bson.D {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bson.D{}, s.writes...)
}

// Exercise the real driver. Handshakes can use OP_QUERY, subsequent
// requests use OP_MSG with an optional sequence of insert documents.
func (s *server) serve(conn net.Conn) {
	defer conn.Close()
	order := binary.LittleEndian
	for {
		h := make([]byte, 16)
		if _, e := io.ReadFull(conn, h); e != nil {
			return
		}
		length := int(order.Uint32(h)) - len(h)
		if length < 5 || length > 1<<24 {
			return
		}
		body := make([]byte, length)
		if _, e := io.ReadFull(conn, body); e != nil {
			return
		}
		op := order.Uint32(h[12:])
		data := body[5:]
		if op == 2004 {
			data = body[4+bytes.IndexByte(body[4:], 0)+9:]
		}
		var cmd bson.D
		if e := bson.Unmarshal(data[:order.Uint32(data)], &cmd); e != nil {
			s.t.Error(e)
			return
		}
		name := strings.ToLower(cmd[0].Key)
		data, ok := s.raw[name]
		if (name == "hello" || name == "ismaster") && get(cmd, "helloOk") != nil {
			// The driver's handshakes and heartbeats send helloOk. Only
			// GRAI's own commands get a raw hello.
			ok = false
		}
		if !ok {
			reply := s.reply(cmd)
			if reply == nil {
				return
			}
			var e error
			if data, e = bson.Marshal(add(reply, "ok", 1.0)); e != nil {
				s.t.Error(e)
				return
			}
		}
		head := make([]byte, 21)
		if op == 2004 {
			head = make([]byte, 36)
			order.PutUint32(head[12:], 1)
			order.PutUint32(head[32:], 1)
		} else {
			order.PutUint32(head[12:], 2013)
		}
		order.PutUint32(head, uint32(len(head)+len(data)))
		order.PutUint32(head[4:], 1)
		copy(head[8:12], h[4:8])
		if _, err := conn.Write(append(head, data...)); err != nil {
			return
		}
	}
}
func (s *server) reply(cmd bson.D) bson.D {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor := func(items ...any) bson.D {
		return d("cursor", add(add(d("id", int64(0)), "ns", "store.items"), "firstBatch", bson.A(items)))
	}
	switch strings.ToLower(cmd[0].Key) {
	case "ismaster", "hello":
		hello := add(add(add(add(add(add(d("ismaster", true), "isWritablePrimary", true), "helloOk", true), "maxWireVersion", 21), "maxBsonObjectSize", 16777216), "maxWriteBatchSize", 100000), "maxMessageSizeBytes", 48000000)
		if s.setName != "" {
			hello = add(add(hello, "setName", s.setName), "hosts", bson.A{"db.test:27017"})
		}
		return hello
	case "listcollections":
		return cursor(add(add(d("name", "items"), "type", "collection"), "info", d("uuid", bson.Binary{Subtype: 4, Data: bytes.Repeat([]byte{3}, 16)})), add(d("name", "private"), "type", "collection"))
	case "listindexes":
		return cursor(add(d("name", "cost_1"), "key", d("cost", 1)))
	case "listdatabases":
		return d("databases", bson.A{d("name", "store"), d("name", "admin")})
	case "buildinfo":
		return d("version", "8.0.1")
	case "connectionstatus":
		return d("authInfo", add(d("authenticatedUsers", bson.A{add(d("user", "guest"), "db", "admin")}), "authenticatedUserPrivileges", bson.A{d("actions", bson.A{"find"})}))
	case "ping", "endsessions":
		return bson.D{}
	case "count":
		return d("n", 12)
	case "find":
		return cursor(d("cost", int64(9007199254740993)), d("cost", 5))
	case "aggregate":
		if get(first(get(cmd, "pipeline")), "$collStats") != nil {
			if cmd[0].Value != "items" {
				s.t.Error("leaked a blocked collection")
			}
			return cursor(add(add(d("documents", 4), "storageBytes", 100), "indexBytes", 8))
		}
		return cursor(d("n", 4))
	case "explain":
		return add(d("queryPlanner", d("winningPlan", add(d("stage", "IXSCAN"), "indexName", "cost_1"))), "serverInfo", d("host", "private"))
	case "insert", "update", "delete", "createindexes", "dropindexes", "create", "renamecollection", "drop":
		s.writes = append(s.writes, cmd)
		if s.disconnect {
			return nil
		}
		if s.refuse {
			return add(d("n", 1), "writeErrors", bson.A{add(add(d("index", 1), "code", 11000), "errmsg", "sensitive duplicate value")})
		}
		return add(add(add(d("n", 1), "nModified", 1), "numIndexesAfter", 2), "numIndexesBefore", 1)
	default:
		s.t.Errorf("unexpected command %s", cmd[0].Key)
		return nil
	}
}

func TestAllTools(t *testing.T) {
	driver := workertest.Track(Drivers())["mongodb"]
	tests := []struct{ tool, extra, expect, write string }{
		{"mongo_find", `,"filter":"{_id:ObjectId('65ca5a3cef0123456789abcd')}"`, `"$numberLong":"9007199254740993"`, ""},
		{"mongo_aggregate", `,"pipeline":[{"$match":{"x":1}}]`, `"returned":1`, ""},
		{"mongo_count", `,"filter":{"active":true}`, `"count":4`, ""},
		{"mongo_explain", `,"sort":{"cost":1}`, `"indexes":["cost_1"]`, ""},
		{"mongo_database_stats", "", "\"collections\":1", ""},
		{"mongo_collection_stats", "", "\"documents\":4", ""},
		{"mongo_insert", `,"documents":[{"foo":1}]`, `"insertedCount":1`, "insert"},
		{"mongo_update", `,"filter":{"x":1},"update":{"$set":{"x":2}}`, `"modifiedCount":1`, "update"},
		{"mongo_update_many", `,"filter":{},"update":[{"$set":{"x":2}}]`, `"matchedCount":1`, "update"},
		{"mongo_delete", `,"filter":{"x":1}`, `"deletedCount":1`, "delete"},
		{"mongo_delete_many", `,"filter":{}`, `"deletedCount":1`, "delete"},
		{"mongo_create_index", `,"keys":{"z":1,"a":-1},"expireAfterSeconds":7`, `"name":"z_1_a_-1"`, "createIndexes"},
		{"mongo_drop_index", `,"name":"cost_1"`, `"dropped":true`, "dropIndexes"},
		{"mongo_create_collection", `,"validator":{"$jsonSchema":{"bsonType":"object","required":["id"]}}`, `"acknowledged":true`, "create"},
		{"mongo_rename_collection", `,"destination":"new"`, `"destination":"new"`, "renameCollection"},
		{"mongo_drop_collection", "", `"dropped":true`, "drop"},
	}
	if len(tests) != len(driver.Tools) {
		t.Fatal("tool fixture coverage")
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			call := gpp.ToolCall{Tool: tt.tool, Arguments: json.RawMessage(`{"collection":"items"` + tt.extra + "}")}
			class := driver.Classify(gpp.ClassifyParams{Connection: config, Call: call, Policy: gpp.PolicyView{Limits: &limits}})
			if class.Kind == gpp.ClassificationDeny || (tt.write != "") != (class.Kind == gpp.ClassificationMutation) {
				t.Fatal(class)
			}
			s := &server{t: t}
			w := s.session()
			p := gpp.ExecuteParams{CallID: "abc", Tool: call.Tool, Connection: config, Arguments: call.Arguments, Limits: limits}
			if tt.write != "" {
				if _, err := driver.Execute(ctx, w, p); err == nil {
					t.Fatal("unapproved write")
				}
			}
			prepared, err := driver.Prepare(ctx, w, gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
			if err != nil || prepared.Preview == nil || prepared.Outcome != gpp.PreparedApproval || len(s.commands()) != 0 {
				t.Fatalf("unsafe prepare %+v %v", prepared, err)
			}
			p.Arguments = raw(object{"collection": "private"})
			p.Approved, p.ApprovalID, p.ApprovedPayload = true, "ok", prepared.Preview.Payload
			result, err := driver.Execute(ctx, w, p)
			if err != nil || !strings.Contains(string(result.StructuredContent), tt.expect) || strings.Contains(string(result.StructuredContent), "private") {
				t.Fatalf("%v %s", err, result.StructuredContent)
			}
			writes := s.commands()
			if tt.write == "" {
				if len(writes) > 0 {
					t.Fatal("mutated")
				}
				return
			}
			if len(writes) != 1 || writes[0][0].Key != tt.write || get(writes[0], "comment") != "gaterook abc" {
				t.Fatalf("unexpected writes %v", writes)
			}
			if tt.write == "renameCollection" && (get(writes[0], "collectionUUID") == nil || get(writes[0], "dropTarget") != false || get(writes[0], "$db") != "admin") {
				t.Fatal("rename not pinned")
			}
		})
	}
}

func TestConnectionOperations(t *testing.T) {
	driver := workertest.Track(Drivers())["mongodb"]
	w := (&server{t: t}).session()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p := gpp.TestParams{Connection: config}
	if res := driver.DiscoverDatabases(ctx, w, p); !res.OK || res.Identity != "guest@admin" || res.Permissions.Level != "READ" || !bytes.Contains(res.Details, []byte(`"databases":["store"]`)) {
		t.Fatalf("%+v", res)
	}
	if driver.Health(ctx, w, p).State != "HEALTHY" {
		t.Fatal("unhealthy")
	}
	for _, name := range []string{"", "store.items"} {
		r, e := driver.Describe(ctx, w, gpp.DescribeConnectionParams{Connection: config, Object: name})
		if e != nil || strings.Contains(string(r.Value), "private") || !strings.Contains(string(r.Value), "items") {
			t.Fatalf("%v: %s", e, r.Value)
		}
	}
	if res := driver.Suggest(ctx, w, gpp.SuggestParams{Scope: gpp.SuggestScopeService, Connection: config}); len(res.Fields["/advanced/namespaceAllowlist"].Options) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestPolicy(t *testing.T) {
	for _, tt := range []struct{ tool, extra, rule string }{
		{"mongo_find", `"filter":{"a":{"$where":"foo"}}`, "server-js"},
		{"mongo_aggregate", `"pipeline":[{"$lookup":{"from":"private","as":"p"}}]`, "namespace-not-allowed"},
		{"mongo_aggregate", `"pipeline":[{"$facet":{"part":[{"$merge":"store"}]}}]`, "write-stage"},
		{"mongo_explain", `"pipeline":[{"$unionWith":{"coll":"items","pipeline":[{"$currentOp":{}}]}}]`, "stage-not-allowed"},
		{"mongo_update", `"filter":{},"update":{"other":1}`, "update-operator-not-allowed"},
		{"mongo_delete", `"note":"x"`, "bad-argument"},
		{"mongo_drop_index", `"name":"*"`, "index-not-allowed"},
		{"mongo_rename_collection", `"destination":"private"`, "namespace-not-allowed"},
		{"mongo_create_collection", `"timeSeries":{"timeField":"t","metaField":"t"}`, "bad-argument"},
		{"mongo_find", `"filter":"{\"x\":1,\"x\":2}"`, "bad-argument"},
		{"mongo_insert", `"documents":[{"a":1}]`, "request-too-large"},
	} {
		call := gpp.ToolCall{Tool: tt.tool, Arguments: json.RawMessage(`{"collection":"items",` + tt.extra + "}")}
		c := classify(gpp.ClassifyParams{Connection: config, Call: call, Policy: gpp.PolicyView{Limits: &gpp.Limits{MaxRequestBytes: 1}}})
		if c.RuleID != tt.rule {
			t.Errorf("%s: got %+v", tt.rule, c)
		}
	}
	for _, uri := range []string{"mongodb://foo:secret@db.test", "mongodb://db.test/?tlsCAFile=path", "mongodb://db.test/?authMechanism=MONGODB-AWS", "mongodb://db.test/?tlsInsecure=true"} {
		if _, err := parseConfig(gpp.ConnectionConfig{Config: raw(object{"connection": object{"uri": uri}})}); err == nil {
			t.Fatal("unsafe URI")
		}
	}
}

func TestPartialInsertAndAmbiguousWrites(t *testing.T) {
	call := gpp.ToolCall{Tool: "mongo_insert", Arguments: json.RawMessage(`{"collection":"items","documents":[{"x":1},{"x":2}]}`)}
	for _, disconnect := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		s := &server{t: t, refuse: true, disconnect: disconnect}
		p, err := prepare(ctx, s.session(), gpp.PrepareParams{Connection: config, Call: call, Limits: limits})
		if err != nil || p.Preview == nil {
			cancel()
			t.Fatal(err)
		}
		r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: call.Tool, Limits: limits, Approved: true, ApprovedPayload: p.Preview.Payload})
		cancel()
		if len(s.commands()) != 1 {
			t.Fatalf("write was retried %v", s.commands())
		}
		if disconnect {
			if err != errUncertain {
				t.Fatal(err)
			}
		} else if err != nil || !r.IsError || !strings.Contains(string(r.StructuredContent), `"insertedCount":1`) || strings.Contains(string(r.StructuredContent), "sensitive") {
			t.Fatalf("%v: %s", err, r.StructuredContent)
		}
	}
}

func TestMongoDBCredentials(t *testing.T) {
	cfg := config
	cfg.SecretFields = []string{"/credentials/password"}
	s, err := parseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Credentials.User = "reader"
	s.Credentials.Mechanism = "SCRAM-SHA-256"
	w := worker.Session{Secret: func(ctx context.Context, field string) (string, error) {
		if field != "/credentials/password" {
			t.Fatal(field)
		}
		return "static", nil
	}}
	credential, err := s.credential(t.Context(), w, cfg)
	if err != nil || credential == nil || credential.Username != "reader" || credential.Password != "static" || credential.AuthMechanism != "SCRAM-SHA-256" {
		t.Fatal("static credential")
	}
	cfg.SecretFields = append(cfg.SecretFields, "/credentials/user")
	calls := 0
	w.Login = func(ctx context.Context, username string) (string, string, error) {
		if username != "reader" {
			t.Fatal("unexpected default username")
		}
		calls++
		return "leased", "paired", nil
	}
	credential, err = s.credential(t.Context(), w, cfg)
	if err != nil || credential == nil || credential.Username != "leased" || credential.Password != "paired" || calls != 1 {
		t.Fatal("dynamic credential")
	}
	w.Login = func(context.Context, string) (string, string, error) { return "", "", io.ErrUnexpectedEOF }
	if _, err = s.credential(t.Context(), w, cfg); err != errDial {
		t.Fatal("authentication fell back after a failed lease")
	}
	s.Credentials.Mechanism = "none"
	if credential, err = s.credential(t.Context(), w, cfg); err != nil || credential != nil {
		t.Fatal("unexpected credentials for anonymous mode")
	}
}

func TestMongoDBRejectsExplicitNullDatabases(t *testing.T) {
	cfg := config
	cfg.Config = json.RawMessage(`{"connection":{"host":"db.test","databases":null}}`)
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("accepted null database selection")
	}
}
