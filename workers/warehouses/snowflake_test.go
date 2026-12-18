package warehouses

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func snowSettings() obj {
	return obj{"account": "Example-Account_1", "user": "Agent", "privateLink": true, "database": "DB", "schema": "PUBLIC", "role": "reader", "warehouse": "wh", "authentication": obj{"method": "token"}, "tables": []string{"DB.PUBLIC.ORD*"}}
}
func TestSnowflakeKeyPair(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	cfg := snowSettings()
	cfg["account"] = "xy1234.us-east-2.aws"
	cfg["authentication"] = obj{"method": "keyPair"}
	f := setup(t, "snowflake", cfg)
	f.s.Secret = func(_ context.Context, path string) (string, error) {
		if path != "/authentication/privateKey" {
			t.Fatal(path)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
	}
	b, e := openSnowflake(f.c)
	if e != nil {
		t.Fatal(e)
	}
	s := b.(*snowflake)
	e = s.auth(&request{ctx: f.ctx, session: f.s})
	if e != nil {
		t.Fatal(e)
	}
	if s.headers.Get("X-Snowflake-Authorization-Token-Type") != "KEYPAIR_JWT" {
		t.Fatal("JWT headers")
	}
	parts := strings.Split(strings.TrimPrefix(s.headers.Get("Authorization"), "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT")
	}
	digest := sha256.Sum256([]byte(strings.Join(parts[:2], ".")))
	sig, e := base64.RawURLEncoding.DecodeString(parts[2])
	if e != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig) != nil {
		t.Fatal("bad JWT signature")
	}
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var payload obj
	if decode(data, &payload) != nil || payload["sub"] != "XY1234.AGENT" || !strings.HasPrefix(str(payload["iss"]), "XY1234.AGENT.SHA256:") {
		t.Fatal("incorrect key identity")
	}
}
func TestSnowflake(t *testing.T) {
	var cancelled atomic.Bool
	var submissions atomic.Int32
	reply := func(id string, names string, rows ...[]any) obj {
		cols := []obj{}
		for _, n := range strings.Split(names, ",") {
			cols = append(cols, obj{"name": n, "type": "text"})
		}
		return obj{"statementHandle": id, "resultSetMetaData": obj{"rowType": cols, "numRows": len(rows)}, "data": rows}
	}
	query := func() obj {
		return obj{"statementHandle": "read-1", "resultSetMetaData": obj{"rowType": []obj{{"name": "n", "type": "fixed", "precision": 38, "scale": 0}}, "partitionInfo": []obj{{}, {}}}, "data": [][]any{{"42"}}}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v obj) { _ = json.NewEncoder(w).Encode(v) }
		if r.Header.Get("Authorization") != "Bearer test-secret" || r.Header.Get("X-Snowflake-Authorization-Token-Type") != "PROGRAMMATIC_ACCESS_TOKEN" {
			t.Error("missing Snowflake auth")
		}
		switch r.URL.Path {
		case snowAPI + "/read-1":
			if r.URL.Query().Get("partition") == "1" {
				write(obj{"data": [][]any{{"9007199254740993"}}})
			} else {
				write(query())
			}
			return
		case snowAPI + "/write-2":
			w.WriteHeader(202)
			write(obj{"statementHandle": "write-2"})
			return
		case snowAPI + "/write-2/cancel":
			cancelled.Store(true)
			write(obj{})
			return
		case snowAPI:
			if r.Method != "POST" || r.URL.Query().Get("requestId") == "" {
				t.Error("missing request id")
			}
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(400)
			return
		}
		data, _ := io.ReadAll(r.Body)
		var p obj
		if decode(data, &p) != nil || object(p["parameters"])["MULTI_STATEMENT_COUNT"] != "1" || p["warehouse"] != "WH" || p["role"] != "READER" {
			t.Error("invalid SQL API body")
		}
		sql := str(p["statement"])
		switch {
		case sql == snowIdentity:
			write(reply("probe", "version,user,role,roles,wh,database,schema", []any{"9", "AGENT", "READER", "[]", "WH", "DB", "PUBLIC"}))
		case sql == snowDefaults:
			write(reply("probe", "user,role,wh,database,schema,roles", []any{"AGENT", "READER", "WH", "DB", "PUBLIC", "[\"READER\"]"}))
		case sql == "SELECT 1":
			write(reply("health", "n", []any{"1"}))
		case strings.HasPrefix(sql, "SHOW GRANTS"):
			write(reply("grants", "privilege", []any{"SELECT"}))
		case strings.HasPrefix(sql, "SHOW DATABASES"), sql == "SHOW TERSE DATABASES":
			write(reply("db", "name", []any{"DB"}, []any{"PRIVATE"}))
		case sql == "SHOW WAREHOUSES":
			write(reply("wh", "name", []any{"WH"}))
		case strings.HasPrefix(sql, "SHOW TERSE SCHEMAS"):
			write(reply("meta", "name", []any{"PUBLIC"}))
		case strings.HasPrefix(sql, snowTables):
			if len(object(p["bindings"])) < 2 || p["schema"] != nil {
				t.Error("missing bound table policy")
			}
			write(reply("list", "", []any{"DB", "PUBLIC", "ORDERS", "BASE TABLE", "10", "42", "note"}))
		case strings.HasPrefix(sql, snowSchemas):
			write(reply("schemas", "", []any{"DB", "PUBLIC", nil}))
		case sql == snowTable:
			write(reply("table", "", []any{"BASE TABLE", "10", "42", nil, nil}))
		case sql == snowColumns:
			write(reply("cols", "", []any{"ID", "NUMBER", nil, "38", "0", "NO", nil, nil}))
		case strings.HasPrefix(sql, "EXPLAIN USING JSON "):
			op := obj{"operation": "TableScan", "objects": []string{"DB.PUBLIC.ORDERS"}}
			if strings.Contains(sql, "hidden") {
				op["objects"] = []string{"DB.PUBLIC.PRIVATE"}
			}
			if strings.Contains(sql, "changing") {
				op["operation"] = "Insert"
			}
			plan := obj{"GlobalStats": obj{"bytesAssigned": 10}, "Operations": [][]obj{{op}}}
			write(reply("plan", "plan", []any{string(raw(plan))}))
		case strings.HasPrefix(sql, "INSERT"):
			write(reply("write-2", "number of rows inserted", []any{"1"}))
		case strings.HasPrefix(sql, "SELECT id"):
			submissions.Add(1)
			w.WriteHeader(202)
			write(obj{"statementHandle": "read-1", "statementStatusUrl": "https://external.invalid"})
		default:
			t.Errorf("unexpected SQL %s", sql)
			w.WriteHeader(422)
			write(obj{})
		}
	}))
	defer server.Close()
	f := setup(t, "snowflake", snowSettings())
	f.cursors()
	f.s.Do = func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "example-account-1.privatelink.snowflakecomputing.com" || r.URL.Scheme != "https" {
			return nil, fmt.Errorf("invalid destination")
		}
		endpoint, _ := url.Parse(server.URL)
		r.URL.Host = endpoint.Host
		r.Host = endpoint.Host
		return server.Client().Do(r)
	}
	f.check()
	if n := len(f.d.Suggest(f.ctx, f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}).Fields); n != 5 {
		t.Fatal("suggestions", n)
	}
	list := f.json("list_databases", obj{"warehouses": true})
	if len(array(list["databases"])) != 1 || len(array(list["warehouses"])) != 1 {
		t.Fatal(list)
	}
	if n := len(array(f.json("list_schemas", obj{"pattern": "ORD%"})["tables"])); n != 1 {
		t.Fatal("tables")
	}
	table := f.json("describe_table", obj{"table": "orders"})
	if object(array(table["columns"])[0])["type"] != "NUMBER(38,0)" {
		t.Fatal(table)
	}
	args := obj{"sql": "SELECT id FROM orders"}
	if r := f.json("explain", args); len(array(r["tables"])) != 1 {
		t.Fatal(r)
	}
	args["limit"] = 1
	page := f.run("query", args).Table
	if page.NextCursor == "" || len(page.Rows) != 1 {
		t.Fatal(page)
	}
	args["cursor"] = page.NextCursor
	f.owner = "other"
	f.reject("query", args)
	f.owner = "alice"
	page = f.run("query", args).Table
	if page.NextCursor != "" || submissions.Load() != 1 || array(page.Rows[0])[0] != "9007199254740993" {
		t.Fatal("invalid partition")
	}
	if f.json("execute", obj{"sql": "INSERT INTO orders VALUES (1)"})["rowsAffected"] != float64(1) {
		t.Fatal("missing inserted count")
	}
	f.jobs()
	if !cancelled.Load() {
		t.Fatal("no cancellation")
	}
	// Snowflake runs the statement after ->> as part of the same call.
	if _, e := scan("SELECT * FROM DB.PUBLIC.ORDERS ->> SELECT * FROM DB.PRIVATE.PAYROLL", "snowflake"); e != flowOperator {
		t.Fatalf("expected ->> to be refused, got %v", e)
	}
	f.readsSeeAllSQL([]string{
		"SHOW TABLES ->> REMOVE '@DB.PUBLIC.STG'",
		"SELECT * FROM DB.PUBLIC.ORDERS ->> UNDROP SCHEMA DB.OLD",
		"DESCRIBE TABLE DB.PUBLIC.ORDERS ->> SELECT * FROM DB.PRIVATE.PAYROLL",
		"DESCRIBE TABLE DB.PUBLIC.ORDERS ->> COMMENT ON TABLE DB.PUBLIC.ORDERS IS 'x'",
		"DESCRIBE TABLE DB.PUBLIC.ORDERS - > > SELECT 1",
		"DESCRIBE TABLE DB.PUBLIC.ORDERS PRIVATE.PAYROLL",
		"SELECT * FROM DB.PUBLIC.ORDERS // it's\n",
		"SELECT * FROM DB.PUBLIC.ORDERS /* it's */",
		"WITH X AS (SELECT 1) UNDROP TABLE DB.PUBLIC.ORDERS",
	}, []string{
		"DESCRIBE TABLE DB.PUBLIC.ORDERS",
		"DESCRIBE TABLE DB.PUBLIC.ORDERS TYPE = COLUMNS",
		"SELECT FILTER(ITEMS, I -> I > 1) AS BIG FROM DB.PUBLIC.ORDERS // big ones",
	})
	for _, q := range []string{"SELECT hidden", "SELECT changing", "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY", "SELECT * FROM TABLE(RESULT_SCAN('id'))", "SELECT SYSTEM$CANCEL_QUERY('id')", "SELECT x.nextval", "SHOW TABLES", "SELECT 1; DROP TABLE ORDERS"} {
		f.reject("query", obj{"sql": q})
	}
	for _, q := range []string{"INSERT INTO ORDERS SELECT * FROM SECRET", "DROP TABLE private", "DELETE FROM orders USING bad", "ALTER TABLE orders RENAME TO secret"} {
		p := f.params("execute", obj{"sql": q})
		if cls := f.d.Classify(gpp.ClassifyParams{Connection: f.c, Call: gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}}); cls.Kind != gpp.ClassificationDeny {
			t.Fatal(q)
		}
	}
}
