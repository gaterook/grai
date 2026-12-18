package azure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const (
	cosmosTestAccount = "acme.documents.azure.com"
	cosmosTestKey     = "only a local fixture key"
	testCollection    = "/dbs/App/colls/Orders"
)

func cosmosCfg(extra obj) gpp.ConnectionConfig {
	m := obj{"endpoint": "https://" + cosmosTestAccount, "auth": obj{"method": "key", "keyKind": "readWrite"}, "databases": []string{"Ap*"}, "containers": []string{"App/Ord*"}, "readConsistency": "Session"}
	for k, v := range extra {
		m[k] = v
	}
	return gpp.ConnectionConfig{ID: "cosmos", Type: "cosmosdb", Version: 3, Env: gpp.EnvDev, Config: raw(m)}
}
func cosmosArgs(extra obj) obj {
	m := obj{"database": "App", "container": "Orders"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

type cosmosFixture struct {
	t        *testing.T
	seen     int
	handle   json.RawMessage
	requests []string
	do       func(*http.Request, obj) *http.Response
}

func (f *cosmosFixture) session() worker.Session {
	return worker.Session{
		Secret: func(_ context.Context, path string) (string, error) {
			if path != "/auth/accountKey" {
				f.t.Fatal(path)
			}
			return base64.StdEncoding.EncodeToString([]byte(cosmosTestKey)), nil
		},
		Seal: func(_ context.Context, key string, b json.RawMessage, ttl int64) (string, error) {
			if key != "cosmosdb" || ttl != 86400 {
				f.t.Fatal(key, ttl)
			}
			f.handle = b
			return "opaque", nil
		},
		Open: func(_ context.Context, key, s string) (json.RawMessage, error) {
			if key != "cosmosdb" || s != "opaque" {
				return nil, errors.New("bad cursor")
			}
			return f.handle, nil
		},
		Do: func(r *http.Request) (*http.Response, error) {
			f.seen++
			if r.URL.Scheme != "https" || r.Host != cosmosTestAccount || r.Header.Get("x-ms-version") != "2020-07-15" {
				f.t.Fatal(r.URL)
			}
			// Reconstruct the signing payload independently from the captured URL.
			link := strings.Trim(r.URL.Path, "/")
			parts := strings.Split(link, "/")
			k := parts[len(parts)-1]
			if len(parts)%2 == 0 {
				k = parts[len(parts)-2]
			} else {
				link = strings.Join(parts[:len(parts)-1], "/")
			}
			date := r.Header.Get("x-ms-date")
			if _, err := http.ParseTime(date); err != nil {
				f.t.Fatal(date)
			}
			mac := hmac.New(sha256.New, []byte(cosmosTestKey))
			fmt.Fprintf(mac, "%s\n%s\n%s\n%s\n\n", strings.ToLower(r.Method), k, link, strings.ToLower(date))
			if r.Header.Get("Authorization") != url.QueryEscape("type=master&ver=1.0&sig="+base64.StdEncoding.EncodeToString(mac.Sum(nil))) {
				f.t.Fatal("signature does not match", r.URL.Path)
			}
			var b []byte
			if r.Body != nil {
				b, _ = io.ReadAll(r.Body)
			}
			f.requests = append(f.requests, r.Method+" "+r.URL.EscapedPath()+" "+string(b))
			if f.do != nil {
				return f.do(r, object(decode(b))), nil
			}
			switch r.URL.Path {
			case "/":
				return answer(200, obj{"id": "acme", "userConsistencyPolicy": obj{"defaultConsistencyLevel": "Eventual"}, "writableLocations": []obj{{"name": "West"}}}), nil
			case "/dbs":
				return answer(200, obj{"Databases": []obj{{"id": "App"}, {"id": "Secret"}}}), nil
			case "/dbs/App/colls":
				if r.Method == "POST" {
					if at(object(decode(b)), "partitionKey", "kind") != "Hash" {
						f.t.Fatal(string(b))
					}
					return answer(201, obj{}), nil
				}
				return answer(200, obj{"DocumentCollections": []obj{{"id": "Orders", "partitionKey": obj{"paths": []string{"/tenant"}}}, {"id": "Secret"}}}), nil
			case testCollection:
				if r.Method == "DELETE" {
					if r.Header.Get("If-Match") != "\"v3\"" {
						f.t.Fatal("no conditional deletion")
					}
					return answer(204, nil), nil
				}
				return answer(200, obj{"_rid": "uid", "id": "Orders", "_etag": "\"v3\"", "partitionKey": obj{"kind": "Hash", "paths": []string{"/tenant"}}, "indexingPolicy": obj{"includedPaths": []obj{{"path": "/*"}}}}), nil
			case "/offers":
				return answer(200, obj{"Offers": []obj{{"content": obj{"offerThroughput": 1000}}}}), nil
			case testCollection + "/pkranges":
				return answer(200, obj{"PartitionKeyRanges": []obj{{"id": "3"}}}), nil
			case testCollection + "/docs":
				if r.Header.Get("x-ms-documentdb-isquery") == "True" {
					if r.Header.Get("Content-Type") != "application/query+json" || r.Header.Get("x-ms-consistency-level") != "Session" || len(list(object(decode(b))["parameters"])) != 1 {
						f.t.Fatal(string(b))
					}
					if r.Header.Get("x-ms-documentdb-query-enablecrosspartition") != "True" {
						f.t.Fatal("cross-partition disabled")
					}
					return answer(200, obj{"Documents": []obj{{"id": "result"}}}), nil
				}
				if r.Header.Get("x-ms-cosmos-is-batch-request") == "True" {
					if r.Header.Get("x-ms-cosmos-batch-ordered") != "True" || r.Header.Get("x-ms-cosmos-batch-atomic") != "True" || len(list(decode(b))) != 2 {
						f.t.Fatal(string(b))
					}
					return answer(200, []obj{{"statusCode": 201, "eTag": "tag", "requestCharge": 0.3}, {"statusCode": 204, "requestCharge": 0.2}}), nil
				}
				if r.Header.Get("x-ms-documentdb-partitionkey") != "[\"T\"]" {
					f.t.Fatal("missing partition key")
				}
				return answer(201, obj{"id": "one"}), nil
			case testCollection + "/docs/one":
				if r.Method == "PATCH" && (r.Header.Get("Content-Type") != "application/json_patch+json" || r.Header.Get("If-Match") != "\"v1\"") {
					f.t.Fatal("missing patch condition")
				}
				if r.Method == "DELETE" {
					return answer(204, nil), nil
				}
				return answer(200, obj{"id": "one", "_etag": "v1"}), nil
			}
			f.t.Fatal(r.Method, r.URL.Path)
			return nil, nil
		},
	}
}

func TestCosmosTools(t *testing.T) {
	ctx := context.Background()
	c := cosmosCfg(nil)
	d := workertest.Track(Drivers())["cosmosdb"]
	item := obj{"id": "one", "tenant": "T"}
	cases := []struct {
		tool              string
		args              obj
		wire, field, want string
	}{
		{cDBs, obj{}, "GET /dbs", "databases", "[\"App\"]"},
		{cContainers, obj{"database": "App"}, "GET /dbs/App/colls", "containers", "[{\"id\":\"Orders\",\"partitionKeyPaths\":[\"/tenant\"]}]"},
		{cDescribe, cosmosArgs(nil), "POST /offers", "throughput", "{\"manualRUs\":1000,\"readable\":true}"},
		{cQuery, cosmosArgs(obj{"query": "SELECT * FROM c WHERE c.id = @id", "parameters": obj{"@id": "one"}}), "POST " + testCollection + "/docs", "count", "1"},
		{cItem, cosmosArgs(obj{"partitionKey": "T", "id": "one"}), "GET " + testCollection + "/docs/one", "etag", "\"v1\""},
		{cCreate, cosmosArgs(obj{"partitionKeyPath": "/tenant"}), "POST /dbs/App/colls", "status", "201"},
		{cDelete, cosmosArgs(nil), "DELETE " + testCollection, "status", "204"},
		{cFeed, cosmosArgs(nil), "GET " + testCollection + "/pkranges", "ranges", "[\"3\"]"},
		{cBatch, cosmosArgs(obj{"partitionKey": "T", "operations": []obj{{"operation": "create", "item": item}, {"operation": "delete", "id": "two"}}}), "POST " + testCollection + "/docs", "requestCharge", "0.5"},
		{cChange, cosmosArgs(obj{"partitionKey": "T", "operation": "create", "item": item}), "POST " + testCollection + "/docs", "status", "201"},
		{cChange, cosmosArgs(obj{"partitionKey": "T", "operation": "upsert", "item": item}), "POST " + testCollection + "/docs", "status", "201"},
		{cChange, cosmosArgs(obj{"partitionKey": "T", "operation": "replace", "item": item}), "PUT " + testCollection + "/docs/one", "status", "200"},
		{cChange, cosmosArgs(obj{"partitionKey": "T", "operation": "delete", "id": "one"}), "DELETE " + testCollection + "/docs/one", "status", "204"},
		{cChange, cosmosArgs(obj{"partitionKey": "T", "operation": "patch", "id": "one", "ifMatch": "v1", "condition": "FROM c WHERE c.x > 0", "operations": []obj{{"op": "incr", "path": "/x", "value": 2}}}), "PATCH " + testCollection + "/docs/one", "status", "200"},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.tool+field(tc.args, "operation"), func(t *testing.T) {
			covered[tc.tool] = true
			f := &cosmosFixture{t: t}
			w := f.session()
			call := gpp.ToolCall{Tool: tc.tool, Arguments: raw(tc.args)}
			p := gpp.ExecuteParams{Connection: c, Tool: tc.tool, Arguments: call.Arguments, Limits: limits}
			cl := d.Classify(gpp.ClassifyParams{Connection: c, Call: call})
			if cosmosWrite(tc.tool) {
				if cl.Kind != gpp.ClassificationMutation {
					t.Fatal(cl)
				}
				if _, e := d.Execute(ctx, w, p); e == nil || f.seen != 0 {
					t.Fatal("unapproved mutation")
				}
				x, e := d.Prepare(ctx, w, gpp.PrepareParams{Connection: c, Call: call, Limits: limits})
				if e != nil || x.Outcome != gpp.PreparedApproval || x.Preview == nil {
					t.Fatal(x, e)
				}
				if !strings.HasPrefix(x.Preview.Text, strings.Replace(tc.wire, " ", " https://"+cosmosTestAccount, 1)) {
					t.Fatal(x.Preview.Text)
				}
				p.Approved = true
				p.ApprovalID = "approval"
				p.ApprovedPayload = x.Preview.Payload
				p.Arguments = raw(obj{"database": "swapped"})
			} else if cl.Kind != gpp.ClassificationRead {
				t.Fatal(cl)
			}
			res, e := d.Execute(ctx, w, p)
			if e != nil {
				t.Fatal(e)
			}
			if !strings.HasPrefix(f.requests[len(f.requests)-1], tc.wire+" ") {
				t.Fatal(f.requests)
			}
			if got := string(raw(object(decode(res.StructuredContent))[tc.field])); got != tc.want {
				t.Fatal(got, tc.want)
			}
		})
	}
	if len(covered) != len(d.Tools) {
		t.Fatal("incomplete tool coverage")
	}
	f := &cosmosFixture{t: t}
	w := f.session()
	p := gpp.TestParams{Connection: c, Limits: limits}
	if result := d.Test(ctx, w, p); !result.OK || len(result.Hints) < 2 || result.Permissions.Level != "ADMIN" {
		t.Fatal(result)
	}
	if r := d.Health(ctx, w, p); r.State != "HEALTHY" {
		t.Fatal(r)
	}
	if s := d.Suggest(ctx, w, gpp.SuggestParams{Connection: c, Scope: gpp.SuggestScopeService}); len(s.Fields["/containers"].Options) != 2 {
		t.Fatal(s)
	}
	if desc, e := d.Describe(ctx, w, gpp.DescribeConnectionParams{Connection: c, Object: "Orders"}); e != nil || !strings.Contains(string(desc.Value), "Orders") {
		t.Fatal(desc, e)
	}
}

func TestCosmosDenials(t *testing.T) {
	c := cosmosCfg(nil)
	d := workertest.Track(Drivers())["cosmosdb"]
	for _, endpoint := range []string{"http://localhost:8081", "https://localhost", "https://invalid.example", "https://acme.documents.azure.com@host", "https://acme.documents.azure.com/a", "https://acme.documents.azure.com:445"} {
		if cosmosSettings(cosmosCfg(obj{"endpoint": endpoint})) != nil {
			t.Fatal(endpoint)
		}
	}
	ro := cosmosCfg(obj{"auth": obj{"method": "key", "keyKind": "readOnly"}})
	if s := d.Supports(gpp.SupportsToolParams{Connection: ro, Tools: d.Tools}); len(s.Supported) != 6 || slices.ContainsFunc(s.Supported, cosmosWrite) {
		t.Fatal(s)
	}
	for _, tc := range []struct {
		tool string
		args obj
	}{
		{cQuery, obj{"query": "UPDATE c SET a=1"}},
		{cQuery, obj{"query": "SELECT * FROM c", "parameters": obj{"bad": 0}}},
		{cQuery, obj{"query": "SELECT * FROM c", "database": "app"}},
		{cQuery, obj{"query": "SELECT * FROM c", "container": "Secret"}},
		{cItem, obj{"id": "one", "partitionKey": json.Number("9007199254740993")}},
		{cItem, obj{"id": "one"}},
		{cItem, obj{"id": "..", "partitionKey": nil}},
		{cFeed, obj{"range": "0/other"}},
		{cCreate, obj{"partitionKeyPath": "/bad!path"}},
		{cChange, obj{"id": "one", "partitionKey": nil, "operation": "patch", "operations": []obj{{"op": "remove", "path": "/id"}}}},
		{cBatch, obj{"partitionKey": nil, "operations": []obj{{"operation": "delete", "id": "x", "extra": "no"}}}},
	} {
		p := gpp.ClassifyParams{Connection: c, Call: gpp.ToolCall{Tool: tc.tool, Arguments: raw(cosmosArgs(tc.args))}}
		if result := d.Classify(p); result.Kind != gpp.ClassificationDeny {
			t.Fatal(tc, result)
		}
	}
	ctx := context.Background()
	f := &cosmosFixture{t: t}
	w := f.session()
	for _, args := range []obj{
		{"operation": "replace", "partitionKey": "B", "item": obj{"tenant": "A", "id": "one"}},
		{"operation": "patch", "partitionKey": "B", "id": "one", "operations": []obj{{"op": "move", "path": "/x", "from": "/tenant/foo"}}},
	} {
		result, e := d.Prepare(ctx, w, gpp.PrepareParams{Connection: c, Call: gpp.ToolCall{Tool: cChange, Arguments: raw(cosmosArgs(args))}})
		if e != nil || result.Outcome != gpp.PreparedReject {
			t.Fatal(result, e)
		}
	}
	call := gpp.ToolCall{Tool: cDelete, Arguments: raw(cosmosArgs(nil))}
	prep, e := d.Prepare(ctx, w, gpp.PrepareParams{Connection: c, Call: call})
	if e != nil {
		t.Fatal(e)
	}
	p := gpp.ExecuteParams{Connection: c, Tool: cDelete, Approved: true, ApprovalID: "a", ApprovedPayload: prep.Preview.Payload}
	before := f.seen
	m := object(decode(p.ApprovedPayload))
	m["etag"] = "\"swapped\""
	p.ApprovedPayload = raw(m)
	if _, e := d.Execute(ctx, w, p); e != errApproval || f.seen != before {
		t.Fatal("accepted different ETag", e)
	}
	p.ApprovedPayload = prep.Preview.Payload
	p.Connection.Version++
	if _, e := d.Execute(ctx, w, p); e != errApproval || f.seen != before {
		t.Fatal("accepted different version", e)
	}
}

func TestCosmosPaging(t *testing.T) {
	d := workertest.Track(Drivers())["cosmosdb"]
	ctx := context.Background()
	f := &cosmosFixture{t: t}
	w := f.session()
	p := gpp.ExecuteParams{Connection: cosmosCfg(obj{"advanced": obj{"maxPages": 1}}), Tool: cQuery, Limits: limits}
	args := cosmosArgs(obj{"query": "SELECT c.count, 'GROUP' FROM c WHERE c.order = @order", "partitionKey": []any{"Привет", 2, nil}})
	p.Arguments = raw(args)
	f.do = func(r *http.Request, m obj) *http.Response {
		if v := r.Header.Get("x-ms-documentdb-partitionkey"); !strings.Contains(v, "\\u041F") {
			t.Fatal(v)
		}
		if v := r.Header.Get("x-ms-continuation"); v != "" && v != "hidden" {
			t.Fatal(v)
		}
		res := answer(200, obj{"Documents": []obj{{"id": "one"}}})
		res.Header.Set("x-ms-continuation", "hidden")
		return res
	}
	result, e := d.Execute(ctx, w, p)
	if e != nil || strings.Contains(string(result.StructuredContent), "hidden") {
		t.Fatal(e)
	}
	args["cursor"] = object(decode(result.StructuredContent))["nextCursor"]
	if args["cursor"] != "cdb1.opaque" {
		t.Fatal(string(result.StructuredContent))
	}
	p.Arguments = raw(args)
	if _, e := d.Execute(ctx, w, p); e != nil {
		t.Fatal(e)
	}
	args["query"] = "SELECT COUNT(1) FROM c"
	p.Arguments = raw(args)
	if _, e := d.Execute(ctx, w, p); e != errCursor {
		t.Fatal("cursor substituted", e)
	}
	delete(args, "cursor")
	p.Arguments = raw(args)
	if _, e := d.Execute(ctx, w, p); e == nil {
		t.Fatal("incomplete aggregate")
	}
	p.Tool = cFeed
	args = cosmosArgs(obj{"range": "3"})
	p.Arguments = raw(args)
	f.do = func(r *http.Request, _ obj) *http.Response {
		if r.Header.Get("A-IM") != "Incremental feed" || r.Header.Get("x-ms-documentdb-partitionkeyrangeid") != "3" {
			t.Fatal("feed range")
		}
		if r.Header.Get("If-None-Match") == "v3" {
			return answer(304, nil)
		}
		res := answer(200, obj{"Documents": []obj{{"id": "one"}}})
		res.Header.Set("etag", "v3")
		return res
	}
	result, e = d.Execute(ctx, w, p)
	if e != nil {
		t.Fatal(e)
	}
	args["cursor"] = object(decode(result.StructuredContent))["nextCursor"]
	p.Arguments = raw(args)
	result, e = d.Execute(ctx, w, p)
	if e != nil || len(list(object(decode(result.StructuredContent))["changes"])) != 0 {
		t.Fatal(string(result.StructuredContent), e)
	}
	args["range"] = "4"
	p.Arguments = raw(args)
	if _, e := d.Execute(ctx, w, p); e != errCursor {
		t.Fatal("feed range substituted", e)
	}
}
func TestCosmosEntraAndRBAC(t *testing.T) {
	d := workertest.Track(Drivers())["cosmosdb"]
	ctx := context.Background()
	n := 0
	p := gpp.ExecuteParams{Connection: cosmosCfg(obj{"auth": obj{"method": "entra", "clientId": sub, "tenantId": tenant}, "databases": []string{"App"}}), Tool: cDBs, Arguments: raw(obj{}), Limits: limits}
	w := worker.Session{Secret: func(_ context.Context, k string) (string, error) {
		if k != "/auth/clientSecret" {
			t.Fatal(k)
		}
		return "secret", nil
	}}
	w.Do = func(r *http.Request) (*http.Response, error) {
		n++
		if n < 3 {
			if r.Host != "login.microsoftonline.com" || r.URL.Path != "/"+tenant+"/oauth2/v2.0/token" || r.FormValue("client_secret") != "secret" {
				t.Fatal("bad credentials request")
			}
			if n == 1 {
				if r.FormValue("scope") != "https://"+cosmosTestAccount+"/.default" {
					t.Fatal("scope")
				}
				return answer(400, obj{"error_description": "AADSTS500011"}), nil
			}
			if r.FormValue("scope") != "https://cosmos.azure.com/.default" {
				t.Fatal("fallback scope")
			}
			return answer(200, obj{"access_token": "fixture"}), nil
		}
		if r.Host != cosmosTestAccount || r.Header.Get("Authorization") != url.QueryEscape("type=aad&ver=1.0&sig=fixture") {
			t.Fatal("auth")
		}
		if r.URL.Path == "/dbs" {
			return answer(403, obj{"message": "RBAC"}), nil
		}
		return answer(200, obj{"id": "App"}), nil
	}
	r, e := d.Execute(ctx, w, p)
	if e != nil || n != 4 || !strings.Contains(string(r.StructuredContent), "App") {
		t.Fatal(n, string(r.StructuredContent), e)
	}
}
func TestCosmosBatchRollbackAndLostResponse(t *testing.T) {
	d := workertest.Track(Drivers())["cosmosdb"]
	args := cosmosArgs(obj{"partitionKey": "T", "operations": []obj{{"operation": "delete", "id": "one"}, {"operation": "delete", "id": "two"}}})
	p := gpp.ExecuteParams{Connection: cosmosCfg(nil), Tool: cBatch, Approved: true, ApprovalID: "a", Limits: limits}
	p.ApprovedPayload = d.Preview(gpp.DescribeActionParams{Connection: p.Connection, Call: gpp.ToolCall{Tool: p.Tool, Arguments: raw(args)}}).Payload
	f := &cosmosFixture{t: t, do: func(*http.Request, obj) *http.Response {
		return answer(207, []obj{{"statusCode": 424}, {"statusCode": 412}})
	}}
	w := f.session()
	ctx := context.Background()
	if _, e := d.Execute(ctx, w, p); e == nil || !strings.Contains(e.Error(), "operation 2") {
		t.Fatal(e)
	}
	n := 0
	w.Do = func(*http.Request) (*http.Response, error) { n++; return nil, io.ErrUnexpectedEOF }
	if _, e := d.Execute(ctx, w, p); e != cosmosUnknown || n != 1 {
		t.Fatal(n, e)
	}
}
