package aws

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

func TestDynamo(t *testing.T) {
	const arn = "arn:aws:dynamodb:eu-west-1:123456789012:table/orders/stream/2025-10-10T00:00:00.000"
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}, "tables": []string{"ord*"}, "advanced": obj{"consistentReads": true, "testTables": []string{"orders"}}}
	f := setup(t, "dynamodb", m)
	id, protected := "original", false
	writes := 0
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if q.Method != "POST" || !strings.Contains(q.Header.Get("Authorization"), "/eu-west-1/dynamodb/aws4_request") || q.Header.Get("Content-Type") != "application/x-amz-json-1.0" {
			t.Fatal("wrong protocol")
		}
		target, op, _ := strings.Cut(q.Header.Get("X-Amz-Target"), ".")
		stream := strings.HasPrefix(op, "Get") || op == "DescribeStream"
		if stream && (q.URL.Host != "streams.dynamodb.eu-west-1.amazonaws.com" || target != "DynamoDBStreams_20120810") || !stream && (q.URL.Host != "dynamodb.eu-west-1.amazonaws.com" || target != "DynamoDB_20120810") {
			t.Fatal(target, q.URL)
		}
		b, _ := io.ReadAll(q.Body)
		var req obj
		if decode(b, &req) != nil {
			t.Fatal("invalid request")
		}
		data := obj{}
		switch op {
		case "ListTables":
			data["TableNames"] = []string{"orders", "ordinary", "private"}
		case "DescribeTable":
			data["Table"] = obj{"TableName": "orders", "TableStatus": "ACTIVE", "DeletionProtectionEnabled": protected, "TableId": id, "KeySchema": []obj{{"AttributeName": "pk", "KeyType": "HASH"}}, "AttributeDefinitions": []obj{{"AttributeName": "pk", "AttributeType": "N"}}, "LatestStreamArn": arn, "StreamSpecification": obj{"StreamEnabled": true}}
		case "DescribeTimeToLive":
			data["TimeToLiveDescription"] = obj{"TimeToLiveStatus": "ENABLED", "AttributeName": "ts"}
		case "Query", "Scan", "ExecuteStatement":
			if strings.HasPrefix(get(req, "Statement"), "UPDATE") {
				writes++
				break
			}
			if req["ConsistentRead"] != true {
				t.Fatal(req)
			}
			data["Items"] = []obj{{"pk": obj{"N": "9007199254740993"}, "data": obj{"M": obj{"raw": obj{"B": "AQI="}, "n": obj{"NS": []string{"1", "2"}}}}}}
			if op == "Query" && req["ExclusiveStartKey"] == nil {
				data["LastEvaluatedKey"] = obj{"pk": obj{"N": "2"}}
			}
			data["ConsumedCapacity"] = obj{"CapacityUnits": 1.5}
		case "DescribeStream":
			data["StreamDescription"] = obj{"TableName": "orders", "StreamArn": arn, "Shards": []obj{{"ShardId": "shard-01"}}}
		case "GetShardIterator":
			data["ShardIterator"] = "private-iterator"
		case "GetRecords":
			data["Records"] = []obj{{"dynamodb": obj{"SequenceNumber": "1"}}}
			data["NextShardIterator"] = "next"
		case "BatchWriteItem":
			writes++
			data["UnprocessedItems"] = obj{"orders": []obj{{"DeleteRequest": obj{"Key": obj{"pk": obj{"N": "2.0"}}}}}}
		case "TransactWriteItems":
			writes++
			if object(object(array(req["TransactItems"])[0])["Put"])["ConditionExpression"] == nil {
				t.Fatal(req)
			}
		case "CreateTable", "DeleteTable", "UpdateTimeToLive":
			writes++
		default:
			t.Fatal(op)
		}
		return reply(string(raw(data))), nil
	}
	table := obj{"table": "orders"}
	if n := len(array(f.run("list_tables", nil)["tables"])); n != 2 {
		t.Fatal(n)
	}
	if got := f.run("describe_table", table); got["ttlAttribute"] != "ts" {
		t.Fatal(got)
	}
	if got := f.run("stream_records", table); len(array(got["shards"])) != 1 {
		t.Fatal(got)
	}
	if got := f.run("stream_records", obj{"table": "orders", "shard": "shard-01"}); got["nextCursor"] == nil || len(array(got["records"])) != 1 {
		t.Fatal(got)
	}
	q := obj{"table": "orders", "keyCondition": "pk = :id", "values": obj{":id": obj{"N": "1"}}, "limit": 1}
	first := f.run("query", q)
	q["cursor"] = first["nextCursor"]
	if got := f.run("query", q); got["nextCursor"] != nil || object(array(got["items"])[0])["pk"] != "9007199254740993" {
		t.Fatal(got)
	}
	q["filter"] = "x = 1"
	f.reject(f.params("query", q))
	f.run("scan", table)
	f.run("partiql", obj{"statement": `SELECT * FROM "orders" WHERE pk=?`, "parameters": []obj{{"N": "2"}}})
	f.run("execute", obj{"statement": "UPDATE orders SET a='one' WHERE pk=1"})
	put := obj{"put": obj{"pk": obj{"N": "1"}, "txt": obj{"S": "text"}}}
	del := obj{"delete": obj{"pk": obj{"N": "2"}}}
	if got := f.run("batch_write", obj{"table": "orders", "operations": []obj{put, del}}); got["complete"] != false || got["written"] != float64(1) || object(array(got["notWritten"])[0])["entry"] != float64(2) {
		t.Fatal(got)
	}
	put["condition"] = "attribute_not_exists(pk)"
	if got := f.run("batch_write", obj{"mode": "transaction", "table": "orders", "operations": []obj{put, del}}); got["committed"] != true {
		t.Fatal(got)
	}
	del["delete"] = obj{"pk": obj{"N": "1.0e0"}}
	if f.prepare(f.params("batch_write", obj{"table": "orders", "mode": "transaction", "operations": []obj{put, del}})).Outcome != gpp.PreparedReject {
		t.Fatal("accepted duplicate primary key")
	}
	f.run("create_table", obj{"table": "orders", "partitionKey": "pk", "keyType": "N"})
	f.run("update_ttl", obj{"table": "orders", "attribute": "ts", "enabled": true})
	f.run("delete_table", table)
	p := f.approve(f.params("delete_table", table))
	id = "replacement"
	f.reject(p)
	protected = true
	if f.prepare(f.params("delete_table", table)).Outcome != gpp.PreparedReject {
		t.Fatal("deletion protection ignored")
	}
	p = f.approve(f.params("execute", obj{"statement": "DELETE FROM orders WHERE pk=1"}))
	p.Arguments = raw(obj{"statement": "DELETE FROM orders WHERE pk=2"})
	f.reject(p)
	if writes != 6 {
		t.Fatal("unexpected retries", writes)
	}
	f.check()
	if got := f.d.Suggest(t.Context(), f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}); len(got.Fields["/tables"].Options) == 0 {
		t.Fatal(got)
	}
	for _, q := range []string{"SELECT * FROM private", "SELECT * FROM orders; DELETE FROM orders", "SELECT * FROM orders -- ignored", "SELECT * FROM orders WHERE x in (SELECT a FROM private)", "UPDATE orders SET x = 3"} {
		if f.classify(f.params("partiql", obj{"statement": q})).Kind != gpp.ClassificationDeny {
			t.Fatal(q)
		}
	}
	for _, item := range []obj{{"N": "NaN"}, {"NULL": false}, {"N": "42", "B": "AQI="}, {"M": 1}, {"BS": []string{"!"}}} {
		if _, e := typed(item, 100, 0); e == nil {
			t.Fatal(item)
		}
	}
	f.c.Env = gpp.EnvProd
	if f.classify(f.params("delete_table", table)).Kind != gpp.ClassificationDeny {
		t.Fatal("production deletion")
	}
	m["advanced"] = obj{"endpoint": "http://localhost:8000"}
	f.c.Config = raw(m)
	if f.classify(f.params("list_tables", nil)).Kind != gpp.ClassificationDeny {
		t.Fatal("production local endpoint")
	}
}

// An answer within the byte cap that would decode to more than the budget is
// refused before it is decoded. After an approved change it leaves the outcome
// unknown, so the change is never retried.
func TestDynamoRefusesDenseAnswer(t *testing.T) {
	f := setup(t, "dynamodb", obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}, "tables": []string{"ord*"}})
	dense := `{"TableNames":[` + strings.Repeat(`{"a":0},`, 5<<20/8) + `{"a":0}]}`
	var ops []string
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		ops = append(ops, q.Header.Get("X-Amz-Target"))
		return reply(dense), nil
	}
	if _, e := f.d.Execute(t.Context(), f.s, f.params("list_tables", nil)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense answer:", e)
	}
	p := f.approve(f.params("execute", obj{"statement": "UPDATE orders SET a='one' WHERE pk=1"}))
	if _, e := f.d.Execute(t.Context(), f.s, p); !errors.Is(e, awsauth.Unknown) {
		t.Fatal("refused change answer:", e)
	}
	if strings.Join(ops, " ") != "DynamoDB_20120810.ListTables DynamoDB_20120810.ExecuteStatement" {
		t.Fatal("unexpected calls", ops)
	}
}
