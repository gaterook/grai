package aws

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func (d *dynamo) list(r *request) (gpp.ToolResult, error) {
	pos, e := r.open(dynamoCursor, "")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	prefix := str(r.args["prefix"])
	limit := min(1000, max(1, integer(r.args["limit"], 100)))
	next := str(pos)
	names := []string{}
pages:
	for range 10 {
		req := obj{"Limit": 100}
		if next != "" {
			req["ExclusiveStartTableName"] = next
		}
		data, e := d.read(r, "ListTables", req)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		next = get(data, "LastEvaluatedTableName")
		tables := texts(data["TableNames"])
		for i, name := range tables {
			if strings.HasPrefix(name, prefix) && allows(d.tables, name) {
				names = append(names, name)
				if len(names) == limit {
					if i+1 < len(tables) || next != "" {
						next = name
					}
					break pages
				}
			}
		}
		if next == "" || r.remaining() < time.Second {
			break
		}
	}
	out := obj{"tables": names}
	if next != "" {
		if e = r.seal(out, dynamoCursor, "", next); e != nil {
			return gpp.ToolResult{}, e
		}
	}
	return result(out, fmt.Sprintf("%d visible tables.", len(names))), nil
}
func (d *dynamo) metadata(r *request) (obj, error) {
	data, e := d.read(r, "DescribeTable", obj{"TableName": d.table})
	if e != nil {
		return nil, e
	}
	t := object(data["Table"])
	if t["TableName"] != d.table {
		return nil, malformed
	}
	return t, nil
}
func dynamoKeys(t obj, schema any) []obj {
	types := map[string]string{}
	for _, v := range array(t["AttributeDefinitions"]) {
		a := object(v)
		types[str(a["AttributeName"])] = str(a["AttributeType"])
	}
	out := []obj{}
	for _, v := range array(schema) {
		k := object(v)
		name := str(k["AttributeName"])
		role := "sort"
		if k["KeyType"] == "HASH" {
			role = "partition"
		}
		out = append(out, obj{"name": name, "role": role, "type": cmp.Or(types[name], "?")})
	}
	return out
}
func (d *dynamo) describeTable(r *request) (gpp.ToolResult, error) {
	t, e := d.metadata(r)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	out := obj{"table": d.table, "status": t["TableStatus"], "key": dynamoKeys(t, t["KeySchema"]), "billingMode": object(t["BillingModeSummary"])["BillingMode"]}
	indexes := []obj{}
	for _, k := range []string{"GlobalSecondaryIndexes", "LocalSecondaryIndexes"} {
		kind := "global"
		if strings.HasPrefix(k, "Local") {
			kind = "local"
		}
		for _, v := range array(t[k]) {
			idx := object(v)
			x := obj{"name": idx["IndexName"], "kind": kind, "key": dynamoKeys(t, idx["KeySchema"]), "projection": object(idx["Projection"])["ProjectionType"]}
			if idx["IndexStatus"] != nil {
				x["status"] = idx["IndexStatus"]
			}
			indexes = append(indexes, x)
		}
	}
	out["indexes"] = indexes
	for k, key := range map[string]string{"ItemCount": "itemCount", "TableSizeBytes": "sizeBytes", "DeletionProtectionEnabled": "deletionProtection"} {
		if v, ok := t[k]; ok {
			out[key] = v
		}
	}
	if out["billingMode"] == nil && t["ProvisionedThroughput"] != nil {
		out["billingMode"] = "PROVISIONED"
	}
	if spec := object(t["StreamSpecification"]); spec["StreamEnabled"] == true {
		out["stream"] = cmp.Or(get(spec, "StreamViewType"), "enabled")
	}
	if ttl, e := d.read(r, "DescribeTimeToLive", obj{"TableName": d.table}); e == nil {
		if spec := object(ttl["TimeToLiveDescription"]); spec["TimeToLiveStatus"] == "ENABLED" {
			out["ttlAttribute"] = spec["AttributeName"]
		}
	}
	return result(out, fmt.Sprintf("%s (%s), %d indexes.", d.table, str(t["TableStatus"]), len(indexes))), nil
}
func (d *dynamo) change(r *request, a action) (action, error) {
	body := obj{"TableName": d.table}
	op, impact := "DeleteTable", "Permanently delete every item and the test table."
	if r.tool == "dynamodb_update_ttl" {
		name := str(r.args["attribute"])
		enabled, ok := r.args["enabled"].(bool)
		if !ok || !attribute(name) {
			return action{}, invalid
		}
		op = "UpdateTimeToLive"
		body["TimeToLiveSpecification"] = obj{"AttributeName": name, "Enabled": enabled}
		impact = "Stop expiring items using " + name + "."
		if enabled {
			impact = "Delete items whose timestamp has expired in " + name + "."
		}
	} else {
		if r.cfg.Env != gpp.EnvDev || !slices.Contains(d.testTables, d.table) {
			return action{}, worker.PublicError("Creating or deleting a table requires a dev connection and its exact name in Test tables.")
		}
		if r.tool == "dynamodb_create_table" {
			name := str(r.args["partitionKey"])
			kind := cmp.Or(str(r.args["keyType"]), "S")
			if !attribute(name) || !slices.Contains([]string{"S", "N", "B"}, kind) {
				return action{}, invalid
			}
			op, impact = "CreateTable", "Create a test table with on-demand billing."
			body["BillingMode"] = "PAY_PER_REQUEST"
			body["KeySchema"] = []obj{{"AttributeName": name, "KeyType": "HASH"}}
			body["AttributeDefinitions"] = []obj{{"AttributeName": name, "AttributeType": kind}}
		}
	}
	a.mutation = true
	a.preview.Summary = op + " on " + d.table
	a.preview.Text = string(raw(body))
	a.preview.Impact = []gpp.ActionField{{Label: "Effect", Value: impact}}
	if op != "CreateTable" {
		if r.approvalID != "" {
			a.preview.Payload = r.payload(obj{"tableId": object(r.approved["details"])["tableId"]})
		}
		a.prepare = func(p *gpp.ActionPreview) error {
			id, e := d.tableID(r)
			if e != nil {
				return e
			}
			p.Payload = r.payload(obj{"tableId": id})
			p.Fields = append(p.Fields, gpp.ActionField{Label: "Table ID", Value: id})
			return nil
		}
	}
	a.run = func() (gpp.ToolResult, error) {
		if op != "CreateTable" {
			id, e := d.tableID(r)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			if object(r.approved["details"])["tableId"] != id {
				return gpp.ToolResult{}, worker.PublicError("The table changed after approval. Request a new approval.")
			}
		}
		_, e := d.write(r, op, body, awsauth.Allow("dynamodb:"+op, d.arn(d.table)))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return result(obj{"accepted": true, "table": d.table, "operation": op}, "DynamoDB accepted "+op+" for "+d.table+"."), nil
	}
	return a, nil
}
func attribute(s string) bool {
	return strings.TrimSpace(s) != "" && len([]rune(s)) <= 255 && strings.IndexFunc(s, unicode.IsControl) < 0
}
func (d *dynamo) tableID(r *request) (string, error) {
	t, e := d.metadata(r)
	if e != nil {
		return "", e
	}
	if get(t, "TableId") == "" || t["TableStatus"] != "ACTIVE" || r.tool == "dynamodb_delete_table" && t["DeletionProtectionEnabled"] == true {
		return "", denied
	}
	return get(t, "TableId"), nil
}

var dynShard = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
var dynSeq = regexp.MustCompile("^[0-9]{1,40}$")

func (d *dynamo) stream(r *request) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	shard := str(r.args["shard"])
	if shard != "" && !dynShard.MatchString(shard) {
		return zero, invalid
	}
	t, e := d.metadata(r)
	if e != nil {
		return zero, e
	}
	arn := get(t, "LatestStreamArn")
	pat := "^" + regexp.QuoteMeta(d.prefix) + "[0-9]{12}:table/" + regexp.QuoteMeta(d.table) + "/stream/[A-Za-z0-9:.+-]{1,128}$"
	if ok, _ := regexp.MatchString(pat, arn); !ok || object(t["StreamSpecification"])["StreamEnabled"] != true {
		return zero, denied
	}
	pos, e := r.open(dynamoCursor, arn)
	if e != nil {
		return zero, e
	}
	p := object(pos)
	limit := r.limit(25, 100)
	api := d.RPC
	api.Target = "DynamoDBStreams_20120810"
	if api.Endpoint == "" {
		api.Endpoint = "https://streams." + d.Spec.Endpoint("dynamodb") + "/"
	}
	call := func(op string, req obj) (obj, error) {
		return api.Call(r.ctx, r.s, op, awsauth.Policy(awsauth.Allow("dynamodb:"+op, arn)), req, false)
	}
	out := obj{"table": d.table}
	if shard == "" {
		req := obj{"StreamArn": arn, "Limit": limit}
		if p["afterShard"] != nil {
			req["ExclusiveStartShardId"] = p["afterShard"]
		}
		data, e := call("DescribeStream", req)
		if e != nil {
			return zero, e
		}
		m := object(data["StreamDescription"])
		if m["StreamArn"] != arn || m["TableName"] != d.table {
			return zero, denied
		}
		shards := []string{}
		for _, x := range array(m["Shards"]) {
			if id := str(object(x)["ShardId"]); dynShard.MatchString(id) && len(shards) < limit {
				shards = append(shards, id)
			}
		}
		out["shards"] = shards
		if next := get(m, "LastEvaluatedShardId"); next != "" {
			if e = r.seal(out, dynamoCursor, arn, obj{"afterShard": next}); e != nil {
				return zero, e
			}
		}
		return result(out, fmt.Sprintf("%d stream shards.", len(shards))), nil
	}
	iter := get(p, "iterator")
	if iter == "" {
		req := obj{"StreamArn": arn, "ShardId": shard, "ShardIteratorType": "TRIM_HORIZON"}
		if p["sequence"] != nil {
			req["SequenceNumber"] = p["sequence"]
			req["ShardIteratorType"] = "AFTER_SEQUENCE_NUMBER"
		}
		data, e := call("GetShardIterator", req)
		if e != nil {
			return zero, e
		}
		iter = get(data, "ShardIterator")
	}
	if iter == "" || len(iter) > 2048 {
		return zero, malformed
	}
	data, e := call("GetRecords", obj{"ShardIterator": iter, "Limit": limit})
	if e != nil {
		return zero, e
	}
	left := r.limits.MaxResponseBytes / 2
	if left <= 0 {
		left = 1 << 20
	}
	records := []any{}
	seq := ""
	var next obj
	if iter := get(data, "NextShardIterator"); iter != "" {
		next = obj{"iterator": iter}
	}
	for _, x := range array(data["Records"]) {
		left -= int64(len(raw(x)))
		if left < 0 || len(records) == limit {
			if len(records) == 0 {
				return zero, worker.PublicError("One stream record exceeds the response limit.")
			}
			next = obj{"sequence": seq}
			break
		}
		seq = get(object(object(x)["dynamodb"]), "SequenceNumber")
		if !dynSeq.MatchString(seq) {
			return zero, malformed
		}
		records = append(records, x)
	}
	out["records"] = records
	if next != nil {
		if e = r.seal(out, dynamoCursor, arn, next); e != nil {
			return zero, e
		}
	}
	return result(out, fmt.Sprintf("%d stream records.", len(records))), nil
}
