package aws

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const invalidValue = worker.PublicError("Use a single DynamoDB typed value, for example {\"S\":\"text\"} or {\"N\":\"42\"}.")

var dynNumber = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

func checkValues(v any) error {
	m := object(v)
	if v != nil && m == nil {
		return invalidValue
	}
	for _, x := range m {
		if _, e := typed(x, 0, 0); e != nil {
			return e
		}
	}
	return nil
}
func typed(value any, limit, depth int) (any, error) {
	m := object(value)
	if len(m) != 1 || depth > 32 {
		return nil, invalidValue
	}
	for k, v := range m {
		s, ok := v.(string)
		switch k {
		case "S":
			if ok {
				return clip(s, limit), nil
			}
		case "BOOL":
			if b, ok := v.(bool); ok {
				return b, nil
			}
		case "NULL":
			if v == true {
				return nil, nil
			}
		case "N":
			if !ok || len(s) > 64 || !dynNumber.MatchString(s) {
				return nil, invalidValue
			}
			n, e := strconv.ParseFloat(s, 64)
			if e != nil || math.Abs(n) > 9007199254740992 {
				return s, nil
			}
			mantissa, _, _ := strings.Cut(strings.ToLower(s), "e")
			digits := strings.TrimLeft(strings.ReplaceAll(mantissa, ".", ""), "+-0")
			if math.Trunc(n) == n {
				if n == 0 && digits != "" || len(strings.TrimRight(digits, "0")) > 16 {
					return s, nil
				}
				if canonicalNumber(s) != canonicalNumber(strconv.FormatInt(int64(n), 10)) {
					return s, nil
				}
				return int64(n), nil
			}
			if len(digits) > 15 {
				return s, nil
			}
			return n, nil
		case "B":
			if !ok {
				return nil, invalidValue
			}
			data, e := binaryData(s)
			if e != nil {
				return nil, invalidValue
			}
			preview := "\\x" + hex.EncodeToString(data[:min(256, len(data))])
			if len(data) > 256 {
				preview += fmt.Sprintf("…‹%d bytes›", len(data))
			}
			return preview, nil
		case "M":
			if object(v) == nil {
				return nil, invalidValue
			}
			return plain(object(v), limit, depth+1)
		case "L", "SS", "NS", "BS":
			values := array(v)
			if values == nil || k != "L" && len(values) == 0 {
				return nil, invalidValue
			}
			out := make([]any, len(values))
			for i, x := range values {
				if k != "L" {
					x = obj{k[:1]: x}
				}
				item, e := typed(x, limit, depth+1)
				if e != nil {
					return nil, e
				}
				out[i] = item
			}
			return out, nil
		}
	}
	return nil, invalidValue
}
func binaryData(s string) ([]byte, error) {
	if strings.HasSuffix(s, "=") {
		return base64.StdEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}
func plain(m obj, limit, depth int) (obj, error) {
	out := obj{}
	for k, v := range m {
		value, e := typed(v, limit, depth)
		if e != nil {
			return nil, e
		}
		out[k] = value
	}
	return out, nil
}
func capacity(m obj) float64 {
	x := m["ConsumedCapacity"]
	values := array(x)
	if values == nil {
		values = []any{x}
	}
	sum := 0.0
	for _, v := range values {
		if n, ok := object(v)["CapacityUnits"].(json.Number); ok {
			if amount, e := n.Float64(); e == nil {
				sum += amount
			}
		}
	}
	return sum
}
func (d *dynamo) statement(r *request) obj {
	body := obj{"Statement": r.args["statement"], "ReturnConsumedCapacity": "TOTAL"}
	if len(array(r.args["parameters"])) > 0 {
		body["Parameters"] = r.args["parameters"]
	}
	if r.tool == "dynamodb_partiql" && d.consistent {
		body["ConsistentRead"] = true
	}
	return body
}
func (d *dynamo) items(r *request) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	req := obj{"TableName": d.table, "ReturnConsumedCapacity": "TOTAL"}
	op, start, nextKey := "Scan", "ExclusiveStartKey", "LastEvaluatedKey"
	if r.tool == "dynamodb_partiql" {
		req = d.statement(r)
		op, start, nextKey = "ExecuteStatement", "NextToken", "NextToken"
	} else {
		if r.tool == "dynamodb_query" {
			op = "Query"
			req["KeyConditionExpression"] = r.args["keyCondition"]
			req["ScanIndexForward"] = r.args["ascending"] != false
		}
		for k, key := range map[string]string{"index": "IndexName", "filter": "FilterExpression", "projection": "ProjectionExpression"} {
			if get(r.args, k) != "" {
				req[key] = r.args[k]
			}
		}
		for k, key := range map[string]string{"names": "ExpressionAttributeNames", "values": "ExpressionAttributeValues"} {
			if len(object(r.args[k])) > 0 {
				req[key] = r.args[k]
			}
		}
		if v, ok := r.args["consistent"].(bool); ok {
			req["ConsistentRead"] = v
		} else if d.consistent && req["IndexName"] == nil {
			req["ConsistentRead"] = true
		}
	}
	next, e := r.open(dynamoCursor, "")
	if e != nil {
		return zero, e
	}
	limit := r.limit(25, 1000000)
	budget := max(4096, int(r.limits.MaxResponseBytes*3/4)-2048)
	rows := []obj{}
	scanned, consumed := 0, 0.0
	truncated := false
	for range 5 {
		if next != nil {
			req[start] = next
		}
		req["Limit"] = limit - len(rows)
		m, e := d.read(r, op, req)
		if e != nil {
			return zero, e
		}
		items := array(m["Items"])
		scanned += integer(m["ScannedCount"], len(items))
		consumed += capacity(m)
		for _, v := range items {
			item, e := plain(object(v), r.limits.MaxCellChars, 0)
			if e != nil {
				return zero, malformed
			}
			budget -= len(raw(item))
			if budget < 0 || len(rows) >= limit {
				truncated = true
				break
			}
			rows = append(rows, item)
		}
		next = m[nextKey]
		if truncated {
			next = nil
			break
		}
		if next == nil || len(rows) >= limit || r.remaining() < time.Second {
			break
		}
	}
	out := obj{"items": rows, "count": len(rows), "consumedCapacity": consumed}
	if op != "ExecuteStatement" {
		out["scannedCount"] = scanned
	}
	if next != nil {
		if e = r.seal(out, dynamoCursor, "", next); e != nil {
			return zero, e
		}
	}
	res := result(out, fmt.Sprintf("%d items from %s.", len(rows), d.table))
	if truncated {
		res.Truncated = true
		res.TruncatedReason = "size_limit"
	}
	return res, nil
}
