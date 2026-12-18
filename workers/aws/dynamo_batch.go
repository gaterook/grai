package aws

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

// Compare values exactly without expanding exponents or using float64. DynamoDB
// equates numerically equal keys and may reorder sets in UnprocessedItems.
func canonicalNumber(s string) string {
	mantissa, exponent, _ := strings.Cut(strings.ToLower(s), "e")
	exp, e := strconv.ParseInt(cmp.Or(exponent, "0"), 10, 32)
	if e != nil {
		return s
	}
	sign := ""
	if strings.HasPrefix(mantissa, "-") {
		sign = "-"
	}
	a, b, _ := strings.Cut(strings.TrimLeft(mantissa, "+-"), ".")
	digits := strings.TrimLeft(a+b, "0")
	if digits == "" {
		return "0"
	}
	base := strings.TrimRight(digits, "0")
	return sign + base + "e" + strconv.FormatInt(exp+int64(len(digits)-len(base)-len(b)), 10)
}
func canonicalItem(m obj) string {
	out := obj{}
	for k, v := range m {
		out[k] = canonicalValue(object(v), 0)
	}
	return string(raw(out))
}
func canonicalValue(m obj, depth int) any {
	if len(m) != 1 || depth > 32 {
		return nil
	}
	for kind, v := range m {
		switch kind {
		case "N":
			v = canonicalNumber(str(v))
		case "B":
			data, _ := binaryData(str(v))
			v = hex.EncodeToString(data)
		case "M":
			out := obj{}
			for k, x := range object(v) {
				out[k] = canonicalValue(object(x), depth+1)
			}
			v = out
		case "L":
			out := []any{}
			for _, x := range array(v) {
				out = append(out, canonicalValue(object(x), depth+1))
			}
			v = out
		case "SS", "NS", "BS":
			out := []string{}
			for _, x := range array(v) {
				out = append(out, string(raw(canonicalValue(obj{kind[:1]: x}, depth+1))))
			}
			slices.Sort(out)
			v = out
		}
		return obj{kind: v}
	}
	return nil
}

type dynEntry struct {
	kind string
	item obj
}

var dynPlaceholder = regexp.MustCompile("^[#:][A-Za-z0-9_]{1,255}$")

func dynOperation(o obj, tx bool) (dynEntry, obj, error) {
	var empty dynEntry
	for k := range o {
		if !slices.Contains([]string{"put", "delete", "names", "values", "condition"}, k) {
			return empty, nil, invalid
		}
	}
	if (o["put"] == nil) == (o["delete"] == nil) {
		return empty, nil, invalid
	}
	kind, wire, key := "put", "Put", "Item"
	if o["delete"] != nil {
		kind, wire, key = "delete", "Delete", "Key"
	}
	item := object(o[kind])
	if len(item) == 0 || kind == "delete" && len(item) > 2 {
		return empty, nil, invalid
	}
	for name, x := range item {
		if name == "" {
			return empty, nil, invalid
		}
		if _, e := typed(x, 0, 0); e != nil {
			return empty, nil, e
		}
		m := object(x)
		if kind == "delete" && m["S"] == nil && m["N"] == nil && m["B"] == nil {
			return empty, nil, invalidValue
		}
	}
	body := obj{key: item}
	if o["condition"] != nil {
		condition := str(o["condition"])
		if !tx || strings.TrimSpace(condition) == "" || len(condition) > 4096 || strings.IndexFunc(condition, unicode.IsControl) >= 0 {
			return empty, nil, invalid
		}
		body["ConditionExpression"] = condition
		for k, target := range map[string]string{"names": "ExpressionAttributeNames", "values": "ExpressionAttributeValues"} {
			if o[k] == nil {
				continue
			}
			m := object(o[k])
			if m == nil || len(m) > 100 {
				return empty, nil, invalid
			}
			for n, v := range m {
				if !dynPlaceholder.MatchString(n) {
					return empty, nil, invalid
				}
				if k == "names" {
					if n[0] != '#' || str(v) == "" {
						return empty, nil, invalid
					}
				} else {
					if n[0] != ':' {
						return empty, nil, invalid
					}
					if _, e := typed(v, 0, 0); e != nil {
						return empty, nil, e
					}
				}
			}
			if len(m) > 0 {
				body[target] = m
			}
		}
	} else if o["names"] != nil || o["values"] != nil {
		return empty, nil, invalid
	}
	if !tx {
		wire += "Request"
	}
	return dynEntry{kind, item}, obj{wire: body}, nil
}
func checkDynKeys(entries []dynEntry, keys obj) error {
	seen := map[string]bool{}
	for _, entry := range entries {
		canonical := entry.kind + " " + canonicalItem(entry.item)
		if len(keys) > 0 {
			if entry.kind == "delete" && len(keys) != len(entry.item) {
				return invalid
			}
			key := obj{}
			for name, typ := range keys {
				cell := object(entry.item[name])
				if cell[str(typ)] == nil {
					return worker.PublicError("An entry is missing a primary key attribute or has the wrong key type.")
				}
				key[name] = cell
			}
			canonical = canonicalItem(key)
		}
		if seen[canonical] {
			return worker.PublicError("A primary key may occur only once per request.")
		}
		seen[canonical] = true
	}
	return nil
}
func (d *dynamo) batch(r *request, a action) (action, error) {
	mode := cmp.Or(str(r.args["mode"]), "batch")
	tx := mode == "transaction"
	if !tx && mode != "batch" {
		return action{}, invalid
	}
	op, maxItems, maxBytes := "BatchWriteItem", 25, int64(16<<20)
	if tx {
		op, maxItems, maxBytes = "TransactWriteItems", 100, 4<<20
	}
	operations := array(r.args["operations"])
	if len(operations) < 1 || len(operations) > maxItems {
		return action{}, invalid
	}
	entries := make([]dynEntry, len(operations))
	items := make([]obj, len(operations))
	puts := 0
	for i, x := range operations {
		entry, body, e := dynOperation(object(x), tx)
		if e != nil {
			return action{}, e
		}
		if entry.kind == "put" {
			puts++
		}
		if tx {
			for _, v := range body {
				object(v)["TableName"] = d.table
			}
		}
		entries[i], items[i] = entry, body
	}
	req := obj{"ReturnConsumedCapacity": "TOTAL"}
	actions := "dynamodb:BatchWriteItem"
	if tx {
		req["TransactItems"] = items
		actions = ""
		if puts > 0 {
			actions += "dynamodb:PutItem "
		}
		if puts < len(items) {
			actions += "dynamodb:DeleteItem"
		}
	} else {
		req["RequestItems"] = obj{d.table: items}
	}
	data := raw(req)
	if r.limits.MaxRequestBytes > 0 {
		maxBytes = min(maxBytes, r.limits.MaxRequestBytes)
	}
	if int64(len(data)) > maxBytes {
		return action{}, worker.PublicError("The batch exceeds the request size limit. Split it into smaller calls.")
	}
	if e := checkDynKeys(entries, nil); e != nil {
		return action{}, e
	}
	a.mutation = true
	a.facts = obj{"mode": mode, "table": d.table, "puts": puts, "deletes": len(items) - puts}
	p := &a.preview
	p.Text = string(data)
	p.Summary = fmt.Sprintf("%s on %s, %d puts and %d deletes.", op, d.table, puts, len(items)-puts)
	p.AuditFacets = map[string]string{"table": d.table, "mode": mode, "puts": strconv.Itoa(puts), "deletes": strconv.Itoa(len(items) - puts)}
	impact := "Entries may be written independently. An unprocessed entry is never retried."
	if tx {
		impact = "All entries are committed together or none are committed."
	}
	p.Impact = []gpp.ActionField{{Label: "Effect", Value: impact}, {Label: "Retries", Value: "None. A lost response leaves the outcome unknown."}}
	if d.Spec.RoleARN == "" || d.NoPolicy {
		p.Warnings = append(p.Warnings, "The credentials' own permissions apply to this change.")
	}
	if r.approvalID != "" {
		keys := object(r.approved["details"])
		if e := checkDynKeys(entries, keys); e != nil {
			return action{}, e
		}
		p.Payload = r.payload(keys)
	}
	a.prepare = func(v *gpp.ActionPreview) error {
		t, e := d.metadata(r)
		keys := obj{}
		if e == nil {
			for _, k := range dynamoKeys(t, t["KeySchema"]) {
				if !slices.Contains([]string{"S", "N", "B"}, str(k["type"])) {
					keys = nil
					break
				}
				keys[str(k["name"])] = k["type"]
			}
		}
		if len(keys) == 0 {
			v.Warnings = append(v.Warnings, "The key schema was unavailable. Only identical puts or identical deletes could be compared.")
		} else {
			if e = checkDynKeys(entries, keys); e != nil {
				return e
			}
			v.Fields = append(v.Fields, gpp.ActionField{Label: "Key", Value: string(raw(keys))})
		}
		v.Payload = r.payload(keys)
		return nil
	}
	a.run = func() (gpp.ToolResult, error) {
		reply, e := d.write(r, op, req, awsauth.Allow(actions, d.arn(d.table)))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		out := a.facts
		out["consumedCapacity"] = capacity(reply)
		if tx {
			out["committed"] = true
			out["written"] = len(entries)
			return result(out, "DynamoDB committed the transaction."), nil
		}
		missed := map[int]bool{}
		unmatched := 0
		for table, unprocessed := range object(reply["UnprocessedItems"]) {
			for _, x := range array(unprocessed) {
				v := object(x)
				kind, key := "put", object(object(v["PutRequest"])["Item"])
				if key == nil {
					kind, key = "delete", object(object(v["DeleteRequest"])["Key"])
				}
				found := false
				if table == d.table && key != nil {
					canonical := canonicalItem(key)
					for i, entry := range entries {
						if !missed[i] && entry.kind == kind && canonical == canonicalItem(entry.item) {
							missed[i] = true
							found = true
							break
						}
					}
				}
				if !found {
					unmatched++
				}
			}
		}
		skipped := []obj{}
		for i, entry := range entries {
			if missed[i] {
				skipped = append(skipped, obj{"entry": i + 1, "operation": entry.kind})
			}
		}
		out["notWritten"] = skipped
		out["written"] = max(0, len(entries)-len(skipped)-unmatched)
		out["complete"] = len(skipped)+unmatched == 0
		if unmatched > 0 {
			out["unmatchedUnprocessed"] = unmatched
		}
		return result(out, fmt.Sprintf("%d entries written, %d unprocessed. No retries.", out["written"], len(skipped)+unmatched)), nil
	}
	return a, nil
}
