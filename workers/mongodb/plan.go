package mongodb

import (
	"encoding/json"
	"slices"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func strip(v any, depth int) any {
	switch x := v.(type) {
	case bson.D:
		y := bson.D{}
		for _, e := range x {
			if e.Key == "serverInfo" || e.Key == "connectionString" || depth == 0 && (e.Key == "ok" || e.Key == "$clusterTime" || e.Key == "operationTime") {
				continue
			}
			y = add(y, e.Key, strip(e.Value, depth+1))
		}
		return y
	case bson.A:
		y := bson.A{}
		for _, item := range x {
			y = append(y, strip(item, depth+1))
		}
		return y
	}
	return v
}
func arr(x any) bson.A { v, _ := x.(bson.A); return v }
func doc(x any) bson.D { v, _ := x.(bson.D); return v }

// plan summarizes the winning plan of an explain reply. Every name in it
// comes from the server and is clipped, as real stage, index and shard names
// are short: a server could otherwise send megabytes in one of them, which
// the summary would repeat and the JSON writer escape to six bytes each.
func plan(reply bson.D, stats bool) object {
	summary := object{"collectionScan": false, "winningPlan": nil}
	indexes := []string{}
	nodes := 0
	var walk func(any, int, string) object
	walk = func(node any, depth int, shard string) object {
		nodes++
		if q := get(node, "queryPlan"); q != nil {
			node = q
		}
		name := clip(str(get(node, "stage")))
		row := object{"stage": name}
		if shard != "" {
			row["shard"] = shard
		}
		if name == "COLLSCAN" {
			summary["collectionScan"] = true
		}
		if index := clip(str(get(node, "indexName"))); index != "" {
			row["indexName"] = index
			if len(indexes) < 32 && !slices.Contains(indexes, index) {
				indexes = append(indexes, index)
			}
		}
		if key := doc(get(node, "keyPattern")); key != nil {
			if b := keyPattern(key); b != nil {
				row["keyPattern"] = b
			}
		}
		var children []object
		child := func(input any, label string) {
			if input == nil {
				return
			}
			if depth >= 16 || nodes >= 128 {
				row["truncated"] = true
				return
			}
			children = append(children, walk(input, depth+1, label))
		}
		for _, key := range []string{"inputStage", "outerStage", "innerStage", "thenStage", "elseStage"} {
			child(get(node, key), "")
		}
		for _, item := range arr(get(node, "inputStages")) {
			child(item, "")
		}
		for _, item := range arr(get(node, "shards")) {
			child(get(item, "winningPlan"), clip(str(get(item, "shardName"))))
		}
		if len(children) > 0 {
			row["inputStages"] = children
		}
		return row
	}
	inspected := []any{reply}
	for _, s := range doc(get(reply, "shards")) {
		inspected = append(inspected, s.Value)
	}
	for _, part := range inspected {
		for _, item := range arr(get(part, "stages")) {
			if cursor := get(item, "$cursor"); cursor != nil {
				inspected = append(inspected, cursor)
			}
		}
	}
	for _, part := range inspected {
		if winner := get(get(part, "queryPlanner"), "winningPlan"); winner != nil && nodes < 128 {
			tree := walk(winner, 0, "")
			if summary["winningPlan"] == nil {
				summary["winningPlan"] = tree
			}
		}
		if exec := get(part, "executionStats"); stats && exec != nil {
			for _, k := range []string{"nReturned", "totalKeysExamined", "totalDocsExamined", "executionTimeMillis"} {
				if n := get(exec, k); n != nil {
					summary[k] = number(n)
				}
			}
			stats = false
		}
	}
	if stages := arr(get(reply, "stages")); stages != nil {
		names := []string{}
		for _, item := range stages {
			if len(names) >= 60 {
				names = append(names, "…")
				break
			}
			if stage := doc(item); len(stage) > 0 {
				names = append(names, clip(stage[0].Key))
			}
		}
		summary["stages"] = names
	}
	summary["indexes"] = indexes
	return summary
}

// maxKeyPattern is how many bytes of JSON a key in the plan summary takes at
// most. Real keys take tens.
const maxKeyPattern = 1024

// keyPattern renders an index key for the plan summary: whole when it fits,
// else with its field names cut to maxKeyText characters, so that a key on
// long paths is still shown; describe_connection lists it whole. A key that
// fits neither way is not rendered at all: a hostile key of 16 MiB took
// 96 MB of JSON and a gigabyte of allocations first.
func keyPattern(key bson.D) json.RawMessage {
	for _, maxName := range []int{maxKeyName, maxKeyText} {
		if leastJSON(key, maxKeyText, maxName, asWritten) <= maxKeyPattern {
			if b := extJSON(bound(key, maxKeyText, maxName, nil)); len(b) <= maxKeyPattern {
				return b
			}
		}
	}
	return nil
}

// explainResult completes an explain result from the server's reply: the reply
// without serverInfo as the explain document, and the summary of its winning
// plan, within limit bytes as the host's limiter counts the result: its JSON
// as text, where json.Marshal escapes < > & in six bytes, and in canonical
// form (hostLen). The sizes below count the rest of out as it is. The summary
// comes first: the document is left out when it does not fit beside it, and
// the summary is shortened when it alone does not fit.
func explainResult(out object, reply bson.D, stats bool, maxChars int, limit int64) {
	summary := plan(reply, stats)
	whole, null := hostLen(raw(summary)), hostLen([]byte("null"))
	// size returns the host's count of the result with these warnings and an
	// explain document and a summary that it counts as these bytes.
	size := func(warnings []string, explain, summary int) int64 {
		out["warnings"], out["explain"], out["summary"] = warnings, nil, nil
		return int64(hostLen(raw(out)) - 2*null + explain + summary)
	}
	out["truncated"], out["truncatedReason"] = false, nil
	stripped := strip(reply, 0).(bson.D)
	warnings := []string{}
	// The document is rendered only when even the least it can take fits:
	// the JSON writer allocates about ten bytes for each byte it writes, and
	// a hostile reply of 16 MiB renders to 96 MB.
	least := leastJSON(stripped, maxChars, maxChars, inResult) + leastJSON(stripped, maxChars, maxChars, atHost)
	if size(warnings, least, whole) <= limit {
		cut := 0
		doc := relaxed(stripped, maxChars, &cut)
		if cut > 0 {
			warnings = append(warnings, "Long values or field names were shortened.")
		}
		if size(warnings, hostLen(doc), whole) <= limit {
			out["warnings"], out["explain"], out["summary"] = warnings, doc, summary
			return
		}
	}
	out["truncated"], out["truncatedReason"] = true, "size_limit"
	warnings = []string{"The explain response exceeded the size limit. The plan summary is available."}
	if size(warnings, null, whole) > limit {
		warnings = []string{`The explain response exceeded the size limit. The plan summary is shortened to fit; "…" and "truncated" mark what is left out.`}
		summary = shortenPlan(summary, int(limit-size(warnings, null, 0)))
	}
	out["warnings"], out["explain"], out["summary"] = warnings, nil, summary
}

// shortenPlan cuts a plan summary to at most room bytes as the host's limiter
// counts its JSON (hostLen). It keeps collectionScan and the statistics, then
// as many index names, aggregation stages and plan stages, in this order and
// depth first, as fit. A list that lost names ends with "…", as stages does
// past 60, and a plan stage that lost inputs is marked truncated, as past 128
// stages. plan bounds the summary, and the search renders it about eight
// times.
func shortenPlan(summary object, room int) object {
	indexes, _ := summary["indexes"].([]string)
	stages, _ := summary["stages"].([]string)
	tree, _ := summary["winningPlan"].(object)
	build := func(n int) object {
		out := object{}
		for k, v := range summary {
			out[k] = v
		}
		out["indexes"], n = keepFirst(indexes, n)
		if stages != nil {
			out["stages"], n = keepFirst(stages, n)
		}
		out["winningPlan"] = nil
		if tree != nil && n > 0 {
			out["winningPlan"] = firstStages(tree, &n)
		}
		return out
	}
	// The JSON grows with n but not strictly, as an index named "a" is
	// shorter than the "…" it replaces, so the search keeps a size that
	// fits, perhaps not the largest. The whole summary does not fit.
	lo, hi := 0, len(indexes)+len(stages)+stageCount(tree)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if hostLen(raw(build(mid))) <= room {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return build(lo)
}

// keepFirst returns the first n entries of list, ending with "…" when it lost
// some, and how many of n are left.
func keepFirst(list []string, n int) ([]string, int) {
	if n >= len(list) {
		return list, n - len(list)
	}
	return append(list[:n:n], "…"), 0
}

// firstStages copies the first *n stages of a plan tree, depth first, and
// marks a stage that lost inputs truncated.
func firstStages(row object, n *int) object {
	*n--
	out := object{}
	for k, v := range row {
		if k != "inputStages" {
			out[k] = v
		}
	}
	var kept []object
	for _, input := range inputStages(row) {
		if *n == 0 {
			out["truncated"] = true
			break
		}
		kept = append(kept, firstStages(input, n))
	}
	if len(kept) > 0 {
		out["inputStages"] = kept
	}
	return out
}

// stageCount returns the number of stages in a plan tree.
func stageCount(row object) int {
	if row == nil {
		return 0
	}
	n := 1
	for _, input := range inputStages(row) {
		n += stageCount(input)
	}
	return n
}

func inputStages(row object) []object { v, _ := row["inputStages"].([]object); return v }
