package mongodb

import (
	"go.mongodb.org/mongo-driver/v2/bson"
	"slices"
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
		name := str(get(node, "stage"))
		row := object{"stage": name}
		if shard != "" {
			row["shard"] = shard
		}
		if name == "COLLSCAN" {
			summary["collectionScan"] = true
		}
		if index := str(get(node, "indexName")); index != "" {
			row["indexName"] = index
			if len(indexes) < 32 && !slices.Contains(indexes, index) {
				indexes = append(indexes, index)
			}
		}
		if key := doc(get(node, "keyPattern")); key != nil {
			if b := relaxed(key, 256, nil); len(b) <= 1024 {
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
			child(get(item, "winningPlan"), str(get(item, "shardName")))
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
				names = append(names, stage[0].Key)
			}
		}
		summary["stages"] = names
	}
	summary["indexes"] = indexes
	return summary
}
