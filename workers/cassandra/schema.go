package cassandra

import (
	"cmp"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func className(value any) string { s := str(value); return s[strings.LastIndex(s, ".")+1:] }
func shortClass(v any) object {
	out := object{}
	for k, value := range obj(v) {
		if k == "class" {
			value = className(value)
		}
		out[k] = value
	}
	return out
}
func (c *client) keyspaces(a action) (gpp.ToolResult, error) {
	read := func(statement string) ([]object, error) {
		if a.ks != "" {
			return c.read(statement+" WHERE keyspace_name = ?", 20000, a.ks)
		}
		return c.read(statement, 20000)
	}
	spaces, err := read("SELECT keyspace_name, replication FROM system_schema.keyspaces")
	if err != nil {
		return gpp.ToolResult{}, err
	}
	byName := map[string]object{}
	for _, row := range spaces {
		ks := str(row["keyspace_name"])
		if ks != "" && c.scope(name{ks: ks}, false) == "" {
			byName[ks] = object{"keyspace": ks, "replication": shortClass(row["replication"]), "tables": []any{}}
		}
	}
	tables, err := read("SELECT keyspace_name, table_name FROM system_schema.tables")
	if err != nil {
		return gpp.ToolResult{}, err
	}
	out := object{}
	listed := 0
	for _, row := range tables {
		ks := str(row["keyspace_name"])
		k := byName[ks]
		if k == nil || c.scope(name{ks: ks, table: str(row["table_name"])}, false) != "" {
			continue
		}
		if listed >= 2000 {
			out["truncated"] = "Only the first 2,000 tables are listed. Specify a keyspace to narrow the list."
			break
		}
		k["tables"] = append(arr(k["tables"]), row["table_name"])
		listed++
	}
	views, _ := read("SELECT keyspace_name, view_name, base_table_name FROM system_schema.views")
	for _, row := range views {
		if k := byName[str(row["keyspace_name"])]; k != nil {
			k["views"] = append(arr(k["views"]), object{"view": row["view_name"], "table": row["base_table_name"]})
		}
	}
	if c.Keyspace != "" {
		out["defaultKeyspace"] = c.Keyspace
	}
	items := []object{}
	for _, ks := range slices.Sorted(maps.Keys(byName)) {
		items = append(items, byName[ks])
	}
	out["keyspaces"] = items
	return result(out, fmt.Sprintf("%d keyspaces and %d tables.", len(items), listed)), nil
}
func (c *client) describeTable(a action) (gpp.ToolResult, error) {
	rows, err := c.read("SELECT * FROM system_schema.tables WHERE keyspace_name = ? AND table_name = ?", 1, a.ks, a.table)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	out := object{"keyspace": a.ks, "table": a.table, "kind": "table"}
	if len(rows) == 0 {
		rows, err = c.read("SELECT * FROM system_schema.views WHERE keyspace_name = ? AND view_name = ?", 1, a.ks, a.table)
		if err != nil || len(rows) == 0 {
			return gpp.ToolResult{}, worker.PublicError("The table or materialized view is unavailable.")
		}
		out["kind"] = "materialized view"
		out["baseTable"] = rows[0]["base_table_name"]
	}
	t := rows[0]
	columns, err := c.read("SELECT column_name, kind, position, type, clustering_order FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ?", 20000, a.ks, a.table)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	order := map[string]int{"partition_key": 0, "clustering": 1, "static": 2, "regular": 3}
	slices.SortFunc(columns, func(x, y object) int {
		i, j := order[str(x["kind"])], order[str(y["kind"])]
		if i != j {
			return cmp.Compare(i, j)
		}
		if i <= 1 {
			return cmp.Compare(integer(x["position"], 0), integer(y["position"], 0))
		}
		return cmp.Compare(str(x["column_name"]), str(y["column_name"]))
	})
	cols, pk, ck := []object{}, []string{}, []object{}
	for _, row := range columns {
		name := str(row["column_name"])
		col := object{"name": name, "kind": row["kind"], "type": row["type"]}
		switch row["kind"] {
		case "partition_key":
			col["position"] = row["position"]
			pk = append(pk, name)
		case "clustering":
			col["position"] = row["position"]
			direction := strings.ToLower(str(row["clustering_order"]))
			if direction == "" {
				direction = "asc"
			}
			col["order"] = direction
			ck = append(ck, object{"name": name, "order": direction})
		}
		cols = append(cols, col)
	}
	out["columns"] = cols
	out["partitionKey"] = pk
	out["clustering"] = ck
	options := object{}
	if t["default_time_to_live"] != nil {
		options["defaultTimeToLive"] = t["default_time_to_live"]
	}
	if t["gc_grace_seconds"] != nil {
		options["gcGraceSeconds"] = t["gc_grace_seconds"]
	}
	if t["compaction"] != nil {
		options["compaction"] = shortClass(t["compaction"])
	}
	if str(t["comment"]) != "" {
		options["comment"] = short(str(t["comment"]), 500)
	}
	if t["where_clause"] != nil {
		options["whereClause"] = short(str(t["where_clause"]), 2000)
	}
	out["options"] = options
	if out["kind"] == "table" {
		indexes, _ := c.read("SELECT index_name, kind, options FROM system_schema.indexes WHERE keyspace_name = ? AND table_name = ?", 20000, a.ks, a.table)
		indexList := []object{}
		for _, i := range indexes {
			item := object{"name": i["index_name"], "kind": strings.ToLower(str(i["kind"]))}
			o := obj(i["options"])
			if o["target"] != nil {
				item["target"] = o["target"]
			}
			if o["class_name"] != nil {
				item["class"] = className(o["class_name"])
			}
			indexList = append(indexList, item)
		}
		out["indexes"] = indexList
		views, _ := c.read("SELECT view_name, base_table_name FROM system_schema.views WHERE keyspace_name = ?", 20000, a.ks)
		viewList := []string{}
		for _, v := range views {
			if v["base_table_name"] == a.table {
				viewList = append(viewList, str(v["view_name"]))
			}
		}
		out["views"] = viewList
	}
	return result(out, fmt.Sprintf("%s has %d columns. Partition key %s.", a.qualified(), len(cols), strings.Join(pk, ", "))), nil
}
func (c *client) cluster(a action) (gpp.ToolResult, error) {
	cap := max(1, min(100, c.limits.MaxRows))
	rows, err := c.read("SELECT host_id, data_center, schema_version FROM system.local", 1)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	peers, _ := c.read("SELECT host_id, data_center, schema_version FROM system.peers", cap+1)
	nodes := []object{}
	for i, record := range append(rows, peers...) {
		state := "UNKNOWN"
		if i < len(rows) {
			state = "UP"
		}
		item := object{"id": record["host_id"], "state": state}
		if record["data_center"] != nil {
			item["datacenter"] = record["data_center"]
		}
		if record["schema_version"] != nil {
			item["schemaVersion"] = record["schema_version"]
		}
		nodes = append(nodes, item)
	}
	slices.SortFunc(nodes, func(x, y object) int { return cmp.Compare(str(x["id"]), str(y["id"])) })
	out := object{"nodes": nodes[:min(cap, len(nodes))], "nodesTruncated": len(nodes) > cap}
	if a.table != "" {
		if _, err := c.read("SELECT (int) 1 FROM "+a.qualified()+" LIMIT 1", 1); err != nil {
			return gpp.ToolResult{}, err
		}
		sizes, err := c.read("SELECT mean_partition_size, partitions_count FROM system.size_estimates WHERE keyspace_name = ? AND table_name = ? LIMIT ?", cap+1, a.ks, a.table, cap+1)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		estimate := object{"table": a.qualified(), "available": len(sizes) > 0, "truncated": len(sizes) > cap}
		if len(sizes) > 0 {
			partitions, total := big.NewInt(0), big.NewInt(0)
			for _, row := range sizes[:min(cap, len(sizes))] {
				n := big.NewInt(int64(max(0, integer(row["partitions_count"], 0))))
				size := big.NewInt(int64(max(0, integer(row["mean_partition_size"], 0))))
				partitions.Add(partitions, n)
				total.Add(total, size.Mul(size, n))
			}
			estimate["bytes"] = total.String()
			estimate["partitions"] = partitions.String()
		}
		out["coordinatorEstimate"] = estimate
	}
	return result(out, fmt.Sprintf("%d known Cassandra nodes.", len(nodes))), nil
}
