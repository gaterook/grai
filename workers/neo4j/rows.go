package neo4j

import (
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/neo4j/neo4j-go-driver/v6/neo4j/dbtype"
)

func short(s string, n int) string {
	size := utf8.RuneCountInString(s)
	if n <= 0 || size <= n {
		return s
	}
	return string([]rune(s)[:n]) + fmt.Sprintf("…‹%d characters›", size)
}

type budget struct {
	left int64
	cell int
	cut  bool
}

func safeFloat(n float64) any {
	if math.IsNaN(n) {
		return "NaN"
	}
	if math.IsInf(n, 1) {
		return "Infinity"
	}
	if math.IsInf(n, -1) {
		return "-Infinity"
	}
	return n
}
func point(id uint32, x, y float64) object {
	crs := map[uint32]string{4326: "wgs-84", 4979: "wgs-84-3d", 7203: "cartesian", 9157: "cartesian-3d"}[id]
	if crs == "" {
		crs = fmt.Sprintf("srid-%d", id)
	}
	return object{"crs": crs, "srid": id, "x": safeFloat(x), "y": safeFloat(y)}
}
func vector[T dbtype.VectorElement](b *budget, values []T, depth int) (any, string) {
	out := make([]any, 0, min(1000, len(values)))
	for i, v := range values {
		if b.left <= 0 || i == 1000 {
			b.cut = true
			out = append(out, fmt.Sprintf("…‹%d more›", len(values)-i))
			break
		}
		cell, _ := b.value(v, depth+1)
		out = append(out, cell)
	}
	return out, "VECTOR"
}
func (b *budget) value(item any, depth int) (any, string) {
	if depth > 16 {
		b.cut = true
		return "‹nested deeper than 16 levels›", "ANY"
	}
	b.left -= 8
	switch v := item.(type) {
	case nil:
		return nil, "NULL"
	case bool:
		return v, "BOOLEAN"
	case int, int8, int16, int32:
		return v, "INTEGER"
	case int64:
		if v > 1<<53 || v < -(1<<53) {
			return fmt.Sprint(v), "INTEGER"
		}
		return v, "INTEGER"
	case float64:
		return safeFloat(v), "FLOAT"
	case float32:
		return safeFloat(float64(v)), "FLOAT"
	case string:
		s := short(v, b.cell)
		b.left -= int64(len(s))
		return s, "STRING"
	case []byte:
		s := "\\x" + hex.EncodeToString(v[:min(256, len(v))])
		if len(v) > 256 {
			s += fmt.Sprintf("…‹%d bytes›", len(v))
		}
		b.left -= int64(len(s))
		return s, "BYTES"
	case []any:
		list := []any{}
		for i, x := range v {
			if i == 1000 || b.left <= 0 {
				b.cut = true
				list = append(list, fmt.Sprintf("…‹%d more›", len(v)-i))
				break
			}
			elem, _ := b.value(x, depth+1)
			list = append(list, elem)
		}
		return list, "LIST"
	case object:
		result := object{}
		for i, k := range slices.Sorted(maps.Keys(v)) {
			if i == 1000 || b.left <= 0 {
				b.cut = true
				result["…"] = fmt.Sprintf("‹%d more entries›", len(v)-i)
				break
			}
			b.left -= int64(len(k))
			result[k], _ = b.value(v[k], depth+1)
		}
		return result, "MAP"
	case bolt.Node:
		props, _ := b.value(v.Props, depth+1)
		return object{"elementId": v.ElementId, "labels": v.Labels, "properties": props}, "NODE"
	case bolt.Relationship:
		props, _ := b.value(v.Props, depth+1)
		return object{"elementId": v.ElementId, "type": v.Type, "startElementId": v.StartElementId, "endElementId": v.EndElementId, "properties": props}, "RELATIONSHIP"
	case bolt.Path:
		nodes, rels := []any{}, []any{}
		for i, x := range v.Nodes {
			if i == 1000 || b.left <= 0 {
				b.cut = true
				nodes = append(nodes, "…‹more nodes›")
				break
			}
			n, _ := b.value(x, depth+1)
			nodes = append(nodes, n)
		}
		for i, x := range v.Relationships {
			if i == 1000 || b.left <= 0 {
				b.cut = true
				rels = append(rels, "…‹more relationships›")
				break
			}
			r, _ := b.value(x, depth+1)
			rels = append(rels, r)
		}
		return object{"length": len(v.Relationships), "nodes": nodes, "relationships": rels}, "PATH"
	case bolt.Point2D:
		return point(v.SpatialRefId, v.X, v.Y), "POINT"
	case bolt.Point3D:
		out := point(v.SpatialRefId, v.X, v.Y)
		out["z"] = safeFloat(v.Z)
		return out, "POINT"
	case bolt.Time:
		return v.String(), "TIME"
	case bolt.Date:
		return v.String(), "DATE"
	case bolt.LocalDateTime:
		return v.String(), "LOCAL_DATE_TIME"
	case bolt.LocalTime:
		return v.String(), "LOCAL_TIME"
	case bolt.Duration:
		return v.String(), "DURATION"
	case time.Time:
		s := v.Format(time.RFC3339Nano)
		zone := v.Location().String()
		if strings.Contains(zone, "/") {
			s += "[" + zone + "]"
		}
		return s, "DATE_TIME"
	case bolt.Vector[int8]:
		return vector(b, v.Elems, depth)
	case bolt.Vector[int16]:
		return vector(b, v.Elems, depth)
	case bolt.Vector[int32]:
		return vector(b, v.Elems, depth)
	case bolt.Vector[int64]:
		return vector(b, v.Elems, depth)
	case bolt.Vector[float32]:
		return vector(b, v.Elems, depth)
	case bolt.Vector[float64]:
		return vector(b, v.Elems, depth)
	}
	return short(fmt.Sprint(item), b.cell), "ANY"
}
func counters(v bolt.Counters) object {
	data := object{"nodesCreated": v.NodesCreated(), "nodesDeleted": v.NodesDeleted(), "relationshipsCreated": v.RelationshipsCreated(), "relationshipsDeleted": v.RelationshipsDeleted(), "propertiesSet": v.PropertiesSet(), "labelsAdded": v.LabelsAdded(), "labelsRemoved": v.LabelsRemoved(), "indexesAdded": v.IndexesAdded(), "indexesRemoved": v.IndexesRemoved(), "constraintsAdded": v.ConstraintsAdded(), "constraintsRemoved": v.ConstraintsRemoved(), "systemUpdates": v.SystemUpdates()}
	maps.DeleteFunc(data, func(_ string, v any) bool { return v == 0 })
	return data
}
func warnings(summary bolt.ResultSummary) []string {
	var out []string
	for _, note := range summary.GqlStatusObjects() {
		if len(out) < 10 && note.IsNotification() && (note.RawSeverity() == "" || note.RawSeverity() == "WARNING") {
			out = append(out, short(note.StatusDescription(), 500))
		}
	}
	return out
}
func (c *client) rows(tx bolt.ExplicitTransaction, a action, limit int) (gpp.ToolResult, error) {
	result, err := tx.Run(c.ctx, a.cypher, a.params)
	if err != nil {
		return gpp.ToolResult{}, c.failed(errQuery)
	}
	keys, err := result.Keys()
	if err != nil {
		return gpp.ToolResult{}, c.failed(errQuery)
	}
	table := &gpp.Table{Rows: []any{}, Columns: make([]gpp.Column, len(keys))}
	for i, k := range keys {
		table.Columns[i] = gpp.Column{Name: k, Type: "NULL"}
	}
	b := budget{left: max(4096, c.limits.MaxResponseBytes*3/4-2048), cell: c.limits.MaxCellChars}
	if a.tool == execute {
		b.left /= 2
	}
	cut := ""
	for result.Next(c.ctx) {
		if len(table.Rows) >= limit {
			cut = "row_limit"
			break
		}
		if b.left <= 0 {
			cut = "size_limit"
			break
		}
		row := make([]any, len(keys))
		for i, v := range result.Record().Values {
			if i >= len(row) {
				return gpp.ToolResult{}, c.failed(errQuery)
			}
			converted, kind := b.value(v, 0)
			row[i] = converted
			if kind != "NULL" {
				old := table.Columns[i].Type
				if old != "NULL" && old != kind {
					kind = "ANY"
				}
				table.Columns[i].Type = kind
			}
		}
		table.Rows = append(table.Rows, row)
	}
	facts := object{"database": a.Database}
	summary, err := result.Consume(c.ctx)
	if err != nil {
		// A read that the call's read or heap budget ended keeps the rows it
		// converted, as SQL reads do. Its READ transaction never commits.
		if a.tool == execute || len(table.Rows) == 0 || !overBudget(c.guard.refusal()) {
			return gpp.ToolResult{}, c.failed(errQuery)
		}
		if cut == "" {
			cut = "size_limit"
		}
		if b.cut {
			facts["valuesCut"] = true
		}
		return gpp.ToolResult{Table: table, StructuredContent: raw(facts), Truncated: true, TruncatedReason: cut}, nil
	}
	if kind := summary.QueryType().String(); kind != "" {
		facts["queryType"] = kind
	}
	if a.tool == execute {
		facts["committed"] = true
		facts["counters"] = counters(summary.Counters())
		if len(keys) > 0 {
			facts["columns"] = keys
			facts["rows"] = table.Rows
			if cut != "" {
				facts["rowsCut"] = true
			}
		}
		return jsonResult(facts, "Committed. "+string(raw(facts["counters"]))), nil
	}
	if summary.Counters().ContainsUpdates() || summary.Counters().ContainsSystemUpdates() {
		return gpp.ToolResult{}, errRead
	}
	if b.cut {
		facts["valuesCut"] = true
	}
	if notes := warnings(summary); len(notes) > 0 {
		facts["warnings"] = notes
	}
	return gpp.ToolResult{Table: table, StructuredContent: raw(facts), Truncated: cut != "", TruncatedReason: cut}, nil
}
