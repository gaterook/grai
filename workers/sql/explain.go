package main

import (
	"context"
	"database/sql"
	"github.com/gaterook/grai/internal/gpp"
	"regexp"
	"slices"
	"strings"
)

type explainResult struct {
	command, format string
	analyze, cut    bool
	lines           []string
	operators       []object
	summary         object
}

func (e explainResult) result() (gpp.ToolResult, error) {
	scans, indexes := []string{}, []string{}
	for _, op := range e.operators {
		if table, ok := op["object"].(string); ok && op["fullScan"] == true && !slices.Contains(scans, table) {
			scans = append(scans, table)
		}
		if idx, ok := op["index"].(string); ok && !slices.Contains(indexes, idx) {
			indexes = append(indexes, idx)
		}
	}
	if e.summary == nil {
		e.summary = object{"estimatedRows": nil, "estimatedCost": nil}
	}
	e.summary["fullScans"], e.summary["indexes"] = scans, indexes
	e.summary["operators"], e.summary["operatorsTruncated"] = e.operators, e.cut
	return structured(object{"explain": e.command, "analyzed": e.analyze, "summary": e.summary, "format": e.format, "plan": e.lines, "truncated": e.cut}, e.cut)
}

var sqliteIndex = regexp.MustCompile("USING (?:COVERING )?INDEX ([^ ]+)")

func (q query) sqliteExplain(ctx context.Context, tx *sql.Tx) (gpp.ToolResult, error) {
	e := explainResult{command: "EXPLAIN QUERY PLAN", format: "text", lines: []string{"QUERY PLAN"}, operators: []object{}}
	depth := map[int]int{}
	err := scan(ctx, tx, e.command+" "+q.statement, func(rs *sql.Rows) error {
		var id, parent, extra int
		var detail string
		if err := rs.Scan(&id, &parent, &extra, &detail); err != nil {
			return err
		}
		if len(e.operators) >= 1000 {
			e.cut = true
			return nil
		}
		d := depth[parent]
		depth[id] = min(64, d+1)
		e.lines = append(e.lines, strings.Repeat("   ", d)+"|--"+detail)
		op := object{"depth": d, "operator": detail}
		fields := strings.Fields(detail)
		if len(fields) >= 2 && (fields[0] == "SCAN" || fields[0] == "SEARCH") && fields[1] != "CONSTANT" {
			op["object"] = fields[1]
			if fields[0] == "SCAN" && !strings.Contains(detail, "VIRTUAL TABLE") {
				op["fullScan"] = true
			}
		}
		if m := sqliteIndex.FindStringSubmatch(detail); m != nil {
			op["index"] = m[1]
		}
		e.operators = append(e.operators, op)
		return nil
	}, q.values...)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	return e.result()
}
