package neo4j

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

func typeName(t string) string {
	if s := map[string]string{"r": "read only", "rw": "read and write", "s": "a schema change", "w": "write only"}[t]; s != "" {
		return s
	}
	return "unknown"
}

type operator interface {
	Operator() string
	Arguments() map[string]any
	Identifiers() []string
}

func childrenOf(n operator) []operator {
	var out []operator
	switch p := n.(type) {
	case bolt.Plan:
		for _, x := range p.Children() {
			out = append(out, x)
		}
	case bolt.QueryProfile:
		for _, x := range p.Children() {
			out = append(out, x)
		}
	}
	return out
}
func names(details string, labels, types *[]string) {
	tokens := tokenize(details)
	var open []string
	for i, v := range tokens {
		if v.is("[") || v.is("(") || v.is("{") {
			open = append(open, v.value)
		}
		if v.is("]") || v.is(")") || v.is("}") {
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
		if !v.is(":") || i == 0 || !(tokens[i-1].name() || tokens[i-1].is("(") || tokens[i-1].is("[")) {
			continue
		}
		dest := labels
		if len(open) > 0 && open[len(open)-1] == "[" {
			dest = types
		}
		for j := i + 1; j < len(tokens); j++ {
			if tokens[j].is("!") || tokens[j].is("(") {
				continue
			}
			if !tokens[j].name() {
				break
			}
			name := short(tokens[j].value, 200)
			if !slices.Contains(*dest, name) {
				*dest = append(*dest, name)
			}
			if j+1 >= len(tokens) || !(tokens[j+1].is("|") || tokens[j+1].is("&")) {
				break
			}
			j++
		}
	}
}

var indexPattern = regexp.MustCompile(`^([A-Z_]+)( INDEX)? (.*)$`)

func indexInfo(op, details string) object {
	if !strings.Contains(op, "Index") || !(strings.Contains(op, "Seek") || strings.Contains(op, "Scan")) {
		return nil
	}
	head, _, _ := strings.Cut(details, " WHERE ")
	info := object{"operator": op, "index": short(head, 200)}
	match := indexPattern.FindStringSubmatch(head)
	if len(match) == 0 {
		return info
	}
	info["type"] = match[1]
	tokens := tokenize(match[3])
	for i, v := range tokens {
		if !v.is(":") || i+3 >= len(tokens) || !tokens[i+1].name() || !tokens[i+2].is("(") {
			continue
		}
		var properties []string
		for j := i + 3; j < len(tokens) && !tokens[j].is(")"); j++ {
			if tokens[j].name() {
				properties = append(properties, tokens[j].value)
			}
		}
		if len(properties) > 0 {
			info["labelOrType"] = tokens[i+1].value
			info["properties"] = properties
			info["entityType"] = "NODE"
			if strings.Contains(match[3], "[") {
				info["entityType"] = "RELATIONSHIP"
			}
		}
		break
	}
	return info
}
func planResult(summary bolt.ResultSummary, profile bool, db string, limits gpp.Limits) object {
	kind := summary.QueryType().String()
	out := object{"database": db, "profiled": profile, "queryType": nil, "statementType": typeName(kind), "plan": nil}
	if kind != "" {
		out["queryType"] = kind
	}
	var root operator
	if profile {
		root = summary.QueryProfile()
	} else {
		root = summary.Plan()
	}
	if root != nil {
		for key, dest := range map[string]string{"version": "cypherVersion", "planner": "planner", "runtime": "runtime", "runtime-version": "runtimeVersion"} {
			if text := str(root.Arguments()[key]); text != "" {
				out[dest] = short(text, 200)
			}
		}
	}
	notifications := []object{}
	for _, n := range summary.GqlStatusObjects() {
		if !n.IsNotification() || len(notifications) >= 100 {
			continue
		}
		note := object{"code": n.GqlStatus(), "description": short(n.StatusDescription(), 500)}
		if n.RawSeverity() != "" {
			note["severity"] = n.RawSeverity()
		}
		if n.RawClassification() != "" {
			note["category"] = n.RawClassification()
		}
		if p := n.Position(); p != nil {
			note["position"] = object{"line": p.Line(), "column": p.Column()}
		}
		notifications = append(notifications, note)
	}
	out["notifications"] = notifications
	counts := map[string]int{}
	operators := []any{}
	indexes, scans := []object{}, []object{}
	labels, types := []string{}, []string{}
	totals := object{}
	nNodes := 0
	cut := false
	room := max(4096, limits.MaxResponseBytes/4)
	var tree object
	type visit struct {
		o             operator
		depth, branch int
		raw           object
		visible       bool
	}
	var stack []visit
	if root != nil {
		tree = object{}
		stack = append(stack, visit{o: root, raw: tree, visible: true})
	}
	seen := map[string]bool{}
	for len(stack) > 0 {
		i := len(stack) - 1
		n := stack[i]
		stack = stack[:i]
		nNodes++
		name := short(n.o.Operator(), 200)
		args := n.o.Arguments()
		counts[name]++
		details := str(args["Details"])
		if len(labels) < 100 && len(types) < 100 {
			names(details, &labels, &types)
		}
		if idx := indexInfo(name, details); idx != nil {
			k := string(raw(idx))
			if !seen[k] && len(indexes) < 100 {
				indexes = append(indexes, idx)
				seen[k] = true
			}
		} else if strings.Contains(name, "Scan") && len(scans) < 100 {
			scan := object{"operator": name}
			if details != "" {
				scan["details"] = short(details, 200)
			}
			k := string(raw(scan))
			if !seen[k] {
				scans = append(scans, scan)
				seen[k] = true
			}
		}
		op := object{"operator": name, "depth": n.depth}
		if details != "" {
			op["details"] = short(details, 1000)
		}
		ids := n.o.Identifiers()
		if len(ids) > 0 {
			op["identifiers"] = ids[:min(32, len(ids))]
		}
		for key, dest := range map[string]string{"Id": "id", "id": "id", "Order": "order", "EstimatedRows": "estimatedRows", "Memory": "memoryBytes"} {
			if args[key] != nil {
				op[dest] = args[key]
			}
		}
		if n.depth == 0 && op["estimatedRows"] != nil {
			totals["estimatedRows"] = op["estimatedRows"]
		}
		if p, ok := n.o.(bolt.QueryProfile); ok {
			if rows, ok := p.Rows(); ok {
				op["rows"] = rows
				if n.depth == 0 {
					totals["rows"] = rows
				}
			}
			for key, fn := range map[string]func() (int64, bool){"dbHits": p.DbHits, "pageCacheHits": p.PageCacheHits, "pageCacheMisses": p.PageCacheMisses} {
				if value, ok := fn(); ok {
					op[key] = value
					sum, _ := totals[key].(int64)
					totals[key] = sum + value
				}
			}
			if elapsed, ok := p.Time(); ok {
				ms := float64(elapsed) / 1e6
				op["timeMs"] = ms
				sum, _ := totals["timeMs"].(float64)
				totals["timeMs"] = sum + ms
			}
			if n.depth == 0 && args["GlobalMemory"] != nil {
				totals["memoryBytes"] = args["GlobalMemory"]
			}
		}
		if n.visible {
			reason := ""
			if n.depth > 32 {
				reason = "depth"
			} else if n.branch >= 16 {
				reason = "width"
			} else if len(operators) >= 300 || room < int64(len(raw(op))) {
				reason = "size"
			}
			if reason != "" {
				cut = true
				n.visible = false
				if len(operators) < 301 && n.branch <= 16 {
					operators = append(operators, object{"operator": "…", "depth": n.depth, "cut": reason})
				}
			} else {
				operators = append(operators, op)
				room -= int64(len(raw(op)))
			}
		}
		children := childrenOf(n.o)
		if n.depth > 100 {
			tree = nil
		}
		var nested []object
		if tree != nil {
			nested = make([]object, len(children))
			for i := range nested {
				nested[i] = object{}
			}
			n.raw["operatorType"] = n.o.Operator()
			n.raw["arguments"] = args
			n.raw["identifiers"] = append([]string{}, ids...)
			n.raw["children"] = nested
		}
		for i := len(children) - 1; i >= 0; i-- {
			next := visit{o: children[i], depth: n.depth + 1, branch: i, visible: n.visible}
			if tree != nil {
				next.raw = nested[i]
			}
			stack = append(stack, next)
		}
	}
	totals["operators"] = nNodes
	out["totals"] = totals
	out["operators"] = operators
	out["operatorCounts"] = counts
	out["indexes"] = indexes
	out["scans"] = scans
	out["labels"] = labels[:min(len(labels), 100)]
	out["relationshipTypes"] = types[:min(len(types), 100)]
	if root != nil {
		if tree != nil && int64(len(raw(tree))+len(raw(out))) <= max(4096, limits.MaxResponseBytes/2) {
			out["plan"] = tree
		} else {
			cut = true
		}
	}
	out["truncated"] = cut || len(labels) > 100 || len(types) > 100
	return out
}
func operatorTree(plan object) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s on %s", plan["statementType"], plan["database"])
	for _, v := range arr(plan["operators"]) {
		op := obj(v)
		depth, _ := op["depth"].(int)
		b.WriteString("\n" + strings.Repeat("  ", depth) + str(op["operator"]))
		if details := str(op["details"]); details != "" {
			b.WriteString(" " + details)
		}
		for _, k := range []string{"estimatedRows", "rows", "dbHits"} {
			if op[k] != nil {
				fmt.Fprintf(&b, " %s=%v", k, op[k])
			}
		}
	}
	return b.String()
}
