package monitoring

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func listProm(p promPlan, s shape, data any, dropped bool) (gpp.ToolResult, error) {
	m := object(data)
	l := newList(p.op, "")
	switch p.op {
	case "series", "labels", "label_values":
		l.extra["start"], l.extra["end"] = iso(p.start), iso(p.end)
		window := " · " + iso(p.start) + " → " + iso(p.end)
		if p.op == "series" {
			for _, v := range array(data) {
				if object(v) != nil {
					labels := s.labels(v)
					l.add(labels, labelsText(labels))
				}
			}
			var match []string
			for _, v := range array(p.args["match"]) {
				match = append(match, cell(v, 200))
			}
			l.singular = "series"
			l.extraText = " matching " + strings.Join(match, " or ") + window
			l.empty("No series matched in the window. Widen it with start, or check the selectors' labels with prometheus_label_values.")
		} else {
			l.inline = true
			for _, v := range array(data) {
				if _, ok := v.(string); ok {
					name := cell(v, s.chars)
					l.add(name, name)
				}
			}
			if p.op == "labels" {
				l.header = func(a []item, more bool) string { return count(len(a), more, "label name", "label names") + window }
				l.empty("No labels in the window. Widen it with start.")
			} else {
				label := cell(p.label, s.chars)
				l.key, l.singular = "values", "value"
				l.extra["label"] = label
				l.extraText = " of " + label + window
				l.empty("No series in the window has the label " + label + ". List the label names with prometheus_labels.")
			}
		}
	case "metadata":
		l.key = "metrics"
		l.header = func(a []item, more bool) string {
			return count(len(a), more, "metric description", "metric descriptions")
		}
		for _, name := range slices.Sorted(maps.Keys(m)) {
			metric := cell(name, s.chars)
			for _, v := range array(m[name]) {
				r := object(v)
				kind, unit, help := cell(r["type"], 64), cell(r["unit"], 64), cell(r["help"], s.chars)
				line := metric + " · " + kind
				if unit != "" {
					line += " · unit " + unit
				}
				if help != "" {
					line += " · " + shorten(help, 500)
				}
				l.add(obj{"metric": metric, "type": kind, "unit": unit, "help": help}, line)
			}
		}
		if p.args["metric"] != nil {
			l.empty("The server has no metadata of this metric: no target exposes it, or it is a recording rule's.")
		} else {
			l.empty("The server has no metric metadata.")
		}
	case "targets":
		targetList(l, p, s, m)
	case "rules":
		ruleList(l, p, s, m)
	case "alerts":
		l.extra["state"] = p.state
		for _, a := range array(m["alerts"]) {
			v := object(a)
			state := cell(v["state"], 32)
			if p.state != "any" && p.state != state {
				continue
			}
			labels, notes := s.labels(v["labels"]), s.labels(v["annotations"])
			since, value := cell(v["activeAt"], 64), cell(v["value"], 64)
			line := labelsText(labels) + " · " + state
			if since != "" {
				line += " since " + since
			}
			line += " · value " + value
			about := str(notes["summary"])
			if about == "" {
				about = str(notes["description"])
			}
			if about != "" {
				line += "\n  " + shorten(about, 500)
			}
			l.add(obj{"labels": labels, "annotations": notes, "state": state, "activeAt": since, "value": value}, line)
		}
		if p.state == "any" {
			l.empty("No alert is pending or firing.")
		} else {
			l.empty("No alert is " + p.state + ".")
		}
		l.header = func(a []item, more bool) string { return count(len(a), more, "alert", "alerts") + summary(a, "state") }
	default:
		if p.op == "exemplars" && data != nil && array(data) == nil || p.op != "exemplars" && m == nil {
			return gpp.ToolResult{}, worker.PublicError("Prometheus returned an invalid data shape.")
		}
		if err := statusList(l, p, s, data); err != nil {
			return gpp.ToolResult{}, err
		}
	}
	l.more = l.more || dropped
	return l.fit(s), nil
}

func targetList(l *listing, p promPlan, s shape, m obj) {
	l.extra["state"] = p.state
	for _, a := range array(m["activeTargets"]) {
		v := object(a)
		labels := s.labels(v["labels"])
		row := getFields(v, s.chars, "scrapePool", "lastError")
		row["labels"] = labels
		row["job"] = str(labels["job"])
		row["instance"] = str(labels["instance"])
		maps.Copy(row, getFields(v, 32, "health", "scrapeInterval", "scrapeTimeout"))
		if v["health"] == nil {
			row["health"] = "unknown"
		}
		row["lastScrape"] = cell(v["lastScrape"], 64)
		row["scrapeUrl"] = cell(withoutQuery(v["scrapeUrl"]), s.chars)
		if number(v["lastScrapeDuration"]) {
			row["lastScrapeDurationSeconds"] = v["lastScrapeDuration"]
		}
		line := fmt.Sprintf("%s %s · %s", row["job"], row["instance"], row["health"])
		if row["lastScrape"] != "" {
			line += " · last scrape " + str(row["lastScrape"])
			if d := row["lastScrapeDurationSeconds"]; d != nil {
				line += fmt.Sprintf(" (%d ms)", asMillis(d))
			}
		}
		line += " · " + str(row["scrapeUrl"])
		if row["lastError"] != "" {
			line += "\n  error: " + shorten(str(row["lastError"]), 500)
		}
		l.add(row, line)
	}
	active := len(l.items)
	for _, a := range array(m["droppedTargets"]) {
		v := object(a)
		labels := s.labels(v["discoveredLabels"])
		row := obj{"dropped": true, "discoveredLabels": labels}
		if _, ok := v["scrapePool"].(string); ok {
			row["scrapePool"] = cell(v["scrapePool"], s.chars)
		}
		l.add(row, "dropped · "+labelsText(labels))
	}
	if counts := object(m["droppedTargetCounts"]); len(counts) > 0 {
		byPool := obj{}
		for _, name := range slices.Sorted(maps.Keys(counts)) {
			if len(byPool) >= 200 {
				break
			}
			if number(counts[name]) {
				byPool[cell(name, 256)] = counts[name]
			}
		}
		l.extra["droppedByPool"] = byPool
	}
	l.header = func(a []item, more bool) string {
		k := min(len(a), active)
		var parts []string
		if p.state != "dropped" {
			parts = append(parts, count(k, more && p.state == "active", "active target", "active targets")+summary(a[:k], "health"))
		}
		if p.state != "active" {
			parts = append(parts, count(len(a)-k, more, "dropped target", "dropped targets"))
		}
		return strings.Join(parts, " · ")
	}
	if p.state == "dropped" {
		l.empty("Relabeling dropped no target.")
	} else {
		suffix := ""
		if p.args["scrapePool"] != nil {
			suffix = " of this pool"
		}
		l.empty("The server scrapes no targets" + suffix + ": it may receive its data by remote write.")
	}
}
func asMillis(v any) int64 {
	f, _ := strconv.ParseFloat(str(v), 64)
	return int64(math.Round(f * 1000))
}
func ruleList(l *listing, p promPlan, s shape, m obj) {
	for _, a := range array(m["groups"]) {
		g := object(a)
		name, file := cell(g["name"], s.chars), cell(g["file"], s.chars)
		for _, r := range array(g["rules"]) {
			v := object(r)
			row := getFields(v, s.chars, "name", "query", "lastError")
			row["group"] = name
			row["file"] = file
			row["labels"] = s.labels(v["labels"])
			row["lastEvaluation"] = cell(v["lastEvaluation"], 64)
			maps.Copy(row, getFields(v, 32, "type", "health"))
			line := "record " + str(row["name"])
			if row["type"] == "alerting" {
				row["annotations"] = s.labels(v["annotations"])
				row["state"] = cell(v["state"], 32)
				line = "alert " + str(row["name"]) + " [" + str(row["state"]) + "]"
				if number(v["duration"]) {
					row["forSeconds"] = v["duration"]
					if ms := asMillis(v["duration"]); ms > 0 {
						line += " · for " + human(ms)
					}
				}
			}
			line += " · group " + name + " · health " + str(row["health"]) + "\n  expr: " + shorten(str(row["query"]), 2000)
			if row["lastError"] != "" {
				line += "\n  error: " + shorten(str(row["lastError"]), 500)
			}
			l.add(row, line)
		}
	}
	suffix := ""
	if strings.Contains(p.path, "&") {
		suffix = " that match the filters"
	}
	l.empty("The server evaluates no rules" + suffix + ".")
	l.header = func(a []item, more bool) string {
		n := 0
		for _, r := range a {
			if object(r.node)["type"] == "alerting" {
				n++
			}
		}
		line := count(len(a), more, "rule", "rules")
		if len(a) > 0 {
			line += fmt.Sprintf(": %d alerting, %d recording", n, len(a)-n)
		}
		return line
	}
}
func statusList(l *listing, p promPlan, s shape, data any) error {
	m := object(data)
	switch p.op {
	case "exemplars":
		l.extra["start"], l.extra["end"] = iso(p.start), iso(p.end)
		for _, a := range array(data) {
			v := object(a)
			labels := s.labels(v["seriesLabels"])
			for _, x := range array(v["exemplars"]) {
				if len(l.items) >= s.rows {
					l.more = true
					return nil
				}
				sample := object(x)
				ts := sampleTime(sample["timestamp"])
				t, e := time.Parse(time.RFC3339Nano, ts)
				if e != nil {
					return worker.PublicError("Prometheus returned an invalid exemplar timestamp.")
				}
				if t.Before(p.start) || t.After(p.end) {
					continue
				}
				row := obj{"timestamp": ts, "value": cell(sample["value"], s.chars), "seriesLabels": labels, "labels": s.labels(sample["labels"])}
				l.add(row, string(encode(row)))
			}
		}
	case "tsdb_status":
		l.key = "cardinality"
		head := obj{}
		l.extra["headStats"] = head
		for _, k := range []string{"numSeries", "numLabelPairs", "chunkCount", "minTime", "maxTime"} {
			if v := object(m["headStats"])[k]; integral(v) {
				head[k] = v
			}
		}
		for _, k := range []string{"seriesCountByMetricName", "labelValueCountByLabelName", "memoryInBytesByLabelName", "seriesCountByLabelValuePair"} {
			for _, x := range array(m[k]) {
				v := object(x)
				if _, ok := v["name"].(string); ok && integral(v["value"]) {
					name := cell(v["name"], s.chars)
					l.add(obj{"ranking": k, "name": name, "value": v["value"]}, k+" · "+name+" · "+str(v["value"]))
				}
			}
		}
	default:
		l.key = "fields"
		l.extra["section"] = p.state
		keys := []string{"version", "revision", "branch", "buildDate", "goVersion"}
		if p.state == "runtime" {
			keys = []string{"startTime", "serverTime", "reloadConfigSuccess", "lastConfigTime", "corruptionCount", "goroutineCount", "GOMAXPROCS", "GOMEMLIMIT", "storageRetention"}
		}
		for _, k := range keys {
			v := m[k]
			switch v.(type) {
			case string:
				v = cell(v, s.chars)
			case bool:
			default:
				if !number(v) {
					continue
				}
			}
			l.add(obj{"name": k, "value": v}, k+" = "+str(v))
		}
	}
	l.header = func(a []item, _ bool) string { return fmt.Sprintf("%d %s", len(a), l.key) }
	return nil
}
