package monitoring

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// Convert decimal epoch seconds without rounding the nanoseconds through float64.
func sampleTime(v any) string {
	raw := str(v)
	val := strings.TrimPrefix(raw, "-")
	whole, f, _ := strings.Cut(val, ".")
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || n < 0 || n > 253402300799 {
		return cell(v, 400)
	}
	ns, err := strconv.ParseInt((f + "000000000")[:9], 10, 64)
	if err != nil {
		return cell(v, 400)
	}
	if raw != val {
		n, ns = -n, -ns
	}
	return iso(time.Unix(n, ns))
}
func histogram(v obj) obj {
	h := obj{}
	for _, k := range []string{"count", "sum"} {
		if v[k] != nil {
			h[k] = clean(str(v[k]))
		}
	}
	if buckets := array(v["buckets"]); buckets != nil {
		list := []any{}
		for _, x := range buckets {
			if len(list) == 1000 {
				break
			}
			b := array(x)
			if b == nil {
				continue
			}
			for i, e := range b {
				if i != 0 || !integral(e) {
					b[i] = clean(str(e))
				}
			}
			list = append(list, b)
		}
		h["buckets"] = list
	}
	return h
}

type point struct {
	stamp string
	value any
}

func (p point) text() string {
	if h := object(p.value); h != nil {
		return fmt.Sprintf("histogram count=%s sum=%s (%d buckets)", str(h["count"]), str(h["sum"]), len(array(h["buckets"])))
	}
	return str(p.value)
}

type series struct {
	labels obj
	points []point
}

func (s shape) series(v obj) series {
	z := series{labels: s.labels(v["metric"])}
	add := func(a []any, h bool) {
		if len(a) < 2 {
			return
		}
		pt := point{stamp: sampleTime(a[0]), value: cell(a[1], s.chars)}
		if h {
			pt.value = histogram(object(a[1]))
		}
		z.points = append(z.points, pt)
	}
	for _, k := range []string{"value", "histogram"} {
		add(array(v[k]), k == "histogram")
		for _, x := range array(v[k+"s"]) {
			add(array(x), k == "histogram")
		}
	}
	return z
}
func (z series) render(matrix bool, k int, b *strings.Builder) obj {
	row := obj{"metric": z.labels}
	n := len(z.points)
	shown := z.points[max(0, n-k):]
	b.WriteString("\n" + labelsText(z.labels))
	if !matrix && n == 1 {
		p := shown[0]
		key := "value"
		if object(p.value) != nil {
			key = "histogram"
		}
		row[key] = []any{p.stamp, p.value}
		b.WriteString(" " + p.text())
		return row
	}
	row["pointCount"] = n
	b.WriteString(" · " + count(n, false, "point", "points"))
	if len(shown) < n {
		fmt.Fprintf(b, ", last %d shown", len(shown))
	}
	if n == 0 {
		row["values"] = []any{}
		return row
	}
	lo, hi := math.Inf(1), math.Inf(-1)
	var low, high, last string
	for _, p := range shown {
		key := "values"
		if object(p.value) != nil {
			key = "histograms"
		} else {
			v := str(p.value)
			last = v + " at " + p.stamp
			if f, e := strconv.ParseFloat(v, 64); e == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
				if f < lo {
					lo, low = f, v
				}
				if f > hi {
					hi, high = f, v
				}
			}
		}
		row[key] = append(array(row[key]), []any{p.stamp, p.value})
	}
	if low != "" {
		b.WriteString(" · min " + low + " · max " + high)
	}
	if last != "" {
		b.WriteString(" · last " + last)
	}
	b.WriteString("\n  ")
	for i, p := range shown {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.stamp + " " + p.text())
	}
	return row
}

func queryResult(p promPlan, s shape, m obj, infos []string) (gpp.ToolResult, error) {
	t := str(m["resultType"])
	if t != "scalar" && t != "string" && t != "vector" && t != "matrix" && !s.cut {
		return gpp.ToolResult{}, worker.PublicError("Invalid Prometheus query result type.")
	}
	out := obj{"resultType": t, "infos": infos}
	header := " at " + iso(p.at)
	if p.op == "query_range" {
		out["start"], out["end"], out["step"] = iso(p.start), iso(p.end), p.args["step"]
		header = " · " + iso(p.start) + " → " + iso(p.end) + ", step " + human(p.step)
	} else {
		out["time"] = iso(p.at)
	}
	notes := []string{}
	why := ""
	results := array(m["result"])
	if t == "scalar" || t == "string" {
		stamp := iso(p.at)
		if p.at.IsZero() {
			stamp = iso(p.end)
		}
		v := ""
		if len(results) >= 2 {
			stamp, v = sampleTime(results[0]), cell(results[1], s.chars)
		} else if !s.cut {
			return gpp.ToolResult{}, worker.PublicError("Incomplete scalar or string result.")
		}
		if s.cut {
			notes = append(notes, s.bodyCut())
			why = "size_limit"
		}
		out["value"] = []string{stamp, v}
		out["notes"] = notes
		out["warnings"] = s.warnings
		if t == "string" {
			v = strconv.Quote(v)
		}
		return result(out, t+" "+v+" at "+stamp+tail(s.warnings, infos, notes), why), nil
	}
	matrix := t == "matrix"
	if t == "" {
		if p.op == "query_range" {
			t = "matrix"
			matrix = true
		} else {
			t = "vector"
		}
		out["resultType"] = t
	}
	n := min(len(results), s.rows)
	if len(results) > n {
		why = "row_limit"
		s.warnings = withoutLimit(s.warnings)
		notes = append(notes, fmt.Sprintf("More series than the limit of %d: the first %d are shown. Narrow the selector or aggregate, such as sum by (job) (…).", n, n))
	}
	if s.cut {
		why = "size_limit"
		notes = append(notes, s.bodyCut())
	} else if n == 0 {
		note := "No series matched at this time."
		if matrix || p.op == "query_range" {
			note = "No series had points in the range."
		}
		notes = append(notes, note+" Check the metric name and labels with prometheus_series or prometheus_label_values.")
	}
	out["warnings"] = s.warnings
	all := make([]series, n)
	k := 1
	for i, x := range results[:n] {
		all[i] = s.series(object(x))
		k = max(k, len(all[i].points))
	}
	// Reduce points uniformly, keeping the most recent data from every series
	// before discarding entire series. Measure both representations on the wire.
	keep, maxK := n, k
	for {
		reason := why
		messages := notes
		if keep < n || k < maxK {
			reason = "size_limit"
			note := "The answer was cut to the size limit:"
			if matrix {
				note += " each series shows at most its last " + count(k, false, "point", "points")
			}
			if keep < n {
				note += fmt.Sprintf(" %d series left out", n-keep)
			}
			messages = append(messages, note+". Narrow the selector or shorten the range.")
		}
		more := keep < len(results) || s.cut
		out["seriesCount"] = keep
		out["moreSeries"] = more
		out["notes"] = messages
		var b strings.Builder
		b.WriteString(t + " · ")
		if keep == 0 {
			b.WriteString("no series")
		} else {
			b.WriteString(count(keep, more, "series", "series"))
		}
		b.WriteString(header)
		rows := make([]obj, 0, keep)
		for _, z := range all[:keep] {
			rows = append(rows, z.render(matrix, k, &b))
		}
		out["series"] = rows
		b.WriteString(tail(s.warnings, infos, messages))
		r := result(out, b.String(), reason)
		size := len(r.StructuredContent) + len(*r.Content[0].Text)
		if size <= s.budget || keep == 0 {
			return r, nil
		}
		if k > 1 {
			k = max(1, min(k-1, k*s.budget/size))
		} else {
			keep = min(keep-1, keep*s.budget/size)
		}
	}
}
