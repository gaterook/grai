package google

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	metricID       = regexp.MustCompile("^[a-z0-9.-]+[.](googleapis[.]com|io)(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+$")
	metricGroup    = regexp.MustCompile("^(metric|resource)[.]labels[.][a-z0-9_]+$")
	metricPrefix   = regexp.MustCompile("^[A-Za-z0-9._/-]{1,256}$")
	metricScope    = regexp.MustCompile("(?i)\\b(metric[.]type|project|project_id|project_number)\\s*(=|:|!=|<|>)")
	metricAlign    = regexp.MustCompile("^ALIGN_(MEAN|MAX|MIN|SUM|RATE|DELTA|COUNT|PERCENTILE_(99|95|50))$")
	metricReduce   = regexp.MustCompile("^REDUCE_(NONE|MEAN|MAX|MIN|SUM|COUNT|PERCENTILE_(99|95|50))$")
	metricRelative = regexp.MustCompile("^-([0-9]{1,9})([smhdw])$")
)

type cloudMetric struct {
	project, action, id, filter, prefix, state, aligner, reducer string
	group                                                        []string
	from, to                                                     time.Time
	period, limit                                                int
}

func cloudTime(v string, now time.Time) (time.Time, error) {
	if v == "now" || v == "" {
		return now, nil
	}
	if m := metricRelative.FindStringSubmatch(v); m != nil {
		multiple := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m[2]]
		n := num(m[1], 0) * multiple
		if n > int64(math.MaxInt64/time.Second) {
			return time.Time{}, invalid
		}
		return now.Add(-time.Duration(n) * time.Second), nil
	}
	d, e := time.Parse(time.RFC3339Nano, v)
	if e != nil {
		return time.Time{}, invalid
	}
	return d.UTC(), nil
}
func metricFilterOK(filter string) bool {
	if len(filter) > 2000 {
		return false
	}
	quoted, escaped, depth := false, false, 0
	var plain strings.Builder
	for _, c := range filter {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
			plain.WriteByte(' ')
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
		if !quoted {
			plain.WriteRune(c)
		}
	}
	return !quoted && depth == 0 && !metricScope.MatchString(plain.String())
}
func (c *cloud) metricPlan(r *request) error {
	m := &c.metric
	m.project = str(r.args["project"])
	if m.project == "" && len(c.projects) > 0 {
		m.project = c.projects[0]
	}
	if !slices.Contains(c.projects, m.project) {
		return denied
	}
	def := 20
	if r.conn.Env == gpp.EnvProd {
		def = 10
	}
	if n := num(r.args["limit"], int64(def)); n < 1 || n > 100 {
		return invalid
	}
	m.limit = r.limit(def, c.maxItems)
	m.action = str(r.args["action"])
	switch m.action {
	case "list_metrics":
		m.prefix = str(r.args["prefix"])
		if m.prefix != "" && !metricPrefix.MatchString(m.prefix) {
			return invalid
		}
		if strings.ContainsAny(m.prefix, "/.") && !c.allows(m.prefix) {
			return denied
		}
	case "alerts":
		m.state = str(r.args["state"])
		if m.state == "" {
			m.state = "OPEN"
		}
		if m.state != "OPEN" && m.state != "CLOSED" {
			return invalid
		}
	case "", "query":
		m.action = "query"
		m.id = str(r.args["metric"])
		m.filter = str(r.args["filter"])
		if len(m.id) > 512 || !metricID.MatchString(m.id) || !metricFilterOK(m.filter) {
			return invalid
		}
		if !c.allows(m.id) {
			return denied
		}
		now := time.Now().UTC()
		start := str(r.args["from"])
		if start == "" {
			start = "-1h"
		}
		from, e := cloudTime(start, now)
		if e != nil {
			return e
		}
		to, e := cloudTime(str(r.args["to"]), now)
		if e != nil {
			return e
		}
		if !to.After(from) || to.Sub(from) > time.Duration(c.maxDays)*24*time.Hour {
			return denied
		}
		m.from, m.to = from, to
		m.period = int(num(r.args["period"], 0))
		periods := []int{60, 300, 900, 3600, 21600, 86400}
		if r.args["period"] != nil {
			if !slices.Contains(periods, m.period) {
				return invalid
			}
		} else {
			for _, period := range periods {
				m.period = period
				if int(to.Sub(from).Seconds())/period <= 360 {
					break
				}
			}
		}
		m.aligner = str(r.args["aligner"])
		m.reducer = str(r.args["reducer"])
		m.group = asStrings(r.args["groupBy"])
		if m.reducer == "" {
			m.reducer = "REDUCE_NONE"
		}
		if m.aligner != "" && !metricAlign.MatchString(m.aligner) || !metricReduce.MatchString(m.reducer) || len(m.group) > 5 || len(m.group) > 0 && m.reducer == "REDUCE_NONE" {
			return invalid
		}
		for _, g := range m.group {
			if !metricGroup.MatchString(g) {
				return invalid
			}
		}
	default:
		return invalid
	}
	return nil
}
func (c *cloud) foreign(project string) bool {
	if project == "" || slices.Contains(c.projects, project) || c.owns(project) || c.parents() {
		return false
	}
	if id := c.numbers[project]; id != "" && slices.Contains(c.projects, id) {
		return false
	}
	for _, p := range append(slices.Clone(c.scopes), c.projects...) {
		p = strings.TrimPrefix(p, "projects/")
		if !cloudNumber.MatchString(p) {
			continue
		}
		known := false
		for _, n := range c.numbers {
			if n == p {
				known = true
			}
		}
		if !known {
			return false
		}
	}
	return true
}
func (c *cloud) metrics(r *request) (obj, error) {
	m := &c.metric
	pos, e := r.open()
	if e != nil {
		return nil, e
	}
	out := obj{"provider": "gcp", "project": m.project, "action": m.action, "messages": []string{}, "truncated": false, "nextCursor": nil, "series": nil, "metrics": nil, "alerts": nil}
	addr := monitoringBase + m.project + "/"
	if m.action == "query" {
		e = c.series(r, out, addr, pos)
	} else {
		e = c.metricList(r, out, addr, pos)
	}
	if e != nil {
		return nil, e
	}
	for len(raw(out)) > r.budget() {
		out["truncated"] = true
		out["truncatedReason"] = "size_limit"
		out["nextCursor"] = nil
		if !cloudShrink(out) {
			return nil, malformed
		}
	}
	return out, nil
}
func (c *cloud) metricList(r *request, out obj, addr string, pos obj) error {
	m := &c.metric
	q := url.Values{}
	metrics := m.action == "list_metrics"
	key := "alerts"
	if metrics {
		key = "metricDescriptors"
		q.Set("activeOnly", "true")
		if m.prefix != "" {
			q.Set("filter", "metric.type = starts_with("+strconv.Quote(m.prefix)+")")
		}
	} else {
		out["state"] = m.state
	}
	token := str(pos["token"])
	items := []any{}
	for i := 0; i < 3 && len(items) < m.limit; i++ {
		if token != "" {
			q.Set("pageToken", token)
		}
		q.Set("pageSize", strconv.Itoa(m.limit-len(items)))
		if e := c.quota(r, "monitoring"); e != nil {
			return e
		}
		page, e := r.api("GET", addr+key+"?"+q.Encode(), nil)
		if e != nil {
			return e
		}
		for _, v := range array(page[key]) {
			if metrics {
				typ := text(v, "type")
				if typ == "" || !c.allows(typ) {
					continue
				}
				item := cloudFields(v, "type", "valueType", "unit", "displayName")
				item["kind"] = text(v, "metricKind")
				items = append(items, item)
			} else {
				typ := text(v, "metric", "type")
				if text(v, "state") != m.state || c.foreign(text(v, "resource", "labels", "project_id")) || typ != "" && !c.allows(typ) {
					continue
				}
				item := cloudFields(v, "name", "state", "openTime", "closeTime")
				item["policy"] = cloudFields(at(v, "policy"), "displayName", "severity")
				for _, field := range []string{"resource", "metric"} {
					if at(v, field) != nil {
						item[field] = cloudFields(at(v, field), "type", "labels")
					}
				}
				cloudRedact(item, "")
				items = append(items, item)
			}
			if len(items) > m.limit {
				return malformed
			}
		}
		token = str(page["nextPageToken"])
		if token == "" {
			break
		}
	}
	if metrics {
		out["metrics"] = items
	} else {
		out["alerts"] = items
	}
	if token != "" {
		cursor, e := r.seal(obj{"token": token})
		if e != nil {
			return e
		}
		out["nextCursor"] = cursor
		out["truncated"] = true
	}
	return nil
}
func defaultAligner(desc obj) string {
	gauge := desc["metricKind"] == "GAUGE"
	switch desc["valueType"] {
	case "STRING":
		return ""
	case "BOOL":
		if gauge {
			return "ALIGN_FRACTION_TRUE"
		}
		return "ALIGN_COUNT_TRUE"
	case "DISTRIBUTION":
		if !gauge {
			return "ALIGN_DELTA"
		}
	}
	if gauge {
		return "ALIGN_MEAN"
	}
	return "ALIGN_RATE"
}
func (c *cloud) series(r *request, out obj, addr string, pos obj) error {
	m := &c.metric
	if pos != nil {
		start, e := time.Parse(time.RFC3339Nano, str(pos["from"]))
		if e != nil {
			return badCursor
		}
		end, e := time.Parse(time.RFC3339Nano, str(pos["to"]))
		if e != nil || end.Sub(start) > time.Duration(c.maxDays)*24*time.Hour || !end.After(start) {
			return badCursor
		}
		m.from, m.to = start, end
		m.period = int(num(pos["period"], 0))
		if m.period <= 0 {
			return badCursor
		}
	}
	if e := c.quota(r, "monitoring"); e != nil {
		return e
	}
	desc, e := r.api("GET", addr+"metricDescriptors/"+m.id, nil)
	if e != nil {
		return e
	}
	if m.aligner == "" {
		m.aligner = defaultAligner(desc)
	}
	from, to := m.from.Format(time.RFC3339Nano), m.to.Format(time.RFC3339Nano)
	filter := "metric.type = " + strconv.Quote(m.id)
	if m.filter != "" {
		filter += " AND (" + m.filter + ")"
	}
	q := url.Values{"filter": {filter}, "interval.startTime": {from}, "interval.endTime": {to}, "view": {"FULL"}, "pageSize": {strconv.Itoa(c.maxPoints)}}
	if m.aligner != "" {
		q.Set("aggregation.alignmentPeriod", strconv.Itoa(m.period)+"s")
		q.Set("aggregation.perSeriesAligner", m.aligner)
		if m.reducer != "REDUCE_NONE" {
			q.Set("aggregation.crossSeriesReducer", m.reducer)
			for _, g := range m.group {
				q.Add("aggregation.groupByFields", g)
			}
		}
		out["aligner"] = m.aligner
		out["reducer"] = m.reducer
	}
	if t := str(pos["token"]); t != "" {
		q.Set("pageToken", t)
	}
	if e := c.quota(r, "monitoring"); e != nil {
		return e
	}
	page, e := r.api("GET", addr+"timeSeries?"+q.Encode(), nil)
	if e != nil {
		return e
	}
	series := []any{}
	foreign, points := 0, 0
	for _, v := range array(page["timeSeries"]) {
		if c.foreign(text(v, "resource", "labels", "project_id")) {
			foreign++
			continue
		}
		if typ := text(v, "metric", "type"); typ != "" && typ != m.id {
			return denied
		}
		if len(series) >= m.limit {
			out["truncatedReason"] = "row_limit"
			out["truncated"] = true
			break
		}
		points += len(array(at(v, "points")))
		if points > c.maxPoints {
			return malformed
		}
		series = append(series, cloudSeries(object(v), desc))
	}
	if foreign > 0 {
		out["messages"] = []string{fmt.Sprintf("Omitted %d series from other projects.", foreign)}
	}
	out["series"] = series
	out["from"] = from
	out["to"] = to
	out["period"] = m.period
	out["kind"] = str(desc["metricKind"])
	out["valueType"] = str(desc["valueType"])
	if desc["unit"] != nil {
		out["unit"] = desc["unit"]
	}
	if token := str(page["nextPageToken"]); token != "" && out["truncated"] == false {
		cursor, e := r.seal(obj{"token": token, "from": from, "to": to, "period": m.period})
		if e != nil {
			return e
		}
		out["nextCursor"] = cursor
		out["truncated"] = true
	}
	return nil
}
func cloudSeries(v, desc obj) obj {
	out := obj{"metric": text(v, "metric", "type"), "metricLabels": at(v, "metric", "labels"), "resource": cloudFields(v["resource"], "type", "labels")}
	for _, k := range []string{"metricKind", "valueType", "unit"} {
		x := str(v[k])
		if x == "" {
			x = str(desc[k])
		}
		if k == "metricKind" {
			k = "kind"
		}
		if x != "" {
			out[k] = x
		}
	}
	data := array(v["points"])
	points := []any{}
	minimum, maximum := math.Inf(1), math.Inf(-1)
	sum, last, n := 0.0, 0.0, 0
	for i := len(data) - 1; i >= 0; i-- {
		p := data[i]
		value := object(at(p, "value"))
		var x any
		switch {
		case value["doubleValue"] != nil:
			x = value["doubleValue"]
		case value["int64Value"] != nil:
			x = integer(value["int64Value"])
		case value["boolValue"] != nil:
			x = value["boolValue"]
		case value["stringValue"] != nil:
			x = value["stringValue"]
		case value["distributionValue"] != nil:
			x = obj{"count": num(at(value, "distributionValue", "count"), 0), "mean": at(value, "distributionValue", "mean")}
		}
		points = append(points, obj{"t": text(p, "interval", "endTime"), "v": x})
		if mean := at(x, "mean"); mean != nil {
			x = mean
		}
		switch x.(type) {
		case int64, json.Number:
			y, e := strconv.ParseFloat(fmt.Sprint(x), 64)
			if e != nil || math.IsInf(y, 0) || math.IsNaN(y) {
				continue
			}
			minimum = min(minimum, y)
			maximum = max(maximum, y)
			sum += y
			last = y
			n++
		}
	}
	out["points"] = points
	if n > 0 && !math.IsInf(sum, 0) {
		out["summary"] = obj{"min": minimum, "max": maximum, "avg": sum / float64(n), "last": last, "count": n}
	}
	cloudRedact(out, "")
	return out
}
