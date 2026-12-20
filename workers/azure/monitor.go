package azure

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	metricName      = regexp.MustCompile(`^[\p{L}\p{N} ._/()%:-]{1,128}$`)
	metricNamespace = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./ _-]{0,127}$`)
	groupName       = regexp.MustCompile(`^[\p{L}\p{N}._()-]{1,90}$`)
	grainNames      = []string{"PT1M", "PT5M", "PT15M", "PT30M", "PT1H", "PT6H", "PT12H", "P1D"}
	grainMinutes    = []int{1, 5, 15, 30, 60, 360, 720, 1440}
)

type window struct {
	from, to, grain, period string
	metrics, aggs, notes    []string
	top                     int
}

func timestamp(s string, now time.Time) (time.Time, bool) {
	if s == "now" {
		return now, true
	}
	if t, e := time.Parse(time.RFC3339Nano, s); e == nil {
		return t.UTC(), true
	}
	delta := strings.TrimPrefix(s, "now")
	if !strings.HasPrefix(delta, "-") {
		return time.Time{}, false
	}
	if strings.HasSuffix(delta, "d") || strings.HasSuffix(delta, "w") {
		n, e := strconv.Atoi(delta[:len(delta)-1])
		if e != nil || n > 0 || n < -1000 {
			return time.Time{}, false
		}
		if strings.HasSuffix(delta, "w") {
			n *= 7
		}
		return now.AddDate(0, 0, n), true
	}
	d, e := time.ParseDuration(delta)
	return now.Add(d), e == nil
}
func names(v any) []string {
	if s, ok := v.(string); ok {
		return []string{strings.TrimSpace(s)}
	}
	return stringsOf(v)
}
func (a *action) parseMonitor() string {
	m, w := a.args, &a.monitor
	a.op = choose(a.op, "query")
	if !oneOf(a.op, "query", "list_metrics", "alerts", "activity_log", "health") {
		return "bad_input"
	}
	if id := field(m, "resource"); id != "" {
		if r := a.address(id); r != "" {
			return r
		}
		if a.path.name == "" {
			return "azure_path"
		}
	} else if oneOf(a.op, "query", "list_metrics") {
		return "bad_input"
	}
	if a.sub == "" {
		a.sub = a.subs[0]
	}
	if number(m["limit"], 0) > a.MaxItems {
		w.notes = append(w.notes, "The item count was capped by the endpoint policy.")
	}
	for key, values := range map[string]string{"state": "New Acknowledged Closed", "condition": "Fired Resolved", "severity": "Sev0 Sev1 Sev2 Sev3 Sev4", "status": "Succeeded Failed Started Accepted Canceled", "level": "Critical Error Warning Informational Verbose"} {
		if v := field(m, key); v != "" {
			ok := false
			for _, allowed := range strings.Fields(values) {
				if strings.EqualFold(v, allowed) {
					m[key] = allowed
					ok = true
					break
				}
			}
			if !ok {
				return "bad_input"
			}
		}
	}
	if ns := field(m, "namespace"); ns != "" && !metricNamespace.MatchString(ns) {
		return "bad_input"
	}
	if group := field(m, "resourceGroup"); group != "" && (!groupName.MatchString(group) || a.op == "activity_log" && a.path.path != "") {
		return "bad_input"
	}
	if len(field(m, "operation")) > 256 {
		return "bad_input"
	}
	if a.op == "list_metrics" || a.op == "health" {
		return ""
	}
	if a.op == "alerts" && field(m, "from") == "" && field(m, "to") == "" {
		w.period = choose(field(m, "timeRange"), "1d")
		if !oneOf(w.period, "1h", "1d", "7d", "30d") {
			return "bad_input"
		}
		if number(strings.TrimSuffix(w.period, "d"), 1) > a.MaxRangeDays {
			return "range"
		}
		return ""
	}
	keep, def := 93, "-1h"
	switch a.op {
	case "alerts":
		keep, def = 30, "-1d"
	case "activity_log":
		keep, def = 90, "-24h"
	}
	now := time.Now().UTC().Truncate(time.Second)
	from, ok := timestamp(choose(field(m, "from"), def), now)
	if !ok {
		return "range"
	}
	to, ok := timestamp(choose(field(m, "to"), "now"), now)
	length := to.Sub(from)
	if !ok || length < time.Second || length > time.Duration(min(a.MaxRangeDays, keep))*24*time.Hour || a.op != "query" && from.Before(now.AddDate(0, 0, -keep)) {
		return "range"
	}
	w.from, w.to = from.Format(time.RFC3339), to.Format(time.RFC3339)
	// Use absolute instants in previews and approved payloads.
	m["from"], m["to"] = w.from, w.to
	if a.op != "query" {
		return ""
	}
	w.metrics = names(m["metrics"])
	if len(w.metrics) < 1 || len(w.metrics) > 20 {
		return "bad_input"
	}
	for _, v := range w.metrics {
		if !metricName.MatchString(v) {
			return "bad_input"
		}
	}
	for _, v := range names(m["aggregation"]) {
		normalized := ""
		for _, name := range []string{"Average", "Minimum", "Maximum", "Total", "Count"} {
			if strings.EqualFold(v, name) {
				normalized = name
				break
			}
		}
		if normalized == "" {
			return "bad_input"
		}
		if !slices.Contains(w.aggs, normalized) {
			w.aggs = append(w.aggs, normalized)
		}
	}
	if len(w.aggs) == 0 {
		w.aggs = []string{"Average"}
	}
	filter := field(m, "filter")
	if len(filter) > 1000 || controls.MatchString(filter) {
		return "bad_input"
	}
	if filter != "" {
		w.top = 10
	}
	if m["top"] != nil {
		w.top = min(50, max(1, number(m["top"], 1)))
	}
	requested := strings.ToUpper(field(m, "interval"))
	start := slices.Index(grainNames, requested)
	if requested != "" && start < 0 {
		return "bad_input"
	}
	for i := max(0, start); i < len(grainNames); i++ {
		points := (int(length/time.Minute)/grainMinutes[i] + 1) * len(w.metrics) * len(w.aggs) * max(1, w.top)
		if points <= a.MaxPoints {
			w.grain = grainNames[i]
			if start >= 0 && i != start {
				w.notes = append(w.notes, "Increased the interval to "+w.grain+" to stay within the point limit.")
			}
			m["interval"] = w.grain
			return ""
		}
	}
	return "points"
}
func (a *action) runMonitor() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if e := a.quota(a.sub, "Azure Monitor", 200); e != nil {
		return empty, e
	}
	w := &a.monitor
	token := ""
	offset := 0
	if value, e := a.open("azure.monitor"); e != nil {
		return empty, e
	} else if value != "" {
		cur := object(decode([]byte(value)))
		if cur == nil {
			return empty, errCursor
		}
		token = field(cur, "s")
		offset = number(cur["o"], 0)
		if cur["f"] != nil {
			w.from, w.to = field(cur, "f"), field(cur, "e")
		}
	}
	out := obj{"provider": "azure", "action": a.op, "subscription": a.sub, "count": 0, "hiddenByPolicy": 0, "masked": 0, "truncated": false, "nextCursor": nil, "notes": append([]string{}, w.notes...)}
	if w.from != "" {
		out["from"], out["to"] = w.from, w.to
	}
	if a.op == "query" || a.op == "list_metrics" {
		return a.metrics(out)
	}
	path := "/subscriptions/" + a.sub + "/providers/"
	var q url.Values
	switch a.op {
	case "health":
		q = version("2022-10-01")
		if a.path.path != "" {
			body, e := a.readARM(a.path.path+"/providers/Microsoft.ResourceHealth/availabilityStatuses/current", "2022-10-01")
			if e != nil {
				return empty, e
			}
			row, _ := a.monitorItem(body)
			row["resourceId"] = a.path.path
			out["masked"] = redact(a.ctx, row, "")
			return a.page(out, "items", []any{row}, nil, ""), nil
		}
		path += "Microsoft.ResourceHealth/availabilityStatuses"
		q.Set("$top", strconv.Itoa(a.limit))
	case "alerts":
		path += "Microsoft.AlertsManagement/alerts"
		q = version("2019-03-01")
		q.Set("monitorCondition", choose(field(a.args, "condition"), "Fired"))
		if w.period != "" {
			q.Set("timeRange", w.period)
		} else {
			q.Set("customTimeRange", w.from+"/"+w.to)
		}
		for k, name := range map[string]string{"state": "alertState", "severity": "severity", "resourceGroup": "targetResourceGroup", "resource": "targetResource"} {
			if v := field(a.args, k); v != "" {
				q.Set(name, v)
			}
		}
		q.Set("pageCount", strconv.Itoa(a.limit))
		q.Set("sortBy", "lastModifiedDateTime")
		q.Set("sortOrder", "desc")
	case "activity_log":
		path += "Microsoft.Insights/eventtypes/management/values"
		q = version("2015-04-01")
		filter := "eventTimestamp ge '" + w.from + "' and eventTimestamp le '" + w.to + "'"
		for k, name := range map[string]string{"resourceGroup": "resourceGroupName", "resource": "resourceUri"} {
			if v := field(a.args, k); v != "" {
				filter += " and " + name + " eq '" + strings.ReplaceAll(v, "'", "''") + "'"
			}
		}
		q.Set("$filter", filter)
	}
	items := []any{}
	hidden, count := 0, 0
	var next any
pages:
	for i := 0; i < 3; i++ {
		if token != "" {
			q.Set("$skipToken", token)
		}
		r, e := a.arm("GET", path, q, nil)
		if e != nil {
			return empty, e
		}
		reply, e := r.json()
		if e != nil {
			return empty, e
		}
		for index, v := range list(reply["value"]) {
			if index < offset {
				continue
			}
			row, id := a.monitorItem(object(v))
			if row == nil {
				continue
			}
			target := parseID(id)
			if target.sub != "" && (a.check(target) != "" || target.sub != a.sub) || target.sub == "" && len(a.Resources)+len(a.AllowedServices) > 0 {
				hidden++
				continue
			}
			if len(items) >= a.limit {
				offset = index
				break pages
			}
			count += redact(a.ctx, row, "")
			items = append(items, row)
		}
		offset = 0
		token = ""
		if u, e := url.Parse(field(reply, "nextLink")); e == nil && strings.EqualFold(u.Path, path) {
			for k := range u.Query() {
				if strings.EqualFold(k, "$skipToken") {
					token = u.Query().Get(k)
				}
			}
		}
		if token == "" || len(items) >= a.limit || !a.timeLeft() {
			break
		}
	}
	if token != "" || offset > 0 {
		cur := obj{"s": token, "o": offset}
		if w.from != "" {
			cur["f"], cur["e"] = w.from, w.to
		}
		var e error
		next, e = a.seal("azure.monitor", string(raw(cur)))
		if e != nil {
			return empty, e
		}
	}
	out["hiddenByPolicy"], out["masked"] = hidden, count
	return a.page(out, "items", items, next, ""), nil
}

func (a *action) monitorItem(m obj) (obj, string) {
	row := obj{}
	switch a.op {
	case "health":
		id := field(m, "id")
		if i := strings.Index(strings.ToLower(id), "/providers/microsoft.resourcehealth/"); i >= 0 {
			id = id[:i]
		}
		props := object(m["properties"])
		row["resourceId"] = id
		for _, key := range []string{"availabilityState", "summary", "reasonType"} {
			row[key] = str(props[key])
		}
		row["since"] = choose(field(props, "occuredTime"), field(props, "occurredTime"))
		row["reported"] = str(props["reportedTime"])
		if v := props["detailedStatus"]; v != nil {
			row["detail"] = v
		}
		return row, id
	case "alerts":
		e := object(at(m, "properties", "essentials"))
		row = subset(e, "severity", "signalType", "monitorService", "targetResource", "targetResourceType", "targetResourceGroup", "alertRule", "description")
		row["id"], row["name"] = m["id"], m["name"]
		for old, key := range map[string]string{"alertState": "state", "monitorCondition": "condition", "startDateTime": "started", "lastModifiedDateTime": "lastModified", "monitorConditionResolvedDateTime": "resolved"} {
			if e[old] != nil {
				row[key] = e[old]
			}
		}
		return row, field(row, "targetResource")
	default:
		op := str(at(m, "operationName", "value"))
		status := str(at(m, "status", "value"))
		level := field(m, "level")
		if want := field(a.args, "status"); want != "" && !strings.EqualFold(want, status) {
			return nil, ""
		}
		if want := field(a.args, "level"); want != "" && !strings.EqualFold(want, level) {
			return nil, ""
		}
		if !strings.Contains(strings.ToLower(op), strings.ToLower(field(a.args, "operation"))) {
			return nil, ""
		}
		row = subset(m, "caller", "level", "resourceId", "correlationId", "description")
		row["time"], row["operation"], row["status"], row["category"], row["resourceGroup"] = m["eventTimestamp"], op, status, at(m, "category", "value"), m["resourceGroupName"]
		if sub := at(m, "subStatus", "value"); sub != nil {
			row["subStatus"] = sub
		}
		if props := object(m["properties"]); props != nil {
			for k := range props {
				if oneOf(strings.ToLower(k), "requestbody", "responsebody") {
					delete(props, k)
				}
			}
			row["properties"] = props
		}
		return row, field(row, "resourceId")
	}
}
func (a *action) metrics(out obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	w := a.monitor
	q := version("2018-01-01")
	path := a.path.path + "/providers/Microsoft.Insights/"
	out["resource"] = a.path.path
	if ns := field(a.args, "namespace"); ns != "" {
		q.Set("metricnamespace", ns)
	}
	if a.op == "query" {
		path += "metrics"
		q.Set("metricnames", strings.Join(w.metrics, ","))
		q.Set("timespan", w.from+"/"+w.to)
		q.Set("interval", w.grain)
		q.Set("aggregation", strings.Join(w.aggs, ","))
		if v := field(a.args, "filter"); v != "" {
			q.Set("$filter", v)
		}
		if w.top > 0 {
			q.Set("top", fmt.Sprint(w.top))
		}
	} else {
		path += "metricDefinitions"
	}
	res, e := a.arm("GET", path, q, nil)
	if e != nil {
		return empty, e
	}
	body, e := res.json()
	if e != nil {
		return empty, e
	}
	items := []any{}
	points := 0
	reason := ""
	for _, v := range list(body["value"]) {
		metric := object(v)
		row := obj{"name": at(metric, "name", "value"), "unit": metric["unit"]}
		if a.op == "list_metrics" {
			if len(items) == a.limit {
				reason = "limit"
				break
			}
			row["displayName"], row["namespace"], row["primaryAggregation"] = at(metric, "name", "localizedValue"), metric["namespace"], metric["primaryAggregationType"]
			row["aggregations"] = append([]string{}, stringsOf(metric["supportedAggregationTypes"])...)
			for key, prop := range map[string]string{"dimensions": "value", "metricAvailabilities": "timeGrain"} {
				data := []string{}
				for _, v := range list(metric[key]) {
					data = append(data, field(object(v), prop))
				}
				if key == "metricAvailabilities" {
					key = "timeGrains"
				}
				row[key] = data
			}
			if boolean(metric["isDimensionRequired"]) {
				row["dimensionRequired"] = true
			}
		} else {
			if v := metric["displayDescription"]; v != nil {
				row["description"] = v
			}
			series := []any{}
			for _, v := range list(metric["timeseries"]) {
				ts := object(v)
				dims := obj{}
				for _, v := range list(ts["metadatavalues"]) {
					dims[str(at(object(v), "name", "value"))] = object(v)["value"]
				}
				data := []any{}
				for _, v := range list(ts["data"]) {
					if points >= a.MaxPoints {
						reason = "points"
						break
					}
					point := object(v)
					value := obj{"time": point["timeStamp"]}
					for _, agg := range w.aggs {
						key := strings.ToLower(agg)
						if point[key] != nil {
							value[key] = point[key]
						}
					}
					points++
					data = append(data, value)
				}
				series = append(series, obj{"dimensions": dims, "data": data})
				if reason != "" {
					break
				}
			}
			row["timeseries"] = series
		}
		items = append(items, row)
		if reason != "" {
			break
		}
	}
	key := "items"
	if a.op == "query" {
		key = "metrics"
		out["interval"], out["points"], out["items"] = w.grain, points, []any{}
	}
	return a.page(out, key, items, nil, reason), nil
}
