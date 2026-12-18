package amazon

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	periods       = []int{60, 300, 900, 3600, 21600, 86400}
	relativeTime  = regexp.MustCompile(`^(?:now)?-(\d{1,6})([smhdw])$`)
	metricID      = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]{0,31}$`)
	namespace     = regexp.MustCompile(`^[A-Za-z0-9.\-_/#: ]{1,255}$`)
	metricName    = regexp.MustCompile(`^[^[:cntrl:]]{1,255}$`)
	statistic     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.:%()]{0,31}$`)
	dimensionName = regexp.MustCompile(`^[^[:cntrl:]:]{1,255}$`)
	forbiddenExpr = regexp.MustCompile(`(?i)\b(LAMBDA|SEARCH|SELECT|SCHEMA|INSIGHT_RULE_METRIC|DB_PERF_INSIGHTS|SERVICE_QUOTA|ANOMALY_DETECTION_MODEL)\b`)
	exprToken     = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|"[A-Za-z0-9_.:/ -]*"|<=|>=|==|!=|[+*/^(),\[\]<>-])`)
	exprFunctions = strings.Fields("ABS AVG CEIL DATAPOINT_COUNT DIFF DIFF_TIME FILL FIRST LAST FLOOR IF LOG LOG10 MAX METRIC_COUNT METRICS MIN MINUTE HOUR DAY DATE MONTH YEAR EPOCH PERIOD RATE REMOVE_EMPTY RUNNING_SUM SLICE SORT STDDEV SUM TIME_SERIES ANOMALY_DETECTION_BAND")
	exprKeywords  = strings.Fields("REPEAT LINEAR ASC DESC AND OR AVG COUNT MAX MIN STDDEV SUM")
)

func safeMath(expression string, ids map[string]bool) bool {
	if len(expression) > 512 || forbiddenExpr.MatchString(expression) {
		return false
	}
	var parts []string
	for text := strings.Trim(expression, " \t"); text != ""; {
		part := exprToken.FindString(text)
		if part == "" {
			return false
		}
		parts = append(parts, part)
		text = strings.TrimLeft(text[len(part):], " \t")
	}
	depth := 0
	for i, v := range parts {
		switch v {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
			if depth < 0 {
				return false
			}
		default:
			if v[0] == '"' {
				if i < 2 || i+1 >= len(parts) || !strings.EqualFold(parts[i-2], "METRICS") || parts[i-1] != "(" || parts[i+1] != ")" {
					return false
				}
			} else if c := v[0]; c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' {
				call := i+1 < len(parts) && parts[i+1] == "("
				if call && !slices.Contains(exprFunctions, strings.ToUpper(v)) || !call && !ids[v] && !slices.Contains(exprKeywords, strings.ToUpper(v)) {
					return false
				}
			}
		}
	}
	return len(parts) > 0 && depth == 0
}
func (r *request) metricAllowed(ns string) bool {
	n := strings.ToLower(ns)
	if id := ownedMetrics[n]; id != "" {
		return r.service(id)
	}
	if id, ok := strings.CutPrefix(n, "aws/"); ok && id != "" {
		return r.service(cmp.Or(metricNames[id], id))
	}
	return !r.restricted || r.previewOnly
}
func metricTime(s string, now time.Time) (time.Time, error) {
	if s == "now" {
		return now, nil
	}
	if v := relativeTime.FindStringSubmatch(s); v != nil {
		n, _ := strconv.ParseInt(v[1], 10, 64)
		return time.Unix(now.Unix()-n*map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[v[2]], 0).UTC(), nil
	}
	return time.Parse(time.RFC3339Nano, s)
}
func dimensions(v any) ([]any, error) {
	m := object(v)
	if v != nil && m == nil || len(m) > 30 {
		return nil, invalid
	}
	dims := []any{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		val := str(m[k])
		if !dimensionName.MatchString(k) || !clean(k) || val == "" || len(val) > 1024 || !clean(val) {
			return nil, invalid
		}
		dims = append(dims, obj{"Name": k, "Value": val})
	}
	return dims, nil
}
func (r *request) metrics() (action, error) {
	kind := cmp.Or(get(r.args, "action"), "query")
	d := 50
	if r.cfg.Env == gpp.EnvProd {
		d = 10
	}
	asked := integer(r.args["limit"], d)
	if asked < 1 || asked > 100 {
		return action{}, invalid
	}
	limit := r.limit(d)
	payload := obj{"tool": r.tool, "region": r.region, "action": kind, "limit": limit}
	put(payload, "cursor", get(r.args, "cursor"))
	params := obj{}
	op := ""
	switch kind {
	case "query":
		return r.metricQuery(payload)
	case "list_metrics":
		op = "ListMetrics"
		params["RecentlyActive"] = "PT3H"
		ns, name := get(r.args, "namespace"), get(r.args, "metric")
		if ns != "" && (!namespace.MatchString(ns) || !r.metricAllowed(ns)) || name != "" && !metricName.MatchString(name) {
			return action{}, denied
		}
		put(params, "Namespace", ns)
		put(params, "MetricName", name)
		put(payload, "namespace", ns)
		put(payload, "metric", name)
		dims, e := dimensions(r.args["dimensions"])
		if e != nil {
			return action{}, e
		}
		if len(dims) > 0 {
			params["Dimensions"] = dims
			payload["dimensions"] = r.args["dimensions"]
		}
	case "alarms":
		if !r.service("cloudwatch") {
			return action{}, denied
		}
		op = "DescribeAlarms"
		state, prefix := cmp.Or(get(r.args, "state"), "ALARM"), get(r.args, "alarmNamePrefix")
		if !slices.Contains([]string{"OK", "ALARM", "INSUFFICIENT_DATA"}, state) || len(prefix) > 255 || !clean(prefix) {
			return action{}, invalid
		}
		params["StateValue"] = state
		params["MaxRecords"] = max(10, limit)
		put(params, "AlarmNamePrefix", prefix)
		put(payload, "alarmNamePrefix", prefix)
		payload["state"] = state
	default:
		return action{}, invalid
	}
	return action{preview: r.preview(payload, "CloudWatch "+op), run: func() (gpp.ToolResult, error) { return r.metricList(kind, op, params, limit) }}, nil
}
func (r *request) metricQuery(payload obj) (action, error) {
	metrics, expressions := array(r.args["metrics"]), array(r.args["expressions"])
	if len(metrics) == 0 || len(metrics) > 10 || len(expressions) > 5 {
		return action{}, invalid
	}
	ids := map[string]bool{}
	for i, x := range slices.Concat(metrics, expressions) {
		obj := object(x)
		if obj == nil {
			return action{}, invalid
		}
		if i < len(metrics) && obj["id"] == nil {
			continue
		}
		id := str(obj["id"])
		if !metricID.MatchString(id) || ids[id] {
			return action{}, invalid
		}
		ids[id] = true
	}
	now := time.Now().UTC().Truncate(time.Second)
	from, e := metricTime(cmp.Or(get(r.args, "from"), "-1h"), now)
	if e != nil {
		return action{}, invalid
	}
	to, e := metricTime(cmp.Or(get(r.args, "to"), "now"), now)
	if e != nil || !from.Before(to) || to.Sub(from) > time.Duration(r.maxDays)*24*time.Hour {
		return action{}, invalid
	}
	period := integer(r.args["period"], -1)
	if r.args["period"] == nil {
		for _, p := range periods {
			period = p
			if int(to.Sub(from).Seconds())/p <= 360 {
				break
			}
		}
	}
	if !slices.Contains(periods, period) {
		return action{}, invalid
	}
	floor := 60
	age := now.Sub(from)
	if age > 63*24*time.Hour {
		floor = 3600
	} else if age > 15*24*time.Hour {
		floor = 300
	}
	notes := []string{}
	if period < floor {
		period = floor
		notes = append(notes, "The period was raised for CloudWatch retention.")
	}
	tick := time.Duration(period) * time.Second
	from = from.UTC().Truncate(tick)
	to = to.UTC().Truncate(time.Second).Add(tick - time.Nanosecond).Truncate(tick)
	if !to.After(from) {
		to = from.Add(tick)
	}
	if int(to.Sub(from)/tick)*(len(metrics)+len(expressions)) > r.maxPoints {
		notes = append(notes, "More points may be available on the next page.")
	}
	payload["from"] = instant(from)
	payload["to"] = instant(to)
	payload["period"] = period
	meta := map[string]obj{}
	queries := []any{}
	var ms, es []any
	next := 1
	for i, x := range slices.Concat(metrics, expressions) {
		in := object(x)
		id := get(in, "id")
		if id == "" {
			for id == "" || ids[id] {
				id = fmt.Sprintf("m%d", next)
				next++
			}
			ids[id] = true
		}
		q, view := obj{"Id": id, "ReturnData": true}, obj{"id": id}
		if label := str(in["label"]); label != "" {
			if !clean(label) {
				return action{}, invalid
			}
			q["Label"] = label
			view["label"] = label
		}
		if i < len(metrics) {
			ns, name, stat := str(in["namespace"]), str(in["metric"]), cmp.Or(str(in["stat"]), "Average")
			if !namespace.MatchString(ns) || !metricName.MatchString(name) || !clean(name) || !statistic.MatchString(stat) {
				return action{}, invalid
			}
			if !r.metricAllowed(ns) {
				return action{}, denied
			}
			dims, e := dimensions(in["dimensions"])
			if e != nil {
				return action{}, e
			}
			q["MetricStat"] = obj{"Metric": obj{"Namespace": ns, "MetricName": name, "Dimensions": dims}, "Stat": stat, "Period": period}
			view["namespace"] = ns
			view["metric"] = name
			view["stat"] = stat
			if len(dims) > 0 {
				view["dimensions"] = in["dimensions"]
			}
			ms = append(ms, view)
		} else {
			expr := str(in["expression"])
			if !safeMath(expr, ids) {
				return action{}, denied
			}
			q["Expression"] = expr
			q["Period"] = period
			view["expression"] = expr
			es = append(es, view)
		}
		queries = append(queries, q)
		meta[id] = view
	}
	payload["metrics"] = ms
	if len(es) > 0 {
		payload["expressions"] = es
	}
	a := action{preview: r.preview(payload, "CloudWatch GetMetricData")}
	a.run = func() (gpp.ToolResult, error) {
		pos, e := r.position("aws.metrics")
		if e != nil {
			return gpp.ToolResult{}, e
		}
		extra := obj{"from": payload["from"], "to": payload["to"], "period": period}
		if pos.Extra != nil {
			extra = pos.Extra
			period = integer(extra["period"], period)
			for _, v := range queries {
				q := object(v)
				if stat := object(q["MetricStat"]); stat != nil {
					stat["Period"] = period
				} else {
					q["Period"] = period
				}
			}
		}
		params := obj{"StartTime": extra["from"], "EndTime": extra["to"], "MetricDataQueries": queries, "ScanBy": "TimestampAscending", "MaxDatapoints": r.maxPoints}
		put(params, "NextToken", pos.Token)
		data, e := r.invoke("cloudwatch", "GetMetricData", params, r.readPolicy(), "GetMetricData")
		if e != nil {
			return gpp.ToolResult{}, e
		}
		series := []any{}
		for _, x := range array(data["MetricDataResults"]) {
			item := object(x)
			series = append(series, metricSeries(item, meta[get(item, "Id")]))
		}
		out := obj{"provider": "aws", "region": r.region, "action": "query", "period": period, "from": extra["from"], "to": extra["to"], "series": series, "metricsRequested": len(metrics), "messages": metricMessages(data), "nextCursor": nil, "truncated": false}
		if next := get(data, "NextToken"); next != "" && next != pos.Token {
			if e = r.seal(out, "aws.metrics", cursor{Token: next, Extra: extra}); e != nil {
				return gpp.ToolResult{}, e
			}
			out["truncated"] = true
		}
		for len(raw(out)) > r.budget() {
			cut := false
			for _, x := range series {
				v := object(x)
				points := array(v["points"])
				if len(points) > 1 {
					v["points"] = points[len(points)/2:]
					cut = true
				}
			}
			if !cut {
				break
			}
			out["truncated"] = true
			out["truncatedReason"] = "size_limit"
		}
		if out["truncatedReason"] != nil {
			notes = append(notes, "Only the most recent points fit. The summary includes all points on this page.")
		}
		out["notes"] = notes
		return result(out, fmt.Sprintf("CloudWatch returned %d series in %s.", len(series), r.region)), nil
	}
	return a, nil
}
func metricMessages(data obj) []string {
	messages := []string{}
	for _, x := range array(data["Messages"]) {
		m := object(x)
		messages = append(messages, get(m, "Code")+": "+get(m, "Value"))
	}
	return messages
}
func metricSeries(item, meta obj) obj {
	s := obj{"id": item["Id"], "label": item["Label"], "status": item["StatusCode"], "messages": metricMessages(item)}
	for _, key := range []string{"namespace", "metric", "stat", "expression", "dimensions"} {
		if meta[key] != nil {
			s[key] = meta[key]
		}
	}
	if s["metric"] != nil && s["dimensions"] == nil {
		s["dimensions"] = obj{}
	}
	ts, vs := array(item["Timestamps"]), array(item["Values"])
	points := []any{}
	sum, low, high := 0., math.Inf(1), math.Inf(-1)
	for i := 0; i < min(len(ts), len(vs)); i++ {
		v, e := strconv.ParseFloat(fmt.Sprint(vs[i]), 64)
		if e != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		points = append(points, obj{"t": ts[i], "v": v})
		sum += v
		low = min(low, v)
		high = max(high, v)
	}
	s["points"] = points
	s["summary"] = obj{}
	if n := len(points); n > 0 {
		s["summary"] = obj{"min": low, "max": high, "avg": math.Round(sum/float64(n)*1e6) / 1e6, "last": object(points[n-1])["v"]}
	}
	return s
}
func (r *request) visibleMetric(item obj, alarm bool) bool {
	if ns := get(item, "Namespace"); ns != "" || !alarm {
		return r.metricAllowed(ns)
	}
	anyMetric := false
	for _, q := range array(item["Metrics"]) {
		if m := object(object(object(q)["MetricStat"])["Metric"]); m != nil {
			anyMetric = true
			if !r.metricAllowed(get(m, "Namespace")) {
				return false
			}
		}
	}
	return anyMetric || !r.restricted
}
func (r *request) metricList(kind, op string, params obj, limit int) (gpp.ToolResult, error) {
	pos, e := r.position("aws.metrics")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	field, key := "metrics", "Metrics"
	alarm := kind == "alarms"
	if alarm {
		field = "alarms"
		key = "MetricAlarms"
	}
	out := obj{"provider": "aws", "region": r.region, "action": kind, "messages": []any{}, "truncated": false, "nextCursor": nil}
	items := []any{}
	left := 0
	var next *cursor
pages:
	for page := 1; ; page++ {
		put(params, "NextToken", pos.Token)
		data, e := r.invoke("cloudwatch", op, params, r.readPolicy(), op)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		following := get(data, "NextToken")
		if following == pos.Token {
			following = ""
		}
		pageItems := array(data[key])
		for i := pos.Skip; i < len(pageItems); i++ {
			item := object(pageItems[i])
			if !r.visibleMetric(item, alarm) {
				left++
				continue
			}
			dims := obj{}
			for _, d := range array(item["Dimensions"]) {
				v := object(d)
				dims[get(v, "Name")] = v["Value"]
			}
			m := obj{"dimensions": dims}
			put(m, "namespace", get(item, "Namespace"))
			put(m, "metric", get(item, "MetricName"))
			if alarm {
				for src, dst := range map[string]string{"AlarmName": "name", "AlarmArn": "arn", "StateValue": "state", "StateReason": "reason", "StateUpdatedTimestamp": "updatedAt", "Threshold": "threshold", "ComparisonOperator": "comparison"} {
					if item[src] != nil {
						m[dst] = item[src]
					}
				}
			}
			if len(items) > 0 && len(raw(items))+len(raw(m)) > r.budget()-1024 {
				next = &cursor{Token: pos.Token, Skip: i}
				out["truncatedReason"] = "size_limit"
				break pages
			}
			items = append(items, m)
			if len(items) == limit {
				if i+1 < len(pageItems) {
					next = &cursor{Token: pos.Token, Skip: i + 1}
				} else if following != "" {
					next = &cursor{Token: following}
				}
				break pages
			}
		}
		if following == "" {
			break
		}
		pos = cursor{Token: following}
		if page >= 3 || r.remaining() < 2*time.Second {
			next = &pos
			break
		}
	}
	if next != nil {
		if e = r.seal(out, "aws.metrics", *next); e != nil {
			return gpp.ToolResult{}, e
		}
		out["truncated"] = true
	}
	out[field] = items
	out["leftOut"] = left
	notes := []string{}
	if left > 0 {
		notes = append(notes, fmt.Sprintf("%d items hidden by service policy.", left))
	}
	out["notes"] = notes
	return result(out, fmt.Sprintf("CloudWatch returned %d %s in %s.", len(items), field, r.region)), nil
}
