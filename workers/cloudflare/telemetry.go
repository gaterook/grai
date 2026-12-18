package cloudflare

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	relative       = regexp.MustCompile("^-([0-9]{1,7})([smhdw])$")
	logField       = regexp.MustCompile("^[$A-Za-z0-9_.\\[\\]-]{1,128}$")
	logCursor      = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,200}$")
	filterFields   = map[string]string{"action": "action", "source": "source", "ruleId": "ruleId", "clientIP": "clientIP", "clientCountryName": "clientCountryName", "host": "clientRequestHTTPHost", "path": "clientRequestPath", "method": "clientRequestHTTPMethodName", "status": "edgeResponseStatus"}
	filterPatterns = map[string]string{"action": "[a-z_]{1,40}", "source": "[A-Za-z_]{1,40}", "ruleId": "[A-Za-z0-9_-]{1,64}", "clientIP": "[0-9A-Fa-f:.]{2,45}", "clientCountryName": "[A-Z]{2}", "host": "[A-Za-z0-9.-]{1,253}", "method": "[A-Z]{3,10}"}
)

func when(s string, now time.Time) (time.Time, error) {
	if s == "now" || s == "" {
		return now, nil
	}
	if parts := relative.FindStringSubmatch(s); parts != nil {
		n := num(parts[1], 0) * map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[parts[2]]
		if n > 315360000 {
			return time.Time{}, invalid
		}
		return now.Add(-time.Duration(n) * time.Second), nil
	}
	t, e := time.Parse(time.RFC3339Nano, s)
	if e != nil {
		return t, invalid
	}
	return t.UTC(), nil
}
func (c *call) validateTelemetry() error {
	now := time.Now().UTC().Truncate(time.Millisecond)
	span := 7 * 24 * time.Hour
	if c.op == "analytics" {
		span = 31 * 24 * time.Hour
		now = now.Truncate(time.Second)
		c.view = c.arg("dataset")
	}
	if c.limits.MaxRangeMs > 0 {
		span = min(span, time.Duration(c.limits.MaxRangeMs)*time.Millisecond)
	}
	from := c.arg("from")
	if from == "" {
		from = "-1h"
	}
	start, e := when(from, now)
	if e != nil {
		return e
	}
	end, e := when(c.arg("to"), now)
	if e != nil {
		return e
	}
	if !end.After(start) || end.Sub(start) > span {
		return invalid
	}
	c.start = start
	c.end = end
	if c.op == "analytics" {
		if c.view == "security_events" && c.has("groupBy") {
			return invalid
		}
		dims := "clientCountryName clientIP clientRequestHTTPHost clientRequestPath clientRequestHTTPMethodName edgeResponseStatus userAgent clientAsn"
		if c.view == "http_requests" {
			dims += " cacheStatus originResponseStatus"
		} else {
			dims += " action source ruleId"
		}
		for _, x := range array(c.args["groupBy"]) {
			if !oneOf(str(x), dims) {
				return invalid
			}
		}
		for key, v := range object(c.args["filter"]) {
			if filterFields[key] == "" || c.view == "http_requests" && oneOf(key, "action source ruleId") {
				return invalid
			}
			switch key {
			case "status":
				if _, ok := v.(json.Number); !ok || num(v, 0) < 100 || num(v, 0) > 599 {
					return invalid
				}
			case "path":
				if !strings.HasPrefix(str(v), "/") || len(str(v)) > 1024 {
					return invalid
				}
			default:
				if !regexp.MustCompile("^" + filterPatterns[key] + "$").MatchString(str(v)) {
					return invalid
				}
			}
		}
		return nil
	}
	if c.args["regex"] == true && !c.has("search") || c.view == "events" && c.has("groupBy") || c.has("cursor") && (c.view != "events" || !logCursor.MatchString(c.arg("cursor"))) {
		return invalid
	}
	for _, key := range array(c.args["groupBy"]) {
		if !logField.MatchString(str(key)) {
			return invalid
		}
	}
	for _, item := range array(c.args["filters"]) {
		for k := range object(item) {
			if !oneOf(k, "key operation value") {
				return invalid
			}
		}
		op := text(item, "operation")
		v := at(item, "value")
		if !logField.MatchString(text(item, "key")) || !oneOf(op, "eq neq includes not_includes starts_with ends_with regex exists is_null in not_in gt gte lt lte") || oneOf(op, "exists is_null") != (v == nil) || len(str(v)) > 1000 || object(v) != nil || array(v) != nil {
			return invalid
		}
	}
	return nil
}
func (c *call) analytics() (gpp.ToolResult, error) {
	from, to := c.start.Format(time.RFC3339), c.end.Format(time.RFC3339)
	keys := []string{}
	for key := range object(c.args["filter"]) {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	f := "{datetime_geq: " + strconv.Quote(from) + ", datetime_leq: " + strconv.Quote(to)
	for _, key := range keys {
		f += ", " + filterFields[key] + ": " + string(raw(at(c.args, "filter", key)))
	}
	f += "}"
	limit := num(c.args["limit"], 25)
	groups := []string{}
	for _, v := range array(c.args["groupBy"]) {
		groups = append(groups, str(v))
	}
	if len(groups) == 0 {
		groups = []string{"action", "source"}
		if c.view == "http_requests" {
			groups = []string{"edgeResponseStatus"}
		}
	}
	var body string
	switch c.view {
	case "security_events":
		body = fmt.Sprintf("events: firewallEventsAdaptive(filter: %s, limit: %d, orderBy: [datetime_DESC]) { datetime action source ruleId description rayName clientIP clientAsn clientCountryName clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath clientRequestQuery userAgent edgeResponseStatus }", f, limit)
	case "security_summary":
		body = fmt.Sprintf("groups: firewallEventsAdaptiveGroups(filter: %s, limit: %d, orderBy: [count_DESC]) { count dimensions { %s } }", f, limit, strings.Join(groups, " "))
	case "http_requests":
		body = fmt.Sprintf("totals: httpRequestsAdaptiveGroups(filter: %s, limit: 1) { count sum { edgeResponseBytes visits } } groups: httpRequestsAdaptiveGroups(filter: %s, limit: %d, orderBy: [count_DESC]) { count sum { edgeResponseBytes visits } dimensions { %s } }", f, f, limit, strings.Join(groups, " "))
	}
	gql := "query GateRookAnalytics { viewer { zones(filter: {zoneTag: " + strconv.Quote(str(c.zone["id"])) + "}) { " + body + " } } }"
	res, e := c.api("POST", "/graphql", obj{"query": gql})
	if e != nil {
		return gpp.ToolResult{}, e
	}
	zones := array(at(res.data, "viewer", "zones"))
	if len(zones) != 1 {
		return gpp.ToolResult{}, malformed
	}
	v := zones[0]
	items := []any{}
	o := c.envelope()
	if c.view == "security_events" {
		items = append(items, array(at(v, "events"))...)
	} else {
		for _, row := range array(at(v, "groups")) {
			items = append(items, pick(row, "dimensions count sum"))
		}
		if totals := array(at(v, "totals")); len(totals) > 0 {
			o["item"] = pick(totals[0], "count sum")
		}
	}
	o["items"] = items
	o["from"] = from
	o["to"] = to
	return c.answer(o)
}
func (c *call) logs() (gpp.ToolResult, error) {
	limit := num(c.args["limit"], 50)
	if c.limits.MaxLines > 0 {
		limit = min(limit, c.limits.MaxLines)
	}
	filters := []obj{}
	if script := c.arg("script"); script != "" {
		filters = append(filters, obj{"key": "$metadata.service", "operation": "eq", "type": "string", "value": script})
	}
	for _, v := range array(c.args["filters"]) {
		f := pick(v, "key operation value")
		switch f["value"].(type) {
		case json.Number:
			f["type"] = "number"
		case bool:
			f["type"] = "boolean"
		default:
			f["type"] = "string"
		}
		filters = append(filters, f)
	}
	params := obj{"filters": filters, "filterCombination": "and"}
	body := obj{"queryId": "gaterook-adhoc", "dry": true, "view": "events", "limit": limit, "timeframe": obj{"from": c.start.UnixMilli(), "to": c.end.UnixMilli()}, "parameters": params}
	if c.has("cursor") {
		body["offset"] = c.arg("cursor")
		body["offsetDirection"] = "next"
	}
	if c.has("search") {
		params["needle"] = obj{"value": c.arg("search"), "isRegex": c.args["regex"] == true, "matchCase": false}
	}
	if c.view == "count" {
		body["view"] = "calculations"
		body["ignoreSeries"] = true
		params["calculations"] = []obj{{"operator": "count", "alias": "count"}}
		groups := []obj{}
		for _, x := range array(c.args["groupBy"]) {
			typ := "string"
			if strings.HasSuffix(str(x), "statusCode") || strings.HasSuffix(str(x), "Ms") {
				typ = "number"
			}
			groups = append(groups, obj{"type": typ, "value": x})
		}
		params["groupBys"] = groups
		params["limit"] = limit
		params["orderBy"] = obj{"value": "count", "order": "desc"}
	}
	res, e := c.api("POST", c.prefix()+"/workers/observability/telemetry/query", body)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	o := c.envelope()
	o["from"] = c.start.Format(time.RFC3339Nano)
	o["to"] = c.end.Format(time.RFC3339Nano)
	items := []any{}
	if c.view == "events" {
		for _, event := range array(at(res.data, "events", "events")) {
			if len(items) >= limit {
				break
			}
			v := pick(at(event, "$metadata"), "level message error service statusCode trigger url requestId rayId type origin id")
			if t, ok := at(event, "timestamp").(json.Number); ok {
				if ms, e := t.Int64(); e == nil {
					v["time"] = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
				}
			}
			w := at(event, "$workers")
			for k, x := range pick(w, "outcome eventType scriptName cpuTimeMs wallTimeMs truncated") {
				v[k] = x
			}
			if id := text(w, "scriptVersion", "id"); id != "" {
				v["version"] = id
			}
			if request := at(w, "event", "request"); request != nil {
				v["request"] = pick(request, "method url")
			}
			if status := at(w, "event", "response", "status"); status != nil {
				v["responseStatus"] = status
			}
			if source := at(event, "source"); source != nil {
				v["source"] = source
			}
			items = append(items, v)
		}
		if len(items) >= limit {
			if cursor := text(items[len(items)-1], "id"); logCursor.MatchString(cursor) {
				o["nextCursor"] = cursor
			}
		}
	} else {
		for _, calc := range array(at(res.data, "calculations")) {
			for _, agg := range array(at(calc, "aggregates")) {
				if len(items) >= limit {
					break
				}
				group := obj{}
				for _, v := range array(at(agg, "groups")) {
					group[text(v, "key")] = at(v, "value")
				}
				count := at(agg, "count")
				if count == nil {
					count = at(agg, "value")
				}
				items = append(items, obj{"groups": group, "count": count})
			}
		}
	}
	o["items"] = items
	return c.answer(o)
}
