package logs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

const guidPattern = `[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`

var guid = regexp.MustCompile("^" + guidPattern + "$")
var componentID = regexp.MustCompile(`(?i)^/subscriptions/` + guidPattern + `/resourcegroups/[\p{L}\p{N}._()-]{1,90}/providers/microsoft\.insights/components/[A-Za-z0-9._()-]{1,255}$`)

var kqlEntity = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
var kqlKey = regexp.MustCompile(`^[a-zA-Z0-9_@$-]{1,256}$`)
var kqlCommand = regexp.MustCompile(`(?:^|;)[\s\pZ]*\.[A-Za-z]`)
var kqlCross = regexp.MustCompile(`(?i)(?:^|[^\w$])(?:workspace|app|resource|adx|arg|cluster|database|external_table|materialized_view|entity_group|stored_query_result)[\s\pZ]*\(`)
var kqlExternal = regexp.MustCompile(`(?i)(?:^|[^\w$])(?:externaldata|external_data|http_request|http_request_post|sql_request|cosmosdb_sql_request|mysql_request|postgresql_request|azure_digital_twins_query_request|ai_embeddings|ai_chat_completion|ai_chat_completion_prompt|macro-expand)(?:$|[^\w$-])`)
var kqlQuoted = regexp.MustCompile(`(?i)\[\s*@?['"]\s*([a-z_][a-z0-9_]*)\s*['"]\s*\]`)
var kqlAggregate = regexp.MustCompile(`(?i)\|\s*(summarize|make-series|top-nested|distinct|count|evaluate|render|reduce|top-hitters|facet|getschema)($|[^\w-])`)
var kqlComment = regexp.MustCompile(`//[^\r\n]*`)
var messages = []string{"Message", "message", "RenderedDescription", "ResultDescription", "OuterMessage", "outerMessage", "LogMessage", "Log", "Description", "Name", "name", "OperationName"}
var levels = []string{"SeverityLevel", "severityLevel", "Level", "level", "LogLevel", "Severity", "severity"}
var labelNames = []string{"Type", "itemType", "_ResourceId", "Computer", "AppRoleName", "cloud_RoleName", "OperationName", "Category", "ContainerName", "PodName"}

func allowedComponent(path string) bool {
	if !componentID.MatchString(path) {
		return false
	}
	for _, v := range strings.Split(path, "/") {
		if v == "." || v == ".." {
			return false
		}
	}
	return true
}
func kqlColumn(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) > 8 || !kqlEntity.MatchString(parts[0]) {
		return ""
	}
	for _, k := range parts[1:] {
		if !kqlKey.MatchString(k) {
			return ""
		}
	}
	return "['" + strings.Join(parts, "']['") + "']"
}
func outsideKQL(q string) string {
	for _, input := range []string{q, visible(q)} {
		for _, text := range []string{input, kqlComment.ReplaceAllString(input, " ")} {
			if kqlCommand.MatchString(text) {
				return "kql_command"
			}
			if kqlCross.MatchString(text) {
				return "kql_cross_resource"
			}
			for _, m := range kqlQuoted.FindAllStringSubmatch(text, -1) {
				if kqlCross.MatchString(m[1] + "(") {
					return "kql_cross_resource"
				}
				if kqlExternal.MatchString(m[1]) {
					return "kql_external_data"
				}
			}
			if kqlExternal.MatchString(text) {
				return "kql_external_data"
			}
		}
	}
	return ""
}
func isKQLAggregate(q string) bool {
	return kqlAggregate.MatchString(kqlComment.ReplaceAllString(visible(q), " "))
}
func kusto(t time.Time, ceil bool) string {
	if ceil {
		t = t.Add(99 * time.Nanosecond)
	}
	return t.UTC().Format("2006-01-02T15:04:05.0000000Z")
}
func kqlRequest(p plan, w pageWindow, timeColumn string) string {
	bounds := fmt.Sprintf("\n| where %s between (datetime(%s) .. datetime(%s))", timeColumn, kusto(time.Unix(0, w.from), false), kusto(time.Unix(0, w.to), true))
	if p.discovery() {
		top := fmt.Sprintf("\n| top %d by count_ desc", w.want)
		if p.table == "" {
			return "union withsource=GateRookTable *" + bounds + "\n| summarize count_ = count() by GateRookTable" + top
		}
		if !p.values() {
			return kqlColumn(p.table) + "\n| getschema\n| project ColumnName, ColumnType"
		}
		return kqlColumn(p.table) + bounds + "\n| summarize count_ = count() by Value = tostring(" + kqlColumn(p.field) + ")" + top
	}
	q := strings.TrimRight(strings.TrimSpace(p.query), "; \t\r\n")
	if q == "" {
		q = "search *"
	}
	if isKQLAggregate(q) {
		return q + fmt.Sprintf("\n| take %d", w.want)
	}
	dir := "desc"
	if w.forward {
		dir = "asc"
	}
	return q + bounds + fmt.Sprintf("\n| top %d by %s %s", w.want, timeColumn, dir)
}

type azureMonitor struct {
	a                      *azureauth.Account
	pin, quota, token      string
	workspaces, components []string
}

func azureSettings(cfg gpp.ConnectionConfig) (config, error) {
	s, e := cloudSettings("azure-monitor", cfg)
	if e != nil {
		return s, e
	}
	a, e := azureauth.New(cfg, field(s.settings, "cloud"), "/credentials")
	if e != nil {
		return s, worker.PublicError("Check the Azure cloud, tenant and credentials.")
	}
	c := &azureMonitor{a: a}
	seen := map[string]bool{}
	for _, v := range texts(s.settings["workspaces"]) {
		id := strings.ToLower(v)
		if !guid.MatchString(id) {
			return s, worker.PublicError("Use the workspace GUID.")
		}
		if !seen[id] {
			seen[id] = true
			c.workspaces = append(c.workspaces, id)
		}
	}
	for _, v := range texts(s.settings["applicationInsights"]) {
		if !allowedComponent(v) {
			return s, worker.PublicError("Use the complete Application Insights component resource ID.")
		}
		if key := strings.ToLower(v); !seen[key] {
			seen[key] = true
			c.components = append(c.components, v)
		}
	}
	s.sources = append(s.sources, c.workspaces...)
	s.sources = append(s.sources, c.components...)
	if len(s.sources) < 1 || len(s.sources) > 20 {
		return s, worker.PublicError("Choose 1 to 20 workspaces or components.")
	}
	if guid.MatchString(a.Tenant) {
		c.pin = a.Tenant
	} else if t := strings.ToLower(field(object(decode(cfg.Metadata)), "tenant")); guid.MatchString(t) {
		c.pin = t
	}
	s.host = s.sources[0]
	if strings.Contains(s.host, "/") {
		s.host = s.host[strings.LastIndexByte(s.host, '/')+1:]
	}
	if len(s.sources) > 1 {
		s.host += fmt.Sprintf(" +%d", len(s.sources)-1)
	}
	c.quota = "azure:logs:" + strings.ToLower(s.sources[0])
	s.delay = time.Minute
	s.interval = 5 * time.Second
	s.cloud = c
	return s, nil
}
func (c *azureMonitor) validate(p *plan) (string, string) {
	if p.discovery() {
		if p.table != "" && !kqlEntity.MatchString(p.table) {
			return "discovery_name", "Give a valid Log Analytics table name."
		}
		if p.values() && p.table == "" {
			return "discovery_argument", "Choose the table containing this column."
		}
		if p.values() && kqlColumn(p.field) == "" {
			return "discovery_name", "Choose a column and up to seven dynamic keys."
		}
		p.cloudAction = "Log Analytics table and column discovery"
		return "", ""
	}
	if rule := outsideKQL(p.query); rule != "" {
		return rule, "Control commands, external data and calls outside the selected Azure resources are not allowed."
	}
	if p.op != "logs_search" && isKQLAggregate(p.query) {
		return "kql_tail_aggregate", "Use search to run an aggregate query."
	}
	p.cloudAction = "Log Analytics query"
	return "", ""
}
func (c *azureMonitor) authorize(ctx context.Context, s worker.Session, pinned bool) error {
	if pinned && c.pin == "" {
		return worker.PublicError("Run Test connection to pin the Azure tenant before reading logs.")
	}
	if c.token == "" {
		token, e := c.a.Token(ctx, s, azureauth.LogAnalytics)
		if e != nil {
			return worker.PublicError("Azure sign-in failed. Check the tenant or run Test connection again.")
		}
		c.token = token
	}
	if pinned && c.a.TokenTenant() != "" && c.a.TokenTenant() != c.pin {
		return worker.PublicError("The Azure sign-in belongs to another tenant. Test the connection again.")
	}
	return nil
}
func azureAPI(ctx context.Context, s worker.Session, endpoint, token string, body obj) (obj, error) {
	var content io.Reader
	method := "GET"
	if body != nil {
		method = "POST"
		content = bytes.NewReader(raw(body))
	}
	ctx, cancel := context.WithTimeout(ctx, 121*time.Second)
	defer cancel()
	r, e := http.NewRequestWithContext(ctx, method, endpoint, content)
	if e != nil {
		return nil, worker.PublicError("Invalid Azure resource.")
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Accept", "application/json")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if strings.HasSuffix(endpoint, "/query") {
		d, _ := ctx.Deadline()
		r.Header.Set("Prefer", fmt.Sprintf("wait=%d", min(120, max(5, int(time.Until(d).Seconds())-1))))
	}
	return cloudResponse(s, r)
}
func (c *azureMonitor) query(ctx context.Context, s worker.Session, name string, body obj) (obj, error) {
	if s.Acquire == nil {
		return nil, worker.PublicError("Log Analytics quota service unavailable.")
	}
	ok, e := s.Acquire(ctx, c.quota, 60)
	if e != nil || !ok {
		return nil, worker.PublicError("Log Analytics quota exhausted. Try again in a minute.")
	}
	path := queryPath(name)
	return azureAPI(ctx, s, c.a.Base(azureauth.LogAnalytics)+(&url.URL{Path: path}).EscapedPath(), c.token, body)
}
func queryPath(name string) string {
	if strings.HasPrefix(name, "/") {
		return "/v1" + name + "/query"
	}
	return "/v1/workspaces/" + name + "/query"
}

type logTable struct {
	columns                 []string
	rows                    []any
	timeColumn, label, path string
}

func (c *azureMonitor) each(ctx context.Context, p plan, s worker.Session, w pageWindow, stats obj, read func(logTable) error) (string, error) {
	if e := c.authorize(ctx, s, true); e != nil {
		return "", e
	}
	var sources, workspaces []string
	for _, name := range p.selected() {
		if strings.HasPrefix(name, "/") {
			sources = append(sources, name)
		} else {
			workspaces = append(workspaces, name)
		}
	}
	if len(workspaces) > 0 {
		sources = append([]string{workspaces[0]}, sources...)
	}
	partial := ""
	for i, name := range sources {
		if i > 0 {
			if !p.discovery() && isKQLAggregate(p.query) {
				break
			}
			if d, ok := ctx.Deadline(); ok && time.Until(d) < 2*time.Second {
				partial = "timeout"
				break
			}
		}
		t := logTable{label: name, path: queryPath(name), timeColumn: "TimeGenerated"}
		if strings.HasPrefix(name, "/") {
			t.timeColumn = "timestamp"
		}
		body := obj{"query": kqlRequest(p, w, t.timeColumn), "timespan": kusto(time.Unix(0, w.from).Add(-time.Second), false) + "/" + kusto(time.Unix(0, w.to).Add(time.Second), true)}
		if len(workspaces) > 1 && name == workspaces[0] {
			body["workspaces"] = workspaces[1:]
			t.label = ""
		}
		data, e := c.query(ctx, s, name, body)
		if e != nil {
			return "", e
		}
		stats["requests"] = stats["requests"].(int) + 1
		if data["error"] != nil {
			partial = "partial"
		}
		if tables := array(data["tables"]); len(tables) > 0 {
			table := object(tables[0])
			for _, v := range array(table["columns"]) {
				t.columns = append(t.columns, field(object(v), "name"))
			}
			t.rows = array(table["rows"])
		}
		if e = read(t); e != nil {
			return "", e
		}
	}
	return partial, nil
}
func (t logTable) entry(v any, maxChars int) (entry, error) {
	m := obj{}
	row := array(v)
	for i, name := range t.columns {
		if i < len(row) && row[i] != nil && row[i] != "" {
			m[name] = row[i]
		}
	}
	at, e := time.Parse(time.RFC3339Nano, str(m[t.timeColumn]))
	if e != nil || !time.Unix(0, at.UnixNano()).Equal(at) {
		return entry{}, worker.PublicError("Keep the Azure timestamp column in the query result.")
	}
	delete(m, t.timeColumn)
	msg := ""
	for _, name := range messages {
		if v, ok := m[name].(string); ok && strings.TrimSpace(v) != "" {
			msg = v
			break
		}
	}
	if msg == "" {
		msg = string(raw(m))
	}
	sev := severity("", msg)
	for _, name := range levels {
		if v := field(m, name); v != "" {
			sev = level(v)
			if len(v) == 1 && v[0] >= '0' && v[0] <= '4' {
				sev = []string{"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}[v[0]-'0']
			}
			break
		}
	}
	labels := obj{}
	for _, name := range labelNames {
		if v := str(m[name]); v != "" {
			labels[name] = v
		}
	}
	if t.label != "" {
		labels["source"] = t.label
	}
	id := cmp.Or(field(m, "_ItemId"), field(m, "itemId"), hashID(strconv.FormatInt(at.UnixNano(), 10), t.path, string(raw(m))))
	return makeEntry(at.UnixNano(), id, msg, sev, labels, m, maxChars), nil
}
func (c *azureMonitor) fetch(ctx context.Context, p plan, s worker.Session, l gpp.Limits, w pageWindow, stats obj) (batch, error) {
	out := batch{}
	partial, e := c.each(ctx, p, s, w, stats, func(t logTable) error {
		if isKQLAggregate(p.query) {
			rows := []obj{}
			for _, v := range t.rows {
				row := array(v)
				m := obj{}
				for i, col := range t.columns {
					if i < len(row) {
						m[col] = sanitize(row[i])
					}
				}
				rows = append(rows, m)
			}
			out.aggregate = obj{"columns": t.columns, "rows": rows}
			if len(raw(out.aggregate)) > budget(l) {
				return worker.PublicError("The aggregate exceeds the response limit. Narrow the query.")
			}
			return nil
		}
		if !slices.Contains(t.columns, t.timeColumn) {
			return worker.PublicError("Keep the Azure timestamp column in the query result.")
		}
		for _, v := range t.rows {
			item, e := t.entry(v, max(256, l.MaxCellChars))
			if e != nil {
				return e
			}
			out.entries = append(out.entries, item)
		}
		sortEntries(out.entries, w.forward)
		if len(out.entries) >= w.want {
			out.entries = out.entries[:w.want]
			out.more = true
		}
		return nil
	})
	out.partial = partial
	return out, e
}
func (c *azureMonitor) discover(ctx context.Context, p plan, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	w := pageWindow{from: p.from.UnixNano(), to: p.to.UnixNano(), want: p.limit + 1}
	counts := map[string]int{}
	types := map[string]string{}
	columns := []string{}
	stats := obj{"requests": 0}
	partial, e := c.each(ctx, p, s, w, stats, func(t logTable) error {
		for _, v := range t.rows {
			row := array(v)
			if len(row) < 2 {
				continue
			}
			name := str(row[0])
			switch n := row[1].(type) {
			case json.Number:
				counts[name] += intArg(n, 0)
			case string:
				prev, exists := types[name]
				if !exists {
					columns = append(columns, name)
					types[name] = n
				} else if prev != n {
					types[name] = prev + "|" + n
				}
			}
		}
		return nil
	})
	if e != nil {
		return gpp.ToolResult{}, e
	}
	p.partial = partial
	timed := p.values() || p.table == ""
	var items []obj
	if timed {
		names := slices.Collect(maps.Keys(counts))
		slices.SortFunc(names, func(a, b string) int { return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b)) })
		for _, name := range names {
			if p.values() {
				items = append(items, obj{"value": name, "count": counts[name]})
			} else {
				items = append(items, obj{"name": name, "count": counts[name], "kind": "table"})
			}
		}
		if !p.values() {
			p.notes = append(p.notes, "Tables with rows between from and to, counted; pass one as table for its columns.")
		}
	} else {
		for _, name := range columns {
			items = append(items, obj{"name": name, "kind": "column", "type": types[name]})
		}
	}
	return p.discoveryResult(ctx, client{p.config, s}, l, items, timed, false, stats["requests"].(int))
}
