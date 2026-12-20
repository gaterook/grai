package search

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	meiliSettings = strings.Fields("displayedAttributes searchableAttributes filterableAttributes sortableAttributes rankingRules stopWords nonSeparatorTokens separatorTokens dictionary synonyms distinctAttribute proximityPrecision typoTolerance faceting pagination embedders searchCutoffMs localizedAttributes facetSearch prefixSearch")
	meiliID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,511}$`)
)
var meili = engine{
	name: "Meilisearch", field: fieldPattern, tools: []string{task},
	configure: func(c *call) error { return c.localBase("/indexes") },
	headers: func(c *call, shown bool) (http.Header, error) {
		if obj(c.cfg["auth"])["method"] == "none" {
			return http.Header{}, nil
		}
		return c.header(shown, "Authorization", "Bearer ", "/auth/apiKey")
	},
	validName: regexp.MustCompile(`^[A-Za-z0-9_-]{1,400}$`).MatchString,
	validID:   func(id any) bool { return integer(id) && toInt(id, -1) >= 0 || meiliID.MatchString(str(id)) },
	validate: func(c *call) error {
		if c.tool == create && len(arr(c.spec["fields"])) > 0 {
			return refusal{"unsupported", "Meilisearch indexes have no fixed schema."}
		}
		if c.tool == settings {
			m := obj(c.spec["settings"])
			for key := range m {
				if !slices.Contains(meiliSettings, key) {
					return refusal{"bad-setting", "Unsupported Meilisearch setting."}
				}
			}
			if v := m["embedders"]; v != nil && (obj(v) == nil || unsafeEmbedder(v)) {
				return refusal{"bad-setting", "Configure embedder credentials and addresses directly in Meilisearch."}
			}
		}
		return nil
	},
	indexes: meiliIndexes, describe: meiliDescribe, search: meiliSearch, documents: meiliDocuments, extra: meiliTask,
	resolve: meiliResolve, mutation: meiliRequest, changed: meiliChanged, test: meiliTest, local: localPort(7700),
	details: object{"ids": "The index's primary key: text of letters, digits, - and _, or an integer", "search": "Full-text with filters, facets and sorting; vector and hybrid with an embedder"},
}

func localPort(port int) func(*call) gpp.Suggestions {
	return func(c *call) gpp.Suggestions {
		if str(obj(c.cfg["sshTunnel"])["host"]) != "" {
			return gpp.Suggestions{}
		}
		addr := "localhost:" + strconv.Itoa(port)
		d := net.Dialer{Timeout: 150 * time.Millisecond}
		conn, err := d.DialContext(c.ctx, "tcp", addr)
		if err != nil {
			return gpp.Suggestions{}
		}
		conn.Close()
		return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/url": {Source: "this computer", Options: []gpp.SuggestedOption{{Value: "http://" + addr, Detail: c.name + "'s usual port answers here"}}}}}
	}
}
func unsafeEmbedder(v any) bool {
	for key, child := range obj(v) {
		if slices.Contains([]string{"apikey", "url", "headers"}, strings.ToLower(key)) || unsafeEmbedder(child) {
			return true
		}
	}
	for _, child := range arr(v) {
		if unsafeEmbedder(child) {
			return true
		}
	}
	return false
}
func forbidden(err error) bool {
	return errors.Is(err, httpFailure{401}) || errors.Is(err, httpFailure{403})
}
func meiliPath(c *call) string { return "/indexes/" + c.target }
func meiliPK(c *call, required bool) (string, error) {
	if c.schema == nil {
		v, err := c.fetch(meiliPath(c))
		if !required && forbidden(err) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		c.schema = obj(v)
	}
	pk := str(c.schema["primaryKey"])
	if required && pk == "" {
		return "", errors.New("The index must have a primary key before writing.")
	}
	return pk, nil
}
func meiliIndexes(c *call) (rows, error) {
	data, err := c.fetch("/indexes?limit=1000")
	if forbidden(err) {
		return c.listed(httpFailure{403})
	}
	if err != nil {
		return nil, err
	}
	stats, _ := c.fetch("/stats")
	var out rows
	for _, v := range arr(obj(data)["results"]) {
		m := obj(v)
		if m == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		uid := str(m["uid"])
		row := object{"name": uid}
		put(row, "primaryKey", m["primaryKey"])
		put(row, "updatedAt", m["updatedAt"])
		put(row, "documents", obj(obj(obj(stats)["indexes"])[uid])["numberOfDocuments"])
		out = append(out, row)
	}
	return out, nil
}
func meiliDescribe(c *call) (object, error) {
	out := object{"name": c.target, "filters": "Fields listed in filterableAttributes; sort on sortableAttributes."}
	var missing []string
	pk, err := meiliPK(c, false)
	if err != nil {
		return nil, err
	}
	if pk != "" {
		out["primaryKey"] = pk
	} else {
		missing = append(missing, "the primary key")
	}
	v, err := c.fetch(meiliPath(c) + "/settings")
	if forbidden(err) {
		missing = append(missing, "the settings")
	} else if err != nil {
		return nil, err
	} else {
		for _, k := range strings.Fields("searchableAttributes filterableAttributes sortableAttributes displayedAttributes rankingRules distinctAttribute") {
			put(out, k, obj(v)[k])
		}
		if emb := obj(obj(v)["embedders"]); len(emb) > 0 {
			out["embedders"] = slices.Sorted(maps.Keys(emb))
		}
	}
	v, err = c.fetch(meiliPath(c) + "/stats")
	if forbidden(err) {
		missing = append(missing, "the statistics")
	} else if err != nil {
		return nil, err
	} else {
		put(out, "documents", obj(v)["numberOfDocuments"])
		put(out, "fields", obj(v)["fieldDistribution"])
		out["indexing"] = flag(obj(v)["isIndexing"])
	}
	if len(missing) > 0 {
		out["notReadableWithThisKey"] = missing
	}
	return out, nil
}
func meiliFilter(n *node) string {
	switch n.Op {
	case "$and", "$or":
		var parts []string
		for _, child := range n.Children {
			parts = append(parts, "("+meiliFilter(child)+")")
		}
		return strings.Join(parts, " "+strings.ToUpper(n.Op[1:])+" ")
	case "$exists":
		if flag(n.Value) {
			return n.Field + " EXISTS"
		}
		return n.Field + " NOT EXISTS"
	case "$in", "$nin":
		op := " IN ["
		if n.Op == "$nin" {
			op = " NOT IN ["
		}
		var parts []string
		for _, v := range arr(n.Value) {
			parts = append(parts, literal(v))
		}
		return n.Field + op + strings.Join(parts, ", ") + "]"
	default:
		op := map[string]string{"$eq": "=", "$ne": "!=", "$gt": ">", "$gte": ">=", "$lt": "<", "$lte": "<="}[n.Op]
		return n.Field + " " + op + " " + literal(n.Value)
	}
}
func sortFields(v any) []string {
	var out []string
	for _, s := range stringsOf(v) {
		if !strings.Contains(s, ":") {
			s += ":asc"
		}
		out = append(out, s)
	}
	return out
}
func meiliSearch(c *call) (hits, error) {
	b := object{"offset": c.offset, "limit": c.limit, "showRankingScore": true}
	a := c.args
	put(b, "q", a["query"])
	if c.filter != nil {
		b["filter"] = meiliFilter(c.filter)
	}
	for k, wire := range map[string]string{"fields": "attributesToRetrieve", "searchFields": "attributesToSearchOn", "facets": "facets"} {
		if len(arr(a[k])) > 0 {
			b[wire] = a[k]
		}
	}
	if sorts := sortFields(a["sort"]); len(sorts) > 0 {
		b["sort"] = sorts
	}
	if v := a["vector"]; v != nil {
		if a["vectorField"] == nil {
			return hits{}, errors.New("Choose an embedder with vectorField.")
		}
		ratio := 1.0
		if a["query"] != nil {
			ratio = .5
		}
		b["vector"] = v
		b["hybrid"] = object{"embedder": a["vectorField"], "semanticRatio": ratio}
	}
	v, err := c.post(meiliPath(c)+"/search", b)
	if err != nil {
		return hits{}, err
	}
	pk, err := meiliPK(c, false)
	if err != nil {
		return hits{}, err
	}
	d := obj(v)
	page := hits{total: d["totalHits"], facets: obj(d["facetDistribution"])}
	if d["estimatedTotalHits"] != nil {
		page.total = d["estimatedTotalHits"]
		page.estimate = true
	}
	for _, item := range arr(d["hits"]) {
		doc := obj(item)
		if doc == nil {
			continue
		}
		if c.enough(len(page.items), c.limit, "hit") {
			break
		}
		row := object{"document": doc}
		if pk != "" {
			put(row, "id", doc[pk])
		}
		put(row, "score", doc["_rankingScore"])
		for _, key := range []string{"_rankingScore", "_formatted", "_matchesPosition", "_semanticScore"} {
			delete(doc, key)
		}
		page.items = append(page.items, row)
	}
	return page, nil
}

// missingIDs lists the ids that no document carries in key. Each document's id
// is formatted once: formatting it again for every id asked for would cost the
// answer's size that many times over.
func missingIDs(docs rows, ids []any, key string) []any {
	var missing []any
	if key != "" {
		have := map[string]bool{}
		for _, d := range docs {
			have[fmt.Sprint(d[key])] = true
		}
		for _, id := range ids {
			if !have[fmt.Sprint(id)] {
				missing = append(missing, id)
			}
		}
	}
	return missing
}
func meiliDocuments(c *call, ids []any, fields []string) (rows, []any, error) {
	pk, err := meiliPK(c, false)
	if err != nil {
		return nil, nil, err
	}
	var values []string
	for _, id := range ids {
		values = append(values, fmt.Sprint(id))
	}
	b := object{"ids": values, "limit": len(ids)}
	if len(fields) > 0 {
		if pk != "" {
			fields = addUnique(fields, pk)
		}
		b["fields"] = fields
	}
	data, err := c.post(meiliPath(c)+"/documents/fetch", b)
	if err != nil {
		return nil, nil, err
	}
	var docs rows
	for _, d := range arr(obj(data)["results"]) {
		if obj(d) == nil {
			continue
		}
		if c.enough(len(docs), len(ids), "document") {
			break
		}
		docs = append(docs, obj(d))
	}
	return docs, missingIDs(docs, ids, pk), nil
}
func meiliTask(c *call) (object, error) {
	id := c.args["task"]
	v, err := c.fetch(fmt.Sprintf("/tasks?uids=%v&indexUids=%s&limit=1", id, c.target))
	if err != nil {
		return nil, err
	}
	task := obj(at(obj(v)["results"], 0))
	if task["indexUid"] != c.target || task["uid"] != id {
		return nil, errors.New("Task unavailable for this index.")
	}
	status := str(task["status"])
	if !slices.Contains([]string{"enqueued", "processing", "succeeded", "failed", "canceled"}, status) {
		return nil, errors.New("Unknown task status.")
	}
	return object{"task": id, "index": c.target, "status": status}, nil
}
func meiliResolve(c *call, a *gpp.ActionPreview) (bool, error) {
	switch c.tool {
	case create:
		_, err := c.fetch(meiliPath(c))
		if err == nil {
			return false, errors.New("Index already exists.")
		}
		if !errors.Is(err, httpFailure{404}) {
			a.Warnings = append(a.Warnings, "Could not check the index name.")
		}
	case drop:
		stats, err := c.fetch(meiliPath(c) + "/stats")
		if forbidden(err) {
			_, err = c.fetch(meiliPath(c))
			a.Warnings = append(a.Warnings, "Cannot count documents.")
		} else if err == nil {
			a.Fields = append(a.Fields, gpp.ActionField{Label: "Documents", Value: fmt.Sprint(obj(stats)["numberOfDocuments"])})
		}
		if err != nil {
			return false, err
		}
	case settings:
		data, err := c.fetch(meiliPath(c) + "/settings")
		if err != nil {
			return false, err
		}
		return !meiliDiff(a, "", obj(data), obj(c.spec["settings"])), nil
	default:
		pk, err := meiliPK(c, true)
		if err != nil {
			return false, err
		}
		c.resolved["idField"] = pk
	}
	return false, nil
}
func meiliDiff(a *gpp.ActionPreview, path string, before, after object) bool {
	changed := false
	for _, key := range slices.Sorted(maps.Keys(after)) {
		next := after[key]
		if obj(next) != nil && obj(before[key]) != nil {
			changed = meiliDiff(a, path+key+".", obj(before[key]), obj(next)) || changed
			continue
		}
		if !eq(next, before[key]) {
			changed = true
			previous := string(raw(before[key]))
			if unsafeEmbedder(before[key]) {
				previous = "(credentials omitted)"
			}
			a.Fields = append(a.Fields, gpp.ActionField{Label: path + key, Value: previous + " → " + string(raw(next))})
		}
	}
	return changed
}
func meiliRequest(c *call) (request, error) {
	path := c.base + meiliPath(c)
	switch c.op {
	case "create":
		return request{method: "POST", url: c.base + "/indexes", body: object{"uid": c.target, "primaryKey": c.spec["primaryKey"]}}, nil
	case "drop":
		return request{method: "DELETE", url: path}, nil
	case "settings":
		return request{method: "PATCH", url: path + "/settings", body: c.spec["settings"]}, nil
	case "delete":
		return request{method: "POST", url: path + "/documents/delete-batch", body: c.ids}, nil
	default:
		method := "POST"
		if c.op == "merge" {
			method = "PUT"
		}
		return request{method: method, url: path + "/documents", body: c.docs}, nil
	}
}
func meiliChanged(c *call, v any) (object, error) {
	out := changeResult(c)
	if c.tool == create {
		out["primaryKey"] = c.spec["primaryKey"]
	}
	uid := toInt(obj(v)["taskUid"], -1)
	out["task"] = uid
	out["applied"] = false
	if uid < 0 {
		return out, nil
	}
	status := text(obj(v)["status"], "enqueued")
	for until := pollDeadline(c); (status == "processing" || status == "enqueued") && time.Now().Before(until); {
		select {
		case <-c.ctx.Done():
			return out, nil
		case <-time.After(150 * time.Millisecond):
		}
		data, err := c.fetch("/tasks/" + strconv.Itoa(uid))
		if forbidden(err) {
			out["note"] = "The key may not read tasks."
			return out, nil
		}
		if err != nil {
			break
		}
		if target := str(obj(data)["indexUid"]); target != "" && target != c.target {
			return nil, errors.New("Task does not belong to this index.")
		}
		v = data
		status = text(obj(data)["status"], status)
	}
	if status == "failed" {
		return nil, fmt.Errorf("Meilisearch task %d failed.", uid)
	}
	out["status"] = status
	out["applied"] = status == "succeeded"
	if details := obj(obj(v)["details"]); len(details) > 0 {
		out["details"] = details
	}
	return out, nil
}
func meiliTest(c *call, r *gpp.TestResult) {
	h, err := c.fetch("/health")
	if err != nil || obj(h)["status"] != "available" {
		r.OK = false
		r.Error = &gpp.TestError{Code: "meilisearch.not-meilisearch", Message: "Health check failed."}
		return
	}
	data, err := c.fetch("/version")
	if errors.Is(err, httpFailure{401}) {
		r.OK = false
		r.Error = &gpp.TestError{Code: "search.denied", Message: "Meilisearch refused the key."}
		return
	}
	if version := str(obj(data)["pkgVersion"]); version != "" {
		r.ServerVersion += " " + version
	}
	r.Checks = append([]gpp.TestCheck{{Name: "server", OK: true, Detail: r.ServerVersion}}, r.Checks...)
	if obj(c.cfg["auth"])["method"] == "none" {
		r.Identity = "no credentials"
		r.Permissions.Level = "ADMIN"
		r.Hints = append(r.Hints, gpp.TestHint{Severity: "WARNING", Code: "meilisearch.no-auth", Field: "/auth/method", Text: "The server has no master key. Anyone who can reach it may write and delete."})
	} else {
		r.Hints = append(r.Hints, gpp.TestHint{Severity: "INFO", Code: "meilisearch.search-key", Field: "/auth/apiKey", Text: "Use a search-only key unless agents should write."})
	}
}
