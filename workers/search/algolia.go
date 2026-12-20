package search

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var algSettings = []string{"advancedSyntax", "advancedSyntaxFeatures",
	"allowCompressionOfIntegerArray", "allowTyposOnNumericTokens", "alternativesAsExact",
	"attributeCriteriaComputedBy", "attributeCriteriaComputedByMinProximity", "attributeForDistinct",
	"attributesForFaceting", "attributesToHighlight", "attributesToRetrieve", "attributesToSnippet",
	"attributesToTransliterate", "camelCaseAttributes", "customNormalization", "customRanking",
	"decompoundedAttributes", "decompoundQuery", "disableExactOnAttributes", "disablePrefixOnAttributes",
	"disableTypoToleranceOnAttributes", "disableTypoToleranceOnWords", "distinct", "enableRules",
	"exactOnSingleWordQuery", "highlightPostTag", "highlightPreTag", "hitsPerPage", "ignorePlurals",
	"indexLanguages", "keepDiacriticsOnCharacters", "maxFacetHits", "maxValuesPerFacet", "minProximity",
	"minWordSizefor1Typo", "minWordSizefor2Typos", "numericAttributesForFiltering", "optionalWords",
	"paginationLimitedTo", "queryLanguages", "queryType", "ranking", "relevancyStrictness", "removeStopWords",
	"removeWordsIfNoResults", "renderingContent", "replaceSynonymsInHighlight", "responseFields",
	"restrictHighlightAndSnippetArrays", "searchableAttributes", "separatorsToIndex", "snippetEllipsisText",
	"sortFacetValuesBy", "typoTolerance", "unretrievableAttributes", "userData"}
var algApp = regexp.MustCompile(`^[A-Za-z0-9]{6,32}$`)
var algObject = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var algolia = engine{
	name: "Algolia", idField: "objectID", field: fieldPattern, tools: []string{task, relevance, update},
	configure: func(c *call) error {
		id := strings.ToLower(strings.TrimSpace(str(c.cfg["applicationId"])))
		if !algApp.MatchString(id) {
			return errors.New("Enter an Algolia application ID.")
		}
		c.base = "https://" + id + "-dsn.algolia.net"
		c.writeBase = "https://" + id + ".algolia.net"
		return nil
	},
	headers: func(c *call, shown bool) (http.Header, error) {
		h, err := c.header(shown, "X-Algolia-API-Key", "", "/apiKey")
		if err != nil {
			return nil, err
		}
		h.Set("X-Algolia-Application-Id", strings.TrimSpace(str(c.cfg["applicationId"])))
		return h, nil
	},
	validName: func(name string) bool {
		return validText(name, 256) && !strings.ContainsAny(name, "/*") && name != "." && name != ".."
	},
	validID:  func(id any) bool { return len(fmt.Sprint(id)) <= 512 },
	validate: algValidate, indexes: algIndexes, describe: algDescribe, search: algSearch, documents: algDocuments, extra: algExtra,
	resolve: algResolve, mutation: algRequest, changed: algChanged, test: algTest, local: algLocal,
	details: object{"ids": "objectID", "search": "Words with filters and facets; sorting comes from replica indices"},
}

func algValidate(c *call) error {
	a := c.args
	switch c.tool {
	case query:
		if len(arr(a["sort"])) > 0 || a["vector"] != nil {
			return refusal{"unsupported", "Algolia uses replica indexes for sorting and accepts no query vectors."}
		}
		if c.filter != nil && !algFilterValid(c.filter, false) {
			return refusal{"bad-filter", "Unsupported Algolia filter."}
		}
	case create:
		if c.spec["primaryKey"] != "objectID" {
			return refusal{"unsupported", "Algolia requires objectID."}
		}
		for _, f := range arr(c.spec["fields"]) {
			if flag(obj(f)["sort"]) || obj(f)["type"] == "date" {
				return refusal{"unsupported", "Algolia cannot create sorted fields or dates."}
			}
		}
	case settings:
		for k := range obj(a["settings"]) {
			if !slices.Contains(algSettings, k) {
				return refusal{"bad-setting", "Unsupported Algolia setting."}
			}
		}
	case relevance, update:
		if a["family"] != "synonyms" && a["family"] != "rules" || !algObject.MatchString(str(a["objectID"])) {
			return errors.New("Choose synonyms or rules and a valid objectID.")
		}
		c.spec = object{"family": a["family"], "objectID": a["objectID"]}
		if c.tool == update {
			c.spec["action"] = a["action"]
			if a["action"] == "delete" && !has(a, "value") {
				return nil
			}
			v := obj(a["value"])
			if a["action"] != "set" || v == nil || has(v, "objectID") && v["objectID"] != a["objectID"] {
				return errors.New("Invalid relevance action.")
			}
			v["objectID"] = a["objectID"]
			c.spec["value"] = v
			return algRelevance(str(a["family"]), v)
		}
	}
	return nil
}
func optionalBool(m object, key string) bool { _, ok := m[key].(bool); return ok || !has(m, key) }
func algRelevance(family string, v object) error {
	invalid := errors.New("Invalid or unsupported Algolia relevance object.")
	if len(raw(v)) > 16384 {
		return invalid
	}
	if family == "synonyms" {
		oneWay := v["type"] == "oneWaySynonym"
		if !only(v, "objectID", "type", "synonyms", "input") || !oneWay && v["type"] != "synonym" || oneWay != has(v, "input") || oneWay && !validText(str(v["input"]), 200) {
			return invalid
		}
		terms := arr(v["synonyms"])
		if len(terms) > 100 || len(terms) < 1 || !oneWay && len(terms) < 2 {
			return invalid
		}
		for _, term := range terms {
			if !validText(str(term), 200) {
				return invalid
			}
		}
		return nil
	}
	if !only(v, "objectID", "conditions", "consequence", "description", "enabled") || !optionalBool(v, "enabled") || has(v, "description") && !validText(str(v["description"]), 500) {
		return invalid
	}
	conditions := arr(v["conditions"])
	if len(conditions) < 1 || len(conditions) > 10 {
		return invalid
	}
	for _, item := range conditions {
		cond := obj(item)
		if !only(cond, "pattern", "anchoring", "alternatives") || !optionalBool(cond, "alternatives") || !validText(str(cond["pattern"]), 200) || !slices.Contains([]string{"is", "startsWith", "endsWith", "contains"}, str(cond["anchoring"])) {
			return invalid
		}
	}
	consequence := obj(v["consequence"])
	if !only(consequence, "promote", "hide") || len(consequence) == 0 {
		return invalid
	}
	for kind, hits := range consequence {
		if len(arr(hits)) < 1 || len(arr(hits)) > 100 {
			return invalid
		}
		for _, item := range arr(hits) {
			hit := obj(item)
			if !validText(str(hit["objectID"]), 256) {
				return invalid
			}
			if kind == "promote" {
				n := toInt(hit["position"], -1)
				if !only(hit, "objectID", "position") || !integer(hit["position"]) || n < 0 || n > 2147483647 {
					return invalid
				}
			} else if !only(hit, "objectID") {
				return invalid
			}
		}
	}
	return nil
}
func algFilterValid(n *node, inOr bool) bool {
	if n.Op == "$exists" || inOr && (n.Op == "$and" || n.Op == "$nin") {
		return false
	}
	if slices.Contains([]string{"$gt", "$gte", "$lt", "$lte"}, n.Op) && !number(n.Value) {
		return false
	}
	for _, child := range n.Children {
		if !algFilterValid(child, n.Op == "$or") {
			return false
		}
	}
	return true
}
func algFilter(n *node) string {
	var parts []string
	switch n.Op {
	case "$and", "$or":
		for _, child := range n.Children {
			parts = append(parts, algFilter(child))
		}
	case "$in", "$nin":
		op := "$eq"
		if n.Op == "$nin" {
			op = "$ne"
		}
		for _, v := range arr(n.Value) {
			parts = append(parts, algFilter(&node{Field: n.Field, Op: op, Value: v}))
		}
	default:
		if number(n.Value) {
			op := map[string]string{"$eq": "=", "$ne": "!=", "$gt": ">", "$gte": ">=", "$lt": "<", "$lte": "<="}[n.Op]
			return n.Field + " " + op + " " + fmt.Sprint(n.Value)
		}
		prefix := ""
		if n.Op == "$ne" {
			prefix = "NOT "
		}
		return prefix + n.Field + ":" + literal(n.Value)
	}
	if n.Op == "$or" || n.Op == "$in" {
		return "(" + strings.Join(parts, " OR ") + ")"
	}
	return strings.Join(parts, " AND ")
}
func algPath(c *call) string { return "/1/indexes/" + url.PathEscape(c.target) }
func algIndexes(c *call) (rows, error) {
	data, err := c.fetch("/1/indexes?hitsPerPage=1000&page=0")
	if err != nil {
		return c.listed(err)
	}
	var out rows
	for _, v := range arr(obj(data)["items"]) {
		item := obj(v)
		if item == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		row := object{"name": str(item["name"])}
		put(row, "documents", item["entries"])
		put(row, "replicaOf", item["primary"])
		put(row, "updatedAt", item["updatedAt"])
		if len(arr(item["replicas"])) > 0 {
			row["replicas"] = item["replicas"]
		}
		out = append(out, row)
	}
	return out, nil
}
func algDescribe(c *call) (object, error) {
	out := object{"name": c.target, "filters": "Facet filters on attributesForFaceting; numeric comparisons on numeric attributes."}
	v, err := c.fetch(algPath(c) + "/settings?getVersion=2")
	if errors.Is(err, httpFailure{403}) {
		out["settings"] = "Not readable with this key (it lacks the settings ACL)."
	} else if err != nil {
		return nil, err
	}
	for _, k := range strings.Fields("searchableAttributes attributesForFaceting customRanking ranking replicas primary attributesToRetrieve unretrievableAttributes numericAttributesForFiltering attributeForDistinct paginationLimitedTo") {
		put(out, k, obj(v)[k])
	}
	data, _ := c.post(algPath(c)+"/query", object{"query": "", "hitsPerPage": 0})
	put(out, "documents", obj(data)["nbHits"])
	return out, nil
}
func algSearch(c *call) (hits, error) {
	b := object{"query": str(c.args["query"]), "length": c.limit, "offset": c.offset, "attributesToHighlight": []string{}, "attributesToSnippet": []string{}}
	if c.filter != nil {
		b["filters"] = algFilter(c.filter)
	}
	for key, wire := range map[string]string{"facets": "facets", "fields": "attributesToRetrieve", "searchFields": "restrictSearchableAttributes"} {
		if len(arr(c.args[key])) > 0 {
			b[wire] = c.args[key]
		}
	}
	v, err := c.post(algPath(c)+"/query", b)
	if err != nil {
		return hits{}, err
	}
	d := obj(v)
	exact := obj(d["exhaustive"])["nbHits"]
	if exact == nil {
		exact = d["exhaustiveNbHits"]
	}
	page := hits{total: d["nbHits"], estimate: exact == false, facets: obj(d["facets"])}
	for _, item := range arr(d["hits"]) {
		doc := obj(item)
		if doc == nil {
			continue
		}
		if c.enough(len(page.items), c.limit, "hit") {
			break
		}
		delete(doc, "_rankingInfo")
		delete(doc, "_highlightResult")
		delete(doc, "_snippetResult")
		row := object{"document": doc}
		put(row, "id", doc["objectID"])
		page.items = append(page.items, row)
	}
	return page, nil
}
func algDocuments(c *call, ids []any, fields []string) (rows, []any, error) {
	var requests rows
	for _, id := range ids {
		r := object{"indexName": c.target, "objectID": fmt.Sprint(id)}
		if len(fields) > 0 {
			r["attributesToRetrieve"] = addUnique(fields, "objectID")
		}
		requests = append(requests, r)
	}
	v, err := c.post("/1/indexes/*/objects", object{"requests": requests})
	if err != nil {
		return nil, nil, err
	}
	var docs rows
	var missing []any
	for i, id := range ids {
		if d := obj(at(obj(v)["results"], i)); d != nil {
			docs = append(docs, d)
		} else {
			missing = append(missing, id)
		}
	}
	return docs, missing, nil
}
func algRelevanceURL(c *call) string {
	return c.writeBase + algPath(c) + "/" + str(c.spec["family"]) + "/" + str(c.spec["objectID"])
}
func algGetRelevance(c *call) (any, error) {
	v, err := c.send(request{method: "GET", url: algRelevanceURL(c)}, false)
	if errors.Is(err, httpFailure{404}) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if obj(v)["objectID"] != c.spec["objectID"] {
		return nil, errors.New("Unexpected relevance object.")
	}
	return v, algRelevance(str(c.spec["family"]), obj(v))
}
func algTask(c *call, id any) (string, error) {
	v, err := c.send(request{method: "GET", url: c.writeBase + algPath(c) + "/task/" + fmt.Sprint(id)}, false)
	if err != nil {
		return "", err
	}
	status := str(obj(v)["status"])
	if status != "published" && status != "notPublished" {
		return "", errors.New("Unknown Algolia task status.")
	}
	return status, nil
}
func algExtra(c *call) (object, error) {
	if c.tool == task {
		status, err := algTask(c, c.args["task"])
		if err != nil {
			return nil, err
		}
		return object{"task": c.args["task"], "index": c.target, "status": status}, nil
	}
	v, err := algGetRelevance(c)
	return object{"index": c.target, "family": c.spec["family"], "objectID": c.spec["objectID"], "value": v}, err
}
func settingsDiff(a *gpp.ActionPreview, before, after object) bool {
	changed := false
	for _, key := range slices.Sorted(maps.Keys(after)) {
		if !eq(before[key], after[key]) {
			changed = true
			a.Fields = append(a.Fields, gpp.ActionField{Label: key, Value: string(raw(before[key])) + " → " + string(raw(after[key]))})
		}
	}
	return !changed
}
func algResolve(c *call, a *gpp.ActionPreview) (bool, error) {
	if c.tool == index || c.tool == remove {
		return false, nil
	}
	settingsBefore, err := c.fetch(algPath(c) + "/settings?getVersion=2")
	if c.tool == create {
		if err == nil {
			return false, errors.New("Index already exists.")
		}
		if !errors.Is(err, httpFailure{404}) {
			a.Warnings = append(a.Warnings, "Could not verify that the index is new.")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch c.tool {
	case drop:
		if obj(settingsBefore)["primary"] != nil {
			return false, errors.New("Detach this replica before deleting it.")
		}
		if len(arr(obj(settingsBefore)["replicas"])) > 0 {
			a.Warnings = append(a.Warnings, "Replicas will become independent indexes.")
		}
		if data, err := c.post(algPath(c)+"/query", object{"query": "", "hitsPerPage": 0}); err == nil {
			a.Fields = append(a.Fields, gpp.ActionField{Label: "Documents", Value: fmt.Sprint(obj(data)["nbHits"])})
		}
	case settings:
		return settingsDiff(a, obj(settingsBefore), obj(c.spec["settings"])), nil
	case update:
		previous, err := algGetRelevance(c)
		if err != nil {
			return false, err
		}
		c.resolved = object{"previous": previous, "connectionId": c.conn.ID, "connectionVersion": c.conn.Version}
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Previous", Value: string(raw(previous))})
		return eq(previous, c.spec["value"]), nil
	}
	return false, nil
}
func algRequest(c *call) (request, error) {
	path := c.writeBase + algPath(c)
	switch c.tool {
	case create:
		search, facet := []string{}, []string{}
		for _, item := range arr(c.spec["fields"]) {
			f := obj(item)
			name := str(f["name"])
			if flag(f["search"]) {
				search = append(search, name)
			}
			if flag(f["facet"]) {
				facet = append(facet, name)
			} else if flag(f["filter"]) && f["type"] != "number" && f["type"] != "integer" {
				facet = append(facet, "filterOnly("+name+")")
			}
		}
		return request{method: "PUT", url: path + "/settings", body: object{"searchableAttributes": search, "attributesForFaceting": facet}}, nil
	case drop:
		return request{method: "DELETE", url: path}, nil
	case settings:
		return request{method: "PUT", url: path + "/settings", body: c.spec["settings"]}, nil
	case update:
		path = algRelevanceURL(c) + "?forwardToReplicas=false"
		if c.spec["action"] == "delete" {
			return request{method: "DELETE", url: path}, nil
		}
		return request{method: "PUT", url: path, body: c.spec["value"]}, nil
	}
	var requests rows
	for _, id := range c.ids {
		requests = append(requests, object{"action": "deleteObject", "body": object{"objectID": id}})
	}
	action := "updateObject"
	if c.op == "merge" {
		action = "partialUpdateObject"
	}
	for _, item := range c.docs {
		doc := maps.Clone(obj(item))
		doc["objectID"] = fmt.Sprint(doc["objectID"])
		requests = append(requests, object{"action": action, "body": doc})
	}
	return request{method: "POST", url: path + "/batch", body: object{"requests": requests}}, nil
}
func changeResult(c *call) object {
	switch c.tool {
	case create:
		return object{"created": true}
	case drop:
		return object{"deleted": true}
	case settings:
		return object{"updated": slices.Sorted(maps.Keys(obj(c.spec["settings"])))}
	case update:
		return object{"objectID": c.spec["objectID"]}
	case remove:
		return object{"deleted": len(c.ids)}
	default:
		return object{"indexed": len(c.docs)}
	}
}
func pollDeadline(c *call) time.Time {
	t := time.Now().Add(4 * time.Second)
	if deadline, ok := c.ctx.Deadline(); ok && deadline.Add(-time.Second).Before(t) {
		t = deadline.Add(-time.Second)
	}
	return t
}
func algChanged(c *call, v any) (object, error) {
	out := changeResult(c)
	id := toInt(obj(v)["taskID"], -1)
	out["task"] = id
	out["applied"] = false
	if id < 0 {
		return out, nil
	}
	out["status"] = "notPublished"
	for until := pollDeadline(c); time.Now().Before(until); {
		status, err := algTask(c, id)
		if err != nil {
			if errors.Is(err, httpFailure{404}) && c.tool == drop {
				out["note"] = "The deleted index may no longer expose the task. Check search_list_indexes."
			}
			break
		}
		if status == "published" {
			out["status"] = status
			out["applied"] = true
			break
		}
		select {
		case <-c.ctx.Done():
			return out, nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	return out, nil
}
func algTest(c *call, result *gpp.TestResult) {
	if key, err := c.credentials(false, "/apiKey"); err == nil {
		if data, err := c.fetch("/1/keys/" + url.PathEscape(key)); err == nil {
			acl := stringsOf(obj(data)["acl"])
			if len(acl) > 0 {
				result.Permissions.Level = "READ"
				result.Permissions.Read = "Permissions: " + strings.Join(acl, ", ")
				for _, action := range acl {
					if slices.Contains([]string{"addObject", "deleteObject", "deleteIndex", "editSettings"}, action) {
						result.Permissions.Level = "WRITE"
						result.Permissions.Write = "May change data."
					}
				}
			}
		}
	}
	if result.Permissions.Level != "READ" {
		result.Hints = append(result.Hints, gpp.TestHint{Code: "algolia.search-key", Field: "/apiKey", Severity: "INFO", Text: "Use a search-only key unless agents should write records."})
	}
}
func algLocal(c *call) gpp.Suggestions {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		dir = filepath.Join(c.session.Home, ".config")
	}
	path := filepath.Join(dir, "algolia", "config.toml")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return gpp.Suggestions{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return gpp.Suggestions{}
	}
	// Only inspect non-secret fields from CLI profiles.
	profile := regexp.MustCompile(`(?m)^\[([A-Za-z0-9_.-]+)\][ \t]*\r?$`)
	app := regexp.MustCompile(`(?m)^\s*application_id\s*=\s*["']([A-Za-z0-9]{6,32})["']\s*$`)
	preferred := regexp.MustCompile(`(?m)^\s*default\s*=\s*true\s*$`)
	matches := profile.FindAllSubmatchIndex(data, -1)
	f := gpp.SuggestedField{Source: path}
	seen := map[string]bool{}
	for i, m := range matches {
		end := len(data)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		block := data[m[1]:end]
		id := app.FindSubmatch(block)
		if len(id) < 2 {
			continue
		}
		value := string(id[1])
		if preferred.Match(block) {
			f.Value = value
		}
		if !seen[value] {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: value, Detail: "profile " + string(data[m[2]:m[3]])})
			seen[value] = true
		}
	}
	if len(f.Options) == 1 {
		f.Value = f.Options[0].Value
	}
	return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/applicationId": f}}
}

func literal(v any) string {
	if s, ok := v.(string); ok {
		return strconv.Quote(s)
	}
	return fmt.Sprint(v)
}
