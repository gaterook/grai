package search

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/store"
)

var typesense = engine{
	name: "Typesense", idField: "id", field: fieldPattern, tools: []string{shared, updateShared},
	configure: func(c *call) error { return c.localBase("/collections") },
	headers: func(c *call, shown bool) (http.Header, error) {
		return c.header(shown, "X-TYPESENSE-API-KEY", "", "/apiKey")
	},
	validName: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`).MatchString,
	validID:   func(id any) bool { return !strings.Contains(str(id), "\x60") },
	validate:  typesValidate, indexes: typesIndexes, describe: typesDescribe, search: typesSearch, documents: typesDocuments, extra: typesReadSet,
	resolve: typesResolve, mutation: typesRequest, changed: typesChanged, test: typesTest, local: localPort(8108),
	details: object{"ids": "The id field, as text", "search": "Typo-tolerant full-text on the string fields, filters, facets and up to 3 sort fields; vector search on a float[] field"},
}

func typesFilterValid(n *node) bool {
	if n.Op == "$exists" || strings.Contains(str(n.Value), "\x60") {
		return false
	}
	if slices.Contains([]string{"$gt", "$gte", "$lt", "$lte"}, n.Op) && !number(n.Value) {
		return false
	}
	for _, v := range arr(n.Value) {
		if strings.Contains(str(v), "\x60") {
			return false
		}
	}
	for _, child := range n.Children {
		if !typesFilterValid(child) {
			return false
		}
	}
	return true
}
func typesValidate(c *call) error {
	switch c.tool {
	case shared, updateShared:
		if err := c.sharedArgs(); err != nil {
			return err
		}
		return typesSet(c.spec)
	case query:
		if len(arr(c.args["sort"])) > 3 {
			return refusal{"unsupported", "Typesense accepts at most three sort fields."}
		}
		if c.filter != nil && !typesFilterValid(c.filter) {
			return refusal{"bad-filter", "Unsupported Typesense condition."}
		}
	case create:
		if c.spec["primaryKey"] != "id" || len(arr(c.spec["fields"])) == 0 {
			return refusal{"unsupported", "Declare the collection fields and use the id primary key."}
		}
		for _, f := range arr(c.spec["fields"]) {
			if obj(f)["type"] == "date" {
				return refusal{"unsupported", "Store Typesense dates as integers."}
			}
		}
	case settings:
		_, _, err := typesFieldChange(c)
		if err != nil {
			return refusal{"bad-setting", err.Error()}
		}
	}
	return nil
}
func typesFieldChange(c *call) ([]string, rows, error) {
	s := obj(c.spec["settings"])
	fields := arr(s["fields"])
	invalid := errors.New("Provide 1 to 100 fields to add or drop.")
	if len(s) != 1 || len(fields) == 0 || len(fields) > 100 {
		return nil, nil, invalid
	}
	var drops []string
	var additions []any
	for _, item := range fields {
		f := obj(item)
		if has(f, "drop") {
			name := str(f["name"])
			if len(f) != 2 || !flag(f["drop"]) || !c.field.MatchString(name) || slices.Contains(drops, name) {
				return nil, nil, invalid
			}
			drops = append(drops, name)
		} else {
			if f["type"] == "date" {
				return nil, nil, invalid
			}
			additions = append(additions, item)
		}
	}
	if len(additions) == 0 {
		return drops, nil, nil
	}
	parsed, err := c.newFields(additions)
	if err != nil {
		return nil, nil, err
	}
	return drops, typesFields(parsed), nil
}
func typesFields(fields []any) rows {
	var out rows
	for _, item := range fields {
		f := obj(item)
		kind := str(f["type"])
		if wire := map[string]string{"integer": "int64", "number": "float", "boolean": "bool"}[kind]; wire != "" {
			kind = wire
		}
		row := object{"name": f["name"], "type": kind}
		for _, k := range []string{"facet", "sort", "optional"} {
			if flag(f[k]) {
				row[k] = true
			}
		}
		out = append(out, row)
	}
	return out
}
func typesPath(c *call) string { return "/collections/" + c.target }
func typesIndexes(c *call) (rows, error) {
	data, err := c.fetch("/collections")
	if forbidden(err) {
		return c.listed(httpFailure{403})
	}
	if err != nil {
		return nil, err
	}
	var out rows
	for _, v := range arr(data) {
		m := obj(v)
		if m == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		row := object{"name": str(m["name"])}
		put(row, "documents", m["num_documents"])
		out = append(out, row)
	}
	return out, nil
}
func typesSchema(c *call) ([]string, []string, error) {
	if c.schema == nil {
		v, err := c.fetch(typesPath(c))
		if err != nil {
			return nil, nil, err
		}
		c.schema = obj(v)
	}
	var text, vectors []string
	for _, v := range arr(c.schema["fields"]) {
		f := obj(v)
		name := str(f["name"])
		if !c.field.MatchString(name) {
			continue
		}
		if (f["type"] == "string" || f["type"] == "string[]") && f["index"] != false {
			text = append(text, name)
		}
		if f["type"] == "float[]" && toInt(f["num_dim"], 0) > 0 {
			vectors = append(vectors, name)
		}
	}
	return text, vectors, nil
}
func typesDescribe(c *call) (object, error) {
	text, _, err := typesSchema(c)
	if err != nil {
		return nil, err
	}
	d := c.schema
	fields := rows{}
	cut := false
	for _, v := range arr(d["fields"]) {
		f := obj(v)
		if f == nil {
			continue
		}
		if len(fields) == maxListed {
			cut = true
			break
		}
		row := object{"name": f["name"], "type": f["type"]}
		for _, k := range []string{"facet", "sort", "optional", "index"} {
			put(row, k, f[k])
		}
		if toInt(f["num_dim"], 0) > 0 {
			row["dimension"] = f["num_dim"]
		}
		fields = append(fields, row)
	}
	out := object{"name": c.target, "documents": d["num_documents"], "fields": fields, "search": "Searches the string fields (" + strings.Join(text, ", ") + ") unless searchFields names others; filters any indexed field; facets the fields with facet."}
	if str(d["default_sorting_field"]) != "" {
		out["defaultSortingField"] = d["default_sorting_field"]
	}
	if cut {
		out["note"] = c.describeCut("fields")
	}
	return out, nil
}
func typesLiteral(v any) string {
	if s, ok := v.(string); ok {
		return "\x60" + s + "\x60"
	}
	return fmt.Sprint(v)
}
func typesFilter(n *node) string {
	if len(n.Children) > 0 {
		var parts []string
		for _, child := range n.Children {
			parts = append(parts, "("+typesFilter(child)+")")
		}
		op := " && "
		if n.Op == "$or" {
			op = " || "
		}
		return strings.Join(parts, op)
	}
	op := map[string]string{"$eq": "=", "$ne": "!=", "$gt": ">", "$gte": ">=", "$lt": "<", "$lte": "<=", "$in": "=", "$nin": "!="}[n.Op]
	if arr(n.Value) != nil {
		var parts []string
		for _, v := range arr(n.Value) {
			parts = append(parts, typesLiteral(v))
		}
		return n.Field + ":" + op + "[" + strings.Join(parts, ",") + "]"
	}
	return n.Field + ":" + op + typesLiteral(n.Value)
}
func typesIDs(ids []any) string {
	var parts []string
	for _, id := range ids {
		parts = append(parts, typesLiteral(fmt.Sprint(id)))
	}
	return "id:[" + strings.Join(parts, ",") + "]"
}
func typesMulti(c *call, q object, fields []string) (object, error) {
	q["collection"] = c.target
	if len(fields) > 0 {
		q["include_fields"] = strings.Join(addUnique(fields, "id"), ",")
	}
	v, err := c.post("/multi_search", object{"searches": rows{q}})
	if err != nil {
		return nil, err
	}
	result := obj(at(obj(v)["results"], 0))
	if result == nil || has(result, "error") {
		return nil, errors.New("Typesense refused the lookup.")
	}
	return result, nil
}
func typesSearch(c *call) (hits, error) {
	a := c.args
	q := object{"q": text(a["query"], "*"), "offset": c.offset, "limit": c.limit}
	fields := stringsOf(a["searchFields"])
	if len(fields) == 0 && a["query"] != nil {
		var err error
		fields, _, err = typesSchema(c)
		if err != nil || len(fields) == 0 {
			return hits{}, errors.New("Name the fields to search with searchFields.")
		}
	}
	if len(fields) > 0 {
		q["query_by"] = strings.Join(fields, ",")
	}
	if c.filter != nil {
		q["filter_by"] = typesFilter(c.filter)
	}
	if facets := stringsOf(a["facets"]); len(facets) > 0 {
		q["facet_by"] = strings.Join(facets, ",")
	}
	if sort := sortFields(a["sort"]); len(sort) > 0 {
		q["sort_by"] = strings.Join(sort, ",")
	}
	if a["vector"] != nil {
		field := str(a["vectorField"])
		if field == "" {
			_, vectors, err := typesSchema(c)
			if err != nil || len(vectors) != 1 {
				return hits{}, errors.New("Choose the vector field with vectorField.")
			}
			field = vectors[0]
		}
		q["vector_query"] = fmt.Sprintf("%s:(%s, k:%d)", field, raw(a["vector"]), c.offset+c.limit)
	}
	result, err := typesMulti(c, q, stringsOf(a["fields"]))
	if err != nil {
		return hits{}, err
	}
	page := hits{total: result["found"], facets: object{}}
	for _, v := range arr(result["hits"]) {
		d := obj(v)
		if d == nil {
			continue
		}
		if c.enough(len(page.items), c.limit, "hit") {
			break
		}
		row := object{"document": d["document"]}
		put(row, "id", obj(d["document"])["id"])
		if d["vector_distance"] != nil {
			row["score"] = d["vector_distance"]
			row["scoreKind"] = "distance"
		} else {
			put(row, "score", d["text_match"])
		}
		page.items = append(page.items, row)
	}
	// Typesense answers each facet asked for once, and a query asks for at most
	// maxFacets.
	read := 0
	for _, item := range arr(result["facet_counts"]) {
		facet := obj(item)
		if facet == nil {
			continue
		}
		if read == maxFacets {
			c.cut(fmt.Sprintf("Typesense listed more than %d facets; only the first %d were read.", maxFacets, maxFacets))
			break
		}
		read++
		name := str(facet["field_name"])
		page.facets[name] = c.facetCounts(name, arr(facet["counts"]))
	}
	return page, nil
}
func typesDocuments(c *call, ids []any, fields []string) (rows, []any, error) {
	result, err := typesMulti(c, object{"q": "*", "filter_by": typesIDs(ids), "per_page": len(ids)}, fields)
	if err != nil {
		return nil, nil, err
	}
	var docs rows
	for _, v := range arr(result["hits"]) {
		doc := obj(obj(v)["document"])
		if doc == nil {
			continue
		}
		if c.enough(len(docs), len(ids), "document") {
			break
		}
		docs = append(docs, doc)
	}
	return docs, missingIDs(docs, ids, "id"), nil
}
func typesResolve(c *call, a *gpp.ActionPreview) (bool, error) {
	if c.tool == updateShared {
		return typesResolveSet(c)
	}
	if c.tool == index || c.tool == remove {
		return false, nil
	}
	data, err := c.fetch(typesPath(c))
	if c.tool == create {
		if err == nil {
			return false, errors.New("Collection already exists.")
		}
		if !errors.Is(err, httpFailure{404}) {
			a.Warnings = append(a.Warnings, "Could not verify that the collection is new.")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.tool == drop {
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Documents", Value: fmt.Sprint(obj(data)["num_documents"])})
		return false, nil
	}
	existing := object{}
	for _, f := range arr(obj(data)["fields"]) {
		existing[str(obj(f)["name"])] = f
	}
	drops, adds, err := typesFieldChange(c)
	if err != nil {
		return false, err
	}
	for _, name := range drops {
		if existing[name] == nil {
			return false, errors.New("The field to drop does not exist.")
		}
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Drop " + name, Value: str(obj(existing[name])["type"])})
	}
	for _, f := range adds {
		name := str(f["name"])
		if existing[name] != nil && !slices.Contains(drops, name) {
			return false, errors.New("The new field already exists.")
		}
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Add " + name, Value: str(f["type"])})
	}
	return false, nil
}
func typesRequest(c *call) (request, error) {
	path := c.base + typesPath(c)
	switch c.tool {
	case updateShared:
		r := request{method: "DELETE", url: c.base + typesSetPath(c)}
		if c.spec["value"] != nil {
			r.method = "PUT"
			r.body = c.spec["value"]
		}
		return r, nil
	case create:
		return request{method: "POST", url: c.base + "/collections", body: object{"name": c.target, "fields": typesFields(arr(c.spec["fields"]))}}, nil
	case drop:
		return request{method: "DELETE", url: path}, nil
	case settings:
		drops, adds, err := typesFieldChange(c)
		if err != nil {
			return request{}, err
		}
		var fields rows
		for _, name := range drops {
			fields = append(fields, object{"name": name, "drop": true})
		}
		return request{method: "PATCH", url: path, body: object{"fields": append(fields, adds...)}}, nil
	case remove:
		q := url.Values{"filter_by": {typesIDs(c.ids)}, "batch_size": {strconv.Itoa(len(c.ids))}}
		return request{method: "DELETE", url: path + "/documents?" + q.Encode()}, nil
	default:
		action := "upsert"
		if c.op == "merge" {
			action = "emplace"
		}
		var b bytes.Buffer
		for _, item := range c.docs {
			doc := maps.Clone(obj(item))
			doc["id"] = fmt.Sprint(doc["id"])
			b.Write(raw(doc))
			b.WriteByte('\n')
		}
		return request{method: "POST", url: path + "/documents/import?action=" + action, body: b.Bytes(), headers: http.Header{"Content-Type": {"text/plain"}}}, nil
	}
}
func typesChanged(c *call, v any) (object, error) {
	out := changeResult(c)
	out["applied"] = true
	switch c.tool {
	case updateShared:
		return typesConfirmSet(c, obj(v))
	case create:
		out["fields"] = len(arr(obj(v)["fields"]))
	case drop:
		put(out, "documents", obj(v)["num_documents"])
	case settings:
		drops, adds, _ := typesFieldChange(c)
		if len(drops) > 0 {
			out["dropped"] = drops
		}
		var names []string
		for _, f := range adds {
			names = append(names, str(f["name"]))
		}
		if len(names) > 0 {
			out["added"] = names
		}
	case remove:
		n := toInt(obj(v)["num_deleted"], 0)
		out["deleted"] = n
		if n < len(c.ids) {
			out["note"] = fmt.Sprintf("%d ids matched no document.", len(c.ids)-n)
		}
	case index:
		data, _ := v.([]byte)
		lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
		if len(lines) != len(c.docs) {
			return nil, errors.New("Incomplete import results. Check documents before retrying.")
		}
		var failures rows
		for i, line := range lines {
			data, err := decode(line)
			if err != nil {
				return nil, errors.New("Unconfirmed import. Check documents before retrying.")
			}
			if !flag(obj(data)["success"]) {
				failures = append(failures, object{"id": fmt.Sprint(obj(c.docs[i])["id"]), "error": store.BatchError(str(obj(data)["error"]), c.writeCredential, "Typesense refused this document.")})
			}
		}
		if len(failures) == len(c.docs) {
			return nil, errors.New("Typesense refused every document.")
		}
		out["indexed"] = len(c.docs) - len(failures)
		if len(failures) > 0 {
			out["failed"] = failures
		}
	}
	return out, nil
}
func typesTest(c *call, r *gpp.TestResult) {
	health, err := c.fetch("/health")
	if err != nil || !flag(obj(health)["ok"]) {
		r.OK = false
		r.Error = &gpp.TestError{Code: "typesense.unhealthy", Message: "Typesense health check failed."}
		return
	}
	if data, err := c.fetch("/debug"); err == nil {
		r.ServerVersion = strings.TrimSpace("Typesense " + str(obj(data)["version"]))
		r.Permissions.Level = "ADMIN"
		r.Permissions.Admin = []string{"admin key"}
		r.Hints = append(r.Hints, gpp.TestHint{Code: "typesense.admin-key", Field: "/apiKey", Severity: "WARNING", Text: "Use a scoped key unless agents should manage collections."})
	}
	r.Checks = append([]gpp.TestCheck{{Name: "server", OK: true, Detail: r.ServerVersion}}, r.Checks...)
}
