package search

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/store"
)

const azureVersion = "2025-09-01"
const azureAPI = "?api-version=" + azureVersion

var azureName = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$")
var azureID = regexp.MustCompile("^[A-Za-z0-9=-][A-Za-z0-9_=-]*$")
var azure = engine{
	name: "Azure AI Search", tools: []string{shared, updateShared},
	field:     regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,127}" + strings.Repeat("(/[A-Za-z_][A-Za-z0-9_]{0,127})?", 9) + "$"),
	newField:  regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,127}$"),
	validName: func(s string) bool { return azureName.MatchString(s) && !strings.Contains(s, "--") },
	validID:   func(v any) bool { return len(fmt.Sprint(v)) <= 1024 && azureID.MatchString(fmt.Sprint(v)) },
	configure: azureConfig, headers: azureHeaders, validate: azureValidate, indexes: azureIndexes, describe: azureDescribe,
	search: azureSearch, documents: azureDocuments, resolve: azureResolve, mutation: azureRequest, changed: azureChanged, extra: azureReadMap,
	beforeTest: azureLogin, test: azureTest, local: azureLocal,
	details: object{"ids": "The index's key field: letters, digits, -, _ and =", "search": "Full-text (simple syntax) with OData filters, facets and sorting; vector queries on vector fields", "apiVersion": azureVersion},
}

func azureValidate(c *call) error {
	switch c.tool {
	case query:
		if c.args["vector"] != nil && c.args["vectorField"] == nil {
			return refusal{"unsupported", "Specify the vector field to search."}
		}
	case create:
		for _, item := range arr(c.spec["fields"]) {
			if obj(item)["name"] == c.spec["primaryKey"] && obj(item)["type"] != "string" {
				return errors.New("The key field must be a string.")
			}
		}
	case settings:
		s := obj(c.spec["settings"])
		if !only(s, "fields") || s["fields"] == nil {
			return errors.New("Azure AI Search can only add fields.")
		}
		fields, err := c.newFields(s["fields"])
		if err != nil {
			return err
		}
		s["fields"] = fields
	case shared, updateShared:
		if err := c.sharedArgs(); err != nil {
			return err
		}
		return azureValidateMap(c)
	}
	return nil
}
func azurePath(c *call) string { return "/indexes/" + c.target }
func azureDenied(c *call, err error) bool {
	return errors.Is(err, httpFailure{403}) || c.azure == nil && errors.Is(err, httpFailure{401})
}
func azureIndexes(c *call) (rows, error) {
	v, err := c.fetch("/indexes" + azureAPI + "&$select=name")
	if azureDenied(c, err) {
		return c.listed(httpFailure{403})
	}
	if err != nil {
		return nil, err
	}
	var items rows
	for _, item := range arr(obj(v)["value"]) {
		m := obj(item)
		if m == nil {
			continue
		}
		if len(items) > maxListed {
			break
		}
		items = append(items, object{"name": m["name"]})
	}
	return items, nil
}
func azureDefinition(c *call, required bool) (string, error) {
	if c.schema == nil {
		v, err := c.fetch(azurePath(c) + azureAPI)
		if !required && azureDenied(c, err) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		c.schema = obj(v)
	}
	for _, field := range arr(c.schema["fields"]) {
		f := obj(field)
		if flag(f["key"]) && c.field.MatchString(str(f["name"])) {
			return str(f["name"]), nil
		}
	}
	return "", errors.New("Azure AI Search did not return a usable key field.")
}
func azureDescribe(c *call) (object, error) {
	key, err := azureDefinition(c, false)
	if err != nil {
		return nil, err
	}
	out := object{"name": c.target}
	if key != "" {
		out["key"] = key
		var fields rows
		for _, item := range arr(c.schema["fields"]) {
			if obj(item) == nil {
				continue
			}
			if len(fields) == maxListed {
				out["note"] = c.describeCut("fields")
				break
			}
			field := object{}
			for _, name := range []string{"name", "type", "dimensions", "searchable", "filterable", "sortable", "facetable", "retrievable"} {
				put(field, name, obj(item)[name])
			}
			fields = append(fields, field)
		}
		out["fields"] = fields
		if obj(c.schema["semantic"]) != nil {
			out["semanticSearch"] = true
		}
		if v, err := c.fetch(azurePath(c) + "/stats" + azureAPI); err == nil {
			put(out, "documents", obj(v)["documentCount"])
			put(out, "storageSize", obj(v)["storageSize"])
		}
	} else if c.azure != nil {
		out["definition"] = "Not readable by this identity."
	} else {
		out["definition"] = "Not readable with a query key: it may only search and read documents."
	}
	if out["documents"] == nil {
		if v, err := c.fetch(azurePath(c) + "/docs/$count" + azureAPI); err == nil && integer(v) {
			out["documents"] = v
		}
	}
	return out, nil
}
func azureLiteral(v any) string {
	if s, ok := v.(string); ok {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return fmt.Sprint(v)
}
func azureIn(field string, values []string) (string, error) {
	for _, sep := range []string{"|", ",", ";", "~", "^", "\x60", "#"} {
		if !strings.Contains(strings.Join(values, ""), sep) {
			return "search.in(" + field + ", " + azureLiteral(strings.Join(values, sep)) + ", " + azureLiteral(sep) + ")", nil
		}
	}
	return "", errors.New("No available delimiter for search.in.")
}
func azureFilter(n *node, schema object) (string, error) {
	field := n.Field
	switch n.Op {
	case "$and", "$or":
		var parts []string
		for _, child := range n.Children {
			expr, err := azureFilter(child, schema)
			if err != nil {
				return "", err
			}
			parts = append(parts, "("+expr+")")
		}
		return strings.Join(parts, " "+n.Op[1:]+" "), nil
	case "$exists":
		if flag(n.Value) {
			return field + " ne null", nil
		}
		return field + " eq null", nil
	}
	collection := false
	for _, item := range arr(schema["fields"]) {
		if obj(item)["name"] == field {
			collection = strings.HasPrefix(str(obj(item)["type"]), "Collection(")
			break
		}
	}
	negated := n.Op == "$ne" || n.Op == "$nin"
	if collection {
		field = "t"
	}
	var expr string
	if n.Op == "$in" || n.Op == "$nin" {
		var words, parts []string
		for _, item := range arr(n.Value) {
			if word, ok := item.(string); ok {
				words = append(words, word)
			}
			op := " eq "
			if negated {
				op = " ne "
			}
			parts = append(parts, field+op+azureLiteral(item))
		}
		if len(words) == len(parts) {
			var err error
			expr, err = azureIn(field, words)
			if err != nil {
				return "", err
			}
			if negated {
				expr = "not " + expr
			}
		} else {
			join := " or "
			if negated {
				join = " and "
			}
			expr = strings.Join(parts, join)
			if !collection {
				expr = "(" + expr + ")"
			}
		}
	} else {
		if collection && n.Op != "$eq" && n.Op != "$ne" {
			return "", errors.New("Collection fields only support equality or set comparisons.")
		}
		op := map[string]string{"$eq": "eq", "$ne": "ne", "$lt": "lt", "$lte": "le", "$gt": "gt", "$gte": "ge"}[n.Op]
		expr = field + " " + op + " " + azureLiteral(n.Value)
	}
	if collection {
		quantifier := "any"
		if negated {
			quantifier = "all"
		}
		expr = n.Field + "/" + quantifier + "(t: " + expr + ")"
	}
	return expr, nil
}
func azureSelect(body object, fields []string, key string) {
	if len(fields) > 0 {
		if key != "" {
			fields = addUnique(fields, key)
		}
		body["select"] = strings.Join(fields, ",")
	}
}
func azureSearch(c *call) (hits, error) {
	key, err := azureDefinition(c, false)
	if err != nil {
		return hits{}, err
	}
	a := c.args
	body := object{"search": text(a["query"], "*"), "top": c.limit, "skip": c.offset, "count": true}
	if c.filter != nil {
		expr, err := azureFilter(c.filter, c.schema)
		if err != nil {
			return hits{}, err
		}
		body["filter"] = expr
	}
	if len(arr(a["facets"])) > 0 {
		body["facets"] = a["facets"]
	}
	if order := sortFields(a["sort"]); len(order) > 0 {
		body["orderby"] = strings.ReplaceAll(strings.Join(order, ", "), ":", " ")
	}
	azureSelect(body, stringsOf(a["fields"]), key)
	if fields := stringsOf(a["searchFields"]); len(fields) > 0 {
		body["searchFields"] = strings.Join(fields, ",")
	}
	if a["vector"] != nil {
		body["vectorQueries"] = rows{{"kind": "vector", "vector": a["vector"], "fields": a["vectorField"], "k": c.limit + c.offset}}
	}
	data, err := c.post(azurePath(c)+"/docs/search"+azureAPI, body)
	if err != nil {
		return hits{}, err
	}
	page := hits{total: obj(data)["@odata.count"], estimate: true, facets: object{}}
	for _, item := range arr(obj(data)["value"]) {
		doc := obj(item)
		if doc == nil {
			continue
		}
		if c.enough(len(page.items), c.limit, "hit") {
			break
		}
		hit := object{"document": doc}
		if key != "" {
			put(hit, "id", doc[key])
		}
		put(hit, "score", doc["@search.score"])
		put(hit, "score", doc["@search.rerankerScore"])
		for _, name := range []string{"@search.score", "@search.rerankerScore", "@search.highlights", "@search.captions"} {
			delete(doc, name)
		}
		page.items = append(page.items, hit)
	}
	// Azure answers each facet asked for under its name, so only those are read.
	facets := obj(obj(data)["@search.facets"])
	for _, field := range stringsOf(a["facets"]) {
		if buckets, ok := facets[field]; ok {
			page.facets[field] = c.facetCounts(field, arr(buckets))
		}
	}
	return page, nil
}
func azureDocuments(c *call, ids []any, fields []string) (rows, []any, error) {
	key, err := azureDefinition(c, false)
	if err != nil {
		return nil, nil, err
	}
	var docs rows
	var missing []any
	if key != "" {
		var words []string
		for _, id := range ids {
			words = append(words, fmt.Sprint(id))
		}
		filter, err := azureIn(key, words)
		if err != nil {
			return nil, nil, err
		}
		body := object{"search": "*", "filter": filter, "top": len(ids)}
		azureSelect(body, fields, key)
		data, err := c.post(azurePath(c)+"/docs/search"+azureAPI, body)
		if err != nil {
			return nil, nil, err
		}
		for _, item := range arr(obj(data)["value"]) {
			doc := obj(item)
			if doc == nil {
				continue
			}
			if c.enough(len(docs), len(ids), "document") {
				break
			}
			delete(doc, "@search.score")
			docs = append(docs, doc)
		}
		return docs, missingIDs(docs, ids, key), nil
	}
	if len(ids) > 20 {
		return nil, nil, errors.New("A query key can retrieve at most 20 documents per call.")
	}
	for _, id := range ids {
		path := azurePath(c) + "/docs/" + fmt.Sprint(id) + azureAPI
		if len(fields) > 0 {
			path += "&$select=" + url.QueryEscape(strings.Join(fields, ","))
		}
		item, err := c.fetch(path)
		if errors.Is(err, httpFailure{404}) {
			missing = append(missing, id)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		docs = append(docs, obj(item))
	}
	return docs, missing, nil
}
func azureResolve(c *call, a *gpp.ActionPreview) (bool, error) {
	switch c.tool {
	case updateShared:
		return azureResolveMap(c)
	case index, remove:
		key, err := azureDefinition(c, true)
		c.resolved["idField"] = key
		return false, err
	}
	v, err := c.fetch(azurePath(c) + azureAPI)
	if c.tool == create {
		if err == nil {
			return false, errors.New("This index already exists.")
		}
		if !errors.Is(err, httpFailure{404}) {
			a.Warnings = append(a.Warnings, "Could not check whether this index exists.")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d := obj(v)
	if d["name"] != c.target {
		return false, errors.New("The returned definition names another index.")
	}
	put(c.resolved, "etag", d["@odata.etag"])
	if c.tool == drop {
		if stats, err := c.fetch(azurePath(c) + "/stats" + azureAPI); err == nil && obj(stats)["documentCount"] != nil {
			a.Fields = append(a.Fields, gpp.ActionField{Label: "Documents", Value: fmt.Sprint(obj(stats)["documentCount"])})
		}
		return false, nil
	}
	if obj(d["encryptionKey"]) != nil || len(arr(obj(d["vectorSearch"])["vectorizers"])) != 0 {
		return false, errors.New("Cannot add fields without discarding encryption or vectorizer credentials.")
	}
	existing := arr(d["fields"])
	if existing == nil {
		return false, errors.New("Expected an index definition with fields.")
	}
	for _, f := range arr(obj(c.spec["settings"])["fields"]) {
		if slices.ContainsFunc(existing, func(x any) bool { return obj(x)["name"] == obj(f)["name"] }) {
			return false, errors.New("Cannot add an existing field.")
		}
	}
	delete(d, "@odata.context")
	delete(d, "@odata.etag")
	c.resolved["definition"] = d
	return false, nil
}
func azureField(f object, key bool) object {
	kind := map[string]string{"integer": "Edm.Int64", "number": "Edm.Double", "boolean": "Edm.Boolean", "date": "Edm.DateTimeOffset", "string": "Edm.String", "string[]": "Collection(Edm.String)"}[str(f["type"])]
	field := object{"name": f["name"], "type": kind, "searchable": flag(f["search"]), "filterable": key || flag(f["filter"]), "sortable": flag(f["sort"]), "facetable": flag(f["facet"]), "retrievable": true}
	if key {
		field["key"] = true
	}
	return field
}
func azureRequest(c *call) (request, error) {
	r := request{url: c.base + azurePath(c) + azureAPI, headers: http.Header{}}
	if tag := str(c.resolved["etag"]); tag != "" {
		r.headers.Set("If-Match", tag)
	}
	switch c.tool {
	case updateShared:
		return azureMapRequest(c)
	case create:
		key := c.spec["primaryKey"]
		fields := arr(c.spec["fields"])
		var result rows
		if !slices.ContainsFunc(fields, func(v any) bool { return obj(v)["name"] == key }) {
			result = append(result, azureField(object{"name": key, "type": "string"}, true))
		}
		for _, f := range fields {
			result = append(result, azureField(obj(f), obj(f)["name"] == key))
		}
		r.method = "POST"
		r.url = c.base + "/indexes" + azureAPI
		r.body = object{"name": c.target, "fields": result}
	case drop:
		r.method = "DELETE"
	case settings:
		d := maps.Clone(obj(c.resolved["definition"]))
		if d["name"] != c.target {
			return request{}, errors.New("Read the index definition before adding fields.")
		}
		fields := slices.Clone(arr(d["fields"]))
		for _, f := range arr(obj(c.spec["settings"])["fields"]) {
			fields = append(fields, azureField(obj(f), false))
		}
		d["fields"] = fields
		r.method = "PUT"
		r.headers.Set("Prefer", "return=representation")
		r.body = d
	default:
		key := str(c.resolved["idField"])
		if !c.field.MatchString(key) {
			return request{}, errors.New("Invalid key field.")
		}
		var items rows
		for _, id := range c.ids {
			items = append(items, object{"@search.action": "delete", key: fmt.Sprint(id)})
		}
		action := "upload"
		if c.op == "merge" {
			action = "mergeOrUpload"
		}
		for _, item := range c.docs {
			doc := object{"@search.action": action}
			for k, v := range obj(item) {
				if !strings.HasPrefix(k, "@") {
					doc[k] = v
				}
			}
			doc[key] = fmt.Sprint(doc[key])
			items = append(items, doc)
		}
		r.method = "POST"
		r.url = c.base + azurePath(c) + "/docs/index" + azureAPI
		r.body = object{"value": items}
	}
	return r, nil
}
func azureChanged(c *call, v any) (object, error) {
	out := changeResult(c)
	out["applied"] = true
	switch c.tool {
	case create:
		out["key"] = c.spec["primaryKey"]
	case settings:
		var names []string
		for _, f := range arr(obj(c.spec["settings"])["fields"]) {
			names = append(names, str(obj(f)["name"]))
		}
		out["added"] = names
	case index, remove:
		ok := 0
		var failures rows
		items := arr(obj(v)["value"])
		if len(items) != len(c.ids)+len(c.docs) {
			return nil, errors.New("Incomplete Azure AI Search results. Check documents before retrying.")
		}
		for _, item := range items {
			if flag(obj(item)["status"]) {
				ok++
			} else {
				failures = append(failures, object{"id": obj(item)["key"], "status": obj(item)["statusCode"], "error": store.BatchError(str(obj(item)["errorMessage"]), c.writeCredential, "Azure AI Search rejected this document.")})
			}
		}
		if ok == 0 {
			return nil, errors.New("Azure AI Search confirmed no document changes.")
		}
		if len(failures) > 0 {
			out["failed"] = failures
		}
		if c.tool == remove {
			out["deleted"] = ok
		} else {
			out["indexed"] = ok
		}
	case updateShared:
		if c.spec["value"] == nil && c.responseStatus != 204 || c.spec["value"] != nil && c.responseStatus != 200 && c.responseStatus != 201 {
			return nil, errors.New("Azure AI Search did not confirm the synonym change.")
		}
		out = object{"name": c.spec["name"], "applied": true}
	}
	return out, nil
}
