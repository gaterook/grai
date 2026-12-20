package vector

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	checks "github.com/gaterook/grai/workers/internal/store"
)

var (
	weavClass    = regexp.MustCompile(`^[A-Z][_0-9A-Za-z]{0,254}$`)
	weavProperty = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]{0,230}$`)
	weavPlain    = regexp.MustCompile(`^(text|string|int|number|boolean|date|uuid)(\[\])?$`)
)
var weaviate = store{
	name: "Weaviate", noun: "collection", namespace: "tenant", port: 8080, paths: []string{"/v1"},
	validName: weavClass.MatchString, validID: func(v any) bool { return uuid.MatchString(str(v)) },
	validFilter: func(n condition) bool { return weavProperty.MatchString(n.Field) },
	validate: func(c *call) error {
		if c.tool == create && c.args["dimension"] != nil {
			return unsupported("Weaviate takes the dimension from the first object.")
		}
		return nil
	},
	validateRecord: func(r object) error {
		if r["document"] != nil {
			return errors.New("Store Weaviate text in metadata.")
		}
		for field := range obj(r["metadata"]) {
			if !weavProperty.MatchString(field) {
				return errors.New("Invalid Weaviate property name.")
			}
		}
		return nil
	},
	auth: func(c *call, shown bool) (http.Header, error) {
		if obj(c.cfg["auth"])["method"] == "none" {
			return nil, nil
		}
		return c.header(shown, "Authorization", "Bearer ", "/auth/apiKey")
	},
	collections: weavCollections, describe: weavDescribe, read: weavRead,
	exists: func(c *call) (bool, error) { return c.found("/v1/schema/" + c.target) },
	resolve: func(c *call, live bool) (object, error) {
		if c.op != "deleteWhere" || !live {
			return object{}, nil
		}
		s, err := weavSchemaFor(c)
		if err != nil {
			return nil, err
		}
		types := object{}
		var collect func(*condition)
		collect = func(n *condition) {
			put(types, n.Field, s.types[n.Field])
			for _, child := range n.Children {
				collect(child)
			}
		}
		collect(c.filter)
		return object{"types": types}, nil
	},
	matching: func(c *call) (string, error) {
		n, err := weavCount(c, obj(c.resolved["types"]))
		if err != nil {
			return "", err
		}
		if !number(n) {
			return "Not counted", nil
		}
		return fmt.Sprint(n), nil
	},
	mutation: weavRequest, changed: weavChanged,
	test: func(c *call) gpp.TestResult {
		start := time.Now()
		meta, err := c.fetch("/v1/meta")
		if err != nil {
			return failed(err)
		}
		version := str(obj(meta)["version"])
		if version == "" {
			return testFailure("weaviate.not-weaviate", "The server did not identify itself as Weaviate.")
		}
		open := obj(c.cfg["auth"])["method"] == "none"
		user := "API key"
		if open {
			user = "no credentials"
		}
		result := c.checkList(start, "Weaviate "+version, user, "", open)
		if result.OK && !open {
			own, _ := c.fetch("/v1/users/own-info")
			result.Identity = text(obj(own)["username"], user)
			result.Hints = append(result.Hints, gpp.TestHint{Severity: "INFO", Field: "/auth/apiKey", Code: "weaviate.read-only-key", Text: "Use a read-only role unless agents should upsert and delete."})
		}
		return result
	},
	details: func(c *call) object {
		return object{"ids": "UUIDs", "search": "By vector (nearVector), by the id of a stored object (nearObject), or by text: semantic with a vectorizer, keyword (BM25), hybrid"}
	},
}

type weavSchema struct {
	plain, named      []string
	types             object
	vectorizer, multi bool
}

func weavSchemaFor(c *call) (weavSchema, error) {
	if c.schema == nil {
		v, err := c.fetch("/v1/schema/" + c.target)
		if err != nil {
			return weavSchema{}, err
		}
		c.schema = obj(v)
	}
	return weavParse(c.schema), nil
}
func weavParse(d object) weavSchema {
	s := weavSchema{types: object{}, vectorizer: text(d["vectorizer"], "none") != "none", multi: flag(obj(d["multiTenancyConfig"])["enabled"])}
	for _, p := range arr(d["properties"]) {
		name := str(obj(p)["name"])
		kind := str(at(obj(p)["dataType"], 0))
		s.types[name] = kind
		if weavPlain.MatchString(kind) && weavProperty.MatchString(name) {
			s.plain = append(s.plain, name)
		}
	}
	for k, v := range obj(d["vectorConfig"]) {
		if weavProperty.MatchString(k) {
			s.named = append(s.named, k)
		}
		if m := obj(obj(v)["vectorizer"]); len(m) > 0 && m["none"] == nil {
			s.vectorizer = true
		}
	}
	slices.Sort(s.named)
	return s
}
func weavCollections(c *call) (rows, error) {
	data, err := c.fetch("/v1/schema")
	if err != nil {
		return nil, err
	}
	var out rows
	for _, item := range arr(obj(data)["classes"]) {
		d := obj(item)
		if d == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		s := weavParse(d)
		row := object{"name": str(d["class"]), "properties": len(s.types), "vectorizer": s.vectorizer}
		if len(s.named) > 0 {
			row["namedVectors"] = s.named
		}
		if s.multi {
			row["multiTenant"] = true
		}
		out = append(out, row)
	}
	return out, nil
}
func weavDescribe(c *call) (object, error) {
	s, err := weavSchemaFor(c)
	if err != nil {
		return nil, err
	}
	d := c.schema
	out := object{"name": c.target, "textSearch": "keyword (BM25) only: no vectorizer embeds text"}
	put(out, "description", d["description"])
	props := rows{}
	for _, p := range arr(d["properties"]) {
		if obj(p) == nil {
			continue
		}
		if len(props) == maxListed {
			addNote(out, c.describeCut("properties"))
			break
		}
		name := str(obj(p)["name"])
		kind := str(s.types[name])
		row := object{"name": name, "type": kind}
		if !weavPlain.MatchString(kind) {
			row["returned"] = false
		}
		props = append(props, row)
	}
	out["properties"] = props
	if s.vectorizer {
		out["textSearch"] = "semantic (nearText), keyword (BM25) and hybrid"
	}
	if len(s.named) == 0 {
		out["vectorizer"] = text(d["vectorizer"], "none")
		out["distance"] = str(obj(d["vectorIndexConfig"])["distance"])
	} else {
		out["vectorizer"] = text(d["vectorizer"], "named vectors")
		named := object{}
		configs := obj(d["vectorConfig"])
		for _, k := range firstKeys(configs, maxListed+1) {
			if len(named) == maxListed {
				addNote(out, c.describeCut("named vectors"))
				break
			}
			v := configs[k]
			data := object{"distance": str(obj(obj(v)["vectorIndexConfig"])["distance"])}
			if keys := slices.Sorted(maps.Keys(obj(obj(v)["vectorizer"]))); len(keys) > 0 {
				data["vectorizer"] = keys[0]
			}
			named[k] = data
		}
		out["namedVectors"] = named
	}
	if s.multi {
		out["multiTenant"] = true
		data, err := c.fetch("/v1/schema/" + c.target + "/tenants")
		if err != nil {
			out["tenants"] = "Not readable: " + err.Error()
		} else {
			tenants := rows{}
			for _, v := range arr(data) {
				if len(tenants) == 100 {
					out["tenantsTruncated"] = true
					break
				}
				tenants = append(tenants, object{"name": str(obj(v)["name"]), "status": str(obj(v)["activityStatus"])})
			}
			out["tenants"] = tenants
		}
	} else if n, err := weavCount(c, s.types); err == nil && number(n) {
		out["records"] = n
	}
	return out, nil
}

// Build one typed filter for both paths. The GraphQL encoding uses enum
// operators and list values. The REST batch API uses value*Array fields.
func weavWhere(n *condition, types object) (object, error) {
	op := map[string]string{"$and": "And", "$or": "Or", "$eq": "Equal", "$ne": "NotEqual", "$gt": "GreaterThan", "$gte": "GreaterThanEqual", "$lt": "LessThan", "$lte": "LessThanEqual", "$exists": "IsNull", "$in": "ContainsAny", "$nin": "ContainsAny"}[n.Op]
	out := object{"operator": op}
	if len(n.Children) > 0 {
		parts := rows{}
		for _, child := range n.Children {
			part, err := weavWhere(child, types)
			if err != nil {
				return nil, err
			}
			parts = append(parts, part)
		}
		out["operands"] = parts
		return out, nil
	}
	out["path"] = []string{n.Field}
	if n.Op == "$exists" {
		out["valueBoolean"] = !flag(n.Value)
		return out, nil
	}
	values := arr(n.Value)
	if values == nil {
		values = []any{n.Value}
	}
	kind := strings.TrimSuffix(str(types[n.Field]), "[]")
	if n.Field == "id" {
		kind = "uuid"
	}
	if kind == "" {
		kind = scalar(values[0])
		if kind == "bool" {
			kind = "boolean"
		} else if integer(values[0]) {
			kind = "int"
		}
	}
	key := "valueText"
	rendered := []any{}
	for _, v := range values {
		valid := false
		switch kind {
		case "int":
			key = "valueInt"
			valid = integer(v)
		case "number":
			key = "valueNumber"
			valid = number(v)
			if integer(v) {
				v = json.Number(fmt.Sprint(v) + ".0")
			}
		case "boolean":
			key = "valueBoolean"
			_, valid = v.(bool)
		default:
			_, valid = v.(string)
			if kind == "date" {
				key = "valueDate"
			}
		}
		if !valid {
			return nil, refused{"bad-filter", "Filter value does not match the Weaviate property type.", ""}
		}
		rendered = append(rendered, v)
	}
	if arr(n.Value) != nil {
		out[key+"Array"] = rendered
	} else {
		out[key] = rendered[0]
	}
	if n.Op == "$nin" {
		return object{"operator": "Not", "operands": rows{out}}, nil
	}
	return out, nil
}
func weavGraphFilter(where object) string {
	op := str(where["operator"])
	if children, ok := where["operands"].(rows); ok {
		var parts []string
		for _, child := range children {
			parts = append(parts, weavGraphFilter(child))
		}
		return "{operator: " + op + ", operands: [" + strings.Join(parts, ", ") + "]}"
	}
	for key, v := range where {
		if strings.HasPrefix(key, "value") {
			return "{path: " + string(raw(where["path"])) + ", operator: " + op + ", " + strings.TrimSuffix(key, "Array") + ": " + string(raw(v)) + "}"
		}
	}
	return ""
}
func weavGraph(c *call, query, root string) ([]any, error) {
	response, err := c.post("/v1/graphql", object{"query": query})
	if err != nil {
		return nil, err
	}
	if len(arr(obj(response)["errors"])) > 0 {
		return nil, refused{"bad-argument", "Weaviate refused the GraphQL query.", ""}
	}
	return arr(obj(obj(obj(response)["data"])[root])[c.target]), nil
}
func weavArgs(c *call, parts []string) string {
	if c.ns != "" {
		parts = append(parts, "tenant: "+string(raw(c.ns)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}
func weavCount(c *call, types object) (any, error) {
	var parts []string
	if c.filter != nil {
		w, err := weavWhere(c.filter, types)
		if err != nil {
			return nil, err
		}
		parts = append(parts, "where: "+weavGraphFilter(w))
	}
	objects, err := weavGraph(c, "{ Aggregate { "+c.target+weavArgs(c, parts)+" { meta { count } } } }", "Aggregate")
	if err != nil || len(objects) == 0 {
		return nil, err
	}
	return obj(obj(objects[0])["meta"])["count"], nil
}
func (s weavSchema) near(a object) (string, string, error) {
	target := ""
	mode := strings.ToLower(str(a["textMode"]))
	if name := str(a["vectorName"]); name != "" {
		if !slices.Contains(s.named, name) {
			return "", "", errors.New("Unknown named vector.")
		}
		target = ", targetVectors: [" + string(raw(name)) + "]"
	} else if len(s.named) > 1 && (a["vector"] != nil || a["text"] != nil && mode != "keyword") {
		return "", "", errors.New("Choose a vectorName.")
	}
	switch {
	case a["vector"] != nil:
		return "nearVector: {vector: " + string(raw(a["vector"])) + target + "}", "distance", nil
	case a["id"] != nil:
		return "nearObject: {id: " + string(raw(a["id"])) + target + "}", "distance", nil
	case mode == "keyword":
		return "bm25: {query: " + string(raw(a["text"])) + "}", "score", nil
	case !s.vectorizer:
		return "", "", errors.New("No text vectorizer. Use keyword mode or supply a vector.")
	case mode == "hybrid":
		return "hybrid: {query: " + string(raw(a["text"])) + target + "}", "score", nil
	default:
		return "nearText: {concepts: [" + string(raw(a["text"])) + "]" + target + "}", "distance", nil
	}
}
func weavIDs(ids []any) object {
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = strings.ToLower(str(id))
	}
	return object{"path": []string{"id"}, "operator": "ContainsAny", "valueTextArray": values}
}
func weavRead(c *call) (rows, string, error) {
	s, err := weavSchemaFor(c)
	if err != nil {
		return nil, "", err
	}
	var parts []string
	extra := "id"
	limit := c.limit
	skip := 0
	if c.tool == query {
		near, score, err := s.near(c.args)
		if err != nil {
			return nil, "", err
		}
		parts = append(parts, near)
		extra += " " + score
	}
	if len(c.ids) > 0 {
		parts = append(parts, "where: "+weavGraphFilter(weavIDs(c.ids)))
		limit = len(c.ids)
	} else if c.filter != nil {
		w, err := weavWhere(c.filter, s.types)
		if err != nil {
			return nil, "", err
		}
		parts = append(parts, "where: "+weavGraphFilter(w))
		if c.tool == get {
			skip, err = offset(c.args["cursor"])
			if err != nil || len(str(c.args["cursor"])) > 5 || skip+limit > 10000 {
				return nil, "", errors.New("Invalid cursor or Weaviate 10,000 object window exceeded.")
			}
			if skip > 0 {
				parts = append(parts, "offset: "+strconv.Itoa(skip))
			}
		}
	} else if cursor := str(c.args["cursor"]); cursor != "" && c.tool == get {
		if !uuid.MatchString(cursor) {
			return nil, "", errors.New("Invalid Weaviate cursor.")
		}
		parts = append(parts, "after: "+string(raw(cursor)))
	}
	parts = append(parts, "limit: "+strconv.Itoa(limit))
	vectors := flag(c.args["includeVectors"])
	if vectors {
		if len(s.named) == 0 {
			extra += " vector"
		} else {
			extra += " vectors { " + strings.Join(s.named, " ") + " }"
		}
	}
	selection := "{ " + strings.Join(s.plain, " ") + " _additional { " + extra + " } }"
	objects, err := weavGraph(c, "{ Get { "+c.target+weavArgs(c, parts)+" "+selection+" } }", "Get")
	if err != nil {
		return nil, "", err
	}
	var out rows
	for _, item := range objects {
		o := obj(item)
		if o == nil {
			continue
		}
		if c.full(len(out)) {
			break
		}
		add := obj(o["_additional"])
		m := object{}
		for k, v := range o {
			if k != "_additional" {
				put(m, k, v)
			}
		}
		row := object{"id": add["id"], "metadata": m}
		for _, key := range []string{"distance", "score", "certainty"} {
			if v := add[key]; v != nil {
				if s := str(v); s != "" {
					if parsed, err := decode([]byte(s)); err == nil && number(parsed) {
						v = parsed
					}
				}
				row["score"] = v
				row["scoreKind"] = key
				break
			}
		}
		if vectors {
			put(row, "vector", add["vectors"])
			put(row, "vector", add["vector"])
		}
		out = append(out, row)
	}
	cursor := ""
	if c.tool == get && len(c.ids) == 0 && len(out) == limit {
		if c.filter == nil {
			cursor = str(out[len(out)-1]["id"])
		} else if skip+2*limit <= 10000 {
			cursor = strconv.Itoa(skip + limit)
		}
	}
	return out, cursor, nil
}
func weavRequest(c *call) (request, error) {
	base := c.base + "/v1"
	path := base + "/batch/objects"
	switch c.op {
	case "create":
		metric := str(c.args["metric"])
		if metric == "euclidean" {
			metric = "l2-squared"
		}
		return request{"POST", base + "/schema", object{"class": c.target, "vectorizer": "none", "vectorIndexConfig": object{"distance": metric}}}, nil
	case "drop":
		return request{"DELETE", base + "/schema/" + c.target, nil}, nil
	case "delete", "deleteWhere":
		where := weavIDs(c.ids)
		output := "verbose"
		if c.filter != nil {
			var err error
			where, err = weavWhere(c.filter, obj(c.resolved["types"]))
			if err != nil {
				return request{}, err
			}
			output = "minimal"
		}
		if c.ns != "" {
			path += "?tenant=" + url.QueryEscape(c.ns)
		}
		return request{"DELETE", path, object{"match": object{"class": c.target, "where": where}, "output": output, "dryRun": false}}, nil
	default:
		var objects rows
		for _, item := range c.records {
			r := obj(item)
			o := object{"class": c.target, "id": strings.ToLower(str(r["id"])), "properties": object{}}
			put(o, "properties", r["metadata"])
			if v := r["vector"]; obj(v) != nil {
				o["vectors"] = v
			} else {
				put(o, "vector", v)
			}
			if c.ns != "" {
				o["tenant"] = c.ns
			}
			objects = append(objects, o)
		}
		return request{"POST", path, object{"objects": objects}}, nil
	}
}
func weavChanged(c *call, v any) (object, error) {
	out := object{}
	var failures rows
	fail := func(id any, result object, fallback string) {
		message := text(obj(at(obj(result["errors"])["error"], 0))["message"], str(result["status"]))
		failures = append(failures, object{"id": id, "error": checks.BatchError(message, c.writeCredential, fallback)})
	}
	switch c.op {
	case "create":
		out["created"] = true
	case "drop":
		out["deleted"] = true
	case "delete", "deleteWhere":
		results := obj(obj(v)["results"])
		if results == nil {
			return nil, errors.New("Missing batch result. Check the store before retrying.")
		}
		// Weaviate sends each count as a JSON integer. Anything else reads as
		// 0, and is not formatted to find out, so a hostile count costs
		// nothing.
		value := func(key string) int { i, _ := whole(results[key]); return i }
		matched, limit, deleted, failed := value("matches"), value("limit"), value("successful"), value("failed")
		if c.op == "deleteWhere" && results["limit"] == nil {
			limit = 10000
		}
		// A delete by ids lists at most one object for each id (output verbose).
		// A delete by filter deletes at most its limit of objects, though more
		// may match, and lists only those it failed to delete (output minimal),
		// so it lists at most its limit. An answer that lists more objects does
		// not describe this change. Each failure becomes a row, and an answer
		// within the write cap can list hundreds of thousands of tiny objects,
		// so the rows stop at maxListed.
		most := c.size()
		if c.op == "deleteWhere" {
			most = limit
		}
		listed, cut := 0, false
		for _, item := range arr(results["objects"]) {
			o := obj(item)
			if o == nil {
				continue
			}
			if listed++; listed > most {
				return nil, errUnknownOutcome
			}
			if o["status"] == "SUCCESS" {
				continue
			}
			if len(failures) == maxListed {
				cut = true
				continue
			}
			fail(o["id"], o, "Object deletion failed.")
		}
		out["matched"] = matched
		// An answer without a count of the objects it deleted leaves the count
		// out rather than 0, so that a summary does not claim that nothing was
		// deleted.
		if _, ok := whole(results["successful"]); ok {
			out["deleted"] = deleted
		}
		if c.op == "deleteWhere" {
			if failed > 0 && deleted == 0 {
				return nil, errors.New("Weaviate refused to delete every matching object.")
			}
			if failed > 0 {
				out["failedCount"] = failed
			}
			if limit > 0 && matched >= limit {
				addNote(out, fmt.Sprintf("Weaviate deletes at most %d objects per request, so more may match: run the same delete again for the rest.", limit))
			}
			if cut {
				addNote(out, fmt.Sprintf("Weaviate listed more than %d objects it could not delete; only the first %d are shown.", maxListed, maxListed))
			}
		} else if matched < c.size() {
			out["note"] = fmt.Sprintf("%d ids matched no object.", c.size()-matched)
		}
	default:
		if arr(v) == nil || len(arr(v)) != len(c.records) {
			return nil, errors.New("Incomplete upsert result. Check the store before retrying.")
		}
		ok := 0
		for _, item := range arr(v) {
			result := obj(obj(item)["result"])
			if len(arr(obj(result["errors"])["error"])) > 0 || result["status"] == "FAILED" {
				fail(obj(item)["id"], result, "Object upsert failed.")
			} else {
				ok++
			}
		}
		if ok == 0 && len(failures) > 0 {
			return nil, errors.New("Weaviate refused every object.")
		}
		out["upserted"] = ok
	}
	if len(failures) > 0 {
		out["failed"] = failures
	}
	return out, nil
}
