package vector

import (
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
)

var (
	qdrantUUID  = regexp.MustCompile("(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$")
	qdrantField = regexp.MustCompile(`^[A-Za-z0-9_-]+(\[\])?(\.[A-Za-z0-9_-]+(\[\])?)*$`)
)
var qdrant = store{
	name: "Qdrant", noun: "collection", port: 6333, paths: []string{"/collections"}, metadata: true,
	validName: func(s string) bool {
		return validText(s, 255) && s != "." && s != ".." && !strings.ContainsAny(s, "/\\")
	},
	validID: func(v any) bool {
		return integer(v) && !strings.HasPrefix(fmt.Sprint(v), "-") || qdrantUUID.MatchString(str(v))
	},
	validFilter: func(n condition) bool { return qdrantField.MatchString(n.Field) },
	validate: func(c *call) error {
		if c.tool == query && c.args["text"] != nil {
			return unsupported("Qdrant searches by vector or by point id.")
		}
		if c.tool == create && c.args["dimension"] == nil {
			return unsupported("Qdrant needs the dimension of the new collection's vectors.")
		}
		return nil
	},
	validateRecord: func(r object) error {
		if r["document"] != nil {
			return errors.New("Store text as Qdrant payload metadata.")
		}
		return nil
	},
	auth: func(c *call, shown bool) (http.Header, error) {
		if obj(c.cfg["auth"])["method"] == "none" {
			return nil, nil
		}
		return c.header(shown, "api-key", "", "/auth/apiKey")
	},
	collections: func(c *call) (rows, error) {
		data, err := c.fetch("/collections")
		if err != nil {
			return nil, err
		}
		var out rows
		for _, coll := range arr(obj(obj(data)["result"])["collections"]) {
			m := obj(coll)
			if m == nil {
				continue
			}
			if len(out) > maxListed {
				break
			}
			out = append(out, object{"name": str(m["name"])})
		}
		return out, nil
	},
	describe: qdrantDescribe, read: qdrantRead,
	exists: func(c *call) (bool, error) { return c.found(qdrantPath(c)) },
	matching: func(c *call) (string, error) {
		data, err := c.post(qdrantPath(c)+"/points/count", object{"filter": qdrantFilter(c.filter), "exact": true})
		if err != nil {
			return "", err
		}
		if n := obj(obj(data)["result"])["count"]; number(n) {
			return fmt.Sprint(n), nil
		}
		return "Not counted", nil
	},
	mutation: qdrantRequest, changed: qdrantChanged,
	test: func(c *call) gpp.TestResult {
		start := time.Now()
		data, err := c.fetch("/")
		if err != nil {
			return failed(err)
		}
		version := str(obj(data)["version"])
		if version == "" || !strings.Contains(strings.ToLower(str(obj(data)["title"])), "qdrant") {
			return testFailure("qdrant.not-qdrant", "Check the URL. Qdrant's REST port is 6333.")
		}
		user := "API key"
		open := obj(c.cfg["auth"])["method"] == "none"
		if open {
			user = "no credentials"
		}
		return c.checkList(start, "Qdrant "+version, user, "", open)
	},
	details: func(c *call) object {
		return object{"ids": "Unsigned integers or UUIDs", "search": "By vector or by the id of a stored point; vectorName picks a named vector"}
	},
}

func qdrantPath(c *call) string { return "/collections/" + url.PathEscape(c.target) }
func qdrantDescribe(c *call) (object, error) {
	data, err := c.fetch(qdrantPath(c))
	if err != nil {
		return nil, err
	}
	result := obj(obj(data)["result"])
	out := object{"name": c.target, "status": str(result["status"]), "filters": "Any payload key; Qdrant filters indexed keys fast and others by scanning."}
	put(out, "records", result["points_count"])
	params := obj(obj(result["config"])["params"])
	vector := func(v object) object { return object{"dimension": v["size"], "metric": str(v["distance"])} }
	vectors := obj(params["vectors"])
	if vectors["size"] != nil {
		out["vector"] = vector(vectors)
	} else {
		named := object{}
		for _, k := range firstKeys(vectors, maxListed+1) {
			if len(named) == maxListed {
				addNote(out, c.describeCut("named vectors"))
				break
			}
			named[k] = vector(obj(vectors[k]))
		}
		out["vectors"] = named
	}
	if sparse := obj(params["sparse_vectors"]); len(sparse) > 0 {
		out["sparseVectors"] = slices.Sorted(maps.Keys(sparse))
	}
	indexed := object{}
	for k, v := range obj(result["payload_schema"]) {
		indexed[k] = str(obj(v)["data_type"])
	}
	out["indexedPayload"] = indexed
	return out, nil
}
func qdrantRead(c *call) (rows, string, error) {
	vectors := flag(c.args["includeVectors"])
	path := qdrantPath(c) + "/points"
	b := object{"with_payload": true, "with_vector": vectors}
	if len(c.ids) > 0 {
		b["ids"] = c.ids
	} else {
		b["limit"] = c.limit
		if c.filter != nil {
			b["filter"] = qdrantFilter(c.filter)
		}
		if c.tool == query {
			path += "/query"
			put(b, "query", c.args["vector"])
			put(b, "query", c.args["id"])
			put(b, "using", c.args["vectorName"])
		} else {
			path += "/scroll"
			if cursor := str(c.args["cursor"]); cursor != "" {
				if qdrantUUID.MatchString(cursor) {
					b["offset"] = cursor
				} else if n, err := strconv.ParseUint(cursor, 10, 63); err == nil && len(cursor) <= 19 {
					b["offset"] = n
				} else {
					return nil, "", errors.New("Invalid Qdrant cursor.")
				}
			}
		}
	}
	response, err := c.post(path, b)
	if err != nil {
		return nil, "", err
	}
	result := obj(response)["result"]
	items := arr(result)
	cursor := ""
	if len(c.ids) == 0 {
		items = arr(obj(result)["points"])
		if next := obj(result)["next_page_offset"]; next != nil && c.tool == get {
			cursor = fmt.Sprint(next)
		}
	}
	var out rows
	for _, p := range items {
		m := obj(p)
		if m == nil {
			continue
		}
		if c.full(len(out)) {
			break
		}
		payload := obj(m["payload"])
		if payload == nil {
			payload = object{}
		}
		row := object{"id": m["id"], "metadata": payload}
		put(row, "score", m["score"])
		if vectors {
			put(row, "vector", m["vector"])
		}
		out = append(out, row)
	}
	return out, cursor, nil
}
func qdrantFilter(n *condition) object {
	if len(n.Children) == 0 {
		return object{"must": rows{qdrantClause(n)}}
	}
	key := "must"
	if n.Op == "$or" {
		key = "should"
	}
	parts := rows{}
	for _, child := range n.Children {
		parts = append(parts, qdrantClause(child))
	}
	return object{key: parts}
}
func qdrantClause(n *condition) object {
	if len(n.Children) > 0 {
		return qdrantFilter(n)
	}
	item := object{"key": n.Field}
	switch n.Op {
	case "$eq", "$ne":
		if number(n.Value) && !integer(n.Value) {
			item["range"] = object{"gte": n.Value, "lte": n.Value}
		} else {
			item["match"] = object{"value": n.Value}
		}
		if n.Op == "$ne" {
			return object{"must_not": rows{item}}
		}
	case "$in", "$nin":
		key := "any"
		if n.Op == "$nin" {
			key = "except"
		}
		item["match"] = object{key: n.Value}
	case "$exists":
		empty := object{"is_empty": item}
		if flag(n.Value) {
			return object{"must_not": rows{empty}}
		}
		return empty
	default:
		item["range"] = object{n.Op[1:]: n.Value}
	}
	return item
}
func qdrantRequest(c *call) (request, error) {
	path := c.base + qdrantPath(c)
	switch c.op {
	case "create":
		distance := map[string]string{"cosine": "Cosine", "dot": "Dot", "euclidean": "Euclid"}[str(c.args["metric"])]
		return request{"PUT", path, object{"vectors": object{"size": c.args["dimension"], "distance": distance}}}, nil
	case "drop":
		return request{"DELETE", path, nil}, nil
	case "delete":
		return request{"POST", path + "/points/delete?wait=true", object{"points": c.ids}}, nil
	case "deleteWhere":
		return request{"POST", path + "/points/delete?wait=true", object{"filter": qdrantFilter(c.filter)}}, nil
	case "metadata":
		return request{"POST", path + "/points/payload?wait=true", object{"points": []any{c.args["id"]}, "payload": c.args["metadata"]}}, nil
	default:
		var points rows
		for _, item := range c.records {
			r := obj(item)
			p := object{"id": r["id"], "payload": object{}}
			put(p, "vector", r["vector"])
			put(p, "payload", r["metadata"])
			points = append(points, p)
		}
		return request{"PUT", path + "/points?wait=true", object{"points": points}}, nil
	}
}
func qdrantChanged(c *call, v any) (object, error) {
	result := obj(v)["result"]
	if result == nil {
		return nil, errors.New("No Qdrant operation result. Check the outcome before retrying.")
	}
	if c.tool == create || c.tool == drop {
		key := "created"
		if c.tool == drop {
			key = "deleted"
		}
		out := object{key: flag(result)}
		if !flag(result) {
			out["note"] = "Qdrant answered that it " + key + " nothing."
		}
		return out, nil
	}
	status := str(obj(result)["status"])
	out := object{"status": status}
	put(out, "operation", obj(result)["operation_id"])
	switch c.op {
	case "metadata":
		out["accepted"] = true
	case "deleteWhere":
		out["note"] = "Qdrant deleted the points that matched without saying how many."
	case "delete":
		out["deleted"] = c.size()
	default:
		out["upserted"] = c.size()
	}
	if status != "completed" {
		out["note"] = "Qdrant accepted the change but hadn't applied it when it answered (" + status + ")."
	}
	return out, nil
}
