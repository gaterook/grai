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

const pineVersion = "2025-10"

var (
	pineName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,43}[a-z0-9])?$`)
	pineHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}\.svc\.[a-z0-9][a-z0-9.-]{0,127}\.pinecone\.io$`)
)
var pinecone = store{
	name: "Pinecone", noun: "index", namespace: "namespace", endpoint: "https://api.pinecone.io", metadata: true,
	validName: pineName.MatchString, validID: func(v any) bool { return str(v) != "" }, validFilter: func(n condition) bool { return !strings.HasPrefix(n.Field, "$") },
	validate: func(c *call) error {
		a := c.args
		if c.tool == query && (a["vectorName"] != nil || a["text"] != nil && strings.EqualFold(str(a["textMode"]), "hybrid")) {
			return unsupported("Pinecone takes one vector, id or text without hybrid mode.")
		}
		if c.tool == create && (a["dimension"] == nil || a["cloud"] == nil || a["region"] == nil) {
			return unsupported("A serverless Pinecone index needs a dimension, cloud and region.")
		}
		if c.ns == "." || c.ns == ".." {
			return errors.New("Invalid namespace.")
		}
		return nil
	},
	validateRecord: func(r object) error {
		if obj(r["vector"]) != nil {
			return errors.New("Pinecone expects one vector.")
		}
		if len(raw(r["metadata"])) > 40<<10 {
			return errors.New("Pinecone accepts at most 40 KiB of metadata.")
		}
		for _, v := range obj(r["metadata"]) {
			switch v.(type) {
			case bool, string:
				continue
			case []any:
				for _, item := range arr(v) {
					if _, ok := item.(string); !ok {
						return errors.New("Pinecone metadata arrays contain only text.")
					}
				}
			default:
				if !number(v) {
					return errors.New("Pinecone expects flat metadata.")
				}
			}
		}
		return nil
	},
	auth: func(c *call, shown bool) (http.Header, error) {
		h, err := c.header(shown, "Api-Key", "", "/apiKey")
		if err != nil {
			return nil, err
		}
		h.Set("X-Pinecone-API-Version", pineVersion)
		return h, nil
	},
	collections: pineCollections, describe: pineDescribe, read: pineRead, exists: func(c *call) (bool, error) { return c.found("/indexes/" + c.target) },
	resolve: pineResolve,
	matching: func(c *call) (string, error) {
		if obj(c.schema["spec"])["pod"] == nil {
			return "Serverless indexes do not count by filter.", nil
		}
		v, err := c.send(request{"POST", "https://" + str(c.resolved["host"]) + "/describe_index_stats", object{"filter": c.filter.Mongo()}}, false)
		if err != nil {
			return "", err
		}
		n := obj(obj(obj(v)["namespaces"])[c.ns])["vectorCount"]
		if n == nil {
			return "0", nil
		}
		return fmt.Sprint(n), nil
	},
	mutation: pineRequest, changed: pineChanged,
	test: func(c *call) gpp.TestResult {
		result := c.checkList(time.Now(), "Pinecone", "API key", "", false)
		if result.OK {
			result.Checks = result.Checks[1:]
			result.Checks[0].Name = "indexes"
			result.LatencyMs = result.Checks[0].Ms
			result.MetadataUpdate = raw(object{"serverVersion": "Pinecone", "apiVersion": pineVersion})
			result.Hints = append(result.Hints, gpp.TestHint{Severity: "INFO", Field: "/apiKey", Code: "pinecone.read-only-key", Text: "Use ControlPlaneViewer and DataPlaneViewer roles unless the agent needs to write."})
		}
		return result
	},
	details: func(c *call) object {
		return object{"ids": "Text", "search": "By vector, by the id of a stored record, or by text on indexes with integrated embedding"}
	},
}

func pineField(d object) string {
	m := obj(obj(d["embed"])["field_map"])
	if len(m) == 1 {
		for _, v := range m {
			return str(v)
		}
	}
	return str(m["text"])
}
func pineIndex(c *call) (string, error) {
	if c.schema == nil {
		v, err := c.fetch("/indexes/" + c.target)
		if err != nil {
			return "", err
		}
		c.schema = obj(v)
	}
	// Service discovery must never redirect the API key to an arbitrary origin.
	host := strings.TrimPrefix(strings.ToLower(str(c.schema["host"])), "https://")
	if !pineHost.MatchString(host) || strings.Contains(host, "..") {
		return "", errors.New("Pinecone returned an untrusted index host.")
	}
	return host, nil
}
func pineResolve(c *call, live bool) (object, error) {
	if c.tool == create {
		return object{}, nil
	}
	if !live && c.tool != drop {
		return nil, errors.New("Prepare the action to resolve its Pinecone host.")
	}
	if !live {
		return object{}, nil
	}
	host, err := pineIndex(c)
	if err != nil {
		return nil, err
	}
	if c.tool == drop {
		if c.schema["deletion_protection"] == "enabled" {
			return nil, errors.New("Pinecone deletion protection is enabled.")
		}
		return object{}, nil
	}
	resolved := object{"host": host}
	if field := pineField(c.schema); field != "" {
		resolved["textField"] = field
	}
	return resolved, nil
}
func pineInfo(d object) object {
	out := object{"name": str(d["name"]), "metric": str(d["metric"])}
	put(out, "dimension", d["dimension"])
	put(out, "vectorType", d["vector_type"])
	return out
}
func pineCollections(c *call) (rows, error) {
	data, err := c.fetch("/indexes")
	if err != nil {
		return nil, err
	}
	var out rows
	for _, item := range arr(obj(data)["indexes"]) {
		d := obj(item)
		if d == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		o := pineInfo(d)
		o["ready"] = flag(obj(d["status"])["ready"])
		if embed := obj(d["embed"]); embed != nil {
			o["embedding"] = str(embed["model"])
		}
		out = append(out, o)
	}
	return out, nil
}
func pineDescribe(c *call) (object, error) {
	host, err := pineIndex(c)
	if err != nil {
		return nil, err
	}
	d := c.schema
	out := pineInfo(d)
	out["name"] = c.target
	out["status"] = str(obj(d["status"])["state"])
	put(out, "spec", d["spec"])
	if embed := obj(d["embed"]); embed != nil {
		info := object{"model": str(embed["model"]), "note": "vector_query takes text, and vector_upsert a document instead of a vector."}
		if field := pineField(d); field != "" {
			info["textField"] = field
		}
		out["integratedEmbedding"] = info
	}
	data, err := c.send(request{"POST", "https://" + host + "/describe_index_stats", object{}}, false)
	if err != nil {
		return nil, err
	}
	put(out, "records", obj(data)["totalVectorCount"])
	ns := object{}
	spaces := obj(obj(data)["namespaces"])
	for _, key := range slices.Sorted(maps.Keys(spaces)) {
		if len(ns) == 100 {
			out["namespacesTruncated"] = true
			break
		}
		ns[text(key, "(default)")] = obj(spaces[key])["vectorCount"]
	}
	out["namespaces"] = ns
	out["filters"] = "Metadata filters run on Pinecone; text, numbers, booleans and lists of text."
	return out, nil
}
func pineRecord(v any, score, vectors bool) object {
	d := obj(v)
	r := object{"id": d["id"], "metadata": object{}}
	if m := obj(d["metadata"]); m != nil {
		r["metadata"] = m
	}
	if score {
		put(r, "score", d["score"])
	}
	if vectors {
		if len(arr(d["values"])) > 0 {
			r["vector"] = d["values"]
		}
		put(r, "sparseVector", d["sparseValues"])
	}
	return r
}
func pineRecords(ns string) string {
	if ns == "" {
		ns = "__default__"
	}
	return "/records/namespaces/" + url.PathEscape(ns)
}
func pineRead(c *call) (rows, string, error) {
	host, err := pineIndex(c)
	if err != nil {
		return nil, "", err
	}
	data := *c
	data.base = "https://" + host
	vectors := flag(c.args["includeVectors"])
	var out rows
	if c.tool == query {
		b := object{}
		if c.filter != nil {
			b["filter"] = c.filter.Mongo()
		}
		if s := str(c.args["text"]); s != "" {
			key := pineField(c.schema)
			if key == "" {
				return nil, "", errors.New("No integrated embedding on this index.")
			}
			b["inputs"] = object{"text": s}
			b["top_k"] = c.limit
			response, err := data.post(pineRecords(c.ns)+"/search", object{"query": b})
			if err != nil {
				return nil, "", err
			}
			for _, item := range arr(obj(obj(response)["result"])["hits"]) {
				hit := obj(item)
				if hit == nil {
					continue
				}
				if c.full(len(out)) {
					break
				}
				m := obj(hit["fields"])
				if m == nil {
					m = object{}
				}
				row := object{"id": hit["_id"], "score": hit["_score"], "metadata": m}
				if doc, ok := m[key].(string); ok {
					row["document"] = doc
				}
				delete(m, key)
				out = append(out, row)
			}
			return out, "", nil
		}
		b["namespace"] = c.ns
		b["topK"] = c.limit
		b["includeValues"] = vectors
		b["includeMetadata"] = true
		put(b, "vector", c.args["vector"])
		put(b, "id", c.args["id"])
		response, err := data.post("/query", b)
		if err != nil {
			return nil, "", err
		}
		for _, hit := range arr(obj(response)["matches"]) {
			if obj(hit) == nil {
				continue
			}
			if c.full(len(out)) {
				break
			}
			out = append(out, pineRecord(hit, true, vectors))
		}
		return out, "", nil
	}
	if c.filter != nil {
		b := object{"namespace": c.ns, "limit": c.limit, "filter": c.filter.Mongo()}
		put(b, "paginationToken", c.args["cursor"])
		response, err := data.post("/vectors/fetch_by_metadata", b)
		if errors.Is(err, httpFailure{404}) || errors.Is(err, httpFailure{405}) {
			return nil, "", errors.New("This Pinecone cannot fetch by metadata. Use vector_query with the filter.")
		}
		if err != nil {
			return nil, "", err
		}
		// One key past the limit is enough to tell that the answer held more.
		found := obj(obj(response)["vectors"])
		for _, id := range firstKeys(found, c.want()+1) {
			if c.full(len(out)) {
				break
			}
			out = append(out, pineRecord(found[id], false, vectors))
		}
		return out, str(obj(obj(response)["pagination"])["next"]), nil
	}
	ids := c.ids
	cursor := ""
	if len(ids) == 0 {
		params := url.Values{"namespace": {c.ns}, "limit": {strconv.Itoa(c.limit)}}
		if token := str(c.args["cursor"]); token != "" {
			params.Set("paginationToken", token)
		}
		response, err := data.fetch("/vectors/list?" + params.Encode())
		if err != nil {
			return nil, "", err
		}
		cursor = str(obj(obj(response)["pagination"])["next"])
		// Each listed id goes into the fetch request, so the ids stop at the
		// limit too.
		for _, item := range arr(obj(response)["vectors"]) {
			id := str(obj(item)["id"])
			if id == "" {
				continue
			}
			if c.full(len(ids)) {
				break
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return nil, cursor, nil
		}
	}
	params := url.Values{"namespace": {c.ns}}
	for _, id := range ids {
		params.Add("ids", str(id))
	}
	response, err := data.fetch("/vectors/fetch?" + params.Encode())
	if err != nil {
		return nil, "", err
	}
	found := obj(obj(response)["vectors"])
	for _, id := range ids {
		if item := found[str(id)]; item != nil {
			out = append(out, pineRecord(item, false, vectors))
		}
	}
	return out, cursor, nil
}
func pineRequest(c *call) (request, error) {
	if c.tool == create {
		metric := str(c.args["metric"])
		if metric == "dot" {
			metric = "dotproduct"
		}
		spec := object{"serverless": object{"cloud": c.args["cloud"], "region": c.args["region"]}}
		return request{"POST", c.base + "/indexes", object{"name": c.target, "metric": metric, "dimension": c.args["dimension"], "spec": spec}}, nil
	}
	if c.tool == drop {
		return request{"DELETE", c.base + "/indexes/" + c.target, nil}, nil
	}
	host := str(c.resolved["host"])
	if !pineHost.MatchString(host) || strings.Contains(host, "..") {
		return request{}, errors.New("Untrusted Pinecone host.")
	}
	base := "https://" + host
	b := object{"namespace": c.ns}
	switch c.op {
	case "metadata":
		b["id"] = c.args["id"]
		b["setMetadata"] = c.args["metadata"]
		return request{"POST", base + "/vectors/update", b}, nil
	case "delete", "deleteWhere":
		if c.filter != nil {
			b["filter"] = c.filter.Mongo()
		} else {
			b["ids"] = c.ids
		}
		return request{"POST", base + "/vectors/delete", b}, nil
	}
	var lines ndjson
	var vectors rows
	for _, item := range c.records {
		r := obj(item)
		if r["vector"] != nil {
			if r["document"] != nil {
				return request{}, errors.New("Store vector text in metadata.")
			}
			v := object{"id": r["id"], "values": r["vector"]}
			put(v, "metadata", r["metadata"])
			vectors = append(vectors, v)
		} else {
			field := str(c.resolved["textField"])
			if field == "" || field == "_id" || r["document"] == nil {
				return request{}, errors.New("A record requires a vector or a document with integrated embedding.")
			}
			line := object{}
			maps.Copy(line, obj(r["metadata"]))
			line["_id"] = r["id"]
			line[field] = r["document"]
			lines = append(lines, raw(line)...)
			lines = append(lines, '\n')
		}
	}
	if len(lines) != 0 {
		if len(vectors) != 0 || len(c.records) > 96 {
			return request{}, errors.New("Send at most 96 documents without vectors.")
		}
		return request{"POST", base + pineRecords(c.ns) + "/upsert", lines}, nil
	}
	b["vectors"] = vectors
	return request{"POST", base + "/vectors/upsert", b}, nil
}
func pineChanged(c *call, v any) (object, error) {
	switch c.op {
	case "metadata":
		return object{"accepted": true}, nil
	case "create":
		status := obj(obj(v)["status"])
		ready := flag(status["ready"])
		out := object{"created": true, "ready": ready}
		put(out, "state", status["state"])
		if !ready {
			out["note"] = "Pinecone makes the index ready in a moment: vector_list_collections says when."
		}
		return out, nil
	case "drop":
		return object{"deleted": true, "note": "Pinecone accepted the deletion and finishes it in the background."}, nil
	case "deleteWhere":
		return object{"note": "Pinecone deleted the records that matched without saying how many."}, nil
	case "delete":
		return object{"deleted": c.size(), "note": "Pinecone deletes ids that exist and ignores the others."}, nil
	default:
		out := object{"upserted": c.size()}
		put(out, "upserted", obj(v)["upsertedCount"])
		return out, nil
	}
}
