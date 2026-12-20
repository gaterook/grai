package vector

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

var chromaName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{1,510}[A-Za-z0-9]$")
var chroma = store{
	name: "Chroma", noun: "collection", port: 8000, paths: []string{"/api/v2", "/api/v1"}, metadata: true,
	validName: func(s string) bool { return chromaName.MatchString(s) && !strings.Contains(s, "..") },
	validID:   func(v any) bool { return str(v) != "" }, validFilter: func(n condition) bool { return n.Op != "$exists" && !strings.HasPrefix(n.Field, "#") },
	validate: func(c *call) error {
		if c.tool == query && (c.args["text"] != nil || c.args["vectorName"] != nil) {
			return unsupported("Chroma searches by embedding or record id.")
		}
		if c.tool == create && c.args["dimension"] != nil {
			return unsupported("Chroma takes the dimension from the first records.")
		}
		return nil
	},
	validateRecord: func(r object) error {
		if obj(r["vector"]) != nil {
			return errors.New("A Chroma record has one embedding.")
		}
		m := obj(r["metadata"])
		if m != nil && len(m) == 0 {
			return errors.New("Chroma refuses empty metadata.")
		}
		for k, v := range m {
			if !validText(k, 255) || strings.ContainsAny(k[:1], "$#") || obj(v) != nil || arr(v) != nil {
				return errors.New("Invalid Chroma metadata.")
			}
		}
		return nil
	},
	auth: func(c *call, shown bool) (http.Header, error) {
		switch str(obj(c.cfg["auth"])["method"]) {
		case "none":
			return nil, nil
		case "bearer":
			return c.header(shown, "Authorization", "Bearer ", "/auth/token")
		default:
			return c.header(shown, "X-Chroma-Token", "", "/auth/token")
		}
	},
	collections: chromaCollections, describe: chromaDescribe, read: chromaRead,
	exists: func(c *call) (bool, error) { return c.found(chromaPath(c) + "/" + c.target) },
	resolve: func(c *call, live bool) (object, error) {
		if c.tool == create || c.tool == drop {
			return object{}, nil
		}
		if !live {
			return object{"collectionId": "00000000-0000-0000-0000-000000000000"}, nil
		}
		id, err := chromaID(c)
		return object{"collectionId": id}, err
	},
	matching: func(c *call) (string, error) {
		response, err := c.post(chromaPath(c)+"/"+str(c.resolved["collectionId"])+"/get", object{"where": c.filter.Mongo(), "include": []string{}, "limit": 1001})
		if err != nil {
			return "", err
		}
		n := len(arr(obj(response)["ids"]))
		if n > 1000 {
			return "More than 1,000 records", nil
		}
		return strconv.Itoa(n), nil
	},
	mutation: chromaRequest, changed: chromaChanged,
	test: chromaTest, suggest: chromaSuggest,
	details: func(c *call) object {
		return object{"tenant": tenant(c), "database": database(c), "ids": "Text", "search": "By embedding (vector) or by the id of a stored record; records may carry a document"}
	},
}

func tenant(c *call) string   { return text(c.cfg["tenant"], "default_tenant") }
func database(c *call) string { return text(c.cfg["database"], "default_database") }
func chromaPath(c *call) string {
	return "/api/v2/tenants/" + url.PathEscape(tenant(c)) + "/databases/" + url.PathEscape(database(c)) + "/collections"
}
func chromaID(c *call) (string, error) {
	if c.schema == nil {
		v, err := c.fetch(chromaPath(c) + "/" + c.target)
		if err != nil {
			return "", err
		}
		c.schema = obj(v)
	}
	id := str(c.schema["id"])
	if !uuid.MatchString(id) {
		return "", errors.New("Chroma returned an invalid collection id.")
	}
	return id, nil
}
func chromaInfo(d object) object {
	out := object{"name": str(d["name"])}
	if number(d["dimension"]) {
		out["dimension"] = d["dimension"]
	}
	cfg := obj(d["configuration_json"])
	for _, v := range []any{obj(cfg["hnsw"])["space"], obj(cfg["spann"])["space"], obj(d["metadata"])["hnsw:space"]} {
		if str(v) != "" {
			out["metric"] = v
			break
		}
	}
	return out
}
func chromaCollections(c *call) (rows, error) {
	v, err := c.fetch(chromaPath(c) + "?limit=1000")
	if err != nil {
		return nil, err
	}
	var out rows
	for _, item := range arr(v) {
		d := obj(item)
		if d == nil {
			continue
		}
		if len(out) > maxListed {
			break
		}
		out = append(out, chromaInfo(d))
	}
	return out, nil
}
func chromaDescribe(c *call) (object, error) {
	id, err := chromaID(c)
	if err != nil {
		return nil, err
	}
	data := c.schema
	out := chromaInfo(data)
	out["id"] = id
	out["name"] = c.target
	out["tenant"] = tenant(c)
	out["database"] = database(c)
	if m := obj(data["metadata"]); len(m) > 0 {
		out["metadata"] = m
	}
	if ef := obj(obj(data["configuration_json"])["embedding_function"]); len(ef) > 0 {
		out["embeddingFunction"] = text(ef["name"], str(ef["type"]))
	}
	n, err := c.fetch(chromaPath(c) + "/" + id + "/count")
	if err != nil {
		return nil, err
	}
	if number(n) {
		out["records"] = n
	}
	out["filters"] = "Metadata filters run on Chroma: text, numbers and true or false; no $exists."
	return out, nil
}
func chromaRead(c *call) (rows, string, error) {
	id, err := chromaID(c)
	if err != nil {
		return nil, "", err
	}
	path := chromaPath(c) + "/" + id + "/"
	vectors := flag(c.args["includeVectors"])
	include := []string{"metadatas", "documents"}
	if vectors {
		include = append(include, "embeddings")
	}
	body := object{}
	if c.filter != nil {
		body["where"] = c.filter.Mongo()
	}
	skip := 0
	op := "get"
	if c.tool == query {
		op = "query"
		v := c.args["vector"]
		if v == nil {
			data, err := c.post(path+"get", object{"ids": []any{c.args["id"]}, "include": []string{"embeddings"}})
			if err != nil {
				return nil, "", err
			}
			v = at(obj(data)["embeddings"], 0)
			if !validVector(v) {
				return nil, "", errors.New("No embedding for this record.")
			}
		}
		body["query_embeddings"] = []any{v}
		body["n_results"] = c.limit
		include = append(include, "distances")
	} else if len(c.ids) > 0 {
		body["ids"] = c.ids
	} else {
		skip, err = offset(c.args["cursor"])
		if err != nil {
			return nil, "", err
		}
		body["limit"] = c.limit
		body["offset"] = skip
	}
	body["include"] = include
	response, err := c.post(path+op, body)
	if err != nil {
		return nil, "", err
	}
	data := obj(response)
	if c.tool == query {
		for k, v := range data {
			data[k] = at(v, 0)
		}
	}
	var out rows
	for i, id := range arr(data["ids"]) {
		// Chroma ids are nonempty strings.
		if str(id) == "" {
			continue
		}
		if c.full(len(out)) {
			break
		}
		m := obj(at(data["metadatas"], i))
		if m == nil {
			m = object{}
		}
		row := object{"id": id, "metadata": m}
		if d, ok := at(data["documents"], i).(string); ok {
			row["document"] = d
		}
		if v := at(data["embeddings"], i); vectors && arr(v) != nil {
			row["vector"] = v
		}
		if distance := at(data["distances"], i); c.tool == query && number(distance) {
			row["score"] = distance
		}
		out = append(out, row)
	}
	cursor := ""
	if c.tool == get && len(c.ids) == 0 && len(out) == c.limit {
		cursor = strconv.Itoa(skip + c.limit)
	}
	return out, cursor, nil
}
func chromaRequest(c *call) (request, error) {
	path := c.base + chromaPath(c)
	if c.tool == create {
		metric := map[string]string{"cosine": "cosine", "dot": "ip", "euclidean": "l2"}[str(c.args["metric"])]
		return request{"POST", path, object{"name": c.target, "configuration": object{"hnsw": object{"space": metric}}}}, nil
	}
	if c.tool == drop {
		return request{"DELETE", path + "/" + c.target, nil}, nil
	}
	id := str(c.resolved["collectionId"])
	if !uuid.MatchString(id) {
		return request{}, errors.New("Invalid Chroma collection id.")
	}
	path += "/" + id + "/"
	switch c.op {
	case "deleteWhere":
		return request{"POST", path + "delete", object{"where": c.filter.Mongo()}}, nil
	case "delete":
		return request{"POST", path + "delete", object{"ids": c.ids}}, nil
	case "metadata":
		return request{"POST", path + "update", object{"ids": []any{c.args["id"]}, "metadatas": []any{c.args["metadata"]}}}, nil
	}
	body := object{}
	for key, wire := range map[string]string{"id": "ids", "vector": "embeddings", "metadata": "metadatas", "document": "documents"} {
		values := make([]any, len(c.records))
		present := 0
		for i, r := range c.records {
			values[i] = obj(r)[key]
			if values[i] != nil {
				present++
			}
		}
		if key == "vector" && present != 0 && present != len(values) {
			return request{}, errors.New("Give every record an embedding, or none.")
		}
		if present > 0 {
			body[wire] = values
		}
	}
	return request{"POST", path + "upsert", body}, nil
}
func chromaChanged(c *call, v any) (object, error) {
	switch c.op {
	case "create":
		out := object{"created": true}
		if id := str(obj(v)["id"]); id != "" {
			out["id"] = id
		}
		return out, nil
	case "drop":
		return object{"deleted": true}, nil
	case "metadata":
		return object{"accepted": true}, nil
	case "deleteWhere":
		if n := obj(v)["deleted"]; number(n) {
			return object{"deleted": n}, nil
		}
		return object{"note": "Chroma deleted the records that matched without saying how many."}, nil
	case "delete":
		return object{"deleted": c.size(), "note": "Chroma deletes the ids that exist and ignores the others."}, nil
	default:
		return object{"upserted": c.size()}, nil
	}
}
func chromaTest(c *call) gpp.TestResult {
	start := time.Now()
	if _, err := c.fetch("/api/v2/heartbeat"); err != nil {
		return failed(err)
	}
	identity, err := c.fetch("/api/v2/auth/identity")
	if err != nil {
		return failed(err)
	}
	server := "Chroma"
	u, _ := url.Parse(c.base)
	if strings.HasSuffix(u.Hostname(), "trychroma.com") {
		server = "Chroma Cloud"
	}
	check := gpp.TestCheck{Name: "server", OK: true, Ms: time.Since(start).Milliseconds(), Detail: server}
	if t := str(obj(identity)["tenant"]); t != "" && t != tenant(c) {
		return testFailure("chroma.tenant", fmt.Sprintf("The credentials belong to tenant %s.", t), check)
	}
	dbs := stringsOf(obj(identity)["databases"])
	if len(dbs) > 0 && !slices.Contains(dbs, "*") && !slices.Contains(dbs, database(c)) {
		return testFailure("chroma.database", "The credentials may use the databases "+strings.Join(dbs, ", ")+".", check)
	}
	user := text(obj(identity)["user_id"], "token")
	open := obj(c.cfg["auth"])["method"] == "none"
	if open {
		user = "no credentials"
	}
	return c.checkList(start, server, user, " in "+tenant(c)+"/"+database(c), open)
}
func chromaSuggest(c *call, out *gpp.Suggestions) error {
	identity, err := c.fetch("/api/v2/auth/identity")
	if err != nil {
		return err
	}
	if t := strings.TrimSpace(str(obj(identity)["tenant"])); t != "" {
		c.cfg["tenant"] = t
		c.offerNames(out, "tenant", []string{t})
	}
	names := stringsOf(obj(identity)["databases"])
	if len(names) == 0 || slices.Contains(names, "*") {
		list, _ := c.fetch("/api/v2/tenants/" + url.PathEscape(tenant(c)) + "/databases?limit=200")
		for _, d := range arr(list) {
			names = append(names, str(obj(d)["name"]))
		}
	}
	dbs, cut := distinct(names)
	if cut {
		out.Notes = append(out.Notes, c.databasesCut())
	}
	if len(dbs) > 0 {
		c.offerNames(out, "database", dbs)
		if !slices.Contains(dbs, database(c)) {
			if len(dbs) > 1 {
				out.Notes = append(out.Notes, "Choose an available database.")
				return nil
			}
			c.cfg["database"] = dbs[0]
		}
	}
	return c.offerList(out)
}
