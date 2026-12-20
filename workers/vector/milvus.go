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

const milvusBase = "/v2/vectordb/"

var milvusField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,254}$`)
var milvus = store{
	name: "Milvus", noun: "collection", namespace: "partition", port: 19530, paths: []string{"/v2/vectordb", "/v1/vector"},
	validName: milvusField.MatchString, validID: func(v any) bool { return true }, validFilter: func(n condition) bool { return milvusField.MatchString(n.Field) },
	validate: func(c *call) error {
		if c.tool == query && c.args["text"] != nil && strings.EqualFold(str(c.args["textMode"]), "hybrid") {
			return unsupported("Milvus text search supports keyword or semantic mode.")
		}
		if c.tool == create && c.args["dimension"] == nil {
			return unsupported("Milvus requires a dimension.")
		}
		return nil
	},
	validateRecord: func(r object) error {
		if r["document"] != nil {
			return errors.New("Store text in Milvus metadata.")
		}
		return nil
	},
	auth: func(c *call, shown bool) (http.Header, error) {
		auth := obj(c.cfg["auth"])
		switch auth["method"] {
		case "none":
			return nil, nil
		case "password":
			user := str(auth["username"])
			if !validText(user, 512) || strings.Contains(user, ":") {
				return nil, errors.New("Enter the Milvus user without a colon.")
			}
			if !shown {
				return c.header(false, "Authorization", "Bearer "+user+":", "/auth/password")
			}
		}
		return c.header(shown, "Authorization", "Bearer ", "/auth/token")
	},
	collections: func(c *call) (rows, error) {
		data, err := milvusPost(c, "collections/list", object{"dbName": milvusDB(c)})
		if err != nil {
			return nil, err
		}
		var out rows
		for _, v := range arr(data) {
			name := str(v)
			if name == "" {
				continue
			}
			if len(out) > maxListed {
				break
			}
			out = append(out, object{"name": name})
		}
		return out, nil
	},
	describe: milvusDescribe, read: milvusRead,
	exists: func(c *call) (bool, error) {
		data, err := milvusPost(c, "collections/has", milvusBody(c))
		if err != nil {
			return false, err
		}
		yes, ok := obj(data)["has"].(bool)
		if !ok {
			return false, errors.New("Milvus returned no existence check.")
		}
		return yes, nil
	},
	resolve: milvusResolve,
	matching: func(c *call) (string, error) {
		n, err := milvusCount(c)
		if err != nil {
			return "", err
		}
		if !number(n) {
			return "Not counted", nil
		}
		return fmt.Sprint(n), nil
	},
	mutation: milvusRequest, changed: milvusChanged, test: milvusTest, suggest: milvusSuggest,
	details: func(c *call) object {
		return object{"database": milvusDB(c), "ids": "The primary key: an integer (Int64) or text (VarChar)", "search": "By vector, by the id of a stored entity, or by text with a BM25 or text embedding function"}
	},
}

func milvusDB(c *call) string { return text(c.cfg["database"], "default") }
func milvusBody(c *call) object {
	b := object{"dbName": milvusDB(c), "collectionName": c.target}
	if c.ns != "" {
		b["partitionNames"] = []string{c.ns}
	}
	return b
}
func milvusPost(c *call, path string, b object) (any, error) {
	v, err := c.post(milvusBase+path, b)
	if err != nil {
		return nil, err
	}
	return milvusData(v)
}
func milvusData(v any) (any, error) {
	// Milvus also reports application errors in HTTP 200 responses.
	code := fmt.Sprint(obj(v)["code"])
	switch code {
	case "0", "200":
		return obj(v)["data"], nil
	case "1800":
		return nil, httpFailure{401}
	}
	if strings.Contains(strings.ToLower(str(obj(v)["message"])), "not loaded") {
		return nil, errors.New("Load the collection in Milvus first.")
	}
	if !integer(obj(v)["code"]) {
		return nil, errors.New("Invalid Milvus response.")
	}
	return nil, refused{"bad-argument", "Milvus refused the operation (code " + code + ").", ""}
}

type milvusSchema struct {
	pk, pkType             string
	vectors, scalar, dense []string
	functions              map[string]string
}

func milvusSchemaFor(c *call) (milvusSchema, error) {
	s := milvusSchema{functions: map[string]string{}, dense: []string{}}
	if c.schema == nil {
		b := milvusBody(c)
		delete(b, "partitionNames")
		data, err := milvusPost(c, "collections/describe", b)
		if err != nil {
			return s, err
		}
		c.schema = obj(data)
	}
	for _, item := range arr(c.schema["fields"]) {
		f := obj(item)
		name, kind := str(f["name"]), str(f["type"])
		if flag(f["primaryKey"]) {
			s.pk = name
			s.pkType = kind
		}
		switch kind {
		case "FloatVector", "BinaryVector", "Float16Vector", "BFloat16Vector", "SparseFloatVector", "Int8Vector":
			s.vectors = append(s.vectors, name)
		default:
			s.scalar = append(s.scalar, name)
		}
	}
	if !milvusField.MatchString(s.pk) {
		return s, errors.New("No usable Milvus primary key.")
	}
	for _, item := range arr(c.schema["functions"]) {
		fn := obj(item)
		kind := str(fn["type"])
		name := str(at(fn["outputFieldNames"], 0))
		if name != "" && s.functions[kind] == "" {
			s.functions[kind] = name
		}
	}
	for _, field := range s.vectors {
		if !slices.Contains(slices.Collect(maps.Values(s.functions)), field) {
			s.dense = append(s.dense, field)
		}
	}
	return s, nil
}
func milvusCount(c *call) (any, error) {
	b := milvusBody(c)
	b["filter"] = milvusExpr(c.filter)
	b["outputFields"] = []string{"count(*)"}
	data, err := milvusPost(c, "entities/query", b)
	return obj(at(data, 0))["count(*)"], err
}
func milvusDescribe(c *call) (object, error) {
	s, err := milvusSchemaFor(c)
	if err != nil {
		return nil, err
	}
	d := c.schema
	fields, indexes := rows{}, rows{}
	var notes []string
	for _, item := range arr(d["fields"]) {
		f := obj(item)
		if f == nil {
			continue
		}
		if len(fields) == maxListed {
			notes = append(notes, c.describeCut("fields"))
			break
		}
		row := object{"name": str(f["name"]), "type": str(f["type"])}
		for _, p := range arr(f["params"]) {
			n, _ := strconv.Atoi(fmt.Sprint(obj(p)["value"]))
			switch obj(p)["key"] {
			case "dim":
				row["dimension"] = n
			case "max_length":
				row["maxLength"] = n
			}
		}
		if flag(f["nullable"]) {
			row["nullable"] = true
		}
		fields = append(fields, row)
	}
	for _, item := range arr(d["indexes"]) {
		index := obj(item)
		if index == nil {
			continue
		}
		if len(indexes) == maxListed {
			notes = append(notes, c.describeCut("indexes"))
			break
		}
		indexes = append(indexes, object{"field": str(index["fieldName"]), "metric": str(index["metricType"])})
	}
	out := object{"name": c.target, "database": milvusDB(c), "primaryKey": s.pk, "primaryKeyType": s.pkType, "fields": fields, "indexes": indexes, "loaded": str(d["load"]), "score": "Milvus's distance by the index's metric: higher is nearer for COSINE and IP, lower for L2."}
	if len(notes) > 0 {
		out["note"] = strings.Join(notes, " ")
	}
	if str(d["description"]) != "" {
		out["description"] = d["description"]
	}
	if flag(d["enableDynamicField"]) {
		out["dynamicFields"] = "Fields of no column are stored and filtered by name too."
	}
	if len(s.functions) > 0 {
		out["textSearch"] = s.functions
	}
	if p, err := milvusPost(c, "partitions/list", milvusBody(c)); err == nil {
		out["partitions"] = p
	}
	if n, err := milvusCount(c); err != nil {
		out["records"] = "Unknown: " + err.Error()
	} else {
		put(out, "records", n)
	}
	return out, nil
}
func milvusLiteral(v any) string {
	if s, ok := v.(string); ok {
		return strconv.Quote(s)
	}
	return fmt.Sprint(v)
}
func milvusExpr(n *condition) string {
	if n == nil {
		return ""
	}
	switch n.Op {
	case "$and", "$or":
		var parts []string
		for _, child := range n.Children {
			parts = append(parts, "("+milvusExpr(child)+")")
		}
		return strings.Join(parts, " "+n.Op[1:]+" ")
	case "$exists":
		if flag(n.Value) {
			return n.Field + " is not null"
		}
		return n.Field + " is null"
	case "$in", "$nin":
		op := " in ["
		if n.Op == "$nin" {
			op = " not in ["
		}
		var parts []string
		for _, v := range arr(n.Value) {
			parts = append(parts, milvusLiteral(v))
		}
		return n.Field + op + strings.Join(parts, ", ") + "]"
	default:
		op := map[string]string{"$eq": "==", "$ne": "!=", "$lt": "<", "$lte": "<=", "$gt": ">", "$gte": ">="}[n.Op]
		return n.Field + " " + op + " " + milvusLiteral(n.Value)
	}
}
func (s milvusSchema) id(v any) (any, error) {
	if strings.EqualFold(s.pkType, "VarChar") {
		return fmt.Sprint(v), nil
	}
	id, err := strconv.ParseInt(fmt.Sprint(v), 10, 64)
	if err != nil {
		return nil, errors.New("Milvus expects integer primary keys.")
	}
	return id, nil
}
func (s milvusSchema) in(ids []any) (string, error) {
	var parts []string
	for _, v := range ids {
		id, err := s.id(v)
		if err != nil {
			return "", err
		}
		parts = append(parts, milvusLiteral(id))
	}
	return s.pk + " in [" + strings.Join(parts, ", ") + "]", nil
}
func (s milvusSchema) queryData(c *call) (string, any, error) {
	a := c.args
	if a["text"] != nil {
		mode := "TextEmbedding"
		if strings.EqualFold(str(a["textMode"]), "keyword") {
			mode = "BM25"
		}
		if field := s.functions[mode]; field != "" {
			return field, a["text"], nil
		}
		return "", nil, errors.New("The collection has no " + mode + " function.")
	}
	name := str(a["vectorName"])
	if name == "" {
		if len(s.dense) == 1 {
			name = s.dense[0]
		} else if len(s.vectors) == 1 {
			name = s.vectors[0]
		}
	}
	if !slices.Contains(s.vectors, name) {
		return "", nil, errors.New("Specify a valid Milvus vectorName.")
	}
	if a["vector"] != nil {
		return name, a["vector"], nil
	}
	filter, err := s.in([]any{a["id"]})
	if err != nil {
		return "", nil, err
	}
	b := milvusBody(c)
	b["filter"] = filter
	b["outputFields"] = []string{name}
	b["limit"] = 1
	data, err := milvusPost(c, "entities/query", b)
	if err != nil {
		return "", nil, err
	}
	v := obj(at(data, 0))[name]
	if v == nil {
		return "", nil, errors.New("The entity has no such vector.")
	}
	return name, v, nil
}
func milvusRead(c *call) (rows, string, error) {
	s, err := milvusSchemaFor(c)
	if err != nil {
		return nil, "", err
	}
	b := milvusBody(c)
	vectors := flag(c.args["includeVectors"])
	if vectors || flag(c.schema["enableDynamicField"]) {
		b["outputFields"] = []string{"*"}
	} else {
		b["outputFields"] = s.scalar
	}
	path := "entities/query"
	skip := 0
	switch {
	case c.tool == query:
		path = "entities/search"
		field, v, err := s.queryData(c)
		if err != nil {
			return nil, "", err
		}
		b["annsField"] = field
		b["data"] = []any{v}
		b["limit"] = c.limit
		if c.filter != nil {
			b["filter"] = milvusExpr(c.filter)
		}
	case len(c.ids) > 0:
		filter, err := s.in(c.ids)
		if err != nil {
			return nil, "", err
		}
		b["filter"] = filter
		b["limit"] = len(c.ids)
	default:
		skip, err = offset(c.args["cursor"])
		if err != nil || len(str(c.args["cursor"])) > 5 || skip+c.limit > 16384 {
			return nil, "", errors.New("Invalid cursor or Milvus 16,384 entity window exceeded.")
		}
		b["filter"] = milvusExpr(c.filter)
		b["limit"] = c.limit
		b["offset"] = skip
	}
	data, err := milvusPost(c, path, b)
	if err != nil {
		return nil, "", err
	}
	var out rows
	for _, item := range arr(data) {
		row := obj(item)
		if row == nil {
			continue
		}
		if c.full(len(out)) {
			break
		}
		id := row[s.pk]
		if id == nil {
			id = row["id"]
		}
		if strings.EqualFold(s.pkType, "VarChar") {
			id = fmt.Sprint(id)
		}
		metadata, values := object{}, object{}
		maps.Copy(metadata, obj(row["$meta"]))
		for key, v := range row {
			if key == s.pk || key == "distance" || key == "id" && c.tool == query || key == "$meta" {
				continue
			}
			if slices.Contains(s.vectors, key) {
				values[key] = v
			} else {
				metadata[key] = v
			}
		}
		result := object{"id": id, "metadata": metadata}
		if c.tool == query {
			put(result, "score", row["distance"])
		}
		if vectors && len(values) > 0 {
			result["vector"] = values
			if len(values) == 1 {
				for _, v := range values {
					result["vector"] = v
				}
			}
		}
		out = append(out, result)
	}
	cursor := ""
	if c.tool == get && len(c.ids) == 0 && len(out) == c.limit && skip+2*c.limit <= 16384 {
		cursor = strconv.Itoa(skip + c.limit)
	}
	return out, cursor, nil
}
func milvusResolve(c *call, live bool) (object, error) {
	if c.tool == create || c.tool == drop || c.op == "deleteWhere" {
		return object{}, nil
	}
	s := milvusSchema{pk: "id", pkType: "Int64", dense: []string{"vector"}}
	if live {
		var err error
		s, err = milvusSchemaFor(c)
		if err != nil {
			return nil, err
		}
	}
	fields := []any{}
	for _, field := range s.dense {
		fields = append(fields, field)
	}
	return object{"primaryKey": s.pk, "primaryKeyType": s.pkType, "vectorFields": fields}, nil
}
func milvusRequest(c *call) (request, error) {
	b := milvusBody(c)
	delete(b, "partitionNames")
	if c.ns != "" {
		b["partitionName"] = c.ns
	}
	base := c.base + milvusBase
	switch c.op {
	case "create":
		b["dimension"] = c.args["dimension"]
		b["metricType"] = map[string]string{"dot": "IP", "cosine": "COSINE", "euclidean": "L2"}[str(c.args["metric"])]
		b["idType"] = "Int64"
		b["primaryFieldName"] = "id"
		b["vectorFieldName"] = "vector"
		b["autoId"] = false
		return request{"POST", base + "collections/create", b}, nil
	case "drop":
		return request{"POST", base + "collections/drop", b}, nil
	case "deleteWhere":
		b["filter"] = milvusExpr(c.filter)
		return request{"POST", base + "entities/delete", b}, nil
	}
	s := milvusSchema{pk: str(c.resolved["primaryKey"]), pkType: str(c.resolved["primaryKeyType"]), dense: stringsOf(c.resolved["vectorFields"])}
	if !milvusField.MatchString(s.pk) {
		return request{}, errors.New("Invalid primary key.")
	}
	if c.op == "delete" {
		filter, err := s.in(c.ids)
		if err != nil {
			return request{}, err
		}
		b["filter"] = filter
		return request{"POST", base + "entities/delete", b}, nil
	}
	var data rows
	for _, item := range c.records {
		r := obj(item)
		id, err := s.id(r["id"])
		if err != nil {
			return request{}, err
		}
		row := object{s.pk: id}
		if v := r["vector"]; arr(v) != nil {
			if len(s.dense) != 1 {
				return request{}, errors.New("Specify the Milvus vector fields by name.")
			}
			row[s.dense[0]] = v
		} else {
			for k, val := range obj(v) {
				if !slices.Contains(s.dense, k) {
					return request{}, errors.New("Unknown Milvus vector field.")
				}
				row[k] = val
			}
		}
		for k, v := range obj(r["metadata"]) {
			if k == s.pk || slices.Contains(s.dense, k) {
				return request{}, errors.New("Metadata cannot replace the primary key or a vector.")
			}
			row[k] = v
		}
		data = append(data, row)
	}
	b["data"] = data
	return request{"POST", base + "entities/upsert", b}, nil
}
func milvusChanged(c *call, v any) (object, error) {
	data, err := milvusData(v)
	if err != nil {
		return nil, err
	}
	switch c.op {
	case "create":
		return object{"created": true, "primaryKey": "id (Int64)", "vectorField": "vector", "note": "Milvus indexes and loads the new collection itself; its records take integer ids."}, nil
	case "drop":
		return object{"deleted": true}, nil
	case "deleteWhere":
		if n := obj(data)["deleteCount"]; number(n) {
			return object{"deleted": n}, nil
		}
		return object{"note": "Milvus deleted the entities that matched without saying how many."}, nil
	case "delete":
		out := object{"deleted": c.size()}
		put(out, "deleted", obj(data)["deleteCount"])
		return out, nil
	default:
		out := object{"upserted": c.size()}
		put(out, "upserted", obj(data)["upsertCount"])
		return out, nil
	}
}
func milvusTest(c *call) gpp.TestResult {
	auth := obj(c.cfg["auth"])
	identity := "API key or token"
	server := "Milvus"
	u, _ := url.Parse(c.base)
	if strings.HasSuffix(u.Hostname(), "zillizcloud.com") || strings.HasSuffix(u.Hostname(), "cloud.zilliz.com") {
		server = "Zilliz Cloud"
	}
	switch auth["method"] {
	case "none":
		identity = "no credentials"
	case "password":
		identity = str(auth["username"])
	}
	result := c.checkList(time.Now(), server, identity, " in "+milvusDB(c), auth["method"] == "none")
	if !result.OK {
		return result
	}
	result.Checks = result.Checks[1:]
	result.LatencyMs = result.Checks[0].Ms
	if auth["method"] != "password" {
		return result
	}
	var roles []string
	if identity == "root" {
		roles = []string{"root"}
	} else if data, err := milvusPost(c, "users/describe", object{"userName": identity}); err == nil {
		for _, role := range arr(data) {
			roles = append(roles, text(role, str(obj(role)["roleName"])))
		}
	}
	if len(roles) > 0 {
		result.Permissions.Read = "Roles: " + strings.Join(roles, ", ")
	}
	if identity == "root" || slices.Contains(roles, "admin") {
		result.Permissions.Level = "ADMIN"
		result.Permissions.Admin = roles
		severity := "WARNING"
		if c.conn.Env == gpp.EnvDev {
			severity = "INFO"
		}
		result.Hints = append(result.Hints, gpp.TestHint{Code: "milvus.admin", Severity: severity, Field: "/auth/username", Text: "These credentials may write, delete and drop collections. Consider a read-only role."})
	}
	return result
}
func milvusSuggest(c *call, out *gpp.Suggestions) error {
	data, _ := milvusPost(c, "databases/list", object{})
	var listed []string
	for _, item := range arr(data) {
		listed = append(listed, text(item, str(obj(item)["name"])))
	}
	names, cut := distinct(listed)
	if cut {
		out.Notes = append(out.Notes, c.databasesCut())
	}
	if len(names) > 0 {
		c.offerNames(out, "database", names)
		if !slices.Contains(names, milvusDB(c)) {
			if len(names) != 1 {
				out.Notes = append(out.Notes, "Choose an available Milvus database.")
				return nil
			}
			c.cfg["database"] = names[0]
		}
	}
	return c.offerList(out)
}
