package mongodb

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
)

var tools = []string{"mongo_find", "mongo_aggregate", "mongo_count", "mongo_explain", "mongo_collection_stats", "mongo_database_stats", "mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many", "mongo_create_index", "mongo_drop_index", "mongo_create_collection", "mongo_rename_collection", "mongo_drop_collection"}

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"mongodb": {
		Tools: tools, Classify: classify, Preview: preview, Prepare: prepare, Execute: execute, Test: probe, Health: health, Suggest: suggest, DiscoverDatabases: probe, Describe: describe, EndpointTools: definitions,
	}}
}

type arguments struct {
	Database, Collection, Destination, Name, Verbosity       string
	Filter, Projection, Sort, Pipeline, Update, ArrayFilters json.RawMessage
	Keys, PartialFilterExpression, Validator, TimeSeries     json.RawMessage
	Documents                                                []json.RawMessage
	Limit, Skip                                              int
	Many                                                     *bool
	Estimate, Upsert, Unique, Sparse                         bool
	ExpireAfterSeconds                                       *int32
}
type action struct {
	arguments
	settings
	tool    string
	command bson.D
	filter  bson.D
	mutable bool
	ms      int64
}

func (a *action) namespace() string { return a.Database + "." + a.Collection }
func (a *action) verb() string {
	switch a.tool {
	case "mongo_update_many":
		return "updateMany"
	case "mongo_delete_many":
		return "deleteMany"
	case "mongo_count":
		return "count"
	}
	return a.command[0].Key
}

func parse(cfg gpp.ConnectionConfig, tool string, raw json.RawMessage, limits *gpp.Limits) (*action, string) {
	if !slices.Contains(tools, tool) {
		return nil, "unknown-tool"
	}
	s, err := parseConfig(cfg)
	if err != nil {
		return nil, "bad-config"
	}
	a := &action{settings: s, tool: tool, arguments: arguments{Limit: 50, Verbosity: "queryPlanner"}, ms: s.Advanced.MaxTimeMs}
	if json.Unmarshal(raw, &a.arguments) != nil || a.Limit < 1 || a.Limit > 1000 || a.Skip < 0 || a.Skip > 100000 {
		return nil, "bad-argument"
	}
	if a.Database == "" {
		a.Database = s.db
	}
	db, c := a.Database, a.Collection
	if !dbPattern.MatchString(db) {
		return nil, "bad-argument"
	}
	if limits != nil {
		if limits.MaxRows > 0 {
			a.Limit = min(a.Limit, limits.MaxRows)
		}
		if limits.StatementTimeoutMs > 0 && (a.ms <= 0 || a.ms > limits.StatementTimeoutMs) {
			a.ms = limits.StatementTimeoutMs
		}
	}
	if tool == "mongo_database_stats" {
		if system(db) || !s.allowed(db, "") {
			return nil, "namespace-not-allowed"
		}
		a.Collection = ""
		a.command = collections(nil, true)
		return a, ""
	}
	if !validCollection(c) {
		return nil, "bad-argument"
	}
	switch tool {
	case "mongo_collection_stats", "mongo_find", "mongo_aggregate", "mongo_explain", "mongo_count":
	default:
		a.mutable = true
	}
	if a.mutable && strings.HasPrefix(c, "system.") {
		return nil, "system-collection"
	}
	if !s.allowed(db, c) {
		return nil, "namespace-not-allowed"
	}
	items := map[string]any{}
	for name, raw := range map[string]json.RawMessage{"filter": a.Filter, "projection": a.Projection, "sort": a.Sort, "pipeline": a.Pipeline, "update": a.Update, "arrayFilters": a.ArrayFilters, "keys": a.Keys, "partialFilterExpression": a.PartialFilterExpression, "validator": a.Validator, "timeSeries": a.TimeSeries} {
		if !present(raw) {
			continue
		}
		value, r := decode(raw, 100000)
		if r != "" {
			return nil, r
		}
		if r = scan(value, true); r != "" {
			return nil, r
		}
		_, arr := value.(bson.A)
		if name != "update" && arr != (name == "arrayFilters" || name == "pipeline") {
			return nil, "bad-argument"
		}
		items[name] = value
	}
	a.filter = bson.D{}
	if f, ok := items["filter"].(bson.D); ok {
		a.filter = f
	}
	many := strings.HasSuffix(tool, "_many")
	if a.Many != nil && *a.Many != many {
		return nil, "bad-argument"
	}
	switch tool {
	case "mongo_collection_stats":
		a.command = storage(c)
	case "mongo_find", "mongo_aggregate", "mongo_explain":
		if tool == "mongo_aggregate" || tool == "mongo_explain" && present(a.Pipeline) {
			if tool == "mongo_explain" && (len(a.filter) > 0 || a.Skip != 0 || present(a.Projection) || present(a.Sort)) {
				return nil, "bad-argument"
			}
			if r := s.pipeline(db, items["pipeline"], 0, false); r != "" {
				return nil, r
			}
			stages := append(items["pipeline"].(bson.A), d("$limit", a.Limit+1))
			a.command = add(d("aggregate", c), "pipeline", stages)
			a.command = add(a.command, "cursor", d("batchSize", min(101, a.Limit+1)))
		} else {
			a.command = add(d("find", c), "filter", a.filter)
			for _, name := range []string{"projection", "sort"} {
				if x := items[name]; x != nil {
					a.command = add(a.command, name, x)
				}
			}
			a.command = add(add(a.command, "skip", a.Skip), "limit", a.Limit+1)
			if tool != "mongo_explain" {
				a.command = add(a.command, "batchSize", min(101, a.Limit+1))
			}
		}
		a.command = add(a.command, "allowDiskUse", false)
		if tool == "mongo_explain" {
			if a.Verbosity != "queryPlanner" && a.Verbosity != "executionStats" {
				return nil, "bad-argument"
			}
			a.command = add(d("explain", a.command), "verbosity", a.Verbosity)
		}
	case "mongo_count":
		if a.Estimate && len(a.filter) > 0 {
			return nil, "bad-argument"
		}
		a.command = count(c, a.filter, a.Estimate, false)
	case "mongo_insert":
		if len(a.Documents) < 1 || len(a.Documents) > 1000 {
			return nil, "bad-argument"
		}
		docs := bson.A{}
		var size int64
		for _, doc := range a.Documents {
			if !present(doc) {
				return nil, "bad-argument"
			}
			value, r := decode(doc, 16<<20)
			row, ok := value.(bson.D)
			if r != "" || !ok {
				return nil, "bad-argument"
			}
			b, err := bson.Marshal(row)
			if err != nil || len(b) > 16<<20 {
				return nil, "request-too-large"
			}
			size += int64(len(b))
			docs = append(docs, row)
		}
		if limits != nil && limits.MaxRequestBytes > 0 && size > limits.MaxRequestBytes {
			return nil, "request-too-large"
		}
		a.command = add(add(d("insert", c), "documents", docs), "ordered", true)
	case "mongo_delete", "mongo_delete_many":
		if !present(a.Filter) {
			return nil, "bad-argument"
		}
		n := 1
		if many {
			n = 0
		}
		a.command = add(add(d("delete", c), "deletes", bson.A{add(d("q", a.filter), "limit", n)}), "ordered", true)
	case "mongo_update", "mongo_update_many":
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		if !present(a.Filter) || fields["limit"] != nil || fields["skip"] != nil || fields["projection"] != nil || fields["sort"] != nil {
			return nil, "bad-argument"
		}
		change := items["update"]
		switch z := change.(type) {
		case bson.D:
			if len(z) == 0 {
				return nil, "bad-argument"
			}
			for _, op := range z {
				if !slices.Contains(updateOperators, op.Key) {
					return nil, "update-operator-not-allowed"
				}
				if _, ok := op.Value.(bson.D); !ok {
					return nil, "bad-update"
				}
			}
		case bson.A:
			if present(a.ArrayFilters) {
				return nil, "bad-argument"
			}
			if r := s.pipeline(db, z, 0, true); r != "" {
				return nil, r
			}
		default:
			return nil, "bad-argument"
		}
		op := add(add(add(d("q", a.filter), "u", change), "multi", many), "upsert", a.Upsert)
		if filters, ok := items["arrayFilters"].(bson.A); ok {
			for _, item := range filters {
				if _, ok := item.(bson.D); !ok {
					return nil, "bad-argument"
				}
			}
			op = add(op, "arrayFilters", filters)
		}
		a.command = add(add(d("update", c), "updates", bson.A{op}), "ordered", true)
	case "mongo_create_index", "mongo_drop_index":
		if tool == "mongo_drop_index" {
			if a.Name == "*" || a.Name == "_id_" {
				return nil, "index-not-allowed"
			}
			a.command = add(d("dropIndexes", c), "index", a.Name)
		} else if !a.index(items) {
			return nil, "bad-argument"
		}
		if a.Name == "" || a.Name == "*" || strings.ContainsRune(a.Name, 0) || utf8.RuneCountInString(a.Name) > 1024 {
			return nil, "bad-argument"
		}
	case "mongo_create_collection":
		if system(db) {
			return nil, "namespace-not-allowed"
		}
		a.command = d("create", c)
		if validator, ok := items["validator"].(bson.D); ok {
			if len(validator) != 1 || !validSchema(get(validator, "$jsonSchema"), 0) {
				return nil, "bad-argument"
			}
			a.command = add(a.command, "validator", validator)
		}
		if series, ok := items["timeSeries"].(bson.D); ok {
			if present(a.Validator) || !validSeries(series) {
				return nil, "bad-argument"
			}
			a.command = add(a.command, "timeseries", series)
		}
	case "mongo_rename_collection":
		if !validCollection(a.Destination) || a.Destination == c {
			return nil, "bad-argument"
		}
		if system(db) || !s.allowed(db, a.Destination) || strings.HasPrefix(a.Destination, "system.") {
			return nil, "namespace-not-allowed"
		}
		a.command = add(add(d("renameCollection", a.namespace()), "to", db+"."+a.Destination), "dropTarget", false)
	case "mongo_drop_collection":
		a.command = d("drop", c)
	}
	return a, ""
}

func (a *action) index(items map[string]any) bool {
	keys, _ := items["keys"].(bson.D)
	if len(keys) < 1 || len(keys) > 32 {
		return false
	}
	parts := []string{}
	for i, e := range keys {
		for _, part := range strings.Split(e.Key, ".") {
			if part == "" || strings.HasPrefix(part, "$") {
				return false
			}
		}
		switch x := e.Value.(type) {
		case string:
			if x != "text" && x != "hashed" && x != "2dsphere" {
				return false
			}
		case float64:
			if math.Abs(x) != 1 {
				return false
			}
			keys[i].Value = int32(x)
		case int32, int64:
			if number(x) != 1 && number(x) != -1 {
				return false
			}
			keys[i].Value = int32(number(x))
		default:
			return false
		}
		parts = append(parts, e.Key, fmt.Sprint(keys[i].Value))
	}
	if a.Name == "" {
		a.Name = strings.Join(parts, "_")
	}
	spec := add(d("key", keys), "name", a.Name)
	if a.Unique {
		spec = add(spec, "unique", true)
	}
	if a.Sparse {
		spec = add(spec, "sparse", true)
	}
	if sec := a.ExpireAfterSeconds; sec != nil {
		if *sec < 0 {
			return false
		}
		spec = add(spec, "expireAfterSeconds", *sec)
	}
	if f, ok := items["partialFilterExpression"].(bson.D); ok {
		if a.Sparse || len(f) == 0 {
			return false
		}
		spec = add(spec, "partialFilterExpression", f)
	}
	a.command = add(d("createIndexes", a.Collection), "indexes", bson.A{spec})
	return true
}

func count(c string, filter bson.D, estimate, cap bool) bson.D {
	if estimate {
		return d("count", c)
	}
	pipeline := bson.A{d("$match", filter)}
	if cap {
		pipeline = append(pipeline, d("$limit", 100001))
	}
	pipeline = append(pipeline, d("$group", add(d("_id", 1), "n", d("$sum", 1))))
	return add(add(d("aggregate", c), "pipeline", pipeline), "cursor", bson.D{})
}

func storage(c string) bson.D {
	group := d("_id", nil)
	for _, pair := range [][2]string{{"documents", "count"}, {"storageBytes", "storageSize"}, {"indexBytes", "totalIndexSize"}} {
		group = add(group, pair[0], d("$sum", "$storageStats."+pair[1]))
	}
	return add(add(d("aggregate", c), "pipeline", bson.A{d("$collStats", d("storageStats", bson.D{})), d("$group", group)}), "cursor", bson.D{})
}

func collections(filter bson.D, short bool) bson.D {
	cmd := d("listCollections", 1)
	if short {
		cmd = add(add(cmd, "nameOnly", true), "authorizedCollections", true)
	}
	if filter != nil {
		cmd = add(cmd, "filter", filter)
	}
	return cmd
}

var reasons = map[string]string{
	"bad-config": errConfig.Error(), "unknown-tool": "Unknown MongoDB tool.", "bad-argument": "Check the database, collection and Extended JSON arguments. Updates and deletes need an explicit filter.",
	"request-too-large":           "The insert exceeds the request size limit. Submit fewer or smaller documents.",
	"namespace-not-allowed":       "The connection does not allow this database or collection.",
	"system-collection":           "Changes to system collections are forbidden.",
	"server-js":                   "Server-side JavaScript is forbidden. Use aggregation operators instead.",
	"internal-operator":           "Internal MongoDB operators are forbidden.",
	"write-stage":                 "$out and $merge cannot be used in these commands.",
	"bad-stage":                   "Use a pipeline of one-key stages within the allowed depth.",
	"stage-not-allowed":           "That aggregation stage is unavailable.",
	"bad-update":                  "Update operators require an object.",
	"update-operator-not-allowed": "Use update operators such as $set instead of replacing a document.",
	"index-not-allowed":           "Name a single index other than _id_.",
}

func classify(p gpp.ClassifyParams) gpp.Classification {
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy.Limits)
	if r != "" {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(r), Reason: reasons[r]}
	}
	if a.mutable {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: a.verb() + " changes " + a.namespace()}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}

// Keep reviewed arguments in a string to preserve BSON field order through
// canonical JSON storage, especially compound sort and index specifications.
type approved struct {
	Tool      string `json:"tool"`
	Arguments string `json:"arguments"`
	Database  string `json:"database"`
	Limit     int    `json:"limit"`
	Time      int64  `json:"maxTimeMS"`
	UUID      []byte `json:"sourceUuid,omitempty"`
}

func raw(value any) json.RawMessage          { b, _ := json.Marshal(value); return b }
func fieldValue(k, v string) gpp.ActionField { return gpp.ActionField{Label: k, Value: v} }
func (a *action) show(name string, arguments json.RawMessage) gpp.ActionPreview {
	cmd := a.command
	if a.ms > 0 {
		cmd = add(cmd, "maxTimeMS", a.ms)
	}
	pref := a.Connection.ReadPreference
	if a.mutable {
		pref = "primary"
	}
	verb, ns := a.verb(), strings.TrimSuffix(a.namespace(), ".")
	uuid, _ := get(a.command, "collectionUUID").(bson.Binary)
	p := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(relaxed(cmd, 0, nil)), Target: name + " · " + a.hosts + "/" + a.Database + " · " + pref, Summary: verb + " " + ns + " · " + name, AuditFacets: map[string]string{"mongo.namespace": ns, "mongo.command": verb}, Payload: raw(approved{a.tool, string(arguments), a.Database, a.Limit, a.ms, uuid.Data})}
	p.Fields = []gpp.ActionField{fieldValue("Database", a.Database)}
	if a.Collection != "" {
		p.Fields = append(p.Fields, fieldValue("Collection", a.Collection))
	}
	if a.mutable {
		p.Fields = append(p.Fields, fieldValue("Write concern", "acknowledged (the server's default)"))
	} else {
		p.Fields = append(p.Fields, fieldValue("Read preference", pref))
	}
	switch a.tool {
	case "mongo_insert":
		p.Fields = append(p.Fields, fieldValue("Documents", strconv.Itoa(len(a.Documents))))
	case "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many":
		impact := "at most one"
		if strings.HasSuffix(a.tool, "_many") {
			impact = "all matching documents"
			if len(a.filter) == 0 {
				p.Warnings = append(p.Warnings, "An empty filter matches every document in this collection.")
			}
		}
		p.Fields = append(p.Fields, fieldValue("Documents affected", impact))
		if a.Upsert {
			p.Fields = append(p.Fields, fieldValue("Upsert", "insert if no match"))
		}
	case "mongo_drop_collection":
		p.Warnings = append(p.Warnings, "This removes the collection and all its documents and indexes.")
	case "mongo_create_index", "mongo_drop_index":
		p.Fields = append(p.Fields, fieldValue("Index", a.Name))
		if a.ExpireAfterSeconds != nil {
			p.Warnings = append(p.Warnings, "This TTL index automatically deletes expired documents.")
		}
	case "mongo_rename_collection":
		p.Fields = append(p.Fields, fieldValue("Destination", a.Destination))
	case "mongo_find", "mongo_aggregate":
		p.Fields = append(p.Fields, fieldValue("Documents returned", "at most "+strconv.Itoa(a.Limit)))
	case "mongo_explain":
		p.Fields = append(p.Fields, fieldValue("Verbosity", a.Verbosity))
	case "mongo_count":
		p.Fields = append(p.Fields, fieldValue("Estimated", strconv.FormatBool(a.Estimate)))
	}
	if a.ms > 0 {
		p.Fields = append(p.Fields, fieldValue("Time limit", fmt.Sprintf("%d ms", a.ms)))
	}
	return p
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, nil)
	if r != "" {
		return gpp.ActionPreview{Summary: reasons[r]}
	}
	return a.show(p.Connection.Name, p.Call.Arguments)
}
func prepare(ctx context.Context, w worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	a, r := parse(p.Connection, p.Call.Tool, p.Call.Arguments, &p.Limits)
	if r != "" {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: reasons[r]}, nil
	}
	preview := a.show(p.Connection.Name, p.Call.Arguments)
	if a.mutable {
		if why := a.impact(ctx, w, p, &preview); why != "" {
			return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: why}, nil
		}
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &preview}, nil
}
