package mongodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

type object = map[string]any

var errRead = worker.PublicError("MongoDB could not complete the command. Check the namespace, privileges, and time limit.")
var errApproval = worker.PublicError("Approve this exact MongoDB change before execution.")
var errUncertain = worker.PublicError("MongoDB did not confirm the change. Check the collection before submitting another request.")

func command(ctx context.Context, client *mongo.Client, db string, doc bson.D, pref *readpref.ReadPref) (bson.D, error) {
	var reply bson.D
	err := client.Database(db).RunCommand(ctx, doc, options.RunCmd().SetReadPreference(pref)).Decode(&reply)
	return reply, err
}
func fetch(ctx context.Context, client *mongo.Client, db string, doc bson.D, pref *readpref.ReadPref, limit int) ([]bson.D, error) {
	cur, err := client.Database(db).RunCommandCursor(ctx, doc, options.RunCmd().SetReadPreference(pref))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var out []bson.D
	for len(out) < limit && cur.Next(ctx) {
		var row bson.D
		if err := cur.Decode(&row); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, cur.Err()
}

func execute(ctx context.Context, w worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	input := p.Arguments
	var reviewed approved
	has := p.Approved && len(p.ApprovedPayload) > 0
	if has {
		if json.Unmarshal(p.ApprovedPayload, &reviewed) != nil || reviewed.Tool != p.Tool {
			return gpp.ToolResult{}, errApproval
		}
		input = json.RawMessage(reviewed.Arguments)
	}
	a, r := parse(p.Connection, p.Tool, input, &p.Limits)
	if r != "" {
		return gpp.ToolResult{}, worker.PublicError(reasons[r])
	}
	if a.mutable && !has || has && reviewed.Database != a.Database {
		return gpp.ToolResult{}, errApproval
	}
	if a.tool == "mongo_create_collection" || a.tool == "mongo_rename_collection" {
		if p.ApprovalID == "" {
			return gpp.ToolResult{}, errApproval
		}
		if a.tool == "mongo_rename_collection" {
			if len(reviewed.UUID) != 16 {
				return gpp.ToolResult{}, errApproval
			}
			a.command = add(a.command, "collectionUUID", bson.Binary{Subtype: 4, Data: reviewed.UUID})
		}
	}
	if !a.mutable && has && reviewed.Limit > 0 && a.Limit > reviewed.Limit {
		limited := p.Limits
		limited.MaxRows = reviewed.Limit
		a, r = parse(p.Connection, p.Tool, input, &limited)
		if r != "" {
			return gpp.ToolResult{}, errApproval
		}
	}
	if has && reviewed.Time > 0 && (a.ms <= 0 || reviewed.Time < a.ms) {
		a.ms = reviewed.Time
	}
	// The driver derives exactly one maxTimeMS from the operation deadline.
	if a.ms > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(a.ms)*time.Millisecond)
		defer cancel()
	}
	client, err := a.open(ctx, w, p.Connection)
	if err != nil {
		return gpp.ToolResult{}, err
	}
	defer client.Disconnect(ctx)
	start := time.Now()
	if a.mutable {
		return a.change(ctx, client, p, start)
	}
	return a.read(ctx, client, p, start)
}

func result(out object, text string) gpp.ToolResult {
	content := raw(out)
	if text == "" {
		text = string(content)
	}
	reason := str(out["truncatedReason"])
	return gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(text)}, StructuredContent: content, Truncated: out["truncated"] == true, TruncatedReason: reason}
}

func (a *action) change(ctx context.Context, client *mongo.Client, p gpp.ExecuteParams, start time.Time) (gpp.ToolResult, error) {
	out := object{"tool": a.tool, "database": a.Database, "collection": a.Collection, "connection": p.Connection.Name}
	comment := "gaterook " + p.CallID
	if a.tool == "mongo_insert" {
		col := client.Database(a.Database).Collection(a.Collection, options.Collection().SetWriteConcern(writeconcern.W1()))
		docs := get(a.command, "documents").(bson.A)
		inserted, err := col.InsertMany(ctx, docs, options.InsertMany().SetOrdered(true).SetComment(comment))
		if err != nil {
			var bulk mongo.BulkWriteException
			if !errors.As(err, &bulk) || len(bulk.WriteErrors) == 0 || bulk.WriteConcernError != nil {
				return gpp.ToolResult{}, errUncertain
			}
			fail := bulk.WriteErrors[0]
			out["requestedCount"] = len(docs)
			out["writeError"] = object{"index": fail.Index, "code": fail.Code, "message": "MongoDB rejected this document. The ordered insert stopped here."}
		}
		if inserted == nil || !inserted.Acknowledged {
			return gpp.ToolResult{}, errUncertain
		}
		ids := []json.RawMessage{}
		budget := max(4096, p.Limits.MaxResponseBytes/4)
		for _, id := range inserted.InsertedIDs {
			b := relaxedValue(id, max(256, p.Limits.MaxCellChars))
			if budget -= int64(len(b) + 1); budget < 0 {
				out["insertedIdsTruncated"] = true
				break
			}
			ids = append(ids, b)
		}
		out["acknowledged"], out["insertedCount"], out["insertedIds"] = true, len(inserted.InsertedIDs), ids
		out["elapsedMs"] = time.Since(start).Milliseconds()
		res := result(out, "")
		res.IsError = err != nil
		return res, nil
	}
	db := a.Database
	if a.tool == "mongo_rename_collection" {
		db = "admin"
	}
	reply, err := command(ctx, client, db, add(a.command, "comment", comment), readpref.Primary())
	if err != nil || get(reply, "writeConcernError") != nil || first(get(reply, "writeErrors")) != nil {
		var cmd mongo.CommandError
		if errors.As(err, &cmd) && cmd.Code != 50 && cmd.Code != 64 {
			return gpp.ToolResult{}, worker.PublicError(fmt.Sprintf("MongoDB rejected the command (code %d).", cmd.Code))
		}
		return gpp.ToolResult{}, errUncertain
	}
	n := number(get(reply, "n"))
	switch a.tool {
	case "mongo_update", "mongo_update_many":
		upsert := first(get(reply, "upserted"))
		if upsert != nil {
			n = 0
		}
		out["acknowledged"], out["matchedCount"], out["modifiedCount"], out["upsertedId"] = true, n, number(get(reply, "nModified")), relaxedValue(get(upsert, "_id"), 0)
	case "mongo_delete", "mongo_delete_many":
		out["acknowledged"], out["deletedCount"] = true, n
	case "mongo_create_index":
		out["name"], out["created"] = a.Name, created(reply)
		if before, after := get(reply, "numIndexesBefore"), get(reply, "numIndexesAfter"); before != nil && after != nil {
			out["indexesBefore"], out["indexesAfter"] = before, after
		}
		if get(reply, "createdCollectionAutomatically") == true {
			out["createdCollection"] = true
		}
	case "mongo_drop_index", "mongo_drop_collection":
		if a.tool == "mongo_drop_index" {
			out["name"] = a.Name
		}
		out["dropped"] = true
		if n := get(reply, "nIndexesWas"); n != nil {
			out["indexesBefore"] = n
		}
	case "mongo_create_collection", "mongo_rename_collection":
		out["acknowledged"] = true
		if a.tool == "mongo_rename_collection" {
			out["destination"] = a.Destination
		}
	}
	out["elapsedMs"] = time.Since(start).Milliseconds()
	return result(out, ""), nil
}

func created(reply bson.D) bool {
	if before, after := get(reply, "numIndexesBefore"), get(reply, "numIndexesAfter"); before != nil && after != nil {
		return number(after) > number(before)
	}
	if shards, ok := get(reply, "raw").(bson.D); ok {
		for _, shard := range shards {
			if doc, ok := shard.Value.(bson.D); ok && created(doc) {
				return true
			}
		}
		return false
	}
	return get(reply, "note") == nil
}

func (a *action) read(ctx context.Context, client *mongo.Client, p gpp.ExecuteParams, start time.Time) (gpp.ToolResult, error) {
	out := object{"database": a.Database, "collection": a.Collection}
	comment := "gaterook " + p.CallID
	cmd := add(a.command, "comment", comment)
	if a.tool == "mongo_collection_stats" || a.tool == "mongo_database_stats" {
		return a.stats(ctx, client, p, comment)
	}
	warnings := []string{}
	maxChars := max(256, p.Limits.MaxCellChars)
	budget := max(4096, p.Limits.MaxResponseBytes) - 1024
	empty := false
	var lines []string
	switch a.tool {
	case "mongo_count":
		n, err := readCount(ctx, client, a.Database, cmd, a.pref)
		if err != nil {
			return gpp.ToolResult{}, errRead
		}
		out["count"], out["estimated"] = n, a.Estimate
		empty = n == 0
	case "mongo_explain":
		reply, err := command(ctx, client, a.Database, cmd, a.pref)
		if err != nil {
			return gpp.ToolResult{}, errRead
		}
		out["operation"] = get(a.command, "explain").(bson.D)[0].Key
		out["verbosity"], out["readPreference"] = a.Verbosity, a.Connection.ReadPreference
		out["summary"] = plan(reply, a.Verbosity == "executionStats")
		cut := 0
		doc := relaxed(strip(reply, 0).(bson.D), maxChars, &cut)
		out["truncated"], out["truncatedReason"], out["explain"] = false, nil, doc
		if int64(2*len(doc)+2*len(raw(out["summary"]))) > budget {
			out["truncated"], out["truncatedReason"], out["explain"] = true, "size_limit", nil
			warnings = append(warnings, "The explain response exceeded the size limit. The plan summary is available.")
		}
		if cut > 0 {
			warnings = append(warnings, "Long values were shortened.")
		}
	default:
		cur, err := client.Database(a.Database).RunCommandCursor(ctx, cmd, options.RunCmd().SetReadPreference(a.pref))
		if err != nil {
			return gpp.ToolResult{}, errRead
		}
		defer cur.Close(ctx)
		docs := []json.RawMessage{}
		var total int
		var why any
		cut := 0
		for cur.Next(ctx) {
			if len(docs) == a.Limit {
				why = "doc_limit"
				break
			}
			var doc bson.D
			if err := cur.Decode(&doc); err != nil {
				return gpp.ToolResult{}, errRead
			}
			data := relaxed(doc, maxChars, &cut)
			if budget -= int64(2*len(data) + 2); budget < 0 {
				why = "size_limit"
				break
			}
			total += len(cur.Current)
			docs = append(docs, data)
			lines = append(lines, string(data))
		}
		if err := cur.Err(); err != nil {
			if !mongo.IsTimeout(err) || len(docs) == 0 {
				return gpp.ToolResult{}, errRead
			}
			why = "timeout"
		}
		out["documents"], out["returned"], out["bytes"] = docs, len(docs), total
		out["truncated"], out["truncatedReason"], out["readPreference"] = why != nil, why, a.Connection.ReadPreference
		if cut > 0 {
			warnings = append(warnings, fmt.Sprintf("Shortened %d long values. Project only the fields you need.", cut))
		}
		if why == "size_limit" && len(docs) == 0 {
			warnings = append(warnings, "The first document exceeded the size limit. Project fewer fields.")
		}
		empty = len(docs) == 0 && why == nil
	}
	if empty {
		found, err := fetch(ctx, client, a.Database, collections(d("name", a.Collection), true), a.pref, 1)
		if err == nil && len(found) == 0 {
			warnings = append(warnings, "The collection does not exist. Call describe_connection to list collections.")
		}
	}
	out["elapsedMs"], out["warnings"] = time.Since(start).Milliseconds(), warnings
	text := ""
	if len(lines) > 0 {
		text = fmt.Sprintf("%d documents from %s on %s · %d ms", len(lines), a.namespace(), p.Connection.Name, out["elapsedMs"])
		if out["truncated"] == true {
			text += " · " + str(out["truncatedReason"])
		}
		text += "\n" + strings.Join(lines, "\n")
		for _, warning := range warnings {
			text += "\n" + warning
		}
	}
	return result(out, text), nil
}

func readCount(ctx context.Context, client *mongo.Client, db string, cmd bson.D, pref *readpref.ReadPref) (int64, error) {
	if cmd[0].Key == "count" {
		doc, err := command(ctx, client, db, cmd, pref)
		return number(get(doc, "n")), err
	}
	rows, err := fetch(ctx, client, db, cmd, pref, 1)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	return number(get(rows[0], "n")), nil
}
func (a *action) stats(ctx context.Context, client *mongo.Client, p gpp.ExecuteParams, comment string) (gpp.ToolResult, error) {
	names := []string{a.Collection}
	truncated := false
	if a.Collection == "" {
		filter := d("type", d("$in", bson.A{"collection", "timeseries"}))
		rows, err := fetch(ctx, client, a.Database, collections(filter, true), a.pref, 1001)
		if err != nil {
			return gpp.ToolResult{}, errRead
		}
		names = nil
		for i, row := range rows {
			c := str(get(row, "name"))
			if i >= 1000 || len(names) >= max(1, min(100, p.Limits.MaxRows)) {
				truncated = true
				break
			}
			if !validCollection(c) || strings.HasPrefix(c, "system.") || !a.allowed(a.Database, c) {
				continue
			}
			names = append(names, c)
		}
	}
	out := object{"database": a.Database, "collections": len(names), "truncated": truncated, "documents": 0, "storageBytes": 0, "indexBytes": 0}
	if a.Collection != "" {
		out["collection"] = a.Collection
	}
	for _, c := range names {
		rows, err := fetch(ctx, client, a.Database, add(storage(c), "comment", comment), a.pref, 1)
		if err != nil {
			return gpp.ToolResult{}, errRead
		}
		if len(rows) > 0 {
			for _, key := range []string{"documents", "storageBytes", "indexBytes"} {
				out[key] = number(out[key]) + number(get(rows[0], key))
			}
		}
	}
	return result(out, ""), nil
}

func relaxedValue(v any, n int) json.RawMessage {
	var obj map[string]json.RawMessage
	_ = json.Unmarshal(relaxed(d("v", v), n, nil), &obj)
	return obj["v"]
}

func relaxed(doc bson.D, maxChars int, cut *int) json.RawMessage {
	b, err := bson.MarshalExtJSON(bound(doc, maxChars, cut), false, false)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}
func bound(value any, maxChars int, cut *int) any {
	switch x := value.(type) {
	case bson.D:
		out := make(bson.D, 0, len(x))
		for _, e := range x {
			out = add(out, e.Key, bound(e.Value, maxChars, cut))
		}
		return out
	case bson.A:
		out := make(bson.A, len(x))
		for i, e := range x {
			out[i] = bound(e, maxChars, cut)
		}
		return out
	case int64:
		if x > 1<<53 || x < -(1<<53) {
			return d("$numberLong", fmt.Sprint(x))
		}
	case string:
		if maxChars > 0 && utf8.RuneCountInString(x) > maxChars {
			if cut != nil {
				*cut++
			}
			return string([]rune(x)[:maxChars]) + "…"
		}
	case bson.Binary:
		if maxChars > 0 && len(x.Data) > 256 {
			if cut != nil {
				*cut++
			}
			return fmt.Sprintf("[binary, %d bytes]", len(x.Data))
		}
	}
	return value
}
