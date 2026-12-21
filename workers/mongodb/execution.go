package mongodb

import (
	"bytes"
	"context"
	"encoding/base64"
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
	raw, err := client.Database(db).RunCommand(ctx, doc, options.RunCmd().SetReadPreference(pref)).Raw()
	if err != nil {
		return nil, err
	}
	var reply bson.D
	err = unmarshal(raw, &reply)
	return reply, err
}

// eachRow runs a command that returns a cursor and passes each of its first
// limit rows to read as raw BSON that checkRow accepted. Callers keep only the
// few fields they need: a decoded row holds from about its own size (long
// strings or binary data) to about 17 times its size (nulls), and the server
// decides how many rows and how wide. The row is valid only during the call,
// so read copies whatever it keeps.
func eachRow(ctx context.Context, client *mongo.Client, db string, doc bson.D, pref *readpref.ReadPref, limit int, read func(row bson.Raw) error) error {
	cur, err := client.Database(db).RunCommandCursor(ctx, doc, options.RunCmd().SetReadPreference(pref))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for n := 0; n < limit && cur.Next(ctx); n++ {
		if err := checkRow(cur.Current); err != nil {
			return err
		}
		if err := read(cur.Current); err != nil {
			return err
		}
	}
	return cur.Err()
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
	// unknown reports a change that failed without an answer from the
	// server. Once the change was sent, its outcome is unknown, whatever
	// the guard refused afterwards. Before that, a refused reply says why
	// nothing was sent.
	sent := a.wire.commands.Load()
	unknown := func() error {
		if a.wire.commands.Load() == sent {
			if err := a.refusal(); err != nil {
				return err
			}
		}
		return errUncertain
	}
	if a.tool == "mongo_insert" {
		col := client.Database(a.Database).Collection(a.Collection, options.Collection().SetWriteConcern(writeconcern.W1()))
		docs := get(a.command, "documents").(bson.A)
		inserted, err := col.InsertMany(ctx, docs, options.InsertMany().SetOrdered(true).SetComment(comment))
		if err != nil {
			var bulk mongo.BulkWriteException
			if !errors.As(err, &bulk) || len(bulk.WriteErrors) == 0 || bulk.WriteConcernError != nil {
				return gpp.ToolResult{}, unknown()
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
			b := relaxedValue(id, max(256, p.Limits.MaxCellChars), nil)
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
		// Only a server that answered rejected the command. The driver
		// reports a lost connection, or a reply the guard refused, as a
		// command error of code 0 with a network error label.
		var cmd mongo.CommandError
		if errors.As(err, &cmd) && cmd.Code != 50 && cmd.Code != 64 && !mongo.IsNetworkError(err) && !mongo.IsTimeout(err) {
			return gpp.ToolResult{}, worker.PublicError(fmt.Sprintf("MongoDB rejected the command (code %d).", cmd.Code))
		}
		return gpp.ToolResult{}, unknown()
	}
	n := number(get(reply, "n"))
	// Taken when the server has answered: the size upsertedID works out
	// includes it.
	out["elapsedMs"] = time.Since(start).Milliseconds()
	switch a.tool {
	case "mongo_update", "mongo_update_many":
		upsert := first(get(reply, "upserted"))
		if upsert != nil {
			n = 0
		}
		out["acknowledged"], out["matchedCount"], out["modifiedCount"], out["upsertedId"] = true, n, number(get(reply, "nModified")), nil
		if upsert != nil {
			upsertedID(out, get(upsert, "_id"), p.Limits)
		}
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
			return gpp.ToolResult{}, a.readErr(err)
		}
		out["count"], out["estimated"] = n, a.Estimate
		empty = n == 0
	case "mongo_explain":
		reply, err := command(ctx, client, a.Database, cmd, a.pref)
		if err != nil {
			return gpp.ToolResult{}, a.readErr(err)
		}
		out["operation"] = get(a.command, "explain").(bson.D)[0].Key
		out["verbosity"], out["readPreference"] = a.Verbosity, a.Connection.ReadPreference
		// Taken when the server has answered: the sizes explainResult works out
		// include it.
		out["elapsedMs"] = time.Since(start).Milliseconds()
		explainResult(out, reply, a.Verbosity == "executionStats", maxChars, max(4096, p.Limits.MaxResponseBytes))
		return result(out, ""), nil
	default:
		cur, err := client.Database(a.Database).RunCommandCursor(ctx, cmd, options.RunCmd().SetReadPreference(a.pref))
		if err != nil {
			return gpp.ToolResult{}, a.readErr(err)
		}
		defer cur.Close(ctx)
		docs := []json.RawMessage{}
		var total int
		var why any
		cut := 0
		wide := false
		for cur.Next(ctx) {
			if len(docs) == a.Limit {
				why = "doc_limit"
				break
			}
			var doc bson.D
			if err := unmarshal(cur.Current, &doc); err != nil {
				if err != errWide {
					return gpp.ToolResult{}, a.readErr(err)
				}
				// GRAI does not decode a document this wide. End the
				// result here, as the size limit does, with a warning.
				why, wide = "size_limit", true
				break
			}
			// A document is rendered only when even the least its JSON can
			// take fits: the writer allocates about ten bytes for each byte
			// it writes, and 16 MiB of control bytes render to 96 MB. The
			// bound and budget count the JSON as the host's limiter does:
			// as written in the text, and in canonical form in the
			// structured content, where a double such as
			// -1.2345678901234567E-300 takes 319 bytes. Counting it as
			// written twice returned 169 documents of 50 such doubles at
			// 512 KiB, which the host counted at 3 MB and allocated 102 MiB
			// to cut. Only the values of documents returned count as
			// shortened.
			if budget < int64(leastJSON(doc, maxChars, maxChars, asWritten)+leastJSON(doc, maxChars, maxChars, atHost)+2) {
				why = "size_limit"
				break
			}
			shortened := 0
			data := relaxed(doc, maxChars, &shortened)
			if budget -= int64(len(data) + canonicalLen(data) + 2); budget < 0 {
				why = "size_limit"
				break
			}
			cut += shortened
			total += len(cur.Current)
			docs = append(docs, data)
			lines = append(lines, string(data))
		}
		spent := false
		if err := cur.Err(); err != nil {
			refusal := a.refusal()
			switch {
			case refusal == errAllowance && len(docs) > 0:
				// The call read all the replies it may. End the result
				// here, as the size limit does.
				why, spent = "size_limit", true
			case refusal != nil:
				return gpp.ToolResult{}, refusal
			case !mongo.IsTimeout(err) || len(docs) == 0:
				return gpp.ToolResult{}, errRead
			default:
				why = "timeout"
			}
		}
		out["documents"], out["returned"], out["bytes"] = docs, len(docs), total
		out["truncated"], out["truncatedReason"], out["readPreference"] = why != nil, why, a.Connection.ReadPreference
		if cut > 0 {
			warnings = append(warnings, fmt.Sprintf("Shortened %d long values or field names. Project only the fields you need.", cut))
		}
		switch {
		case spent:
			warnings = append(warnings, "MongoDB sent more than GRAI reads in one call, 64 MiB of replies in all. Project fewer fields or ask for fewer documents.")
		case wide:
			warnings = append(warnings, "A document has more than 262,144 fields and array items, more than GRAI reads. Project fewer fields.")
		case why == "size_limit" && len(docs) == 0:
			warnings = append(warnings, "The first document exceeded the size limit. Project fewer fields.")
		}
		empty = len(docs) == 0 && why == nil
	}
	if empty {
		found := 0
		err := eachRow(ctx, client, a.Database, collections(d("name", a.Collection), true), a.pref, 1, func(bson.Raw) error { found++; return nil })
		if err == nil && found == 0 {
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
	var n int64
	err := eachRow(ctx, client, db, cmd, pref, 1, func(row bson.Raw) error {
		n = rowNumber(row, "n")
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
func (a *action) stats(ctx context.Context, client *mongo.Client, p gpp.ExecuteParams, comment string) (gpp.ToolResult, error) {
	names := []string{a.Collection}
	truncated := false
	if a.Collection == "" {
		filter := d("type", d("$in", bson.A{"collection", "timeseries"}))
		names = nil
		seen := 0
		err := eachRow(ctx, client, a.Database, collections(filter, true), a.pref, 1001, func(row bson.Raw) error {
			if seen >= 1000 || len(names) >= max(1, min(100, p.Limits.MaxRows)) {
				truncated = true
				return nil
			}
			seen++
			c := rowText(row, "name")
			if validCollection(c) && !strings.HasPrefix(c, "system.") && a.allowed(a.Database, c) {
				names = append(names, c)
			}
			return nil
		})
		if err != nil {
			return gpp.ToolResult{}, a.readErr(err)
		}
	}
	out := object{"database": a.Database, "collections": len(names), "truncated": truncated, "documents": 0, "storageBytes": 0, "indexBytes": 0}
	if a.Collection != "" {
		out["collection"] = a.Collection
	}
	for _, c := range names {
		err := eachRow(ctx, client, a.Database, add(storage(c), "comment", comment), a.pref, 1, func(row bson.Raw) error {
			for _, key := range []string{"documents", "storageBytes", "indexBytes"} {
				out[key] = number(out[key]) + rowNumber(row, key)
			}
			return nil
		})
		if err != nil {
			return gpp.ToolResult{}, a.readErr(err)
		}
	}
	return result(out, ""), nil
}

func relaxedValue(v any, n int, cut *int) json.RawMessage {
	var obj map[string]json.RawMessage
	_ = json.Unmarshal(relaxed(d("v", v), n, cut), &obj)
	return obj["v"]
}

// upsertedID adds to out the _id the server gave an upserted document. It is
// shown whole when the result fits the response limit with it, as the host's
// limiter counts the result (hostLen). One that does not fit has its texts
// longer than the cell limit shortened and its binary data over 256 bytes
// replaced by its size, with a warning: the _id shown is then not the
// document's. One that does not fit even so is replaced by its size in BSON
// bytes, with a warning, so that the result fits and keeps acknowledged and
// matchedCount: a document of 30,000 doubles such as
// -1.2345678901234567E-300, 24 bytes each as written and 319 in canonical
// form, was shown whole, and the host's limiter allocated 333 MiB to cut the
// result to a note, with no structured content. An _id is rendered to be
// measured only when its lower bound fits, as an _id of 8 MiB of control
// bytes from a hostile server made a 96 MiB result.
func upsertedID(out object, id any, limits gpp.Limits) {
	limit := max(4096, limits.MaxResponseBytes)
	out["upsertedId"] = nil
	room := limit - int64(hostLen(raw(out))-hostLen([]byte("null")))
	whole := leastJSON(id, 0, 0, inResult) + leastJSON(id, 0, 0, atHost)
	if int64(whole) <= room {
		if b := relaxedValue(id, 0, nil); int64(hostLen(b)) <= room {
			out["upsertedId"] = b
			return
		}
	}
	maxChars := max(256, limits.MaxCellChars)
	out["warnings"] = []string{fmt.Sprintf("The upserted _id is longer than GRAI shows: texts in it keep at most their first %d characters, and binary data over 256 bytes is replaced by its size.", maxChars)}
	room = limit - int64(hostLen(raw(out))-hostLen([]byte("null")))
	// The shortened _id is rendered only when its bound fits and is below
	// the whole one's. Shortening changes only texts, names and binary data,
	// which the bound counts exactly when whole, so a shortened _id whose
	// bound is not below is no smaller than the whole one, which did not
	// fit; most often it holds nothing to shorten.
	if short := leastJSON(id, maxChars, maxChars, inResult) + leastJSON(id, maxChars, maxChars, atHost); short < whole && int64(short) <= room {
		if b := relaxedValue(id, maxChars, nil); int64(hostLen(b)) <= room {
			out["upsertedId"] = b
			return
		}
	}
	_, b, _ := bson.MarshalValue(id)
	out["upsertedId"] = fmt.Sprintf("[_id, %d bytes]", len(b))
	out["warnings"] = []string{"The upserted _id does not fit the size limit even with long values shortened, so GRAI shows its size in its place."}
}

func relaxed(doc bson.D, maxChars int, cut *int) json.RawMessage {
	return extJSON(bound(doc, maxChars, maxChars, cut))
}

const (
	// maxKeyName is how many characters of an index key's field names are
	// kept. MongoDB allows a key field to be a long path, and the model needs
	// the whole path for a hint, sort or projection; the byte caps of a key
	// and of a plan summary still bound what a hostile server can send.
	maxKeyName = 1024
	// maxKeyText is how many characters of a text in an index key are kept.
	// Real key values are numbers or index types such as "text".
	maxKeyText = 256
)

// relaxedKey renders an index key with its names and texts shortened.
func relaxedKey(key bson.D) json.RawMessage {
	return extJSON(bound(key, maxKeyText, maxKeyName, nil))
}

// form is how leastJSON counts the JSON of a value.
type form int

const (
	// asWritten counts it as the JSON writer renders it.
	asWritten form = iota
	// inResult counts it as json.Marshal writes it inside a result, which
	// escapes < > & in six bytes: the result's text carries it so.
	inResult
	// atHost counts it as the host's limiter counts a result's structured
	// content: decoded and written again in canonical form (canonicalLen).
	atHost
)

// leastJSON returns a lower bound of the bytes the JSON writer renders v to
// after bound(v, maxChars, maxName, nil), counted in form f, so that a
// caller with a budget can skip a value that cannot fit before the writer,
// which allocates about ten bytes for each byte it writes, renders all of
// it. Texts count exactly as f writes them. Numbers, dates and the like count
// their shortest form, and the counter of a shortened name does not count.
// The canonical form keeps one member of a name an object gives twice, which
// this count does not see: MongoDB does not support such documents, and GRAI
// refuses them from the model.
func leastJSON(v any, maxChars, maxName int, f form) int {
	switch x := v.(type) {
	case bson.D:
		n := len("{}") + max(len(x)-1, 0)
		for _, e := range x {
			n += textJSON(e.Key, maxName, f, false) + len(":") + leastJSON(e.Value, maxChars, maxName, f)
		}
		return n
	case bson.A:
		n := len("[]") + max(len(x)-1, 0)
		for _, e := range x {
			n += leastJSON(e, maxChars, maxName, f)
		}
		return n
	case string:
		return textJSON(x, maxChars, f, false)
	case bson.JavaScript:
		return len(`{"$code":}`) + textJSON(string(x), maxChars, f, false)
	case bson.Symbol:
		return len(`{"$symbol":}`) + textJSON(string(x), maxChars, f, false)
	case bson.Regex:
		// The writer sorts the options as runes, which turns an invalid
		// byte into U+FFFD.
		return len(`{"$regularExpression":{"pattern":,"options":}}`) + textJSON(x.Pattern, maxChars, f, false) + textJSON(x.Options, maxChars, f, true)
	case bson.DBPointer:
		return len(`{"$dbPointer":{"$ref":,"$id":{"$oid":"000000000000000000000000"}}}`) + textJSON(x.DB, maxChars, f, false)
	case bson.CodeWithScope:
		return len(`{"$code":,"$scope":}`) + textJSON(string(x.Code), maxChars, f, false) + leastJSON(x.Scope, maxChars, maxName, f)
	case bson.Binary:
		if maxChars > 0 && len(x.Data) > 256 {
			return len(`"[binary, 257 bytes]"`)
		}
		return len(`{"$binary":{"base64":"","subType":"00"}}`) + base64.StdEncoding.EncodedLen(len(x.Data))
	case bson.ObjectID:
		return len(`{"$oid":"000000000000000000000000"}`)
	case int64:
		if x > 1<<53 || x < -(1<<53) {
			return len(`{"$numberLong":"9007199254740993"}`)
		}
	case float64:
		// The writer writes 0 as 0.0, which the canonical form writes as 0.
		if f == atHost {
			return len("0")
		}
		return len("0.0")
	case bool:
		return len("true")
	case nil:
		return len("null")
	case bson.DateTime:
		return len(`{"$date":{"$numberLong":"-1"}}`)
	case bson.Timestamp:
		return len(`{"$timestamp":{"t":0,"i":0}}`)
	case bson.Decimal128:
		return len(`{"$numberDecimal":"0"}`)
	case bson.MinKey, bson.MaxKey:
		return len(`{"$minKey":1}`)
	case bson.Undefined:
		return len(`{"$undefined":true}`)
	}
	return 1
}

// textJSON returns the bytes of s quoted as the JSON writer quotes it after
// cutChars(s, maxChars), counted in form f. The writer escapes \b \f \n \r \t
// " and \ in two bytes, any other control byte and U+2028 and U+2029 in six,
// and json.Marshal < > & in six in a result. The writer writes an invalid
// byte as \ufffd, also six, unless the text was converted to runes first,
// which turns the byte into U+FFFD, three: cutChars converts the part it
// keeps, and the writer the options of a regular expression (converted). The
// canonical form writes U+2028, U+2029, U+FFFD and < > & as they are.
func textJSON(s string, maxChars int, f form, converted bool) int {
	n, invalid := len(`""`), 0
	for i, runes := 0, 0; i < len(s); runes++ {
		if maxChars > 0 && runes == maxChars {
			return n + len("\uFFFD")*invalid + len("…")
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == utf8.RuneError && size == 1:
			invalid++
		case c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t':
			n += len(`\n`)
		case c < 0x20 || f != atHost && (c == '\u2028' || c == '\u2029') || f == inResult && (c == '<' || c == '>' || c == '&'):
			n += len(`\u0001`)
		default:
			n += size
		}
		i += size
	}
	if converted || f == atHost {
		return n + len("\uFFFD")*invalid
	}
	return n + len(`\ufffd`)*invalid
}

// htmlLen returns the bytes json.Marshal writes for compact JSON b inside a
// result: it escapes < > & and U+2028 and U+2029 in six bytes each.
func htmlLen(b []byte) int {
	n := len(b)
	for i, c := range b {
		switch {
		case c == '<' || c == '>' || c == '&':
			n += len(`\u003c`) - 1
		case c == 0xE2 && i+2 < len(b) && b[i+1] == 0x80 && b[i+2]&^1 == 0xA8:
			n += len(`\u2028`) - len("\u2028")
		}
	}
	return n
}

// hostLen returns the bytes the host's limiter counts for compact JSON b in a
// result, which carries it twice: as text, as json.Marshal writes it, and as
// structured content, which the limiter counts in canonical form.
func hostLen(b []byte) int { return htmlLen(b) + canonicalLen(b) }

// canonicalLen returns the bytes of compact JSON b, as json.Marshal or the
// JSON writer writes it, in the canonical form in which the host's limiter
// counts structured content: decoded and written again, with < > &, U+2028,
// U+2029 and the U+FFFD of an invalid byte as UTF-8, control bytes other than
// \b \f \n \r \t as \u escapes, and numbers as numberLen counts them. An
// object that gives a name twice counts both members, where the canonical
// form keeps one.
func canonicalLen(b []byte) int {
	n := 0
	for i := 0; i < len(b); {
		switch c := b[i]; {
		case c == '"':
			n += len(`""`)
			for i++; b[i] != '"'; {
				switch {
				case b[i] == '\\' && b[i+1] == 'u':
					// The writers use \u for control bytes, < > &, U+2028,
					// U+2029 and U+FFFD, none of them half of a pair.
					r := rune(0)
					for _, h := range b[i+2 : i+6] {
						r = r<<4 | rune(strings.IndexByte("0123456789abcdef", h|0x20))
					}
					if r < 0x20 {
						n += len(`\u0001`)
					} else {
						n += utf8.RuneLen(r)
					}
					i += len(`\u0001`)
				case b[i] == '\\':
					n += len(`\n`)
					i += len(`\n`)
				default:
					r, size := utf8.DecodeRune(b[i:])
					n += utf8.RuneLen(r)
					i += size
				}
			}
			i++
		case c == '-' || c >= '0' && c <= '9':
			end := i + 1
			for end < len(b) && strings.IndexByte("0123456789.eE+-", b[end]) >= 0 {
				end++
			}
			n += numberLen(b[i:end])
			i = end
		default:
			n++
			i++
		}
	}
	return n
}

// numberLen returns the bytes of JSON number s in canonical form: plain
// notation with no sign for zero and no zeros or point the value does not
// need, so 1E+07 takes 10000000 and 1.0 takes 1. The canonical form turns to
// scientific notation where the exponent adds more than 400 zeros, and this
// count is then the larger; no double or 64-bit integer the writers write
// adds more than 324.
func numberLen(s []byte) int {
	neg := 0
	if s[0] == '-' {
		neg, s = 1, s[1:]
	}
	exp := 0
	if e := bytes.IndexAny(s, "eE"); e >= 0 {
		for _, c := range s[e+1:] {
			if c >= '0' && c <= '9' {
				exp = exp*10 + int(c-'0')
			}
		}
		if s[e+1] == '-' {
			exp = -exp
		}
		s = s[:e]
	}
	// The value is its significant digits times ten to the power -scale.
	scale := -exp
	if dot := bytes.IndexByte(s, '.'); dot >= 0 {
		scale += len(s) - dot - 1
	}
	digits, zeros := 0, 0
	for _, c := range s {
		switch {
		case c == '.':
		case c != '0':
			digits, zeros = digits+zeros+1, 0
		case digits > 0:
			zeros++
		}
	}
	scale -= zeros
	switch {
	case digits == 0:
		return len("0")
	case scale <= 0:
		return neg + digits - scale
	case scale < digits:
		return neg + digits + len(".")
	}
	return neg + len("0.") + scale
}

func extJSON(v any) json.RawMessage {
	b, err := bson.MarshalExtJSON(v, false, false)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

// bound prepares a decoded value for the JSON writer. With limits set, it
// shortens every text the JSON would carry: field names to maxName
// characters, and strings and JavaScript, symbol, regular expression and
// DBPointer text to maxChars, since the writer escapes them alike and turns a
// control byte into six bytes. Long binary data is replaced by its size.
//
// Names that share their first maxName characters would shorten to the same
// key, and a JSON reader keeps only one of the values. The second and later
// of them get a counter, as in "…(2)". A shortened name has more than maxName
// characters and any name kept whole at most maxName, so the two never meet.
func bound(value any, maxChars, maxName int, cut *int) any {
	switch x := value.(type) {
	case bson.D:
		out := make(bson.D, 0, len(x))
		var given map[string]int
		for _, e := range x {
			name, short := cutChars(e.Key, maxName)
			if short {
				if cut != nil {
					*cut++
				}
				if given == nil {
					given = map[string]int{}
				}
				if given[name]++; given[name] > 1 {
					name += fmt.Sprintf("(%d)", given[name])
				}
			}
			out = add(out, name, bound(e.Value, maxChars, maxName, cut))
		}
		return out
	case bson.A:
		out := make(bson.A, len(x))
		for i, e := range x {
			out[i] = bound(e, maxChars, maxName, cut)
		}
		return out
	case int64:
		if x > 1<<53 || x < -(1<<53) {
			return d("$numberLong", fmt.Sprint(x))
		}
	case string:
		return shorten(x, maxChars, cut)
	case bson.JavaScript:
		return bson.JavaScript(shorten(string(x), maxChars, cut))
	case bson.Symbol:
		return bson.Symbol(shorten(string(x), maxChars, cut))
	case bson.Regex:
		return bson.Regex{Pattern: shorten(x.Pattern, maxChars, cut), Options: shorten(x.Options, maxChars, cut)}
	case bson.CodeWithScope:
		return bson.CodeWithScope{Code: bson.JavaScript(shorten(string(x.Code), maxChars, cut)), Scope: bound(x.Scope, maxChars, maxName, cut)}
	case bson.DBPointer:
		// The JSON writer copies a DBPointer's namespace without escaping
		// it, so a quote in it would leave the whole result unreadable. This
		// document is written the same way, escaped.
		return d("$dbPointer", add(d("$ref", shorten(x.DB, maxChars, cut)), "$id", x.Pointer))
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

// shorten keeps the first maxChars characters of s and marks the cut with an
// ellipsis, counted in cut, or returns s whole when maxChars is 0.
func shorten(s string, maxChars int, cut *int) string {
	s, short := cutChars(s, maxChars)
	if short && cut != nil {
		*cut++
	}
	return s
}

// cutChars keeps the first maxChars characters of s, marked with an ellipsis,
// and reports whether it cut. Only the kept prefix is converted, so a long
// text costs no copy of itself; the conversion still turns invalid UTF-8 into
// U+FFFD, as the whole conversion did.
func cutChars(s string, maxChars int) (string, bool) {
	if maxChars <= 0 || len(s) <= maxChars {
		return s, false
	}
	end := 0
	for range maxChars {
		_, size := utf8.DecodeRuneInString(s[end:])
		end += size
	}
	if end == len(s) {
		return s, false
	}
	return string([]rune(s[:end])) + "…", true
}
