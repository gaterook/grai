package mongodb

import (
	"bytes"
	"context"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"strings"
	"time"
)

// Impact reads are best effort. Rename is the exception: its approval
// requires the exact source UUID, and MongoDB checks it atomically.
func (a *action) impact(ctx context.Context, w worker.Session, p gpp.PrepareParams, preview *gpp.ActionPreview) string {
	const unverified = "Cannot verify the source collection UUID. Check listCollections permission and retry."
	switch a.tool {
	case "mongo_update", "mongo_update_many", "mongo_create_collection":
		return ""
	}
	rename := a.tool == "mongo_rename_collection"
	if !rename {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	client, err := a.open(ctx, w, p.Connection)
	if err != nil {
		if rename {
			if refusal := a.refusal(); refusal != nil {
				return refusal.Error()
			}
			return unverified
		}
		return ""
	}
	defer client.Disconnect(ctx)
	db, c := a.Database, a.Collection
	primary := readpref.Primary()
	if rename {
		var uuid []byte
		err := eachRow(ctx, client, db, collections(d("name", c), false), primary, 1, func(row bson.Raw) error {
			name, _ := row.Lookup("name").StringValueOK()
			kind, _ := row.Lookup("type").StringValueOK()
			info, _ := row.Lookup("info").DocumentOK()
			sub, data, ok := info.Lookup("uuid").BinaryOK()
			if name == c && kind == "collection" && ok && sub == 4 && len(data) == 16 {
				// A copy: data points into the reply.
				uuid = bytes.Clone(data)
			}
			return nil
		})
		if refused(err) {
			return err.Error()
		}
		if err != nil || uuid == nil {
			if refusal := a.refusal(); refusal != nil {
				return refusal.Error()
			}
			return unverified
		}
		a.command = add(a.command, "collectionUUID", bson.Binary{Subtype: 4, Data: uuid})
		*preview = a.show(p.Connection.Name, p.Call.Arguments)
		return ""
	}
	impact := func(key, value string) { preview.Impact = append(preview.Impact, fieldValue(key, value)) }
	warn := func(message string) { preview.Warnings = append(preview.Warnings, message) }
	matching := func(filter bson.D, what string) {
		estimate := len(filter) == 0
		n, err := readCount(ctx, client, db, count(c, filter, estimate, true), primary)
		if err != nil {
			return
		}
		desc := fmt.Sprint(n)
		if estimate {
			desc = "about " + desc + " (estimated)"
		} else if n > 100000 {
			desc = "more than 100,000"
		}
		if n == 0 {
			desc = "none"
		}
		impact(what, desc)
	}
	if a.tool == "mongo_delete" || a.tool == "mongo_delete_many" {
		matching(a.filter, "Matching documents now")
		return ""
	}
	found, view := 0, false
	err = eachRow(ctx, client, db, collections(d("name", c), true), primary, 1, func(row bson.Raw) error {
		found++
		kind, _ := row.Lookup("type").StringValueOK()
		view = kind == "view"
		return nil
	})
	if err == nil && found == 0 {
		if a.tool == "mongo_drop_collection" || a.tool == "mongo_drop_index" {
			return "This collection does not exist. There is nothing to drop."
		}
		warn("MongoDB will create the missing collection.")
		return ""
	}
	if a.tool == "mongo_insert" {
		return ""
	}
	if view {
		impact("Type", "view")
		return ""
	}
	matching(bson.D{}, "Documents")
	if sec := a.ExpireAfterSeconds; sec != nil {
		keys, _ := get(first(get(a.command, "indexes")), "key").(bson.D)
		expired := bson.NewDateTimeFromTime(time.Now().Add(-time.Duration(*sec) * time.Second))
		matching(d(keys[0].Key, d("$lt", expired)), "Expired at once")
	}
	// Names are compared whole but kept clipped. Only the index to drop is
	// decoded, once, for its definition.
	var names []string
	matched, definition := false, ""
	err = eachRow(ctx, client, db, d("listIndexes", c), primary, 101, func(row bson.Raw) error {
		name, _ := row.Lookup("name").StringValueOK()
		names = append(names, clip(name))
		if name != a.Name || matched {
			return nil
		}
		matched = true
		if a.tool == "mongo_drop_index" {
			definition = indexDefinition(row)
		}
		return nil
	})
	if err != nil {
		if commandErr, ok := err.(mongo.CommandError); ok && commandErr.Code == 26 && a.tool == "mongo_drop_index" {
			return "The collection does not exist."
		}
		return ""
	}
	if definition != "" {
		impact("Definition", definition)
	}
	if a.tool == "mongo_drop_index" && !matched && len(names) < 101 {
		return "This index does not exist."
	}
	if a.tool == "mongo_create_index" && matched {
		warn("An index already exists with this name.")
	}
	if a.tool != "mongo_drop_index" {
		impact("Existing indexes", strings.Join(names, ", "))
	}
	return ""
}

const (
	// maxDefinitionBSON and maxDefinitionElements cap the index definition
	// that drop_index's approval preview decodes, in bytes of BSON and in
	// fields and array items, all levels counted. Real definitions with long
	// option lists stay well below both: 2,000 projected fields take 44 KB
	// in 2,005 elements. Rendering is what costs: the JSON writer allocates
	// about 11 bytes per byte of JSON and hundreds per element, so a
	// definition of 1 MiB allocated up to 206 MiB, and one within these caps
	// allocates at most about 25 MiB. A larger definition is not read.
	maxDefinitionBSON     = 256 << 10
	maxDefinitionElements = 16 << 10
	// maxDefinitionJSON caps the definition the preview shows, in bytes. Real
	// ones fit: 2,000 projected fields take 42 KB of JSON, and a partial
	// filter with an $in of 600 ObjectIds 22 KB.
	maxDefinitionJSON = 64 << 10
)

// indexDefinition returns the index a drop removes as its approval preview
// shows it: its JSON, or the start of its JSON and its length when that is
// longer than maxDefinitionJSON. A definition larger than the caps GRAI
// decodes gives its size, and one the decoder refuses gives nothing.
func indexDefinition(row bson.Raw) string {
	tooLarge := fmt.Sprintf("[index definition, %d bytes]", len(row))
	if len(row) > maxDefinitionBSON {
		return tooLarge
	}
	if _, err := walk(row, maxDefinitionElements, nil); err == errWide {
		return tooLarge
	}
	var index bson.D
	if unmarshal(row, &index) != nil {
		return ""
	}
	b := relaxed(index, 1024, nil)
	if len(b) <= maxDefinitionJSON {
		return string(b)
	}
	// Only the shown part is copied.
	note := fmt.Sprintf(" [index definition, %d bytes of JSON]", len(b))
	return clipBytes(string(b[:maxDefinitionJSON]), maxDefinitionJSON-len(note)) + note
}
