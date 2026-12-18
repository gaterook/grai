package mongodb

import (
	"context"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"slices"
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
			return unverified
		}
		return ""
	}
	defer client.Disconnect(ctx)
	db, c := a.Database, a.Collection
	primary := readpref.Primary()
	if rename {
		rows, err := fetch(ctx, client, db, collections(d("name", c), false), primary, 1)
		if err != nil || len(rows) != 1 || get(rows[0], "type") != "collection" || get(rows[0], "name") != c {
			return unverified
		}
		uuid, ok := get(get(rows[0], "info"), "uuid").(bson.Binary)
		if !ok || uuid.Subtype != 4 || len(uuid.Data) != 16 {
			return unverified
		}
		a.command = add(a.command, "collectionUUID", uuid)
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
	rows, err := fetch(ctx, client, db, collections(d("name", c), true), primary, 1)
	if err == nil && len(rows) == 0 {
		if a.tool == "mongo_drop_collection" || a.tool == "mongo_drop_index" {
			return "This collection does not exist. There is nothing to drop."
		}
		warn("MongoDB will create the missing collection.")
		return ""
	}
	if a.tool == "mongo_insert" {
		return ""
	}
	if len(rows) > 0 && get(rows[0], "type") == "view" {
		impact("Type", "view")
		return ""
	}
	matching(bson.D{}, "Documents")
	if sec := a.ExpireAfterSeconds; sec != nil {
		keys, _ := get(first(get(a.command, "indexes")), "key").(bson.D)
		expired := bson.NewDateTimeFromTime(time.Now().Add(-time.Duration(*sec) * time.Second))
		matching(d(keys[0].Key, d("$lt", expired)), "Expired at once")
	}
	indexes, err := fetch(ctx, client, db, d("listIndexes", c), primary, 101)
	if err != nil {
		if commandErr, ok := err.(mongo.CommandError); ok && commandErr.Code == 26 && a.tool == "mongo_drop_index" {
			return "The collection does not exist."
		}
		return ""
	}
	var names []string
	for _, index := range indexes {
		name := str(get(index, "name"))
		names = append(names, name)
		if name == a.Name && a.tool == "mongo_drop_index" {
			impact("Definition", string(relaxed(index, 1024, nil)))
		}
	}
	if a.tool == "mongo_drop_index" && !slices.Contains(names, a.Name) && len(names) < 101 {
		return "This index does not exist."
	}
	if a.tool == "mongo_create_index" && slices.Contains(names, a.Name) {
		warn("An index already exists with this name.")
	}
	if a.tool != "mongo_drop_index" {
		impact("Existing indexes", strings.Join(names, ", "))
	}
	return ""
}
