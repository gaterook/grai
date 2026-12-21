package mongodb

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

func definitions(p gpp.ToolsParams, defs []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	rows := 1000
	var timeout, bytes int64
	for _, cfg := range p.Endpoint.Connections {
		l, ok := p.Endpoint.LimitsByConnection[cfg.ID]
		if !ok {
			continue
		}
		rows = min(rows, max(1, l.MaxRows))
		ms := max(1, l.StatementTimeoutMs)
		if s, e := parseConfig(cfg); e == nil && s.Advanced.MaxTimeMs > 0 {
			ms = min(ms, s.Advanced.MaxTimeMs)
		}
		if timeout == 0 || ms < timeout {
			timeout = ms
		}
		if l.MaxRequestBytes > 0 && (bytes == 0 || l.MaxRequestBytes < bytes) {
			bytes = l.MaxRequestBytes
		}
	}
	if timeout == 0 {
		return defs, nil
	}
	out := slices.Clone(defs)
	duration := fmt.Sprintf("%.1f", float64(timeout)/1000)
	duration = strings.TrimSuffix(duration, ".0") + " s"
	for i, t := range out {
		suffix := " Time limit " + duration + "."
		switch t.Name {
		case "mongo_find", "mongo_aggregate", "mongo_database_stats", "mongo_collection_stats":
			suffix = fmt.Sprintf(" Max %d documents, %s.", rows, duration)
		case "mongo_explain":
			suffix = fmt.Sprintf(" Max %d documents per explained query, %s.", rows, duration)
		case "mongo_insert":
			if bytes > 0 {
				suffix = fmt.Sprintf(" Max %d bytes of documents per request.", bytes) + suffix
			}
		}
		out[i].Description += suffix
	}
	return out, nil
}

func databases(ctx context.Context, client *mongo.Client) ([]string, error) {
	reply, err := command(ctx, client, "admin", add(add(d("listDatabases", 1), "nameOnly", true), "authorizedDatabases", true), readpref.Primary())
	names := []string{}
	for _, row := range arr(get(reply, "databases")) {
		if name := str(get(row, "name")); dbPattern.MatchString(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, err
}

func health(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.HealthResult {
	s, err := parseConfig(p.Connection)
	if err == nil {
		// open reports only public errors, a refused server list among them.
		client, e := s.open(ctx, w, p.Connection)
		err = e
		if e == nil {
			defer client.Disconnect(ctx)
			if client.Ping(ctx, readpref.Primary()) == nil {
				start := time.Now()
				if client.Ping(ctx, readpref.Primary()) == nil {
					return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
				}
			}
			err = s.dialErr()
		}
	}
	return gpp.HealthResult{State: "UNREACHABLE", Message: err.Error()}
}

// permissions summarizes connectionStatus. Every name in it comes from the
// server: each list keeps maxListed distinct entries of at most maxText bytes.
// A privilege's scope is clipped before its actions are matched, so each of
// thousands of repeated actions costs a short lookup.
func permissions(auth any, names []string) (string, *gpp.TestPermissions) {
	user := first(get(auth, "authenticatedUsers"))
	identity := ""
	var roles, reads, writes, admin listing
	perm := &gpp.TestPermissions{Level: "UNKNOWN"}
	for _, r := range arr(get(auth, "authenticatedUserRoles")) {
		name := clip(str(get(r, "role")))
		roles.add(name, "@", clip(str(get(r, "db"))))
		switch name {
		case "root", "__system", "dbOwner", "userAdmin", "userAdminAnyDatabase", "dbAdminAnyDatabase", "clusterAdmin", "restore":
			admin.add(name, "", "")
		}
	}
	for _, priv := range arr(get(auth, "authenticatedUserPrivileges")) {
		resource := get(priv, "resource")
		db := str(get(resource, "db"))
		col := str(get(resource, "collection"))
		if db == "" {
			db = "*"
		}
		if col == "" {
			col = "*"
		}
		scope := clip(db + "." + col)
		for _, item := range arr(get(priv, "actions")) {
			switch name := str(item); name {
			case "find":
				reads.add(scope, "", "")
			case "insert", "update", "remove", "createCollection", "dropCollection", "createIndex", "dropIndex", "renameCollectionSameDB", "convertToCapped", "collMod", "bypassDocumentValidation", "applyOps", "createSearchIndexes", "dropSearchIndex", "updateSearchIndex", "compactStructuredEncryptionData", "cleanupStructuredEncryptionData":
				writes.add(name, " on ", scope)
			case "anyAction", "createUser", "dropUser", "grantRole", "revokeRole", "createRole", "dropRole", "dropDatabase", "shutdown", "setParameter":
				admin.add(name, "", "")
			}
		}
	}
	if len(reads.items) > 0 {
		perm.Level = "READ"
		perm.Read = "find on " + strings.Join(reads.list(), ", ")
	}
	if len(writes.items) > 0 {
		perm.Level = "WRITE"
		perm.Write = strings.Join(writes.list(), ", ")
	}
	if len(admin.items) > 0 {
		perm.Level = "ADMIN"
		perm.Admin = admin.list()
	}
	if user == nil {
		perm.Level = "ADMIN"
		perm.Read = "Access control is off"
		perm.Write = perm.Read
	} else {
		identity = clip(str(get(user, "user")) + "@" + str(get(user, "db")))
	}
	perm.Details = raw(object{"roles": roles.list(), "databases": names})
	return identity, perm
}

func probe(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.TestResult {
	fail := func(message string) gpp.TestResult {
		return gpp.TestResult{Error: &gpp.TestError{Code: "mongo.connection", Message: message}}
	}
	s, err := parseConfig(p.Connection)
	if err != nil {
		return fail(err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	client, err := s.open(ctx, w, p.Connection)
	if err != nil {
		return fail(err.Error())
	}
	defer client.Disconnect(ctx)
	primary := readpref.Primary()
	if client.Ping(ctx, primary) != nil {
		return fail(s.dialErr().Error())
	}
	connect := time.Since(start).Milliseconds()
	var latency []int64
	for range 3 {
		t := time.Now()
		if client.Ping(ctx, primary) != nil {
			return fail(s.dialErr().Error())
		}
		latency = append(latency, time.Since(t).Milliseconds())
	}
	slices.Sort(latency)
	admin := func(cmd bson.D) (bson.D, error) { return command(ctx, client, "admin", cmd, primary) }
	build, err := admin(d("buildInfo", 1))
	if err != nil {
		return fail(s.readErr(err).Error())
	}
	version := clip(str(get(build, "version")))
	hello, err := admin(d("hello", 1))
	if err != nil && !refused(err) && s.refusal() == nil {
		// Older servers know only isMaster.
		hello, err = admin(d("isMaster", 1))
	}
	if err != nil {
		return fail(s.readErr(err).Error())
	}
	topology := "standalone"
	if get(hello, "msg") == "isdbgrid" {
		topology = "sharded"
	} else if get(hello, "setName") != nil {
		topology = "replicaSet"
	}
	status, err := admin(add(d("connectionStatus", 1), "showPrivileges", true))
	if err != nil {
		return fail(s.readErr(err).Error())
	}
	names, err := databases(ctx, client)
	if err != nil {
		return fail(s.readErr(err).Error())
	}
	id, perm := permissions(get(status, "authInfo"), names)
	available := []string{}
	s.Connection.Databases = nil
	for _, name := range names {
		if s.allowed(name, "") {
			available = append(available, name)
		}
	}
	missing := []string{}
	for _, entry := range s.Advanced.NamespaceAllowlist {
		db, c, _ := strings.Cut(entry, ".")
		if !slices.Contains(names, db) {
			missing = append(missing, entry)
			continue
		}
		if c != "*" {
			found := 0
			e := eachRow(ctx, client, db, collections(d("name", c), true), primary, 1, func(bson.Raw) error { found++; return nil })
			if e == nil && found == 0 {
				missing = append(missing, entry)
			}
		}
	}
	tls := s.tlsConfig != nil
	details := object{"server": object{"product": "MongoDB", "version": version, "topology": topology, "setName": text(get(hello, "setName"))}, "tls": object{"enabled": tls}, "user": id, "connectMs": connect, "databases": available, "discoveryComplete": true}
	parts := strings.Split(version, ".")
	metadata := object{"version": version, "serverVersion": clip("MongoDB " + strings.Join(parts[:min(len(parts), 2)], ".")), "topology": topology}
	result := gpp.TestResult{OK: true, LatencyMs: latency[1], ServerVersion: clip("MongoDB " + version), Identity: id, Permissions: perm, MetadataUpdate: raw(metadata)}
	result.Checks = []gpp.TestCheck{{Name: "connect", OK: true, Ms: connect}, {Name: "ping", OK: true, Ms: latency[1]}, {Name: "tls", OK: true, Detail: fmt.Sprintf("TLS enabled: %t", tls)}, {Name: "permissions", OK: true, Detail: perm.Level}, {Name: "allowlist", OK: len(missing) == 0, Detail: strings.Join(missing, ", ")}}
	hint := func(level, code, ptr, msg string) {
		result.Hints = append(result.Hints, gpp.TestHint{Severity: level, Code: "mongo." + code, Field: ptr, Text: msg})
	}
	switch {
	case id == "":
		hint("DANGER", "no-auth", "/credentials/user", "Access control is off. Configure authentication before allowing access.")
	case perm.Level == "ADMIN":
		hint("DANGER", "user-is-admin", "/credentials/user", "Use a MongoDB account with only the privileges required by the enabled tools.")
	case perm.Level == "WRITE":
		hint("WARNING", "user-can-write", "/credentials/user", "This account can write. Consider a read-only account for read tools.")
	}
	if perm.Level == "ADMIN" || perm.Level == "WRITE" {
		details["snippets"] = object{"mongo.user-can-write": object{"language": "js", "text": `db.createUser({user:"grai_reader",pwd:passwordPrompt(),roles:[{role:"read",db:db.getName()}]})`}}
	}
	if p.Connection.Env == gpp.EnvProd && !tls {
		hint("WARNING", "tls-off", "/connection/tls", "Use TLS on production connections.")
	}
	if s.Connection.ReadPreference == "primary" && topology == "replicaSet" {
		hint("INFO", "read-primary", "/connection/readPreference", "Use secondaryPreferred to move reads away from the primary.")
	}
	if len(missing) > 0 {
		hint("WARNING", "allowlist-not-found", "/advanced/namespaceAllowlist", "Not visible: "+strings.Join(missing, ", "))
	}
	result.Details = raw(details)
	return result
}

func suggest(ctx context.Context, w worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope != gpp.SuggestScopeService {
		return gpp.Suggestions{}
	}
	s, err := parseConfig(p.Connection)
	if err != nil {
		return gpp.Suggestions{Notes: []string{err.Error()}}
	}
	client, err := s.open(ctx, w, p.Connection)
	if err != nil {
		return gpp.Suggestions{Notes: []string{err.Error()}}
	}
	defer client.Disconnect(ctx)
	names, err := databases(ctx, client)
	if err != nil {
		return gpp.Suggestions{Notes: []string{s.readErr(err).Error()}}
	}
	suggestions := gpp.SuggestedField{Source: "the server", Complete: true}
	for _, db := range names {
		if !system(db) {
			suggestions.Options = append(suggestions.Options, gpp.SuggestedOption{Value: db + ".*", Detail: "every collection of " + db})
		}
	}
	return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/advanced/namespaceAllowlist": suggestions}, Notes: []string{fmt.Sprintf("Connected to MongoDB. TLS enabled: %t.", s.tlsConfig != nil)}}
}

func describe(ctx context.Context, w worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	var empty gpp.DescribeConnectionResult
	s, err := parseConfig(p.Connection)
	if err != nil {
		return empty, err
	}
	client, err := s.open(ctx, w, p.Connection)
	if err != nil {
		return empty, err
	}
	defer client.Disconnect(ctx)
	build, err := command(ctx, client, "admin", d("buildInfo", 1), readpref.Primary())
	if err != nil {
		return empty, s.readErr(err)
	}
	out := object{"server": object{"product": "MongoDB", "version": text(get(build, "version"))}, "defaultDatabase": nil, "namespaceAllowlist": append([]string{}, s.Advanced.NamespaceAllowlist...), "readPreference": s.Connection.ReadPreference,
		"readsOnly": "Use mongo_find, mongo_aggregate, mongo_count, mongo_explain and storage statistics for reads.",
		"updates":   "mongo_update changes one matching document. mongo_update_many changes all matches. Both require approval by default.",
		"changes":   "Inserts, deletes, index changes and collection changes need approval and corresponding privileges."}
	if s.db != "" {
		out["defaultDatabase"] = s.db
	}
	names, err := databases(ctx, client)
	if p.Object != "" {
		db, c := s.db, p.Object
		if prefix, rest, ok := strings.Cut(c, "."); ok && (db == "" || db == prefix || slices.Contains(names, prefix)) {
			db, c = prefix, rest
		}
		if !validCollection(c) || !s.allowed(db, c) {
			return empty, worker.PublicError(reasons["namespace-not-allowed"])
		}
		detail, err := describeObject(ctx, client, db, c, s.pref, p.CallID)
		if err != nil {
			return empty, s.readErr(err)
		}
		out["object"] = detail
		return gpp.DescribeConnectionResult{Value: raw(out)}, nil
	}
	if err != nil {
		return empty, s.readErr(err)
	}
	items := []object{}
	truncated := false
	for _, db := range names {
		if !s.allowed(db, "") {
			continue
		}
		if len(items) >= 50 || ctx.Err() != nil {
			truncated = true
			break
		}
		// Only the name and type of each row are kept, clipped, however
		// many fields a server sends. No valid name is longer than a clip.
		var listed [][2]string
		rows := 0
		e := eachRow(ctx, client, db, collections(nil, true), s.pref, 201, func(row bson.Raw) error {
			if rows++; rows > 200 {
				return nil
			}
			if name := rowText(row, "name"); validCollection(name) && s.allowed(db, name) {
				listed = append(listed, [2]string{name, rowText(row, "type")})
			}
			return nil
		})
		if e != nil {
			listed, rows = nil, 0
		}
		if rows > 200 {
			rows = 200
			truncated = true
		}
		cols := []object{}
		for _, l := range listed {
			name, kind := l[0], l[1]
			col := object{"name": name, "type": kind}
			if rows <= 50 && kind == "collection" {
				quick, stop := context.WithTimeout(ctx, 500*time.Millisecond)
				n, e := readCount(quick, client, db, d("count", name), s.pref)
				stop()
				if e == nil {
					col["estimatedDocuments"] = n
				}
			}
			cols = append(cols, col)
		}
		slices.SortFunc(cols, func(x, y object) int { return strings.Compare(str(x["name"]), str(y["name"])) })
		items = append(items, object{"name": db, "collections": cols})
	}
	out["databases"], out["truncated"] = items, truncated
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}

const (
	// maxIndexJSON caps, in bytes of JSON, one index key that
	// describe_connection lists. A real key has at most 32 fields, so it
	// stays below the cap unless their names run to hundreds of characters.
	// A hostile or broken server can send far more: a key of 16 MiB of
	// control characters renders to 96 MiB of JSON. GRAI does not decode a
	// key whose BSON is larger either, so rendering one costs little.
	maxIndexJSON = 16 << 10
	// maxIndexesJSON caps the JSON of all the indexes describe_connection
	// lists for one collection. MongoDB allows 64 indexes per collection.
	maxIndexesJSON = 1 << 20
)

func describeObject(ctx context.Context, client *mongo.Client, db, c string, pref *readpref.ReadPref, id string) (object, error) {
	indexes := indexList{entries: []json.RawMessage{}}
	// Keys are the only part of an index that is decoded: keys of at most
	// maxIndexJSON bytes, together at most as many elements as one document.
	left := maxElements
	err := eachRow(ctx, client, db, d("listIndexes", c), pref, 100, func(row bson.Raw) error {
		if indexes.more {
			return nil
		}
		key, err := indexKey(row, &left)
		if err != nil {
			return err
		}
		idx := object{"name": rowText(row, "name"), "key": key}
		if unique, _ := row.Lookup("unique").BooleanOK(); unique {
			idx["unique"] = true
		}
		indexes.add(raw(idx))
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := object{"database": db, "collection": c, "indexes": indexes.entries}
	var notes []string
	if indexes.more {
		out["indexesTruncated"] = true
		notes = append(notes, fmt.Sprintf("The indexes take more than 1 MiB as JSON, and the first %d are listed. Use mongo_aggregate with a $indexStats stage to read the others.", len(indexes.entries)))
	}
	cmd := add(add(d("aggregate", c), "pipeline", bson.A{d("$sample", d("size", 20))}), "cursor", bson.D{})
	cmd = add(add(cmd, "allowDiskUse", false), "comment", "gaterook "+id)
	fields := fieldKinds{names: map[string][]string{}}
	sampled := 0
	err = eachRow(ctx, client, db, cmd, pref, 20, func(row bson.Raw) error {
		sampled++
		_, err := walk(row, math.MaxInt, fields.add)
		return err
	})
	if err != nil {
		return nil, err
	}
	out["fields"], out["sampled"] = fields.names, sampled
	if fields.more {
		out["fieldsTruncated"] = true
		notes = append(notes, "The sampled documents have more than 1,000 distinct top-level field names, and 1,000 are listed. Use mongo_find with a projection to read the others.")
	}
	if len(notes) > 0 {
		out["note"] = strings.Join(notes, " ")
	}
	return out, nil
}

// indexKey returns the key of a listIndexes row as describe_connection lists
// it: its JSON as the result holds it, or a marker with the key's size when
// its BSON or its JSON is larger than maxIndexJSON. A key it decodes spends
// its elements from left, which all keys of a call share.
func indexKey(row bson.Raw, left *int) (json.RawMessage, error) {
	doc, ok := row.Lookup("key").DocumentOK()
	if !ok {
		return json.RawMessage("{}"), nil
	}
	tooLarge := func() json.RawMessage { return raw(fmt.Sprintf("[index key, %d bytes]", len(doc))) }
	if len(doc) > maxIndexJSON {
		return tooLarge(), nil
	}
	n, err := walk(doc, *left, nil)
	if err == errWide {
		return nil, errKeys
	}
	if err != nil {
		return nil, err
	}
	*left -= n
	var key bson.D
	if bson.Unmarshal(doc, &key) != nil {
		return nil, errMalformed
	}
	// raw compacts the JSON and escapes it for HTML, as the result will.
	if b := raw(relaxedKey(key)); len(b) <= maxIndexJSON {
		return b, nil
	}
	return tooLarge(), nil
}

// indexList keeps the JSON of the indexes describe_connection lists while
// they fit in maxIndexesJSON bytes, and none after the first that does not.
type indexList struct {
	entries []json.RawMessage
	size    int
	more    bool
}

func (l *indexList) add(entry json.RawMessage) {
	if l.size+len(entry) > maxIndexesJSON {
		l.more = true
	}
	if !l.more {
		l.size += len(entry)
		l.entries = append(l.entries, entry)
	}
}

// maxFields caps the distinct field names describe_connection lists from a
// collection's sample. Documents that use data as field names can bring
// millions of them in 20 documents.
const maxFields = 1000

// fieldKinds summarizes sampled documents: each top-level field name with the
// types of its values. It reads only the top level of raw rows and never
// decodes a value, so a wide or deeply nested value costs nothing, and it
// keeps at most maxFields names, each clipped.
type fieldKinds struct {
	names map[string][]string
	more  bool
}

func (f *fieldKinds) add(name []byte, kind byte) {
	if len(name) > maxText {
		name = []byte(clip(string(name)))
	}
	t := kindName(kind)
	kinds, seen := f.names[string(name)]
	switch {
	case seen && slices.Contains(kinds, t):
	case seen:
		kinds = append(kinds, t)
		slices.Sort(kinds)
		f.names[string(name)] = kinds
	case len(f.names) < maxFields:
		f.names[string(name)] = []string{t}
	default:
		f.more = true
	}
}

// kindName names a BSON type as describe_connection reports it.
func kindName(kind byte) string {
	switch bson.Type(kind) {
	case bson.TypeNull:
		return "null"
	case bson.TypeBoolean:
		return "bool"
	case bson.TypeInt32:
		return "int"
	case bson.TypeInt64:
		return "long"
	case bson.TypeDouble:
		return "double"
	case bson.TypeString:
		return "string"
	case bson.TypeEmbeddedDocument:
		return "object"
	case bson.TypeArray:
		return "array"
	case bson.TypeDateTime:
		return "date"
	case bson.TypeTimestamp:
		return "timestamp"
	case bson.TypeBinary:
		return "binData"
	case bson.TypeObjectID:
		return "objectId"
	case bson.TypeDecimal128:
		return "decimal"
	case bson.TypeRegex:
		return "regex"
	}
	return "other"
}
