package mongodb

import (
	"context"
	"fmt"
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
		client, e := s.open(ctx, w, p.Connection)
		if e == nil {
			defer client.Disconnect(ctx)
			if client.Ping(ctx, readpref.Primary()) == nil {
				start := time.Now()
				if client.Ping(ctx, readpref.Primary()) == nil {
					return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
				}
			}
		}
		err = errDial
	}
	return gpp.HealthResult{State: "UNREACHABLE", Message: err.Error()}
}

func permissions(auth any, names []string) (string, *gpp.TestPermissions) {
	user := first(get(auth, "authenticatedUsers"))
	identity := ""
	roles := []string{}
	perm := &gpp.TestPermissions{Level: "UNKNOWN"}
	reads, writes := []string{}, []string{}
	for _, r := range arr(get(auth, "authenticatedUserRoles")) {
		name := str(get(r, "role"))
		roles = append(roles, name+"@"+str(get(r, "db")))
		switch name {
		case "root", "__system", "dbOwner", "userAdmin", "userAdminAnyDatabase", "dbAdminAnyDatabase", "clusterAdmin", "restore":
			perm.Admin = append(perm.Admin, name)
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
		for _, item := range arr(get(priv, "actions")) {
			scope := db + "." + col
			switch name := str(item); name {
			case "find":
				reads = append(reads, scope)
			case "insert", "update", "remove", "createCollection", "dropCollection", "createIndex", "dropIndex", "renameCollectionSameDB", "convertToCapped", "collMod", "bypassDocumentValidation", "applyOps", "createSearchIndexes", "dropSearchIndex", "updateSearchIndex", "compactStructuredEncryptionData", "cleanupStructuredEncryptionData":
				writes = append(writes, name+" on "+scope)
			case "anyAction", "createUser", "dropUser", "grantRole", "revokeRole", "createRole", "dropRole", "dropDatabase", "shutdown", "setParameter":
				perm.Admin = append(perm.Admin, name)
			}
		}
	}
	if len(reads) > 0 {
		perm.Level = "READ"
		perm.Read = "find on " + strings.Join(reads, ", ")
	}
	if len(writes) > 0 {
		perm.Level = "WRITE"
		perm.Write = strings.Join(writes, ", ")
	}
	if len(perm.Admin) > 0 {
		perm.Level = "ADMIN"
	}
	if user == nil {
		perm.Level = "ADMIN"
		perm.Read = "Access control is off"
		perm.Write = perm.Read
	} else {
		identity = str(get(user, "user")) + "@" + str(get(user, "db"))
	}
	perm.Details = raw(object{"roles": roles, "databases": names})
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
		return fail(errDial.Error())
	}
	connect := time.Since(start).Milliseconds()
	var latency []int64
	for range 3 {
		t := time.Now()
		if client.Ping(ctx, primary) != nil {
			return fail(errDial.Error())
		}
		latency = append(latency, time.Since(t).Milliseconds())
	}
	slices.Sort(latency)
	admin := func(cmd bson.D) (bson.D, error) { return command(ctx, client, "admin", cmd, primary) }
	build, err := admin(d("buildInfo", 1))
	if err != nil {
		return fail(errRead.Error())
	}
	version := str(get(build, "version"))
	hello, err := admin(d("hello", 1))
	if err != nil {
		hello, err = admin(d("isMaster", 1))
		if err != nil {
			return fail(errRead.Error())
		}
	}
	topology := "standalone"
	if get(hello, "msg") == "isdbgrid" {
		topology = "sharded"
	} else if get(hello, "setName") != nil {
		topology = "replicaSet"
	}
	status, err := admin(add(d("connectionStatus", 1), "showPrivileges", true))
	if err != nil {
		return fail(errRead.Error())
	}
	names, err := databases(ctx, client)
	if err != nil {
		return fail(errRead.Error())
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
			rows, e := fetch(ctx, client, db, collections(d("name", c), true), primary, 1)
			if e == nil && len(rows) == 0 {
				missing = append(missing, entry)
			}
		}
	}
	tls := s.tlsConfig != nil
	details := object{"server": object{"product": "MongoDB", "version": version, "topology": topology, "setName": get(hello, "setName")}, "tls": object{"enabled": tls}, "user": id, "connectMs": connect, "databases": available, "discoveryComplete": true}
	parts := strings.Split(version, ".")
	metadata := object{"version": version, "serverVersion": "MongoDB " + strings.Join(parts[:min(len(parts), 2)], "."), "topology": topology}
	result := gpp.TestResult{OK: true, LatencyMs: latency[1], ServerVersion: "MongoDB " + version, Identity: id, Permissions: perm, MetadataUpdate: raw(metadata)}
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
		return gpp.Suggestions{Notes: []string{errRead.Error()}}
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
		return empty, errRead
	}
	out := object{"server": object{"product": "MongoDB", "version": get(build, "version")}, "defaultDatabase": nil, "namespaceAllowlist": append([]string{}, s.Advanced.NamespaceAllowlist...), "readPreference": s.Connection.ReadPreference,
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
			return empty, errRead
		}
		out["object"] = detail
		return gpp.DescribeConnectionResult{Value: raw(out)}, nil
	}
	if err != nil {
		return empty, errRead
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
		rows, e := fetch(ctx, client, db, collections(nil, true), s.pref, 201)
		if e != nil {
			rows = nil
		}
		if len(rows) > 200 {
			rows = rows[:200]
			truncated = true
		}
		cols := []object{}
		for _, row := range rows {
			name, kind := str(get(row, "name")), str(get(row, "type"))
			if !validCollection(name) || !s.allowed(db, name) {
				continue
			}
			col := object{"name": name, "type": kind}
			if len(rows) <= 50 && kind == "collection" {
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

func describeObject(ctx context.Context, client *mongo.Client, db, c string, pref *readpref.ReadPref, id string) (object, error) {
	rows, err := fetch(ctx, client, db, d("listIndexes", c), pref, 100)
	if err != nil {
		return nil, err
	}
	indexes := []object{}
	for _, row := range rows {
		idx := object{"name": get(row, "name"), "key": relaxed(doc(get(row, "key")), 256, nil)}
		if get(row, "unique") == true {
			idx["unique"] = true
		}
		indexes = append(indexes, idx)
	}
	out := object{"database": db, "collection": c, "indexes": indexes}
	cmd := add(add(d("aggregate", c), "pipeline", bson.A{d("$sample", d("size", 20))}), "cursor", bson.D{})
	cmd = add(add(cmd, "allowDiskUse", false), "comment", "gaterook "+id)
	sample, err := fetch(ctx, client, db, cmd, pref, 20)
	if err != nil {
		return nil, err
	}
	fields := map[string][]string{}
	for _, row := range sample {
		for _, e := range row {
			kind := typeName(e.Value)
			if !slices.Contains(fields[e.Key], kind) {
				fields[e.Key] = append(fields[e.Key], kind)
				slices.Sort(fields[e.Key])
			}
		}
	}
	out["fields"], out["sampled"] = fields, len(sample)
	return out, nil
}
func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case int32:
		return "int"
	case int64:
		return "long"
	case float64:
		return "double"
	case string:
		return "string"
	case bson.D:
		return "object"
	case bson.A:
		return "array"
	case bson.DateTime:
		return "date"
	case bson.Timestamp:
		return "timestamp"
	case bson.Binary:
		return "binData"
	case bson.ObjectID:
		return "objectId"
	case bson.Decimal128:
		return "decimal"
	case bson.Regex:
		return "regex"
	}
	return "other"
}
