package neo4j

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
)

var catalog = []struct{ key, field, statement string }{
	{"labels", "label", "CALL db.labels() YIELD label RETURN label ORDER BY label LIMIT $limit"},
	{"relationshipTypes", "relationshipType", "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType LIMIT $limit"},
	{"propertyKeys", "propertyKey", "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey ORDER BY propertyKey LIMIT $limit"},
	{"indexes", "", "SHOW INDEXES YIELD name, type, entityType, labelsOrTypes, properties, state, owningConstraint RETURN name, type, entityType, labelsOrTypes, properties, state, owningConstraint ORDER BY name LIMIT $limit"},
	{"constraints", "", "SHOW CONSTRAINTS YIELD name, type, entityType, labelsOrTypes, properties, ownedIndex RETURN name, type, entityType, labelsOrTypes, properties, ownedIndex ORDER BY name LIMIT $limit"},
}

func (c *client) schemaResult(a action) (gpp.ToolResult, error) {
	n, _ := a.args["limit"].(json.Number)
	limit := integer(n, 200, 1, 1000)
	out := object{"database": c.Database}
	var cut []string
	b := budget{cell: c.limits.MaxCellChars, left: max(4096, c.limits.MaxResponseBytes*3/4)}
	for _, part := range catalog {
		rows, _, err := c.lookup(c.Database, "schema", part.statement, object{"limit": int64(limit + 1)}, limit+1)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		list := []any{}
		for i, row := range rows {
			if i >= limit || b.left <= 0 {
				cut = append(cut, part.key)
				break
			}
			var item any = row
			if part.field != "" {
				item = row[part.field]
			}
			value, _ := b.value(item, 0)
			list = append(list, value)
		}
		out[part.key] = list
	}
	if a.args["visualization"] == true {
		rows, _, err := c.lookup(c.Database, "schema", "CALL db.schema.visualization() YIELD nodes, relationships RETURN nodes, relationships", nil, 1)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		labels := map[string][]string{}
		nodes := [][]string{}
		links := []object{}
		if len(rows) > 0 {
			for _, item := range arr(rows[0]["nodes"]) {
				node, ok := item.(bolt.Node)
				if !ok {
					continue
				}
				labels[node.ElementId] = node.Labels
				if len(nodes) < limit {
					nodes = append(nodes, node.Labels)
				}
			}
			for _, item := range arr(rows[0]["relationships"]) {
				edge, ok := item.(bolt.Relationship)
				if !ok {
					continue
				}
				if len(links) >= limit {
					break
				}
				links = append(links, object{"type": edge.Type, "from": labels[edge.StartElementId], "to": labels[edge.EndElementId]})
			}
			if len(arr(rows[0]["nodes"])) > limit || len(arr(rows[0]["relationships"])) > limit {
				cut = append(cut, "graph")
			}
		}
		out["graph"] = object{"nodes": nodes, "relationships": links}
	}
	if len(cut) > 0 {
		out["truncated"] = cut
	}
	return jsonResult(out, fmt.Sprintf("%s has %d labels, %d relationship types and %d indexes.", c.Database, len(arr(out["labels"])), len(arr(out["relationshipTypes"])), len(arr(out["indexes"])))), nil
}
func (c *client) routingTable() (map[string][]string, error) {
	rows, _, err := c.lookup(c.Database, "routing", "CALL dbms.routing.getRoutingTable({}, $database) YIELD servers RETURN servers", object{"database": c.Database}, 10)
	if err != nil {
		return nil, err
	}
	hosts := map[string][]string{}
	for _, row := range rows {
		for _, v := range arr(row["servers"]) {
			server := obj(v)
			role := str(server["role"])
			for _, addr := range arr(server["addresses"]) {
				hosts[role] = append(hosts[role], str(addr))
			}
		}
	}
	return hosts, nil
}

// A routing table is descriptive only. It cannot authorize dialing a new
// destination or forwarding the user's credentials to another endpoint.
func (c *client) checkWriter() error {
	hosts, err := c.routingTable()
	if err != nil {
		return err
	}
	for _, address := range hosts["WRITE"] {
		if strings.EqualFold(address, c.address) {
			return nil
		}
	}
	return worker.PublicError("The configured address is not a writer in Neo4j's routing table. Configure the writer address before changing the graph.")
}
func describe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	s, err := parseSettings(p.Connection)
	if err != nil {
		return gpp.DescribeConnectionResult{}, worker.PublicError(err.Error())
	}
	out := object{"server": s.address, "database": s.Database, "reads": "neo4j_query runs one Cypher read in a READ transaction after EXPLAIN confirms it. neo4j_schema lists graph metadata.", "plans": "neo4j_explain shows a plan, including for writes. PROFILE runs reads only and discards their rows.", "changes": "One Cypher write per neo4j_execute after approval.", "refused": "USE, LOAD CSV, administration, SHOW, multi-transaction queries and non-schema procedures."}
	if p.Object != "" {
		out["label"] = "MATCH (n:\x60" + strings.ReplaceAll(p.Object, "\x60", "\x60\x60") + "\x60) RETURN n LIMIT 10"
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func health(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	s, err := parseSettings(p.Connection)
	if err == nil {
		var c *client
		c, err = open(ctx, w, s, p.Limits, p.CallID)
		if err == nil {
			defer c.close()
			_, _, err = c.lookup(s.Database, "health", "RETURN 1 AS ok", nil, 1)
		}
	}
	if err != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: err.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}
func testConnection(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.TestResult {
	failure := func(code string, err error) gpp.TestResult {
		return gpp.TestResult{Error: &gpp.TestError{Code: "neo4j." + code, Message: err.Error()}}
	}
	s, err := parseSettings(p.Connection)
	if err != nil {
		return failure("settings", err)
	}
	c, err := open(ctx, w, s, p.Limits, p.CallID)
	if err != nil {
		return failure("credentials", err)
	}
	defer c.close()
	start := time.Now()
	_, summary, err := c.lookup(s.Database, "test", "RETURN 1 AS ok", nil, 1)
	if err != nil {
		return failure("connect", err)
	}
	latency := time.Since(start).Milliseconds()
	server := summary.Server()
	protocol := server.ProtocolVersion()
	details := object{"agent": server.Agent(), "bolt": fmt.Sprintf("%d.%d", protocol.Major, protocol.Minor), "tls": s.secure, "edition": "unknown"}
	r := gpp.TestResult{OK: true, LatencyMs: latency, Identity: s.Authentication.User, ServerVersion: strings.ReplaceAll(server.Agent(), "/", " "), Checks: []gpp.TestCheck{{Name: "connect", OK: true, Ms: latency, Detail: server.Agent()}}, Permissions: &gpp.TestPermissions{Read: "Cypher reads on " + s.Database, Level: "UNKNOWN"}}
	hint := func(code, field, text string) {
		r.Hints = append(r.Hints, gpp.TestHint{Code: "neo4j." + code, Field: field, Text: text, Severity: "WARNING"})
	}
	if rows, _, _ := c.lookup(s.Database, "test", "CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition", nil, 1); len(rows) > 0 {
		details["edition"] = rows[0]["edition"]
		if versions := arr(rows[0]["versions"]); len(versions) > 0 {
			details["version"] = versions[0]
			r.ServerVersion = "Neo4j " + str(versions[0]) + " " + str(details["edition"])
		}
	}
	if rows, _, _ := c.lookup("system", "test", "SHOW DATABASE $name YIELD name, currentStatus, requestedStatus, access RETURN name, currentStatus, requestedStatus, access", object{"name": s.Database}, 1); len(rows) > 0 {
		status := str(rows[0]["currentStatus"])
		details["database"] = object{"name": s.Database, "status": status, "access": rows[0]["access"]}
		r.Checks = append(r.Checks, gpp.TestCheck{Name: "database", OK: status == "online", Detail: status})
		if status != "online" {
			hint("database-offline", "/database", "The database is offline.")
		}
	}
	if rows, _, _ := c.lookup("system", "test", "SHOW CURRENT USER YIELD user, roles, passwordChangeRequired RETURN user, roles, passwordChangeRequired", nil, 1); len(rows) > 0 {
		r.Identity = str(rows[0]["user"])
		roles := arr(rows[0]["roles"])
		details["user"] = object{"name": r.Identity, "roles": roles}
		r.Checks = append(r.Checks, gpp.TestCheck{Name: "user", OK: true, Detail: r.Identity})
		if rows[0]["passwordChangeRequired"] == true {
			hint("password-change", "/authentication/password", "Change your password in Neo4j first.")
		}
		read := roles != nil
		for _, role := range roles {
			if role != "PUBLIC" && role != "reader" {
				read = false
			}
			if in(str(role), "admin editor publisher architect") {
				r.Permissions.Admin = append(r.Permissions.Admin, str(role))
				r.Permissions.Level = "WRITE"
			}
		}
		if read {
			r.Permissions.Level = "READ"
		}
		if slices.Contains(r.Permissions.Admin, "admin") {
			r.Permissions.Level = "ADMIN"
			hint("admin", "/authentication/user", "The user has the admin role.")
		} else if r.Permissions.Level == "WRITE" {
			hint("can-write", "/authentication/user", "The user can write changes.")
		}
	}
	if strings.EqualFold(str(details["edition"]), "community") {
		r.Permissions.Level = "ADMIN"
		hint("no-roles", "/authentication/user", "Community Edition grants full access to every user.")
	}
	if r.Permissions.Level != "READ" {
		r.Permissions.Write = "One approved Cypher write per change."
	}
	if !s.secure {
		hint("no-tls", "/uri", "The local connection does not use TLS.")
	}
	if strings.Contains(strings.ToLower(server.Agent()), "memgraph") {
		r.ServerVersion = server.Agent()
		hint("memgraph", "/uri", "Memgraph lacks required Neo4j schema and plan features.")
	}
	r.Details = raw(details)
	r.MetadataUpdate = raw(object{"serverVersion": r.ServerVersion, "edition": details["edition"]})
	return r
}
func suggest(ctx context.Context, w worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	typed := strings.TrimSpace(str(decode(p.Connection.Config)["uri"]))
	if typed != "" && !strings.Contains(typed, "://") {
		u, err := url.Parse("neo4j+s://" + typed)
		if err == nil && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && (hostName.MatchString(u.Hostname()) || net.ParseIP(u.Hostname()) != nil) {
			value := "neo4j+s://" + typed
			if u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback() {
				value = "neo4j://" + typed
			}
			out.Fields["/uri"] = gpp.SuggestedField{Value: value, Source: "the URI you typed", Options: []gpp.SuggestedOption{{Value: value}}}
		}
	}
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	s, err := parseSettings(p.Connection)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	c, err := open(ctx, w, s, p.Limits, p.CallID)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	defer c.close()
	rows, _, err := c.lookup("system", "suggest", "SHOW DATABASES", nil, 1000)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	field := gpp.SuggestedField{Source: "the server"}
	seen := map[string]bool{}
	for _, row := range rows {
		name := str(row["name"])
		if !databaseName.MatchString(name) || strings.EqualFold(name, "system") || seen[name] {
			continue
		}
		seen[name] = true
		if row["home"] == true || row["default"] == true && field.Value == "" {
			field.Value = name
		}
		field.Options = append(field.Options, gpp.SuggestedOption{Value: name, Detail: strings.TrimSpace(str(row["currentStatus"]) + " " + str(row["access"]))})
	}
	out.Fields["/database"] = field
	if !s.routing {
		if table, err := c.routingTable(); err == nil && len(table["ROUTE"]) > 1 {
			out.Fields["/uri"] = gpp.SuggestedField{Source: "the server", Options: []gpp.SuggestedOption{{Value: strings.Replace(s.URI, "bolt", "neo4j", 1)}}}
		}
	}
	return out
}
