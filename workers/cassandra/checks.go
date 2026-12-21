package cassandra

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func describeConnection(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	s, err := parseSettings(p.Connection, false)
	if err != nil {
		return gpp.DescribeConnectionResult{}, err
	}
	out := object{"localDataCenter": s.LocalDataCenter, "keyspaces": "Every keyspace except system keyspaces", "consistency": s.Consistency + " for reads, LOCAL_QUORUM for changes", "reads": "One SELECT per cassandra_query with positional or named values. Use keyspace.table names.", "changes": "One approved INSERT, UPDATE, DELETE, TRUNCATE or table, index, type or view DDL statement per cassandra_execute."}
	if s.Keyspace != "" {
		out["keyspace"] = s.Keyspace
	}
	if len(s.Keyspaces) > 0 {
		out["keyspaces"] = s.Keyspaces
	}
	if p.Object != "" {
		out["table"] = "Call cassandra_describe_table with table " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func health(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	s, err := parseSettings(p.Connection, false)
	if err == nil {
		var c *client
		c, err = open(ctx, w, p.Connection, s, p.Limits, false)
		if err == nil {
			defer c.session.Close()
			_, err = c.read("SELECT release_version FROM system.local", 1)
		}
	}
	if err != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: err.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}
func (c *client) permissions() *gpp.TestPermissions {
	out := &gpp.TestPermissions{Level: "UNKNOWN"}
	if c.Credentials.User == "" {
		return out
	}
	role := "'" + strings.ReplaceAll(c.Credentials.User, "'", "''") + "'"
	roles, err := c.read("LIST ROLES OF "+role, 100)
	if err != nil {
		return out
	}
	for _, r := range roles {
		if r["super"] == true {
			return &gpp.TestPermissions{Level: "ADMIN", Read: "Everything", Write: "Everything", Admin: []string{"superuser"}, Details: raw(object{"superuser": true})}
		}
	}
	grants, err := c.read("LIST ALL PERMISSIONS OF "+role, 1000)
	if err != nil {
		return out
	}
	out.Details = raw(object{"superuser": false, "grants": grants[:min(50, len(grants))]})
	var reads, writes []string
	for _, g := range grants {
		permission := strings.ToUpper(str(g["permission"]))
		resource := str(g["resource"])
		grant := permission + " on " + resource
		if in(permission, "AUTHORIZE CREATE ALTER DROP") || strings.HasPrefix(resource, "<role ") || strings.HasPrefix(resource, "<all roles") {
			out.Admin = append(out.Admin, grant)
		} else if in(permission, "MODIFY EXECUTE") {
			writes = append(writes, grant)
		} else {
			reads = append(reads, grant)
		}
	}
	out.Level = "READ"
	if len(writes) > 0 {
		out.Level = "WRITE"
	}
	if len(out.Admin) > 0 {
		out.Level = "ADMIN"
	}
	out.Read = strings.Join(reads[:min(len(reads), 6)], ", ")
	out.Write = strings.Join(writes[:min(len(writes), 6)], ", ")
	return out
}
func (c *client) centers() map[string]int {
	centers := map[string]int{c.LocalDataCenter: 1}
	peers, _ := c.read("SELECT data_center FROM system.peers", 1000)
	for _, p := range peers {
		if dc := str(p["data_center"]); dc != "" {
			centers[dc]++
		}
	}
	return centers
}
func testConnection(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.TestResult {
	failure := func(code string, err error) gpp.TestResult {
		return gpp.TestResult{Error: &gpp.TestError{Code: "cassandra." + code, Message: err.Error()}}
	}
	start := time.Now()
	s, err := parseSettings(p.Connection, false)
	if err != nil {
		return failure("settings", err)
	}
	c, err := open(ctx, w, p.Connection, s, p.Limits, false)
	if err != nil {
		return failure("unreachable", err)
	}
	defer c.session.Close()
	rows, err := c.read("SELECT * FROM system.local", 1)
	if errors.Is(err, tooManyPages) || errors.Is(err, badCell) || errors.Is(err, tooMuch) || isRefusal(err) {
		// The server answered: say what it did wrong rather than that it
		// did not answer.
		return failure("probe", err)
	}
	if err != nil || len(rows) == 0 {
		return failure("probe", unavailable)
	}
	latency := time.Since(start).Milliseconds()
	row := rows[0]
	cluster := str(row["cluster_name"])
	version := "Apache Cassandra " + str(row["release_version"])
	if dse := str(row["dse_version"]); dse != "" {
		version = "DataStax Enterprise " + dse + " · " + version
	} else if tables, _ := c.read("SELECT table_name FROM system_schema.tables WHERE keyspace_name = 'system' AND table_name = 'versions'", 1); len(tables) > 0 {
		if v, _ := c.read("SELECT version FROM system.versions WHERE key = 'local'", 1); len(v) > 0 {
			version = "ScyllaDB " + str(v[0]["version"]) + " · CQL " + str(row["release_version"])
		}
	}
	centers := c.centers()
	verify := s.TLSVerify
	if verify == "" {
		verify = "full"
	}
	if !c.secure {
		verify = "none"
	}
	details := object{"cluster": cluster, "dataCenters": centers, "tls": object{"enabled": c.secure, "verify": verify, "auto": s.TLS == "auto"}, "readConsistency": s.Consistency}
	r := gpp.TestResult{OK: true, Identity: c.Credentials.User, ServerVersion: version, LatencyMs: latency, Permissions: c.permissions(), Details: raw(details), MetadataUpdate: raw(object{"serverVersion": version, "cluster": cluster, "dataCenters": slices.Sorted(maps.Keys(centers))}), Checks: []gpp.TestCheck{{Name: "connect", OK: true, Detail: cluster, Ms: latency}, {Name: "datacenter", OK: true, Detail: s.LocalDataCenter}}}
	hint := func(code, field, msg string) {
		r.Hints = append(r.Hints, gpp.TestHint{Code: "cassandra." + code, Severity: "WARNING", Field: field, Text: msg})
	}
	if r.Identity == "" {
		r.Identity = "anonymous"
		hint("no-auth", "/credentials/user", "The connection does not sign in.")
	}
	if !c.secure {
		hint("no-tls", "/tls", "The connection does not use TLS.")
	}
	if s.Advanced.AllowFiltering {
		hint("allow-filtering", "/advanced/allowFiltering", "ALLOW FILTERING may scan the cluster.")
	}
	if r.Permissions.Level == "ADMIN" {
		hint("admin", "/credentials/user", "The role has administrative privileges.")
	}
	return r
}
func local(w worker.Session, cfg gpp.ConnectionConfig) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if !filepath.IsAbs(w.UserHome) {
		return out
	}
	f, err := os.Open(filepath.Join(w.UserHome, ".cassandra", "cqlshrc"))
	if err != nil {
		return out
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 1<<20))
	section, host, port, user := "", "", "9042", ""
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch section + "." + strings.ToLower(strings.TrimSpace(key)) {
		case "[connection].hostname":
			host = value
		case "[connection].port":
			port = value
		case "[authentication].username":
			user = value
		}
	}
	if len(arr(decode(cfg.Config)["contactPoints"])) == 0 && (hostname.MatchString(host) || net.ParseIP(host) != nil) && integer(port, 0) > 0 && integer(port, 0) < 65536 {
		out.Fields["/contactPoints"] = gpp.SuggestedField{Source: "cqlshrc", Options: []gpp.SuggestedOption{{Value: net.JoinHostPort(host, port)}}}
	}
	if user != "" {
		out.Fields["/credentials/user"] = gpp.SuggestedField{Source: "cqlshrc", Options: []gpp.SuggestedOption{{Value: user}}}
	}
	return out
}
func suggest(ctx context.Context, w worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := local(w, p.Connection)
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	s, err := parseSettings(p.Connection, true)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	c, err := open(ctx, w, p.Connection, s, p.Limits, true)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	defer c.session.Close()
	centers := c.centers()
	dc := gpp.SuggestedField{Source: "the cluster"}
	if s.LocalDataCenter == "" {
		dc.Value = c.LocalDataCenter
	}
	for _, name := range slices.Sorted(maps.Keys(centers)) {
		dc.Options = append(dc.Options, gpp.SuggestedOption{Value: name, Detail: fmt.Sprintf("%d nodes", centers[name])})
	}
	out.Fields["/localDataCenter"] = dc
	rows, err := c.read("SELECT keyspace_name FROM system_schema.keyspaces", 20000)
	if err != nil {
		out.Notes = []string{err.Error()}
		return out
	}
	all, defaults := gpp.SuggestedField{Source: "the cluster"}, gpp.SuggestedField{Source: "the cluster"}
	for _, row := range rows {
		ks := str(row["keyspace_name"])
		if !keyspace.MatchString(ks) || ks == "system_auth" || ks == "dse_security" {
			continue
		}
		option := gpp.SuggestedOption{Value: ks}
		all.Options = append(all.Options, option)
		if s.scope(name{ks: ks}, false) == "" {
			defaults.Options = append(defaults.Options, option)
		}
	}
	out.Fields["/keyspaces"] = all
	out.Fields["/keyspace"] = defaults
	return out
}
