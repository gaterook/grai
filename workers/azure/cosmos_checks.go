package azure

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

func cosmosDescribe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	c := cosmosSettings(p.Connection)
	if c == nil {
		return gpp.DescribeConnectionResult{}, cosmosConfigError
	}
	out := obj{
		"endpoint": c.base, "auth": "Account key (read-write)",
		"databases": "Every database the credentials may read", "containers": "Every container of the allowed databases",
		"reads":   "Use cosmosdb_query with SELECT and @name parameters. Supply partitionKey to query one partition. Read a single item by id and partitionKey with cosmosdb_read_item.",
		"changes": "Each approved cosmosdb_execute creates, upserts, replaces, patches or deletes one item. cosmosdb_batch changes up to 100 items in one partition atomically.",
	}
	if c.method == "entra" {
		out["auth"] = "Microsoft Entra ID service principal with data-plane roles"
	} else if c.readOnly {
		out["auth"] = "Account key (read-only)"
		out["changes"] = "Changes unavailable with the configured read-only key."
	}
	if len(c.dbs) > 0 {
		out["databases"] = c.dbs
	}
	if len(c.containers) > 0 {
		out["containers"] = c.containers
	}
	if p.Object != "" {
		out["container"] = "Call cosmosdb_describe_container with the container " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func cosmosHealth(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.HealthResult {
	c := cosmosSettings(p.Connection)
	if c == nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: cosmosConfigError.Error()}
	}
	c.ctx, c.w = ctx, w
	start := time.Now()
	if _, e := c.send(cosmosGet("/", "", "")); e != nil {
		return gpp.HealthResult{State: "UNREACHABLE", Message: e.Error()}
	}
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}
func cosmosPrincipal(token, app string) string {
	oid := ""
	if parts := strings.Split(token, "."); len(parts) == 3 {
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		m := object(decode(b))
		if v := choose(field(m, "appid"), field(m, "azp")); guid.MatchString(v) {
			app = v
		}
		if v := field(m, "oid"); guid.MatchString(v) {
			oid = " (object ID " + v + ")"
		}
	}
	return "Service principal " + app + oid
}
func (c *cosmos) databases(n int) (response, error) {
	q := cosmosGet("/dbs", "dbs", "")
	q.headers["x-ms-max-item-count"] = fmt.Sprint(n)
	r, e := c.send(q, 403)
	if e == nil && r.status == 403 && !cosmosRoleDenied(r) {
		e = cosmosStatus(403, false)
	}
	return r, e
}
func cosmosTest(ctx context.Context, w worker.Session, p gpp.TestParams) gpp.TestResult {
	out := gpp.TestResult{}
	fail := func(code string, e error) gpp.TestResult {
		out.Error = &gpp.TestError{Code: "cosmosdb." + code, Message: e.Error()}
		return out
	}
	check := func(name string, start time.Time, detail string, e error) {
		if e != nil {
			detail = e.Error()
		}
		out.Checks = append(out.Checks, gpp.TestCheck{Name: name, OK: e == nil, Ms: time.Since(start).Milliseconds(), Detail: detail})
	}
	hint := func(code, field, msg string, warn bool) {
		severity := "INFO"
		if warn {
			severity = "WARNING"
		}
		out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Code: "cosmosdb." + code, Field: field, Text: msg})
	}
	c := cosmosSettings(p.Connection)
	if c == nil {
		return fail("settings", cosmosConfigError)
	}
	c.ctx, c.w = ctx, w
	if c.method == "entra" {
		start := time.Now()
		e := c.signIn()
		check("sign-in", start, c.login, e)
		if e != nil {
			return fail("sign-in", e)
		}
	}
	start := time.Now()
	r, e := c.send(cosmosGet("/", "", ""))
	out.LatencyMs = time.Since(start).Milliseconds()
	account := object(decode(r.body))
	id := choose(field(account, "id"), strings.Split(c.host, ".")[0])
	consistency := str(at(account, "userConsistencyPolicy", "defaultConsistencyLevel"))
	check("account", start, id+" · "+consistency, e)
	if e != nil {
		return fail("account", e)
	}
	if account == nil {
		return fail("account", cosmosBadResponse)
	}
	out.ServerVersion = "Azure Cosmos DB for NoSQL · " + id
	if version := r.headers.Get("x-ms-gatewayversion"); version != "" {
		out.ServerVersion += " · gateway " + strings.TrimPrefix(version, "version=")
	}
	md := obj{"account": id, "serverVersion": out.ServerVersion}
	if consistency != "" {
		md["defaultConsistency"] = consistency
	}
	for k, v := range map[string]string{"writeRegions": "writableLocations", "readRegions": "readableLocations"} {
		names := []string{}
		for _, region := range list(account[v]) {
			if name := field(object(region), "name"); name != "" && len(names) < 10 {
				names = append(names, name)
			}
		}
		md[k] = names
	}
	start = time.Now()
	dbs, e := c.databases(100)
	if e != nil {
		check("databases", start, "", e)
		return fail("list", e)
	}
	if dbs.status == 403 {
		check("databases", start, "", cosmosStatus(403, false))
		hint("no-account-listing", "/databases", "Listing is restricted. Name individual databases without wildcards.", false)
	} else {
		visible := 0
		for _, v := range list(object(decode(dbs.body))["Databases"]) {
			if db := str(object(v)["id"]); cosmosName(db, false) && c.allowed(db, "") {
				visible++
			}
		}
		check("databases", start, fmt.Sprintf("%d accessible databases on this page", visible), nil)
		if visible == 0 {
			hint("no-databases", "/databases", "No accessible database matched this connection on the first page.", true)
		}
	}
	switch {
	case c.method == "entra":
		out.Identity = cosmosPrincipal(c.token, c.app)
		out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Allowed by data-plane roles", Write: "Approved changes allowed by data-plane roles"}
		hint("rbac", "/auth/clientId", "The service principal needs a Cosmos DB data-plane role on the database or container.", false)
	case c.readOnly:
		out.Identity = "Read-only key of " + id
		out.Permissions = &gpp.TestPermissions{Level: "READ", Read: "All databases and containers", Write: "None"}
		if !c.emulator {
			hint("read-only-key", "/auth/keyKind", "Write tools are unavailable. The key type is configured without performing a test write.", false)
		}
	default:
		out.Identity = "Read-write key of " + id
		out.Permissions = &gpp.TestPermissions{Level: "ADMIN", Read: "All databases and containers", Write: "Approved changes", Admin: []string{"Databases and containers", "Throughput and indexing"}}
		if !c.emulator {
			hint("read-write-key", "/auth/keyKind", "An account key can modify every database. Prefer a read-only key or scoped Entra roles.", p.Connection.Env != gpp.EnvDev)
		}
	}
	if c.emulator {
		hint("emulator", "/endpoint", "The endpoint is a local Cosmos DB emulator.", p.Connection.Env == gpp.EnvProd)
		if fmt.Sprintf("%x", sha256.Sum256([]byte(base64.StdEncoding.EncodeToString(c.key)))) != "aa6547439583c3a275d4542a0df6c1ad6a863971be9f2a2220f027cc02aef615" {
			hint("emulator-key", "/auth/accountKey", "Use the emulator's test key. A real account key belongs only on an Azure endpoint.", true)
		}
	}
	levels := []string{"Eventual", "ConsistentPrefix", "Session", "BoundedStaleness", "Strong"}
	if i := slices.Index(levels, consistency); i >= 0 && slices.Index(levels, c.consistency) > i {
		hint("consistency", "/readConsistency", "The requested consistency is stronger than the account default.", true)
	}
	out.OK = true
	out.MetadataUpdate = raw(md)
	return out
}
func cosmosSuggest(ctx context.Context, w worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	cfg := object(decode(p.Connection.Config))
	if p.Scope != gpp.SuggestScopeService {
		if at(cfg, "auth", "method") == "entra" {
			if f, ok := azureauth.Local(w, "clientSecret").Fields["/tenantId"]; ok {
				out.Fields["/auth/tenantId"] = f
			}
		}
		name := strings.ToLower(field(cfg, "endpoint"))
		if len(name) >= 3 && len(name) <= 44 && dnsLabel.MatchString(name) {
			out.Fields["/endpoint"] = gpp.SuggestedField{Source: "the account name", Options: []gpp.SuggestedOption{{Value: "https://" + name + ".documents.azure.com"}}}
		}
		pasted := []string{field(cfg, "endpoint")}
		if w.Secret != nil && slices.Contains(p.Connection.SecretFields, "/auth/accountKey") {
			if v, e := w.Secret(ctx, "/auth/accountKey"); e == nil {
				pasted = append(pasted, v)
			}
		}
		for _, v := range pasted {
			if !strings.Contains(v, ";") {
				continue
			}
			for _, part := range strings.Split(v, ";") {
				k, s, _ := strings.Cut(part, "=")
				if !strings.EqualFold(strings.TrimSpace(k), "AccountEndpoint") {
					continue
				}
				if c := cosmosEndpoint(s); c != nil {
					out.Fields["/endpoint"] = gpp.SuggestedField{Source: "the connection string", Value: c.base, Options: []gpp.SuggestedOption{{Value: c.base}}}
					out.Notes = append(out.Notes, "Paste only the AccountKey value in Account key.")
					return out
				}
			}
		}
		return out
	}
	c := cosmosSettings(p.Connection)
	if c == nil {
		out.Notes = []string{cosmosConfigError.Error()}
		return out
	}
	c.ctx, c.w = ctx, w
	r, e := c.databases(100)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	ids := []string{}
	if r.status == 403 {
		out.Notes = []string{"Access is scoped. Name individual databases without wildcards."}
		for _, id := range c.dbs {
			if !strings.Contains(id, "*") {
				ids = append(ids, id)
			}
		}
	} else {
		f := gpp.SuggestedField{Source: "the account", Complete: r.headers.Get("x-ms-continuation") == ""}
		for _, v := range list(object(decode(r.body))["Databases"]) {
			id := str(object(v)["id"])
			if cosmosName(id, false) && !slices.Contains(ids, id) {
				ids = append(ids, id)
				f.Options = append(f.Options, gpp.SuggestedOption{Value: id})
			}
		}
		out.Fields["/databases"] = f
		if len(ids) == 0 {
			out.Notes = []string{"No visible database in the account."}
		}
	}
	containers := gpp.SuggestedField{Source: "the account", Complete: true}
	count := 0
	for _, id := range ids {
		if !c.allowedDB(id) {
			continue
		}
		if count >= 20 || len(containers.Options) >= 100 || !c.timeLeft() {
			containers.Complete = false
			break
		}
		count++
		q := cosmosGet("/dbs/"+encode(id)+"/colls", "colls", "dbs/"+id)
		q.headers["x-ms-max-item-count"] = "100"
		a, e := c.send(q, 403)
		if e != nil {
			containers.Complete = false
			break
		}
		if a.status == 403 || a.headers.Get("x-ms-continuation") != "" {
			containers.Complete = false
		}
		for _, v := range list(object(decode(a.body))["DocumentCollections"]) {
			m := object(v)
			name := str(m["id"])
			if !cosmosName(name, false) {
				continue
			}
			if len(containers.Options) >= 100 {
				containers.Complete = false
				break
			}
			paths := cosmosPaths(at(m, "partitionKey", "paths"))
			containers.Options = append(containers.Options, gpp.SuggestedOption{Value: id + "/" + name, Detail: strings.Join(paths, ", ")})
		}
	}
	if len(containers.Options) > 0 {
		out.Fields["/containers"] = containers
	}
	return out
}
