package cloudflare

import (
	"context"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (c *call) verify() (obj, string, error) {
	r, e := c.get("/user/tokens/verify", nil)
	kind := "user"
	if e != nil && (r.code == 400 || r.code == 401 || r.code == 403) {
		kind = "account"
		r, e = c.get(c.prefix()+"/tokens/verify", nil)
	}
	if e != nil {
		return nil, "", e
	}
	if text(r.data, "status") != "active" {
		return nil, "", denied
	}
	return object(r.data), kind, nil
}
func health(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	c, e := open(ctx, s, p.Connection, p.Limits, "", nil)
	if e == nil {
		_, _, e = c.verify()
	}
	h := gpp.HealthResult{State: "healthy", LatencyMs: time.Since(start).Milliseconds()}
	if e != nil {
		h.State = "unreachable"
		h.Message = message(e)
	}
	return h
}
func testConnection(ctx context.Context, s worker.Session, p gpp.TestParams) (t gpp.TestResult) {
	start := time.Now()
	defer func() { t.LatencyMs = time.Since(start).Milliseconds() }()
	c, e := open(ctx, s, p.Connection, p.Limits, "", nil)
	if e != nil || c.account == "" {
		t.Error = &gpp.TestError{Code: "cloudflare.settings", Message: invalid.Error()}
		return
	}
	token, kind, e := c.verify()
	if e != nil {
		t.Error = &gpp.TestError{Code: "cloudflare.token", Message: message(e)}
		return
	}
	t.OK = true
	t.Identity = kind + " API token " + str(token["id"])
	t.ServerVersion = "Cloudflare API v4"
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "token", OK: true, Detail: t.Identity})
	meta := obj{"serverVersion": t.ServerVersion, "tokenKind": kind}
	accounts := []obj{}
	zones := []obj{}
	a, e := c.get("/accounts", url.Values{"per_page": {"50"}})
	for _, x := range array(a.data) {
		item := pick(x, "id name")
		accounts = append(accounts, item)
		if item["id"] == c.account {
			meta["account"] = item
		}
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "accounts", OK: e == nil && meta["account"] != nil})
	z, e := c.get("/zones", url.Values{"account.id": {c.account}, "order": {"name"}, "per_page": {"50"}})
	for _, x := range array(z.data) {
		if text(x, "account", "id") == c.account && hex32.MatchString(text(x, "id")) && c.zoneAllowed(norm(text(x, "name"))) {
			zones = append(zones, pick(x, "id name status"))
		}
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "zones", OK: e == nil})
	meta["zones"] = zones
	probes := []struct{ name, path string }{
		{"Workers", c.prefix() + "/workers/scripts"},
		{"Workers KV", c.prefix() + "/storage/kv/namespaces?per_page=5"},
		{"D1", c.prefix() + "/d1/database?per_page=10"},
		{"Pages", c.prefix() + "/pages/projects?per_page=1"},
		{"Tunnels", c.prefix() + "/cfd_tunnel?per_page=1"},
		{"Logpush", c.prefix() + "/logpush/jobs"},
	}
	if len(zones) > 0 {
		probes = append(probes, struct{ name, path string }{"DNS", "/zones/" + str(zones[0]["id"]) + "/dns_records?per_page=1"})
	}
	var readable []string
	for _, probe := range probes {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 1200*time.Millisecond {
			break
		}
		_, e := c.get(probe.path, nil)
		t.Checks = append(t.Checks, gpp.TestCheck{Name: probe.name, OK: e == nil})
		if e == nil {
			readable = append(readable, probe.name)
		}
	}
	t.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: strings.Join(readable, ", "), Write: "Only approved changes within token permissions."}
	if id := str(token["id"]); hex32.MatchString(id) {
		path := "/user/tokens/" + id
		if kind == "account" {
			path = c.prefix() + "/tokens/" + id
		}
		if own, e := c.get(path, nil); e == nil {
			for _, policy := range array(at(own.data, "policies")) {
				if text(policy, "effect") != "allow" {
					continue
				}
				for _, group := range array(at(policy, "permission_groups")) {
					name := text(group, "name")
					for _, word := range []string{"write", "edit", "purge", "manage", "admin"} {
						if strings.Contains(strings.ToLower(name), word) {
							t.Permissions.Admin = append(t.Permissions.Admin, name)
							t.Permissions.Level = "WRITE"
							break
						}
					}
				}
			}
		}
	}
	t.MetadataUpdate = raw(meta)
	t.Details = raw(obj{"accounts": accounts, "zones": zones})
	return
}
func suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	c, e := open(ctx, s, p.Connection, p.Limits, "", nil)
	if e != nil {
		out.Notes = []string{message(e)}
		return out
	}
	a, e := c.get("/accounts", url.Values{"per_page": {"50"}})
	if e == nil {
		f := gpp.SuggestedField{Source: "Cloudflare", Complete: num(a.info["total_pages"], 1) <= 1}
		for _, v := range array(a.data) {
			if id := text(v, "id"); hex32.MatchString(id) {
				f.Options = append(f.Options, gpp.SuggestedOption{Value: id, Label: text(v, "name")})
			}
		}
		if len(f.Options) == 1 && f.Complete && c.account == "" {
			f.Value = f.Options[0].Value
			c.account = f.Value
		}
		out.Fields["/accountId"] = f
	} else {
		out.Notes = append(out.Notes, message(e))
	}
	if c.account == "" {
		return out
	}
	zones := gpp.SuggestedField{Source: "Cloudflare"}
	for page := 1; page <= 10; page++ {
		z, e := c.get("/zones", url.Values{"account.id": {c.account}, "order": {"name"}, "per_page": {"50"}, "page": {strconv.Itoa(page)}})
		if e != nil {
			out.Notes = append(out.Notes, message(e))
			break
		}
		for _, v := range array(z.data) {
			if name := norm(text(v, "name")); domainName.MatchString(name) && text(v, "account", "id") == c.account {
				zones.Options = append(zones.Options, gpp.SuggestedOption{Value: name, Detail: text(v, "status")})
			}
		}
		if page >= num(z.info["total_pages"], 1) {
			zones.Complete = true
			break
		}
	}
	out.Fields["/zones"] = zones
	return out
}
func describe(ctx context.Context, s worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	c, e := open(ctx, s, p.Connection, p.Limits, "", nil)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	info := obj{"provider": "cloudflare", "account": c.account, "zones": "Every zone of this account visible to the token.", "workers": "Inspect script settings, versions, deployments, routes, domains and logs.", "d1": "Use cloudflare_d1 for queries and cloudflare_d1_execute for approved data or schema changes.", "changes": "The target and approved request are checked again before execution."}
	if len(c.zones) > 0 {
		info["zones"] = c.zones
	}
	return gpp.DescribeConnectionResult{Value: raw(info)}, nil
}

func endpointTools(p gpp.ToolsParams, defs []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	cfgs := slices.Clone(p.Endpoint.Connections)
	sort.SliceStable(cfgs, func(i, j int) bool { return cfgs[i].Name < cfgs[j].Name })
	var lines []string
	for _, cfg := range cfgs {
		if cfg.Type != "" && cfg.Type != "cloudflare" {
			continue
		}
		c, e := open(context.Background(), worker.Session{}, cfg, gpp.Limits{}, "", nil)
		if e != nil || c.account == "" {
			continue
		}
		zones := strings.Join(c.zones, ", ")
		if len(c.zones) == 0 {
			zones = "every zone of account " + c.account + " that the token can see"
		}
		lines = append(lines, cfg.Name+": "+zones)
	}
	if len(lines) == 0 {
		return defs, nil
	}
	suffix := " Zones: " + strings.Join(lines, "; ") + "."
	out := slices.Clone(defs)
	for i := range out {
		switch out[i].Name {
		case "cloudflare_zones", "cloudflare_dns_records", "cloudflare_dns_change", "cloudflare_cache_purge", "cloudflare_analytics", "cloudflare_logpush_jobs", "cloudflare_zone_security":
			out[i].Description += suffix
		}
	}
	return out, nil
}
