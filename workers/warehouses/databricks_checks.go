package warehouses

import (
	"bufio"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (s *databricks) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if s.WarehouseID == "" {
		return t, invalid
	}
	start := time.Now()
	record := func(key, detail string) {
		t.Checks = append(t.Checks, gpp.TestCheck{Name: key, OK: true, Ms: time.Since(start).Milliseconds(), Detail: detail})
		start = time.Now()
	}
	if !health {
		me, e := s.api(r, "/api/2.0/preview/scim/v2/Me", nil)
		if e != nil {
			return t, e
		}
		for _, k := range []string{"userName", "displayName", "applicationId"} {
			if n := str(me[k]); n != "" {
				t.Identity = n
				break
			}
		}
		if t.Identity == "" {
			t.Identity = s.Auth.ClientID
		}
		record("identity", t.Identity)
	}
	data, e := s.api(r, warehouseAPI+"/"+s.WarehouseID, nil)
	if e != nil || health {
		return t, e
	}
	name, state := str(data["name"]), str(data["state"])
	if name == "" {
		name = s.WarehouseID
	}
	record("warehouse", name+" · "+state)
	cats, e := s.api(r, unityAPI+"catalogs?max_results=50", nil)
	if e != nil {
		return t, e
	}
	var names []string
	for _, v := range array(cats["catalogs"]) {
		if x := str(object(v)["name"]); matches(s.Catalogs, x) {
			names = append(names, x)
		}
	}
	record("catalogs", strings.Join(names[:min(5, len(names))], ", "))
	if state == "RUNNING" {
		_, e = s.statement(r, "", "SELECT current_user() AS user, current_catalog() AS catalog, current_schema() AS schema", false, false)
		if e != nil {
			return t, e
		}
		record("statement", t.Identity)
	} else {
		t.Hints = append(t.Hints, gpp.TestHint{Severity: "WARNING", Field: "/warehouseId", Text: "The warehouse is not running. A query can start it and incur charges."})
	}
	t.ServerVersion = "Databricks SQL · " + name
	t.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Unity Catalog grants for " + t.Identity}
	t.MetadataUpdate = raw(obj{"serverVersion": "Databricks SQL", "host": strings.TrimPrefix(s.Host, "https://"), "warehouse": name})
	return t, nil
}

// Read only non-secret profile fields from a bounded regular local file.
func localProfiles(s worker.Session, c gpp.ConnectionConfig) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if s.UserHome == "" {
		return out
	}
	file := filepath.Join(s.UserHome, ".databrickscfg")
	fi, e := os.Lstat(file)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return out
	}
	f, e := os.Open(file)
	if e != nil {
		return out
	}
	defer f.Close()
	scan := bufio.NewScanner(io.LimitReader(f, 1<<20))
	var profiles []map[string]string
	var profile map[string]string
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if strings.HasPrefix(line, "[") {
			profile = map[string]string{}
			profiles = append(profiles, profile)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || profile == nil {
			continue
		}
		switch key := strings.TrimSpace(k); key {
		case "host", "client_id", "warehouse_id", "http_path":
			profile[key] = strings.TrimSpace(v)
		}
	}
	var cfg obj
	_ = decode(c.Config, &cfg)
	hosts := []string{}
	for _, p := range profiles {
		b, e := openDatabricks(gpp.ConnectionConfig{Config: raw(obj{"host": p["host"], "auth": obj{"method": "token"}})})
		if e != nil {
			continue
		}
		h := b.(*databricks).Host
		if strings.HasPrefix(h, "https://accounts.") {
			continue
		}
		hosts = append(hosts, h)
		if h != strings.TrimSuffix(str(cfg["host"]), "/") && len(profiles) > 1 {
			continue
		}
		id := p["warehouse_id"]
		if id == "" {
			id = strings.TrimPrefix(p["http_path"], "/sql/1.0/warehouses/")
		}
		if dbxID.MatchString(id) {
			out.Fields["/warehouseId"] = options([]string{id}, "Databricks profile")
		}
		if dbxClient.MatchString(p["client_id"]) {
			out.Fields["/auth/clientId"] = options([]string{p["client_id"]}, "Databricks profile")
		}
	}
	if len(hosts) > 0 {
		out.Fields["/host"] = options(hosts, "Databricks profiles")
	}
	return out
}
func (s *databricks) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	if scope != gpp.SuggestScopeService {
		return localProfiles(r.session, r.cfg)
	}
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if p, e := s.api(r, warehouseAPI, nil); e == nil {
		f := gpp.SuggestedField{Source: "workspace", Complete: true}
		for _, v := range array(p["warehouses"]) {
			w := object(v)
			if id := str(w["id"]); dbxID.MatchString(id) {
				f.Options = append(f.Options, gpp.SuggestedOption{Label: str(w["name"]), Value: id, Detail: str(w["state"])})
			}
		}
		if len(f.Options) == 1 {
			f.Value = f.Options[0].Value
		}
		out.Fields["/warehouseId"] = f
	} else {
		out.Notes = append(out.Notes, message(e))
	}
	c := s.Catalog
	if p, e := s.api(r, unityAPI+"catalogs?max_results=100", nil); e == nil {
		var names []string
		for _, v := range array(p["catalogs"]) {
			if n := str(object(v)["name"]); dbxPart.MatchString(n) && matches(s.Catalogs, n) {
				names = append(names, n)
			}
		}
		f := options(names, "Unity Catalog")
		f.Complete = str(p["next_page_token"]) == ""
		out.Fields["/catalogs"] = f
		if c == "" && len(names) == 1 {
			c = names[0]
			f.Value = c
		}
		out.Fields["/catalog"] = f
	}
	if c != "" {
		if p, e := s.api(r, unityAPI+"schemas?catalog_name="+url.QueryEscape(c)+"&max_results=100", nil); e == nil {
			var names, full []string
			for _, v := range array(p["schemas"]) {
				if n := str(object(v)["name"]); dbxPart.MatchString(n) && s.allowed(c, n) {
					names = append(names, n)
					full = append(full, c+"."+n)
				}
			}
			out.Fields["/schema"] = options(names, "Unity Catalog")
			out.Fields["/schemas"] = options(full, "Unity Catalog")
		}
	}
	return out
}
func (s *databricks) describe(name string) obj {
	out := obj{"workspace": strings.TrimPrefix(s.Host, "https://"), "warehouse": s.WarehouseID, "defaultCatalog": s.Catalog, "defaultSchema": s.Schema, "catalogs": s.Catalogs, "schemas": s.Schemas, "reads": "One statement with optional named parameters.", "changes": "One approved change or maintenance statement."}
	if name != "" {
		out["table"] = "Call databricks_describe_table with table " + name + "."
	}
	return out
}
