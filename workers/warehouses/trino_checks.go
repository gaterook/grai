package warehouses

import (
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"strings"
	"time"
)

func (s *trino) info(r *request) (string, error) {
	p, _, e := r.send(r.ctx, "GET", s.URL+"/v1/info", "", nil)
	if e != nil {
		return "", e
	}
	if p["starting"] == true {
		return "", worker.PublicError("The coordinator is still starting.")
	}
	return str(object(p["nodeVersion"])["version"]), nil
}
func (s *trino) test(r *request, health bool) (gpp.TestResult, error) {
	start := time.Now()
	version, e := s.info(r)
	t := gpp.TestResult{ServerVersion: version}
	if e != nil || health {
		return t, e
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "coordinator", Detail: s.Engine + " " + version, Ms: time.Since(start).Milliseconds(), OK: true})
	start = time.Now()
	user, e := s.read(r, "SELECT current_user", 1)
	if e != nil {
		return t, e
	}
	t.Identity = user.cell(0, 0)
	if t.Identity == "" {
		t.Identity = s.Auth.User
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "sign-in", Detail: t.Identity, Ms: time.Since(start).Milliseconds(), OK: true})
	start = time.Now()
	catalogs, e := s.read(r, "SHOW CATALOGS", 10000)
	if e != nil {
		return t, e
	}
	names := []string{}
	for i := range catalogs.rows {
		n := catalogs.cell(i, 0)
		if matches(s.Catalogs, n) {
			names = append(names, n)
		}
	}
	t.Checks = append(t.Checks, gpp.TestCheck{Name: "catalogs", Detail: strings.Join(names[:min(5, len(names))], ", "), Ms: time.Since(start).Milliseconds(), OK: true})
	t.Details = raw(obj{"catalogs": names})
	t.MetadataUpdate = raw(obj{"serverVersion": s.Engine + " " + version, "engine": s.Engine})
	return t, nil
}
func (s *trino) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if scope != gpp.SuggestScopeService {
		return out
	}
	if version, e := s.info(r); e == nil && version != "" {
		id := "trino"
		if strings.HasPrefix(version, "0.") {
			id = "presto"
		}
		out.Fields["/engine"] = gpp.SuggestedField{Value: id, Source: "the coordinator", Options: []gpp.SuggestedOption{{Value: id, Detail: version}}}
	}
	t, e := s.read(r, "SHOW CATALOGS", 1000)
	if e != nil {
		out.Notes = []string{message(e)}
		return out
	}
	var catalogs []string
	for i := range t.rows {
		if name := t.cell(i, 0); name != "" && name != "system" && matches(s.Catalogs, name) {
			catalogs = append(catalogs, name)
		}
	}
	f := options(catalogs, "the coordinator")
	out.Fields["/catalogs"] = f
	c := s.Catalog
	if c == "" && len(catalogs) == 1 {
		c = catalogs[0]
		f.Value = c
	}
	out.Fields["/catalog"] = f
	if c != "" {
		if rows, e := s.read(r, "SHOW SCHEMAS FROM "+quote(c), 1000); e == nil {
			var schemas []string
			for i := range rows.rows {
				if name := rows.cell(i, 0); name != "" && name != "information_schema" {
					schemas = append(schemas, name)
				}
			}
			out.Fields["/schema"] = options(schemas, "catalog "+c)
		}
	}
	return out
}
func (s *trino) describe(name string) obj {
	out := obj{"engine": s.Engine, "catalogs": "Every catalog the user may read", "reads": "One read checked against the coordinator's IO plan.", "changes": "One approved SQL change per call."}
	if s.Catalog != "" {
		out["defaultCatalog"] = s.Catalog
	}
	if s.Schema != "" {
		out["defaultSchema"] = s.Schema
	}
	if len(s.Catalogs) > 0 {
		out["catalogs"] = s.Catalogs
	}
	if name != "" {
		out["table"] = "Call trino_describe_table with table " + name + "."
	}
	return out
}
