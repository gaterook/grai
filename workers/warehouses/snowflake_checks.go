package warehouses

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const snowIdentity = "SELECT CURRENT_VERSION(), CURRENT_USER(), CURRENT_ROLE(), CURRENT_SECONDARY_ROLES(), CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA()"
const snowDefaults = "SELECT CURRENT_USER(), CURRENT_ROLE(), CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA(), CURRENT_AVAILABLE_ROLES()"

func (s *snowflake) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if health {
		_, e := s.statement(r, snowStatement{text: "SELECT 1", limit: 2})
		return t, e
	}
	start := time.Now()
	_, rows, e := s.rows(r, snowStatement{text: snowIdentity, limit: 2}, 1)
	if e != nil {
		return t, e
	}
	if len(rows) != 1 || len(rows[0]) < 7 {
		return t, malformed
	}
	row := rows[0]
	role := str(row[2])
	t.Identity = str(row[1])
	t.ServerVersion = "Snowflake " + str(row[0])
	t.Checks = []gpp.TestCheck{{Name: "identity", OK: true, Detail: t.Identity, Ms: time.Since(start).Milliseconds()}}
	t.MetadataUpdate = raw(obj{"account": s.Account, "serverVersion": t.ServerVersion, "user": t.Identity, "role": role, "warehouse": row[4]})
	t.Details = raw(obj{"role": role, "secondaryRoles": row[3], "database": row[5], "schema": row[6]})
	level := "UNKNOWN"
	writes := ""
	if role != "" {
		if grants, e := s.show(r, "SHOW GRANTS TO ROLE "+quote(role), 5001); e == nil {
			known := len(grants) < 5001 && (str(row[3]) == "" || str(row[3]) == "[]")
			for _, grant := range grants {
				privilege := str(grant["privilege"])
				if str(grant["granted_on"]) == "ROLE" {
					known = false
				}
				switch privilege {
				case "INSERT", "DELETE", "UPDATE", "TRUNCATE", "OWNERSHIP", "CREATE TABLE", "CREATE VIEW":
					level = "READ_WRITE"
					writes = "Changes require approval."
				}
			}
			if known && level == "UNKNOWN" {
				level = "READ_ONLY"
			}
		}
	}
	t.Permissions = &gpp.TestPermissions{Level: level, Read: "Snowflake grants for role " + role, Write: writes}
	switch role {
	case "ACCOUNTADMIN", "ORGADMIN", "GLOBALORGADMIN", "SECURITYADMIN", "SYSADMIN", "USERADMIN":
		t.Hints = append(t.Hints, gpp.TestHint{Severity: "WARNING", Field: "/role", Text: "Prefer a dedicated role with only the grants required."})
	}
	return t, nil
}
func (s *snowflake) describe(name string) obj {
	out := obj{"account": s.Account, "role": s.Role, "warehouse": s.Warehouse, "tables": "Every table the role may read", "names": "Quote identifiers to preserve case.", "reads": "Snowflake plans SELECT before reading.", "changes": "One approved Snowflake change."}
	if len(s.Tables) > 0 {
		out["tables"] = s.Tables
	}
	if s.Database != "" {
		namespace := s.Database
		if s.Schema != "" {
			namespace += "." + s.Schema
		}
		out["namespace"] = namespace
	}
	if name != "" {
		out["table"] = "Call snowflake_describe_table with table " + name + "."
	}
	return out
}
func (s *snowflake) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	if scope != gpp.SuggestScopeService {
		return localSnow(r.session, r.cfg)
	}
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	_, rows, e := s.rows(r, snowStatement{text: snowDefaults, limit: 2}, 1)
	if e != nil {
		out.Notes = []string{message(e)}
		return out
	}
	if len(rows) != 1 || len(rows[0]) < 6 {
		return out
	}
	row := rows[0]
	var roles []string
	_ = decode([]byte(str(row[5])), &roles)
	role := options(roles, "Snowflake")
	role.Value = str(row[1])
	out.Fields["/role"] = role
	db := s.Database
	if db == "" {
		db = str(row[3])
	}
	for i, q := range []string{"SHOW WAREHOUSES", "SHOW TERSE DATABASES", "SHOW TERSE SCHEMAS IN DATABASE " + quote(db)} {
		if i == 2 && db == "" {
			continue
		}
		items, e := s.show(r, q, 201)
		if e != nil {
			continue
		}
		var names []string
		for _, item := range items {
			n := str(item["name"])
			if n == "" || i == 1 && !s.allows(n) || i == 2 && !s.allows(db, n) {
				continue
			}
			names = append(names, n)
		}
		key := []string{"/warehouse", "/database", "/schema"}[i]
		f := options(names, "Snowflake")
		f.Value = str(row[i+2])
		f.Complete = len(items) < 201
		out.Fields[key] = f
		if i == 2 {
			var patterns []string
			for _, n := range names {
				if snowGlob.MatchString(db) && snowGlob.MatchString(n) {
					patterns = append(patterns, db+"."+n+".*")
				}
			}
			out.Fields["/tables"] = options(patterns, "Snowflake")
		}
	}
	return out
}

// Read only the simple string fields used by Snowflake CLI profiles. Reject
// multiline TOML before extracting any settings. Never return token/key fields.
func snowProfiles(path string, config bool) []map[string]string {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil
	}
	file, e := os.Open(path)
	if e != nil {
		return nil
	}
	defer file.Close()
	scan := bufio.NewScanner(io.LimitReader(file, 1<<20))
	var profiles []map[string]string
	var profile map[string]string
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if strings.Contains(line, "\"\"\"") || strings.Contains(line, "'''") {
			return nil
		}
		if strings.HasPrefix(line, "[") {
			profile = nil
			if !config || strings.HasPrefix(line, "[connections.") {
				profile = map[string]string{}
				profiles = append(profiles, profile)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || profile == nil {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) < 2 || val[0] != val[len(val)-1] || val[0] != '\'' && val[0] != '"' {
			continue
		}
		val = val[1 : len(val)-1]
		if !validName(val) || strings.ContainsAny(val, "\\\"'") {
			continue
		}
		switch k := strings.TrimSpace(key); k {
		case "account", "user", "role", "warehouse", "database", "schema":
			profile[k] = val
		}
	}
	return profiles
}
func localSnow(s worker.Session, c gpp.ConnectionConfig) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if s.UserHome == "" {
		return out
	}
	var cfg obj
	_ = decode(c.Config, &cfg)
	var profiles []map[string]string
	for _, dir := range []string{".snowflake", ".config/snowflake"} {
		profiles = snowProfiles(filepath.Join(s.UserHome, dir, "connections.toml"), false)
		if len(profiles) == 0 {
			profiles = snowProfiles(filepath.Join(s.UserHome, dir, "config.toml"), true)
		}
		if len(profiles) > 0 {
			break
		}
	}
	var names []string
	for _, p := range profiles {
		if !snowAccount.MatchString(p["account"]) {
			continue
		}
		names = append(names, p["account"])
		if p["account"] != str(cfg["account"]) && len(profiles) > 1 {
			continue
		}
		for k, v := range p {
			if k != "account" {
				out.Fields["/"+k] = options([]string{v}, "Snowflake CLI")
			}
		}
	}
	if len(names) > 0 {
		out.Fields["/account"] = options(names, "Snowflake CLI")
	}
	return out
}
