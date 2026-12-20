package vector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (s store) describeConnection(ctx context.Context, session worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, _ := decode(p.Connection.Config)
	c := &call{store: s, cfg: obj(cfg)}
	out := s.details(c)
	out["store"] = s.name
	out["collections"] = "Every collection the credentials see"
	if names := stringsOf(c.cfg["collections"]); len(names) > 0 {
		out["collections"] = names
	}
	out["filters"] = "MongoDB-style metadata filters ($eq $ne $gt $gte $lt $lte $in $nin $exists $and $or), evaluated by " + s.name
	out["changes"] = "vector_upsert, vector_delete (by id or by filter), vector_create_collection and vector_delete_collection after approval"
	if s.namespace != "" {
		out["namespace"] = "vector_*'s namespace is a " + s.namespace + " here"
	}
	if strings.TrimSpace(p.Object) != "" {
		out["collection"] = "Call vector_describe_collection with collection " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: raw(out)}, nil
}
func testFailure(code, reason string, checks ...gpp.TestCheck) gpp.TestResult {
	return gpp.TestResult{Error: &gpp.TestError{Code: code, Message: reason}, Checks: checks}
}
func failed(err error, checks ...gpp.TestCheck) gpp.TestResult {
	code := "search.read"
	if errors.Is(err, httpFailure{401}) || errors.Is(err, httpFailure{403}) {
		code = "search.denied"
	}
	return testFailure(code, err.Error(), checks...)
}
func (s store) testConnection(ctx context.Context, session worker.Session, p gpp.TestParams) gpp.TestResult {
	c, err := s.start(ctx, session, p.Connection)
	if err != nil {
		return testFailure(p.Connection.Type+".settings", err.Error())
	}
	return c.test(c)
}

func (c *call) checkList(start time.Time, server, identity, where string, open bool) gpp.TestResult {
	latency := time.Since(start).Milliseconds()
	check := gpp.TestCheck{Name: "server", OK: true, Ms: latency, Detail: server}
	listed := time.Now()
	all, err := c.collections(c)
	if err != nil {
		return failed(err, check)
	}
	all, cut := capped(all)
	n := 0
	for _, item := range all {
		if c.allowed(str(item["name"])) {
			n++
		}
	}
	detail := count(n, c.noun) + " agents may use" + where
	if cut {
		detail += ". " + c.listCut()
	}
	checks := []gpp.TestCheck{check, {Name: "collections", OK: true, Ms: time.Since(listed).Milliseconds(), Detail: detail}}
	permissions := &gpp.TestPermissions{Level: "UNKNOWN", Read: c.name + " doesn't say what the credentials may do."}
	result := gpp.TestResult{OK: true, LatencyMs: latency, ServerVersion: server, Identity: identity, Permissions: permissions, Checks: checks, MetadataUpdate: raw(object{"serverVersion": server})}
	if open {
		permissions.Level = "ADMIN"
		permissions.Read = "Anyone who reaches the server may read, write and delete."
		result.Hints = append(result.Hints, gpp.TestHint{Severity: "WARNING", Field: "/auth/method", Code: c.conn.Type + ".no-auth", Text: "The server checks no credentials. Keep it on this computer or require authentication."})
	}
	if strings.HasPrefix(c.base, "http://") {
		result.Hints = append(result.Hints, gpp.TestHint{Severity: "INFO", Field: "/url", Code: "search.plain-http", Text: "Plain HTTP on this computer sends credentials unencrypted over loopback."})
	}
	if n == 0 {
		result.Hints = append(result.Hints, gpp.TestHint{Severity: "WARNING", Field: "/collections", Code: c.conn.Type + ".no-collections", Text: "No collection agents may use."})
	}
	return result
}
func (s store) suggestions(ctx context.Context, session worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	if p.Scope != gpp.SuggestScopeService {
		cfg, _ := decode(p.Connection.Config)
		if s.port != 0 && str(obj(obj(cfg)["sshTunnel"])["host"]) == "" {
			d := net.Dialer{Timeout: 150 * time.Millisecond}
			addr := "localhost:" + strconv.Itoa(s.port)
			if conn, err := d.DialContext(ctx, "tcp", addr); err == nil {
				conn.Close()
				out.Fields["/url"] = gpp.SuggestedField{Source: "this computer", Options: []gpp.SuggestedOption{{Value: "http://" + addr, Detail: s.name + "'s usual port answers here"}}}
			}
		}
		return out
	}
	c, err := s.start(ctx, session, p.Connection)
	if err == nil {
		if c.suggest != nil {
			err = c.suggest(c, &out)
		} else {
			err = c.offerList(&out)
		}
	}
	if err != nil {
		out.Notes = append(out.Notes, err.Error())
	}
	return out
}

// distinct keeps the first maxListed distinct names, leaving out "" and "*",
// and reports whether there were more. A set keeps it linear: a server may
// list millions of databases.
func distinct(names []string) ([]string, bool) {
	var out []string
	seen := map[string]bool{}
	for _, s := range names {
		if s == "" || s == "*" || seen[s] {
			continue
		}
		if len(out) == maxListed {
			return out, true
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, false
}

// databasesCut says that a database listing was cut at maxListed.
func (c *call) databasesCut() string {
	return fmt.Sprintf("%s listed more than %d databases; only the first %d are offered.", c.name, maxListed, maxListed)
}
func (c *call) offerNames(out *gpp.Suggestions, key string, names []string) {
	f := gpp.SuggestedField{Source: c.name}
	for _, name := range names {
		f.Options = append(f.Options, gpp.SuggestedOption{Value: name})
	}
	if len(names) == 1 {
		f.Value = names[0]
	}
	out.Fields["/"+key] = f
}
func (c *call) offerList(out *gpp.Suggestions) error {
	all, err := c.collections(c)
	if err != nil {
		return err
	}
	all, cut := capped(all)
	f := gpp.SuggestedField{Source: c.name}
	var names []string
	for _, item := range all {
		name := str(item["name"])
		if name == "" || slices.Contains(names, name) {
			continue
		}
		var parts []string
		if d := item["dimension"]; d != nil {
			parts = append(parts, fmt.Sprint(d)+" dimensions")
		}
		if m := str(item["metric"]); m != "" {
			parts = append(parts, strings.ToLower(m))
		}
		if item["ready"] == false {
			parts = append(parts, "not ready")
		}
		if flag(item["multiTenant"]) {
			parts = append(parts, "multi-tenant")
		}
		f.Options = append(f.Options, gpp.SuggestedOption{Value: name, Detail: strings.Join(parts, ", ")})
		names = append(names, name)
	}
	out.Fields["/collections"] = f
	out.Notes = append(out.Notes, "Signed in to "+c.name+". "+count(len(names), c.noun)+".")
	if cut {
		out.Notes = append(out.Notes, c.listCut())
	}
	var missing []string
	for _, m := range stringsOf(c.cfg["collections"]) {
		if !strings.Contains(m, "*") && !slices.Contains(names, m) && len(missing) < 3 {
			missing = append(missing, m)
		}
	}
	// A name past the cut may exist, so a cut list proves nothing missing.
	if len(missing) > 0 && !cut {
		out.Notes = append(out.Notes, "Check the names of these missing collections. "+strings.Join(missing, ", "))
	}
	return nil
}
