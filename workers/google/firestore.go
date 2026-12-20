package google

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type firestore struct {
	cut                               bool
	project, database, base, db, docs string
	allow                             []string
	parent, collection, group, path   string
	query, definition                 obj
	order                             [][]string
	aggregates                        []fsAggregation
	writes                            []obj
	counts                            map[string]int
}

func firestoreDriver() worker.Driver {
	d := driver("firestore", openFirestore, "list_collections", "get_document", "query", "count", "write", "batch_write", "list_indexes", "create_index", "delete_index", "read_rules", "check_rules")
	d.Masked = true
	return d
}

func openFirestore(r *request) (provider, error) {
	s := &firestore{project: str(r.cfg["project"]), database: str(r.cfg["database"]), base: "https://firestore.googleapis.com/v1/"}
	if s.database == "" {
		s.database = "(default)"
	}
	if !fsDatabase.MatchString(s.database) || !projectID.MatchString(s.project) && !(r.op == "" && s.project == "") {
		return nil, invalid
	}
	if r.cfg["collections"] != nil && array(r.cfg["collections"]) == nil {
		return nil, invalid
	}
	for _, v := range array(r.cfg["collections"]) {
		for _, part := range strings.Split(strings.TrimPrefix(str(v), "/"), "/") {
			if !fsID(part) {
				return nil, invalid
			}
		}
		s.allow = append(s.allow, str(v))
	}
	if e := r.emulate(); e != nil {
		return nil, e
	}
	if r.emulator != "" {
		s.base = r.emulator + "/v1/"
	}
	s.db = "projects/" + s.project + "/databases/" + s.database
	s.docs = s.db + "/documents"
	r.scope = "https://www.googleapis.com/auth/datastore"
	return s, nil
}
func (s *firestore) label(r *request) string {
	target := s.project + "/" + s.database
	if r.emulator != "" {
		target = "Firestore emulator at " + r.emulator + " · " + target
	}
	return target
}
func (s *firestore) validate(r *request) error {
	var e error
	r.preview.Target = s.label(r)
	switch r.op {
	case "list_collections":
		if r.args["parent"] != nil && str(r.args["parent"]) == "" && r.args["parent"] != "" {
			return invalid
		}
		s.parent, e = fsPath(str(r.args["parent"]), true, true)
	case "get_document":
		s.path, e = s.doc(str(r.args["document"]))
	case "query", "count":
		e = s.plan(r)
	case "write", "batch_write":
		e = s.changes(r)
	case "list_indexes", "create_index", "delete_index":
		e = s.indexPlan(r)
	case "read_rules", "check_rules":
		if r.emulator != "" || r.op == "read_rules" && len(s.allow) > 0 {
			return denied
		}
		if r.op == "check_rules" {
			for k := range r.args {
				if k != "source" && k != "connection" {
					return invalid
				}
			}
			source := str(r.args["source"])
			if strings.TrimSpace(source) == "" || len(source) > 128<<10 || r.limits.MaxRequestBytes > 0 && int64(len(source)) > r.limits.MaxRequestBytes {
				return invalid
			}
		}
		r.scope = "https://www.googleapis.com/auth/firebase.readonly"
	default:
		return invalid
	}
	return e
}

func (s *firestore) run(r *request) (gpp.ToolResult, error) {
	var out obj
	var e error
	switch r.op {
	case "list_collections":
		out, e = s.collections(r)
	case "get_document":
		out, e = s.fetch(r, s.path)
	case "query", "count":
		out, e = s.search(r)
	case "write", "batch_write":
		out, e = s.commit(r)
	case "list_indexes", "create_index", "delete_index":
		out, e = s.indexes(r)
	case "read_rules", "check_rules":
		out, e = s.rules(r)
	default:
		e = invalid
	}
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if len(raw(out)) > r.budget() {
		return gpp.ToolResult{}, worker.PublicError("The result exceeds the response limit. Request a smaller page.")
	}
	res := result(out, r.op+" · "+s.label(r))
	if s.cut {
		res.Truncated = true
		res.TruncatedReason = "size_limit"
	}
	return res, nil
}

func (s *firestore) page(r *request, parent string, n int, token string) ([]string, string, error) {
	body := obj{"pageSize": n}
	if token != "" {
		body["pageToken"] = token
	}
	p, e := r.api("POST", s.base+s.docs+fsURL(parent)+":listCollectionIds", body)
	if e != nil {
		return nil, "", e
	}
	names := []string{}
	for _, v := range array(p["collectionIds"]) {
		path := str(v)
		if parent != "" {
			path = parent + "/" + path
		}
		if fsID(str(v)) && s.allowed(path, false) {
			names = append(names, str(v))
		}
	}
	if len(names) > n {
		return nil, "", malformed
	}
	return names, str(p["nextPageToken"]), nil
}
func (s *firestore) collections(r *request) (obj, error) {
	pos, e := r.open()
	if e != nil {
		return nil, e
	}
	limit := r.limit(100, 1000)
	ids := []string{}
	token := str(pos["token"])
	for i := 0; i < 5 && len(ids) < limit; i++ {
		names, next, e := s.page(r, s.parent, limit-len(ids), token)
		if e != nil {
			return nil, e
		}
		ids = append(ids, names...)
		token = next
		if token == "" {
			break
		}
	}
	out := obj{"parent": s.parent, "collections": ids}
	if token != "" {
		out["nextCursor"], e = r.seal(obj{"token": token})
	}
	return out, e
}
func (s *firestore) stream(r *request, parent, op string, body obj) ([]obj, error) {
	data, _, e := r.send("POST", s.base+s.docs+fsURL(parent)+":"+op, body)
	if e != nil {
		return nil, e
	}
	var items []obj
	if e := decode(data, &items); e != nil {
		return nil, e
	}
	if items == nil {
		return nil, malformed
	}
	for _, v := range items {
		if v == nil || v["error"] != nil {
			return nil, malformed
		}
	}
	return items, nil
}
func (s *firestore) fetch(r *request, path string) (obj, error) {
	name := s.docs + "/" + path
	rows, e := s.stream(r, "", "batchGet", obj{"documents": []string{name}})
	if e != nil {
		return nil, e
	}
	if len(rows) != 1 {
		return nil, malformed
	}
	row := rows[0]
	out := obj{}
	switch {
	case row["missing"] == name:
		out["found"] = false
		out["path"] = path
	case text(row, "found", "name") == name:
		doc, e := s.document(object(row["found"]), r.limits.MaxCellChars)
		if e != nil {
			return nil, e
		}
		s.fit(doc, r.budget())
		out["found"] = true
		out["document"] = doc
	default:
		return nil, denied
	}
	if row["readTime"] != nil {
		out["readTime"] = row["readTime"]
	}
	return out, nil
}
func (s *firestore) test(r *request, health bool) (gpp.TestResult, error) {
	var t gpp.TestResult
	if s.project == "" {
		return t, invalid
	}
	n := 20
	if health {
		n = 1
	}
	names, _, e := s.page(r, "", n, "")
	if e != nil {
		return t, e
	}
	t.ServerVersion = "Cloud Firestore · " + s.label(r)
	t.Identity = r.auth.Identity
	meta := obj{"serverVersion": t.ServerVersion, "project": s.project, "database": s.database}
	if r.emulator != "" {
		t.Identity = "Local emulator (admin token, security rules bypassed)"
		meta["endpoint"] = "emulator"
	}
	t.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Documents in allowed collections", Write: "Approved document writes and index changes"}
	t.MetadataUpdate = raw(meta)
	t.Checks = []gpp.TestCheck{{OK: true, Name: "collections", Detail: fmt.Sprintf("%d visible root collections", len(names))}}
	return t, nil
}
func (s *firestore) suggest(r *request, scope gpp.SuggestScope) gpp.Suggestions {
	out := r.projectSuggestions(scope)
	if scope != gpp.SuggestScopeService || s.project == "" {
		return out
	}
	if r.emulator == "" {
		prefix := "projects/" + s.project + "/databases"
		p, e := r.api("GET", s.base+prefix, nil)
		if e == nil {
			var ids []string
			for _, v := range array(p["databases"]) {
				id, ok := strings.CutPrefix(text(v, "name"), prefix+"/")
				if ok && fsDatabase.MatchString(id) {
					ids = append(ids, id)
				}
			}
			out.Fields["/database"] = options(ids, "Cloud Firestore")
		} else {
			out.Notes = append(out.Notes, msg(e))
		}
	}
	names, token, e := s.page(r, "", 200, "")
	if e == nil {
		field := options(names, "Cloud Firestore")
		field.Complete = token == ""
		out.Fields["/collections"] = field
	} else {
		out.Notes = append(out.Notes, msg(e))
	}
	return out
}
func (s *firestore) describe(r *request, name string) obj {
	o := obj{"project": s.project, "database": s.database, "collections": "Every readable collection", "reads": "List collections, get documents, query collections or groups, and compute count, sum or average.", "changes": "Create, set, update or delete one document, or up to 100 in one atomic commit."}
	if r.emulator != "" {
		o["emulator"] = s.label(r) + " · admin token bypasses security rules"
	}
	if len(s.allow) > 0 {
		o["collections"] = s.allow
		o["collectionRules"] = "An ID allows a whole collection group. Paths match collections only at those locations."
	}
	if name != "" {
		o["collection"] = "Call firestore_query with collection " + name + "."
	}
	return o
}

func (s *firestore) fit(doc obj, maxBytes int) {
	if len(raw(doc)) > maxBytes-256 {
		s.cut = true
		fields := object(doc["fields"])
		var keys []string
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		delete(doc, "fields")
		budget := maxBytes - len(raw(doc)) - 512
		shown := obj{}
		for _, k := range keys {
			size := len(raw(k)) + len(raw(fields[k])) + 2
			if size <= budget {
				budget -= size
				shown[k] = fields[k]
			}
		}
		doc["fields"] = shown
		doc["omittedFields"] = len(fields) - len(shown)
	}

}
