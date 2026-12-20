package google

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (s *firestore) changes(r *request) error {
	items := []any{r.args}
	if r.op == "batch_write" {
		items = array(r.args["writes"])
	}
	if len(items) == 0 || len(items) > 100 {
		return invalid
	}
	seen := map[string]bool{}
	s.counts = map[string]int{}
	for _, item := range items {
		in := object(item)
		path, e := s.doc(str(in["document"]))
		if e != nil {
			return e
		}
		if seen[path] {
			return invalid
		}
		seen[path] = true
		op := str(in["operation"])
		merge, ok := in["merge"].(bool)
		if !ok && in["merge"] != nil || merge && op != "set" {
			return invalid
		}
		name := s.docs + "/" + path
		w := obj{}
		switch op {
		case "delete":
			if in["fields"] != nil {
				return invalid
			}
			w["delete"] = name
		case "create", "update", "set":
			fields, e := s.fields(object(in["fields"]), 1)
			if e != nil || len(fields) > 1000 {
				return invalid
			}
			w["update"] = obj{"name": name, "fields": fields}
			if op == "update" || merge {
				if len(fields) == 0 {
					return invalid
				}
				var mask []string
				for k := range fields {
					mask = append(mask, fsQuote(k))
				}
				sort.Strings(mask)
				w["updateMask"] = obj{"fieldPaths": mask}
			}
		default:
			return invalid
		}
		if op != "set" {
			w["currentDocument"] = obj{"exists": op != "create"}
		}
		s.writes = append(s.writes, w)
		s.counts[op]++
		s.path = path
	}
	data := raw(obj{"writes": s.writes})
	if r.limits.MaxRequestBytes > 0 && int64(len(data)) > r.limits.MaxRequestBytes {
		return invalid
	}
	r.write = true
	r.preview.Kind = "CODE"
	r.preview.Language = "json"
	r.preview.Text = string(data)
	r.preview.Summary = fmt.Sprintf("Commit %d document writes atomically", len(s.writes))
	if r.op == "write" {
		r.preview.Summary = str(r.args["operation"]) + " " + s.path
	}
	if s.counts["set"] > 0 {
		r.preview.Warnings = append(r.preview.Warnings, "Set runs without a precondition. Without merge it replaces all existing fields.")
	}
	if r.emulator != "" {
		r.preview.Warnings = append(r.preview.Warnings, "The emulator admin token bypasses security rules.")
	}
	return nil
}
func (s *firestore) prepare(r *request) error {
	if r.op == "write" && r.args["operation"] == "set" {
		state := "Unknown"
		if item, e := s.fetch(r, s.path); e == nil {
			state = "Exists"
			if item["found"] == false {
				state = "Missing"
			}
		}
		r.preview.Fields = append(r.preview.Fields, gpp.ActionField{Label: "Current document", Value: state})
	}
	return nil
}
func (s *firestore) commit(r *request) (obj, error) {
	reply, status, e := r.call("POST", s.base+s.docs+":commit", obj{"writes": s.writes})
	if mayHaveApplied(status, e) {
		// The commit may have been applied although Google did not confirm
		// it: see mayHaveApplied.
		return nil, worker.PublicError("Firestore did not confirm the commit. Check the documents before retrying.")
	}
	if e != nil {
		return nil, e
	}
	out := obj{"committed": true}
	if r.op == "batch_write" {
		out["writes"] = len(s.writes)
		out["operations"] = s.counts
	} else {
		out["operation"] = r.args["operation"]
		out["document"] = s.path
		if r.args["operation"] == "set" {
			out["merge"] = r.args["merge"] == true
		}
		if items := array(reply["writeResults"]); len(items) == 1 && text(items[0], "updateTime") != "" {
			out["updateTime"] = text(items[0], "updateTime")
		}
	}
	if reply["commitTime"] != nil {
		out["commitTime"] = reply["commitTime"]
	}
	return out, nil
}
func (s *firestore) indexPlan(r *request) error {
	s.group = str(r.args["collectionGroup"])
	if !fsID(s.group) || s.group == "-" {
		return invalid
	}
	if !s.allowed(s.group, true) {
		return denied
	}
	if r.op == "list_indexes" {
		return nil
	}
	r.write = true
	r.preview.Target += " · " + s.group
	if r.op == "delete_index" {
		id := str(r.args["indexId"])
		if !fsIndexID.MatchString(id) {
			return invalid
		}
		r.preview.Text = "DELETE " + id
		r.preview.Warnings = []string{"Queries that depend on this index may fail."}
		return nil
	}
	scope := str(r.args["queryScope"])
	if r.args["queryScope"] == nil {
		scope = "COLLECTION"
	}
	fields := array(r.args["fields"])
	if scope != "COLLECTION" && scope != "COLLECTION_GROUP" || len(fields) < 2 || len(fields) > 100 {
		return invalid
	}
	var entries []obj
	seen := map[string]bool{}
	for _, f := range fields {
		field, _, e := fsField(text(f, "fieldPath"))
		if e != nil || seen[field] {
			return invalid
		}
		seen[field] = true
		item := obj{"fieldPath": field}
		switch mode := text(f, "mode"); mode {
		case "ASCENDING", "DESCENDING":
			item["order"] = mode
		case "CONTAINS":
			item["arrayConfig"] = mode
		default:
			return invalid
		}
		entries = append(entries, item)
	}
	s.definition = obj{"queryScope": scope, "fields": entries}
	r.preview.Kind = "CODE"
	r.preview.Language = "json"
	r.preview.Text = string(raw(s.definition))
	r.preview.Warnings = []string{"Building an index can incur storage charges."}
	return nil
}
func (s *firestore) indexes(r *request) (obj, error) {
	root := s.db + "/collectionGroups/"
	endpoint := s.base + root + url.PathEscape(s.group) + "/indexes"
	if r.write {
		if r.approvalID == "" {
			return nil, denied
		}
		var status int
		var e error
		if r.op == "delete_index" {
			_, status, e = r.send("DELETE", endpoint+"/"+str(r.args["indexId"]), nil)
		} else {
			_, status, e = r.send("POST", endpoint, s.definition)
		}
		if mayHaveApplied(status, e) {
			return nil, cloudUnconfirmed
		}
		return obj{"accepted": true, "collectionGroup": s.group}, e
	}
	pos, e := r.open()
	if e != nil {
		return nil, e
	}
	limit := r.limit(25, 100)
	q := url.Values{"pageSize": {strconv.Itoa(limit)}}
	if t := str(pos["token"]); t != "" {
		q.Set("pageToken", t)
	}
	page, e := r.api("GET", endpoint+"?"+q.Encode(), nil)
	if e != nil {
		return nil, e
	}
	items := []obj{}
	for _, v := range array(page["indexes"]) {
		id, ok := strings.CutPrefix(text(v, "name"), root+s.group+"/indexes/")
		if !ok || !fsIndexID.MatchString(id) {
			return nil, denied
		}
		if len(items) == limit {
			return nil, malformed
		}
		items = append(items, obj{"indexId": id, "state": text(v, "state"), "queryScope": text(v, "queryScope"), "fields": at(v, "fields")})
	}
	out := obj{"indexes": items}
	if t := str(page["nextPageToken"]); t != "" {
		out["nextCursor"], e = r.seal(obj{"token": t})
	}
	return out, e
}
func (s *firestore) rules(r *request) (obj, error) {
	const base = "https://firebaserules.googleapis.com/v1/"
	project := "projects/" + s.project
	if r.op == "check_rules" {
		source := obj{"files": []obj{{"name": "firestore.rules", "content": r.args["source"]}}}
		v, e := r.api("POST", base+project+":test", obj{"source": source})
		if e != nil {
			return nil, e
		}
		issues := array(v["issues"])
		if issues == nil {
			issues = []any{}
		}
		valid := true
		for _, issue := range issues {
			if text(issue, "severity") == "ERROR" {
				valid = false
			}
		}
		return obj{"valid": valid, "issues": issues}, nil
	}
	release := project + "/releases/cloud.firestore"
	if s.database != "(default)" {
		release += "/" + s.database
	}
	dep, e := r.api("GET", base+release, nil)
	if e != nil {
		return nil, e
	}
	name := str(dep["rulesetName"])
	id, ok := strings.CutPrefix(name, project+"/rulesets/")
	if !ok || dep["name"] != release || !fsIndexID.MatchString(id) || len(id) > 128 {
		return nil, denied
	}
	rules, e := r.api("GET", base+name, nil)
	if e != nil {
		return nil, e
	}
	files := array(at(rules, "source", "files"))
	if rules["name"] != name || files == nil {
		return nil, denied
	}
	return obj{"ruleset": name, "files": files}, nil
}
