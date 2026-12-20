package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/store"
)

var fieldPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)

type refusal struct{ rule, reason string }

func (r refusal) Error() string { return r.reason }
func (e engine) classify(p gpp.ClassifyParams) gpp.Classification {
	deny := func(rule, reason string) gpp.Classification {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: reason}
	}
	c, err := e.start(context.Background(), worker.Session{}, p.Connection)
	if err != nil {
		return deny("bad-config", err.Error())
	}
	if err = c.parse(p.Call.Tool, p.Call.Arguments, 100); err != nil {
		if r, ok := err.(refusal); ok {
			return deny(r.rule, r.reason)
		}
		return deny("bad-argument", err.Error())
	}
	if !isChange(c.tool) {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	facts := object{"index": c.target}
	if c.tool == index || c.tool == remove {
		facts["documents"] = len(c.docs) + len(c.ids)
	} else if c.tool == updateShared {
		facts = object{"family": c.args["family"], "name": c.args["name"]}
	} else {
		facts["op"] = c.op
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: c.summary(), Facts: raw(facts)}
}
func (c *call) checkID(id any) bool { return (integer(id) || validText(str(id), 512)) && c.validID(id) }
func (c *call) docsValid(key string) error {
	seen := map[string]bool{}
	for _, item := range c.docs {
		d := obj(item)
		if len(d) == 0 {
			return errors.New("Expected a nonempty document.")
		}
		if key != "" {
			id := d[key]
			if !c.checkID(id) || seen[fmt.Sprint(id)] {
				return errors.New("A document needs a distinct, valid " + key + ".")
			}
			seen[fmt.Sprint(id)] = true
		}
	}
	return nil
}
func (c *call) fields(key string, max int) error {
	v := c.args[key]
	if v == nil {
		return nil
	}
	if arr(v) == nil || len(arr(v)) > max {
		return fmt.Errorf("Expected up to %d field names.", max)
	}
	var names []string
	for _, name := range arr(v) {
		if !c.field.MatchString(str(name)) {
			return errors.New("Invalid field name.")
		}
		names = addUnique(names, str(name))
	}
	c.args[key] = asAny(names)
	return nil
}
func asAny(names []string) []any {
	a := make([]any, len(names))
	for i, s := range names {
		a[i] = s
	}
	return a
}
func (c *call) parseQuery(maxRows int) error {
	a := c.args
	q := str(a["query"])
	if utf8.RuneCountInString(q) > 1000 || control.MatchString(strings.ReplaceAll(q, "\t", "")) {
		return errors.New("Invalid query text.")
	}
	if strings.TrimSpace(q) == "" {
		delete(a, "query")
	}
	var err error
	c.filter, err = store.ParseFilter(a["filter"], func(n node) bool { return c.field.MatchString(n.Field) })
	if err != nil {
		return refusal{"bad-filter", err.Error()}
	}
	for name, max := range map[string]int{"facets": maxFacets, "fields": 100, "searchFields": 50} {
		if err := c.fields(name, max); err != nil {
			return err
		}
	}
	if sorts := a["sort"]; sorts != nil {
		if arr(sorts) == nil || len(arr(sorts)) > 5 {
			return errors.New("Specify up to five sort fields.")
		}
		for _, v := range arr(sorts) {
			name, order, ok := strings.Cut(str(v), ":")
			if !c.field.MatchString(name) || ok && order != "asc" && order != "desc" {
				return errors.New("Invalid sort field or direction.")
			}
		}
	}
	c.limit = 10
	if v := a["limit"]; v != nil {
		c.limit = toInt(v, 0)
		if !integer(v) || c.limit < 1 || c.limit > 100 {
			return errors.New("Invalid limit.")
		}
	}
	c.limit = min(c.limit, maxRows)
	if v := a["offset"]; v != nil {
		c.offset = toInt(v, -1)
		if !integer(v) || c.offset < 0 || c.offset > 10000 {
			return errors.New("Invalid offset.")
		}
	}
	if a["vector"] != nil && !store.ValidVector(a["vector"]) {
		return errors.New("Expected a vector of up to 20,000 finite numbers.")
	}
	if a["vectorField"] != nil && (a["vector"] == nil || !c.field.MatchString(str(a["vectorField"]))) {
		return errors.New("Specify a vector and its field.")
	}
	return nil
}
func (c *call) newFields(v any) ([]any, error) {
	if v == nil {
		return nil, nil
	}
	if len(arr(v)) == 0 || len(arr(v)) > 100 {
		return nil, errors.New("Specify 1 to 100 fields.")
	}
	pattern := c.newField
	if pattern == nil {
		pattern = c.field
	}
	var fields []any
	seen := map[string]bool{}
	for _, item := range arr(v) {
		f := obj(item)
		name, kind := str(f["name"]), str(f["type"])
		if !only(f, "name", "type", "search", "sort", "filter", "facet", "optional") || !pattern.MatchString(name) || seen[name] || !slices.Contains([]string{"string", "string[]", "integer", "number", "boolean", "date"}, kind) {
			return nil, errors.New("Invalid or duplicate index field.")
		}
		seen[name] = true
		text := kind == "string" || kind == "string[]"
		row := object{"name": name, "type": kind}
		for _, key := range []string{"search", "sort", "filter", "facet", "optional"} {
			enabled := key == "search" && text
			if f[key] != nil {
				var ok bool
				enabled, ok = f[key].(bool)
				if !ok {
					return nil, errors.New("Field flags must be boolean.")
				}
			}
			row[key] = enabled
		}
		if flag(row["search"]) && !text || flag(row["sort"]) && kind == "string[]" {
			return nil, errors.New("Search is for text and sorting requires scalar fields.")
		}
		fields = append(fields, row)
	}
	return fields, nil
}
func (c *call) parse(tool string, data json.RawMessage, maxRows int) error {
	v, err := decode(data)
	a := obj(v)
	if err != nil || a == nil {
		return errors.New("Expected an argument object.")
	}
	c.tool = tool
	c.args = a
	if tool == list {
		if a["like"] != nil && !validText(str(a["like"]), 255) {
			return errors.New("Invalid name pattern.")
		}
		return nil
	}
	if !slices.Contains([]string{describe, query, get, index, remove, create, drop, settings}, tool) && !slices.Contains(c.tools, tool) {
		return refusal{"unknown-tool", "Unknown search tool."}
	}
	if tool == shared || tool == updateShared {
		return c.validate(c)
	}
	c.target = str(a["index"])
	if !c.validName(c.target) {
		return errors.New("Invalid index name.")
	}
	if !c.allowed(c.target) {
		return refusal{"not-listed", "This index is not available on the connection."}
	}
	switch tool {
	case describe:
		return nil
	case query:
		if err := c.parseQuery(maxRows); err != nil {
			return err
		}
	case get, remove:
		cap := min(100, maxRows)
		if tool == remove {
			cap = 1000
			c.op = "delete"
		} else if err := c.fields("fields", 100); err != nil {
			return err
		}
		ids := arr(a["ids"])
		if len(ids) == 0 {
			return errors.New("Provide document ids.")
		}
		if len(ids) > cap {
			return refusal{"too-many", "Too many document ids."}
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !c.checkID(id) || seen[fmt.Sprint(id)] {
				return errors.New("Invalid or duplicate document id.")
			}
			seen[fmt.Sprint(id)] = true
			if tool == remove {
				id = fmt.Sprint(id)
			}
			c.ids = append(c.ids, id)
		}
	case task:
		if !integer(a["task"]) || toInt(a["task"], -1) < 0 {
			return errors.New("Expected a nonnegative task id.")
		}
	case index:
		c.docs = arr(a["documents"])
		if len(c.docs) == 0 {
			return errors.New("Provide documents to index.")
		}
		if len(c.docs) > 100 {
			return refusal{"too-many", "Provide at most 100 documents."}
		}
		if len(raw(c.docs)) > 1<<20 {
			return refusal{"too-large", "One write is at most 1 MiB."}
		}
		switch a["mode"] {
		case nil, "replace":
			c.op = "upsert"
		case "merge":
			c.op = "merge"
		default:
			return errors.New("Choose replace or merge.")
		}
		if err := c.docsValid(c.idField); err != nil {
			return err
		}
	case create:
		c.op = "create"
		key := c.idField
		if key == "" {
			key = "id"
		}
		if a["primaryKey"] != nil {
			key = str(a["primaryKey"])
		}
		pattern := c.newField
		if pattern == nil {
			pattern = c.field
		}
		if !pattern.MatchString(key) {
			return errors.New("Invalid primaryKey.")
		}
		c.spec["primaryKey"] = key
		fields, err := c.newFields(a["fields"])
		if err != nil {
			return err
		}
		if len(fields) > 0 {
			c.spec["fields"] = fields
		}
	case drop:
		c.op = "drop"
	case settings:
		c.op = "settings"
		if len(obj(a["settings"])) == 0 {
			return errors.New("Specify a settings object.")
		}
		if len(raw(a["settings"])) > 65536 {
			return refusal{"too-large", "Settings exceed 64 KiB."}
		}
		c.spec["settings"] = a["settings"]
	case update:
		c.op = "relevance"
	}
	return c.validate(c)
}
