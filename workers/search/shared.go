package search

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// Serialize the final recheck and write within a worker. Shared resources can
// affect indexes other than the one a caller would normally be allowed to use.
var sharedChanges sync.Mutex
var outside = errors.New("The connection cannot verify access to all affected indexes.")
var incomplete = errors.New("The service did not provide a complete inventory with an unrestricted credential.")

func (c *call) allIndexes() bool {
	patterns := stringsOf(c.cfg["indexes"])
	for _, p := range patterns {
		if strings.Trim(p, "*") == "" {
			return true
		}
	}
	return len(patterns) == 0
}
func (c *call) sharedArgs() error {
	a := c.args
	invalid := errors.New("Specify one shared resource by family and name. Set needs a complete value up to 64 KiB.")
	if !only(a, "connection", "family", "name", "action", "value", "note") || !validText(str(a["name"]), 255) || str(a["family"]) == "" {
		return invalid
	}
	c.spec = object{"family": a["family"], "name": a["name"]}
	if c.tool == updateShared {
		if !c.allIndexes() {
			return refusal{"not-listed", "Shared changes require access to all indexes."}
		}
		c.op = "shared"
		c.spec["action"] = a["action"]
		if a["action"] == "set" {
			if obj(a["value"]) == nil || len(raw(a["value"])) > 65536 {
				return invalid
			}
			c.spec["value"] = a["value"]
		} else if a["action"] != "delete" || has(a, "value") {
			return invalid
		}
	} else if has(a, "action") || has(a, "note") || has(a, "value") {
		return invalid
	}
	return nil
}
func (c *call) snapshot(previous any, indexes []string, revision string) error {
	if len(indexes) == 0 && !c.allIndexes() {
		return outside
	}
	for _, name := range indexes {
		if !c.validName(name) || !c.allowed(name) {
			return outside
		}
	}
	indexes = slices.Sorted(slices.Values(indexes))
	if indexes == nil {
		indexes = []string{}
	}
	c.resolved = object{"revision": revision, "previous": previous, "indexes": indexes}
	if len(raw(c.resolved)) > 65536 {
		return incomplete
	}
	return nil
}
func (c *call) sharedRead() object {
	out := maps.Clone(c.spec)
	out["value"] = c.resolved["previous"]
	out["affectedIndexes"] = c.resolved["indexes"]
	return out
}
func bounded(v any, max int) bool {
	if !validText(str(v), max) {
		return false
	}
	for _, r := range str(v) {
		if unicode.IsControl(r) || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return true
}

var typesSetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func typesSet(spec object) error {
	invalid := errors.New("Invalid Typesense synonym or curation set.")
	if spec["family"] != "synonyms" && spec["family"] != "curation" || !typesSetName.MatchString(str(spec["name"])) {
		return invalid
	}
	if spec["value"] == nil {
		return nil
	}
	value := obj(spec["value"])
	items := arr(value["items"])
	if !only(value, "items") || items == nil || len(items) > 100 || len(raw(value)) > 65536 {
		return invalid
	}
	seen := map[string]bool{}
	for _, v := range items {
		item := obj(v)
		id := str(item["id"])
		if !bounded(id, 128) || seen[id] {
			return invalid
		}
		seen[id] = true
		if spec["family"] == "synonyms" {
			terms := arr(item["synonyms"])
			if !only(item, "id", "root", "synonyms") || len(terms) == 0 || len(terms) > 64 {
				return invalid
			}
			for _, word := range terms {
				if !bounded(word, 256) {
					return invalid
				}
			}
			if has(item, "root") && item["root"] != "" && !bounded(item["root"], 256) {
				return invalid
			}
		} else if !typesCuration(item) {
			return invalid
		}
	}
	return nil
}
func typesCuration(item object) bool {
	rule := obj(item["rule"])
	if !only(item, "id", "rule", "includes", "excludes", "filter_curated_hits", "remove_matched_tokens", "stop_processing") || !only(rule, "query", "match") || !bounded(rule["query"], 256) || rule["match"] != "exact" && rule["match"] != "contains" {
		return false
	}
	if len(arr(item["includes"])) == 0 && len(arr(item["excludes"])) == 0 {
		return false
	}
	for _, k := range []string{"filter_curated_hits", "remove_matched_tokens", "stop_processing"} {
		if !optionalBool(item, k) {
			return false
		}
	}
	for _, k := range []string{"includes", "excludes"} {
		targets := arr(item[k])
		if has(item, k) && (targets == nil || len(targets) > 100) {
			return false
		}
		for _, target := range targets {
			t := obj(target)
			if !bounded(t["id"], 256) {
				return false
			}
			if k == "includes" {
				n := toInt(t["position"], -1)
				if !only(t, "id", "position") || n < 1 || n > 2147483647 {
					return false
				}
			} else if !only(t, "id") {
				return false
			}
		}
	}
	return true
}
func typesResource(c *call) string {
	if c.spec["family"] == "synonyms" {
		return "synonym_sets"
	}
	return "curation_sets"
}
func typesSetPath(c *call) string { return "/" + typesResource(c) + "/" + str(c.spec["name"]) }
func typesVerifyKey(c *call) error {
	key, err := c.credentials(false, "/apiKey")
	if err != nil || len(key) < 4 {
		return incomplete
	}
	for _, r := range key[:4] {
		if r < 33 || r >= 127 {
			return incomplete
		}
	}
	data, err := c.fetch("/keys")
	keys := arr(obj(data)["keys"])
	if err != nil || keys == nil || len(keys) > 10000 {
		return incomplete
	}
	matched := false
	for _, v := range keys {
		row := obj(v)
		prefix := str(row["value_prefix"])
		if prefix == "" || len(prefix) > 4 || arr(row["collections"]) == nil {
			return incomplete
		}
		if prefix != key[:4] {
			continue
		}
		matched = true
		if !slices.Contains(stringsOf(row["collections"]), "*") || !slices.ContainsFunc(stringsOf(row["actions"]), func(a string) bool { return a == "*" || a == "documents:*" || a == "documents:search" }) {
			return incomplete
		}
	}
	if !matched {
		data, err := c.fetch("/health_with_rusage")
		if err != nil || !flag(obj(data)["ok"]) {
			return incomplete
		}
	}
	return nil
}

type inventory struct{ names, affected []string }

func typesInventory(c *call) (inventory, error) {
	inv := inventory{}
	if err := typesVerifyKey(c); err != nil {
		return inv, err
	}
	data, err := c.fetch("/collections")
	if err != nil || arr(data) == nil || len(arr(data)) > 10000 {
		return inv, incomplete
	}
	seen := map[string]bool{}
	for _, item := range arr(data) {
		collection := obj(item)
		name := str(collection["name"])
		sets := arr(collection[typesResource(c)])
		if !bounded(name, 512) || seen[name] || sets == nil {
			return inv, incomplete
		}
		seen[name] = true
		inv.names = append(inv.names, name)
		linked := false
		for _, v := range sets {
			if !bounded(v, 512) {
				return inv, incomplete
			}
			if v == c.spec["name"] {
				linked = true
			}
		}
		if linked {
			if !c.allowed(name) {
				return inv, outside
			}
			inv.affected = append(inv.affected, name)
		}
	}
	if len(inv.affected) == 0 && !c.allIndexes() {
		return inv, outside
	}
	slices.Sort(inv.names)
	slices.Sort(inv.affected)
	return inv, nil
}
func typesClean(v any) object {
	copy, _ := decode(raw(v))
	for _, item := range arr(obj(copy)["items"]) {
		rule := obj(obj(item)["rule"])
		for _, k := range []string{"stem", "synonyms"} {
			if rule[k] == false {
				delete(rule, k)
			}
		}
	}
	return obj(copy)
}
func typesResolveSet(c *call) (bool, error) {
	inv, err := typesInventory(c)
	if err != nil {
		return false, err
	}
	current, err := c.fetch(typesSetPath(c))
	var previous any
	if err == nil {
		data := obj(current)
		if !only(data, "name", "items") || data["name"] != c.spec["name"] || arr(data["items"]) == nil || len(arr(data["items"])) > 100 {
			return false, incomplete
		}
		previous = object{"items": data["items"]}
	} else if !errors.Is(err, httpFailure{404}) {
		return false, incomplete
	}
	if !c.allIndexes() {
		second, err := typesInventory(c)
		if err != nil || !slices.Equal(second.names, inv.names) || !slices.Equal(second.affected, inv.affected) {
			return false, outside
		}
	}
	revision := fmt.Sprintf("%x", sha256.Sum256(raw(object{"family": c.spec["family"], "name": c.spec["name"], "value": previous, "indexes": inv.affected})))
	if previous != nil {
		known := maps.Clone(c.spec)
		known["value"] = typesClean(previous)
		if typesSet(known) != nil {
			revision += ":extended"
		}
	}
	if err := c.snapshot(previous, inv.affected, revision); err != nil {
		return false, err
	}
	if c.tool == shared {
		return false, nil
	}
	if eq(previous, c.spec["value"]) {
		return true, nil
	}
	if c.spec["value"] != nil {
		if strings.HasSuffix(revision, ":extended") {
			return false, errors.New("Replacement would discard unsupported set options.")
		}
		projected, _ := decode(raw(c.spec["value"]))
		for _, v := range arr(obj(projected)["items"]) {
			item := obj(v)
			if rule := obj(item["rule"]); rule != nil {
				for key, def := range (object{"includes": []string{}, "excludes": []string{}, "filter_curated_hits": false, "remove_matched_tokens": false, "stop_processing": true}) {
					if !has(item, key) {
						item[key] = def
					}
				}
				rule["stem"] = false
				rule["synonyms"] = false
			} else if !has(item, "root") {
				item["root"] = ""
			}
		}
		check := maps.Clone(c.resolved)
		check["previous"] = projected
		if len(raw(check)) > 65536 {
			return false, incomplete
		}
	}
	return false, nil
}
func typesReadSet(c *call) (object, error) {
	if _, err := typesResolveSet(c); err != nil {
		return nil, err
	}
	return c.sharedRead(), nil
}
func typesConfirmSet(c *call, result object) (object, error) {
	unknown := errors.New("Typesense did not confirm the set change. Read its state before retrying.")
	if result["name"] != c.spec["name"] {
		return nil, unknown
	}
	if c.spec["value"] != nil {
		items := arr(typesClean(result)["items"])
		requested := arr(obj(c.spec["value"])["items"])
		if items == nil || len(items) != len(requested) {
			return nil, unknown
		}
		found := map[string]object{}
		for _, item := range items {
			found[str(obj(item)["id"])] = obj(item)
		}
		for _, item := range requested {
			received := found[str(obj(item)["id"])]
			for k, v := range obj(item) {
				if !eq(received[k], v) {
					return nil, unknown
				}
			}
		}
	}
	return object{"applied": true, "deleted": c.spec["value"] == nil}, nil
}
