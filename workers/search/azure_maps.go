package search

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

var azureETag = regexp.MustCompile(`^("[A-Za-z0-9._:-]{1,128}"|0x[0-9A-Fa-f]{1,64})$`)

func azureValidateMap(c *call) error {
	if c.spec["family"] != "synonyms" || !c.validName(str(c.spec["name"])) {
		return errors.New("Specify a valid Azure synonym map name.")
	}
	if c.spec["value"] == nil {
		return nil
	}
	v := obj(c.spec["value"])
	lines := strings.Split(str(v["synonyms"]), "\n")
	if !only(v, "format", "synonyms") || v["format"] != "solr" || len(lines) > 20000 {
		return errors.New("Expected a Solr synonym map with up to 20,000 rules.")
	}
	for _, line := range lines {
		if !azureRule(line) {
			return errors.New("Use one equivalence list or directed mapping per line with 2 to 20 nonempty terms.")
		}
	}
	return nil
}
func azureRule(line string) bool {
	if !bounded(line, 65536) || strings.HasPrefix(strings.TrimSpace(line), "#") {
		return false
	}
	start, terms, directed := 0, 1, false
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' {
			i++
			if i == len(line) {
				return false
			}
			continue
		}
		arrow := strings.HasPrefix(line[i:], "=>")
		if line[i] == ',' || arrow {
			if strings.TrimSpace(line[start:i]) == "" || terms >= 20 || arrow && directed {
				return false
			}
			if arrow {
				directed = true
				i++
			}
			start = i + 1
			terms++
		}
	}
	return terms >= 2 && strings.TrimSpace(line[start:]) != ""
}
func azureAssignments(c *call, fields []any, prefix string, depth int, used map[string]bool) error {
	if fields == nil || depth > 10 {
		return incomplete
	}
	seen := map[string]bool{}
	for _, item := range fields {
		f := obj(item)
		name, kind := str(f["name"]), str(f["type"])
		if !c.newField.MatchString(name) || seen[name] || strings.TrimSpace(kind) == "" {
			return incomplete
		}
		seen[name] = true
		if f["synonymMaps"] != nil && arr(f["synonymMaps"]) == nil {
			return incomplete
		}
		for _, link := range arr(f["synonymMaps"]) {
			if !c.validName(str(link)) {
				return incomplete
			}
			if link == c.spec["name"] {
				used[prefix+name] = true
			}
		}
		nested := arr(f["fields"])
		if (kind == "Edm.ComplexType" || kind == "Collection(Edm.ComplexType)") && len(nested) == 0 {
			return incomplete
		}
		if f["fields"] != nil {
			if err := azureAssignments(c, nested, prefix+name+"/", depth+1, used); err != nil {
				return err
			}
		}
	}
	return nil
}
func azureDigest(v any) string { return fmt.Sprintf("%x", sha256.Sum256(raw(v))) }

// Checking the independent service-wide count prevents partial inventories
// from hiding a reference to the synonym map in another index.
func azureInventory(c *call) ([]string, string, error) {
	stats, err := c.fetch("/servicestats" + azureAPI)
	n := obj(obj(obj(stats)["counters"])["indexesCount"])["usage"]
	if err != nil || !integer(n) || toInt(n, -1) < 0 {
		return nil, "", incomplete
	}
	data, err := c.fetch("/indexes" + azureAPI)
	indexes := arr(obj(data)["value"])
	if err != nil || indexes == nil || len(indexes) != toInt(n, -1) || obj(data)["@odata.nextLink"] != nil {
		return nil, "", incomplete
	}
	versions := map[string]string{}
	assignments := map[string][]string{}
	for _, item := range indexes {
		d := obj(item)
		name, tag := str(d["name"]), str(d["@odata.etag"])
		if !c.validName(name) || !azureETag.MatchString(tag) || versions[name] != "" || len(arr(d["fields"])) == 0 {
			return nil, "", incomplete
		}
		versions[name] = tag
		used := map[string]bool{}
		if err := azureAssignments(c, arr(d["fields"]), "", 0, used); err != nil {
			return nil, "", err
		}
		if len(used) > 0 {
			if !c.allowed(name) {
				return nil, "", outside
			}
			assignments[name] = slices.Sorted(maps.Keys(used))
		}
	}
	if len(assignments) == 0 && (!c.allIndexes() || c.azure != nil) {
		return nil, "", outside
	}
	return slices.Sorted(maps.Keys(assignments)), azureDigest(object{"versions": versions, "assignments": assignments}), nil
}
func azureMapPath(c *call) string { return "/synonymmaps('" + str(c.spec["name"]) + "')" + azureAPI }
func azureResolveMap(c *call) (bool, error) {
	if c.tool == updateShared && c.azure != nil {
		return false, errors.New("Changing a synonym map requires the service-wide admin API key.")
	}
	affected, digest, err := azureInventory(c)
	if err != nil {
		return false, err
	}
	if c.azure != nil {
		for _, name := range affected {
			n, err := c.fetch("/indexes('" + name + "')/docs/$count" + azureAPI)
			if err != nil || !integer(n) || toInt(n, -1) < 0 {
				return false, outside
			}
		}
	}
	tag, mode := "-", "plain"
	data, err := c.fetch(azureMapPath(c))
	var previous any
	if err == nil {
		d := obj(data)
		tag = str(d["@odata.etag"])
		_, ok := d["synonyms"].(string)
		if d["name"] != c.spec["name"] || d["format"] != "solr" || !ok || !azureETag.MatchString(tag) {
			return false, incomplete
		}
		previous = object{"format": "solr", "synonyms": d["synonyms"]}
		if d["encryptionKey"] != nil {
			mode = "encrypted"
		}
	} else if !errors.Is(err, httpFailure{404}) {
		return false, incomplete
	}
	if !c.allIndexes() || c.azure != nil {
		_, again, err := azureInventory(c)
		if err != nil || again != digest {
			return false, outside
		}
	}
	id := azureDigest([]any{c.conn.ID, c.conn.Version, c.base, c.spec["name"]})
	if err := c.snapshot(previous, affected, id+"|"+digest+"|"+tag+"|"+mode); err != nil {
		return false, err
	}
	if c.tool == updateShared {
		if mode == "encrypted" && c.spec["value"] != nil {
			return false, errors.New("Update the encrypted map in Azure to preserve its key and credentials.")
		}
		return eq(previous, c.spec["value"]), nil
	}
	return false, nil
}
func azureReadMap(c *call) (object, error) {
	if _, err := azureResolveMap(c); err != nil {
		return nil, err
	}
	return c.sharedRead(), nil
}
func azureMapRequest(c *call) (request, error) {
	parts := strings.Split(str(c.resolved["revision"]), "|")
	if len(parts) != 4 || c.azure != nil {
		return request{}, incomplete
	}
	r := request{method: "DELETE", url: c.base + azureMapPath(c), headers: http.Header{}}
	if parts[2] == "-" && c.spec["value"] != nil {
		r.headers.Set("If-None-Match", "*")
	} else if azureETag.MatchString(parts[2]) {
		r.headers.Set("If-Match", parts[2])
	} else {
		return request{}, incomplete
	}
	if v := obj(c.spec["value"]); v != nil {
		r.method = "PUT"
		r.headers.Set("Prefer", "return=representation")
		r.body = object{"name": c.spec["name"], "format": "solr", "synonyms": v["synonyms"]}
	}
	return r, nil
}
