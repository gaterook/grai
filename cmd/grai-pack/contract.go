package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/packages"
)

const contractPath = "cmd/grai-pack/testdata/contract.json"

// The key "type" pins its complete descriptor except tools. Each "type/name"
// pins one complete declaration, including risk and both default modes which
// the GPP definition hash omits. Use raw JSON so new fields are covered too.
func buildContract(idx packages.Index) (map[string]string, error) {
	digests := make(map[string]string)
	for _, a := range idx.Assets {
		if a.ID == "plugin-host" {
			continue
		}
		var m struct {
			Type  string
			Types []map[string]json.RawMessage
		}
		if err := json.Unmarshal(a.Manifest, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", a.ID, err)
		}
		if m.Type != "" && len(m.Types) == 0 {
			// A legacy single-type module declares its schema at the root.
			var desc map[string]json.RawMessage
			if err := json.Unmarshal(a.Manifest, &desc); err != nil {
				return nil, err
			}
			desc["id"] = desc["type"]
			delete(desc, "version")
			m.Types = append(m.Types, desc)
		}
		if len(m.Types) == 0 {
			return nil, fmt.Errorf("%s: missing connector types", a.ID)
		}
		for _, desc := range m.Types {
			var id string
			if json.Unmarshal(desc["id"], &id) != nil || id == "" || strings.Contains(id, "/") {
				return nil, fmt.Errorf("%s: invalid or duplicate connector %q", a.ID, id)
			}
			if slices.Contains(a.ExcludedTypes, id) {
				continue
			}
			if digests[id] != "" {
				return nil, fmt.Errorf("%s: duplicate connector %q", a.ID, id)
			}
			var tools []json.RawMessage
			if err := json.Unmarshal(desc["tools"], &tools); err != nil || len(tools) == 0 {
				return nil, fmt.Errorf("%s: invalid or empty tool list", id)
			}
			delete(desc, "tools")
			hash, err := canonical.SHA256Hex(desc)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
			digests[id] = hash
			for _, raw := range tools {
				var tool struct{ Name string }
				if json.Unmarshal(raw, &tool) != nil || strings.TrimSpace(tool.Name) == "" {
					return nil, fmt.Errorf("%s: missing tool name", id)
				}
				key := id + "/" + tool.Name
				if digests[key] != "" {
					return nil, fmt.Errorf("duplicate tool %q", key)
				}
				hash, err := canonical.SHA256Hex(raw)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", key, err)
				}
				digests[key] = hash
			}
		}
	}
	return digests, nil
}

func checkContract(idx packages.Index, write bool) error {
	got, err := buildContract(idx)
	if err != nil {
		return err
	}
	if write {
		// encoding/json emits map entries in sorted key order.
		raw, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(contractPath, append(raw, '\n'), 0644)
	}
	raw, err := os.ReadFile(contractPath)
	if err != nil {
		return err
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		return fmt.Errorf("%s: %w", contractPath, err)
	}
	for _, key := range slices.Sorted(maps.Keys(want)) {
		if hash, ok := got[key]; !ok {
			return fmt.Errorf("missing connector contract entry %q", key)
		} else if hash != want[key] {
			return fmt.Errorf("connector contract changed for %q", key)
		}
		delete(got, key)
	}
	if len(got) != 0 {
		return fmt.Errorf("unexpected connector contract entries %q", slices.Sorted(maps.Keys(got)))
	}
	return nil
}
