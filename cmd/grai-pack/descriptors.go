package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gaterook/grai/internal/packages"
)

const descriptorDir = "workers/descriptors"

func jdbc(kind string) bool { return kind == "duckdb" || kind == "h2" || kind == "msaccess" }

// Only JDBC drivers supply their descriptors from a JAR. All
// other descriptors are reviewed source inputs, pinned by the same hashes as
// the original plugin manifests.
func nativeDescriptors(dir string) (map[string]json.RawMessage, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var desc struct{ ID string }
		kind := strings.TrimSuffix(filepath.Base(path), ".json")
		if json.Unmarshal(b, &desc) != nil || desc.ID != kind {
			return nil, fmt.Errorf("invalid native descriptor %s", path)
		}
		if _, err := groupFor(kind); err != nil {
			return nil, err
		}
		out[kind] = b
	}
	return out, nil
}

// Explicit maintenance operation against the independent, full JVM build.
// Snapshot the type descriptor only. Executable metadata, grants and the
// module entry point must never come from the reference distribution.
func exportDescriptors(root string) error {
	paths, err := filepath.Glob(filepath.Join(root, "modules", "*.jar"))
	if err != nil {
		return err
	}
	var idx packages.Index
	for _, path := range paths {
		if strings.HasPrefix(filepath.Base(path), "original-") {
			continue
		}
		raw, err := readManifest(path)
		if err != nil {
			return err
		}
		idx.Assets = append(idx.Assets, packages.Asset{Manifest: raw})
	}
	if err := checkContract(idx, false); err != nil {
		return err
	}
	if err := os.MkdirAll(descriptorDir, 0755); err != nil {
		return err
	}
	for _, a := range idx.Assets {
		var m struct{ Types []json.RawMessage }
		if err := json.Unmarshal(a.Manifest, &m); err != nil {
			return err
		}
		for _, raw := range m.Types {
			var desc struct{ ID string }
			if err := json.Unmarshal(raw, &desc); err != nil {
				return err
			}
			if jdbc(desc.ID) {
				continue
			}
			if _, err := groupFor(desc.ID); err != nil {
				return err
			}
			data, err := json.MarshalIndent(raw, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(descriptorDir, desc.ID+".json"), append(data, '\n'), 0644); err != nil {
				return err
			}
		}
	}
	return nil
}

// Check the exact routing as well as the contract. A full reference JAR or
// a wrong-platform worker in the release is a build failure.
func checkRouting(idx packages.Index, platform string) error {
	var hosts, java, workers, native int
	seen := map[string]bool{}
	for _, a := range idx.Assets {
		if seen[a.ID] {
			return fmt.Errorf("duplicate package %s", a.ID)
		}
		seen[a.ID] = true
		if a.ID == "plugin-host" && a.Platform == "" && len(a.Manifest) == 0 {
			hosts++
			continue
		}
		var m struct{ Types []struct{ ID string } }
		if json.Unmarshal(a.Manifest, &m) != nil || len(m.Types) == 0 {
			return fmt.Errorf("invalid package %s", a.ID)
		}
		if a.Platform == "" {
			if !jdbc(a.ID) || len(m.Types) != 1 || m.Types[0].ID != a.ID {
				return fmt.Errorf("unexpected JVM package %s", a.ID)
			}
			java++
			continue
		}
		workers++
		for _, t := range m.Types {
			g, e := groupFor(t.ID)
			if e != nil || a.ID != "go-"+g.module || a.Platform != platform {
				return fmt.Errorf("incorrect route for %s", t.ID)
			}
			native++
		}
	}
	if hosts != 1 || java != 3 || workers != 23 || native != 49 {
		return fmt.Errorf("expected 1 host, 3 JDBC modules and 23 workers for 49 Go types, got %d, %d, %d, %d", hosts, java, workers, native)
	}
	return nil
}
