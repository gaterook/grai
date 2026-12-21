package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/packages"
)

func TestCheckedInContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var hashes map[string]string
	if err := json.Unmarshal(raw, &hashes); err != nil {
		t.Fatal(err)
	}
	types, tools := 0, 0
	for key, digest := range hashes {
		sum, err := hex.DecodeString(digest)
		if err != nil || len(sum) != 32 {
			t.Fatalf("%s: invalid SHA-256 digest", key)
		}
		if id, name, ok := strings.Cut(key, "/"); ok {
			if name == "" || hashes[id] == "" {
				t.Fatalf("invalid tool entry %q", key)
			}
			tools++
		} else {
			types++
		}
	}
	if types != 52 || tools != 469 {
		t.Fatalf("got %d connector descriptors and %d tools", types, tools)
	}
}

func TestContractDrift(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(contractPath), 0755); err != nil {
		t.Fatal(err)
	}
	const second = `,{"name":"ping"}`
	const manifest = `{"types":[{"id":"db","capabilities":["prepare"],
		"configSchema":{"password":{"secret":true}},
		"policySchema":{"write":false},
		"tools":[{"name":"run","risk":{"writes":false},
			"defaultMode":"READ_ONLY","prodDefaultMode":"DENY",
			"inputSchema":{"limit":1},"outputSchema":{"type":"array"}}` + second + `]}]}`
	index := func(raw string) packages.Index {
		return packages.Index{Assets: []packages.Asset{
			{ID: "plugin-host"},
			{ID: "module", Manifest: json.RawMessage(raw)},
		}}
	}
	if err := checkContract(index(manifest), false); err == nil {
		t.Fatal("missing baseline was accepted")
	}
	if err := checkContract(index(manifest), true); err != nil {
		t.Fatal(err)
	}
	equivalent := strings.Replace(manifest, `"limit":1`, `"limit": 1.0`, 1)
	equivalent = strings.Replace(equivalent, second, "", 1)
	equivalent = strings.Replace(equivalent, `"tools":[`, `"tools":[{"name":"ping"},`, 1)
	if err := checkContract(index(equivalent), false); err != nil {
		t.Fatalf("reordered tools and equivalent JSON changed contract: %v", err)
	}
	for _, tc := range []struct{ name, old, new, key string }{
		{"removed tool", second, "", "db/ping"},
		{"added tool", second, second + `,{"name":"extra"}`, "db/extra"},
		{"duplicate tool", second, second + second, "db/ping"},
		{"secret", `"secret":true`, `"secret":false`, "db"},
		{"policy", `"write":false`, `"write":true`, "db"},
		{"capabilities", "prepare", "describe", "db"},
		{"input", `"limit":1`, `"limit":2`, "db/run"},
		{"output", "array", "object", "db/run"},
		{"risk", `"writes":false`, `"writes":true`, "db/run"},
		{"default", "READ_ONLY", "DENY", "db/run"},
		{"production default", "DENY", "READ_ONLY", "db/run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(manifest, tc.old, tc.new, 1)
			if err := checkContract(index(changed), false); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected contract rejection for %s, got %v", tc.key, err)
			}
		})
	}
	if err := checkContract(index(manifest), false); err != nil {
		t.Fatalf("checking drift modified the baseline: %v", err)
	}
}

func TestNativeRoutingContract(t *testing.T) {
	b, e := os.ReadFile("testdata/contract.json")
	var hashes map[string]string
	if e != nil || json.Unmarshal(b, &hashes) != nil {
		t.Fatal("missing contract")
	}
	kinds := map[string]bool{}
	pairs := 0
	for k := range hashes {
		kind, _, tool := strings.Cut(k, "/")
		if !tool {
			kinds[kind] = true
		} else if !jdbc(kind) {
			pairs++
		}
	}
	selection, e := allNativeTypes(kinds)
	if e != nil || pairs != 457 {
		t.Fatal(e, pairs)
	}
	libraries := map[string]string{}
	for _, kind := range strings.Split(selection, ",") {
		g, err := groupFor(kind)
		if err != nil {
			t.Fatal(err)
		}
		if old, ok := libraries[g.module]; ok && old != g.library {
			t.Fatalf("conflicting worker %s", g.module)
		}
		libraries[g.module] = g.library
	}
	if len(libraries) != 23 {
		t.Fatalf("expected 23 Go workers, got %d", len(libraries))
	}
	for _, kind := range []string{"duckdb", "h2", "msaccess", "mcp-server"} {
		if _, e := groupFor(kind); e == nil {
			t.Fatal(kind)
		}
	}
	for _, kind := range []string{"sqlite", "duckdb", "h2", "msaccess"} {
		delete(kinds, kind)
		if _, err := allNativeTypes(kinds); err == nil {
			t.Fatalf("accepted routing without %s", kind)
		}
		kinds[kind] = true
	}
}

func TestNativeDescriptorsAndDefaultRoutes(t *testing.T) {
	data, err := nativeDescriptors("../../workers/descriptors")
	if err != nil || len(data) != 49 {
		t.Fatal(len(data), err)
	}
	raw, err := os.ReadFile("testdata/contract.json")
	var contract map[string]string
	if err != nil || json.Unmarshal(raw, &contract) != nil {
		t.Fatal("missing contract")
	}
	idx := packages.Index{Assets: []packages.Asset{{ID: "plugin-host"}}}
	groups := map[string][]json.RawMessage{}
	for kind, desc := range data {
		g, err := groupFor(kind)
		if err != nil {
			t.Fatal(err)
		}
		groups[g.module] = append(groups[g.module], desc)
	}
	const target = "linux-arm64"
	for name, types := range groups {
		manifest, err := json.Marshal(map[string]any{"types": types})
		if err != nil {
			t.Fatal(err)
		}
		idx.Assets = append(idx.Assets, packages.Asset{ID: "go-" + name, Platform: target, Manifest: manifest})
	}
	got, err := buildContract(idx)
	if err != nil || len(got) != 49+457 {
		t.Fatal(err, len(got))
	}
	for key, digest := range got {
		if contract[key] != digest {
			t.Errorf("descriptor drift: %s", key)
		}
	}
	for _, id := range []string{"h2", "msaccess", "duckdb"} {
		idx.Assets = append(idx.Assets, packages.Asset{ID: id, Manifest: json.RawMessage(`{"types":[{"id":"` + id + `"}]}`)})
	}
	if err := checkRouting(idx, target); err != nil {
		t.Fatal(err)
	}
	if err := checkRouting(idx, "windows-amd64"); err == nil {
		t.Fatal("accepted a foreign platform")
	}
	idx.Assets[1].Platform = ""
	if err := checkRouting(idx, target); err == nil {
		t.Fatal("accepted an unrecognized JVM connector")
	}
	idx.Assets[1].Platform = target
	duck := &idx.Assets[len(idx.Assets)-1]
	duck.ID, duck.Platform = "go-duckdb", target
	if err := checkRouting(idx, target); err == nil {
		t.Fatal("accepted a native DuckDB worker")
	}
	*duck = idx.Assets[len(idx.Assets)-2]
	if err := checkRouting(idx, target); err == nil {
		t.Fatal("accepted duplicate JDBC packages")
	}
}
