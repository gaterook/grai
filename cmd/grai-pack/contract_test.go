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
