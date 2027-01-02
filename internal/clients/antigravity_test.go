package clients

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/platform"
)

func writeClientConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConnectAntigravity(t *testing.T) {
	const others = `{"mcpServers":{"other":{"serverUrl":"https://example.com/mcp","id":9876543210987654321}},"theme":"<dark>"}`
	for _, tt := range []struct {
		name, current, old string
		wantOld            bool
	}{
		{name: "new file"},
		{name: "empty file", current: "\n"},
		{name: "other servers", current: others},
		{name: "only the older file", old: others, wantOld: true},
		{name: "both files", current: others, old: others},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := isolatedClients(t)
			paths := platform.ClientPaths()
			want, untouched := paths.AntigravityConfig, paths.AntigravityOldConfig
			if tt.wantOld {
				want, untouched = untouched, want
			}
			if tt.current != "" {
				writeClientConfig(t, paths.AntigravityConfig, tt.current)
			}
			if tt.old != "" {
				writeClientConfig(t, paths.AntigravityOldConfig, tt.old)
			}
			before, _ := os.ReadFile(want)
			otherBefore, _ := os.ReadFile(untouched)

			dry := opts
			dry.DryRun = true
			preview, err := ConnectAntigravity(dry)
			if err != nil || preview.ConfigPath != want || !preview.DryRun {
				t.Fatalf("dry run: %+v %v", preview, err)
			}
			if raw, _ := os.ReadFile(want); string(raw) != string(before) || (before == nil && exists(filepath.Dir(want))) {
				t.Fatalf("the dry run changed %s: %s", want, raw)
			}

			for range 2 { // the second time changes nothing
				res, err := ConnectAntigravity(opts)
				if err != nil || res.Client != "antigravity" || res.ConfigPath != want || res.Preview != preview.Preview {
					t.Fatalf("connect: %+v %v", res, err)
				}
			}
			raw, err := os.ReadFile(want)
			if command, ok := graiJSONEntry(raw, "antigravity"); err != nil || !ok || command != opts.BinaryPath || string(raw) != preview.Preview {
				t.Fatalf("%s: %s %v", want, raw, err)
			}
			if strings.Contains(string(before), "other") && (!strings.Contains(string(raw), "9876543210987654321") ||
				!strings.Contains(string(raw), "https://example.com/mcp") || !strings.Contains(string(raw), `"<dark>"`)) {
				t.Fatalf("lost other values: %s", raw)
			}
			if after, _ := os.ReadFile(untouched); string(after) != string(otherBefore) || (otherBefore == nil && exists(untouched)) {
				t.Fatalf("changed %s: %s", untouched, after)
			}
		})
	}
}

func TestConnectAntigravityRefusesBrokenFiles(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	for _, broken := range []string{`{"mcpServers":{`, `[]`, `null`, `{"mcpServers":[]}`, "// mine\n{}"} {
		// The older file is fine, but Antigravity does not read it.
		writeClientConfig(t, paths.AntigravityConfig, broken)
		writeClientConfig(t, paths.AntigravityOldConfig, "{}")
		if _, err := ConnectAntigravity(opts); err == nil || !strings.Contains(err.Error(), paths.AntigravityConfig) {
			t.Errorf("connected with %q: %v", broken, err)
		}
		for path, want := range map[string]string{paths.AntigravityConfig: broken, paths.AntigravityOldConfig: "{}"} {
			if raw, err := os.ReadFile(path); err != nil || string(raw) != want {
				t.Errorf("changed %s from %q to %q: %v", path, want, raw, err)
			}
		}
	}
}

func TestConnectAntigravityCustomPath(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	opts.ConfigPath = filepath.Join(t.TempDir(), "custom.json")
	res, err := ConnectAntigravity(opts)
	if err != nil || res.ConfigPath != opts.ConfigPath || !regularFile(opts.ConfigPath) {
		t.Fatalf("custom path: %+v %v", res, err)
	}
	if exists(paths.AntigravityConfig) || exists(paths.AntigravityOldConfig) {
		t.Fatal("wrote a default file as well")
	}
}

// Antigravity moved its file. An entry that GRAI wrote into the older one stays
// there, so refresh and uninstall take care of both files.
func TestAntigravityEntriesInBothFiles(t *testing.T) {
	opts := isolatedClients(t)
	paths := platform.ClientPaths()
	writeClientConfig(t, paths.AntigravityOldConfig, `{"mcpServers":{"other":{"command":"keep"}}}`)
	if res, err := ConnectAntigravity(opts); err != nil || res.ConfigPath != paths.AntigravityOldConfig {
		t.Fatalf("older file: %+v %v", res, err)
	}
	writeClientConfig(t, paths.AntigravityConfig, "{}")
	if res, err := ConnectAntigravity(opts); err != nil || res.ConfigPath != paths.AntigravityConfig {
		t.Fatalf("newer file: %+v %v", res, err)
	}

	installed := createDummyBinary(t, t.TempDir(), "grai")
	res, err := Refresh(t.Context(), Options{HomeDir: opts.HomeDir, BinaryPath: installed, Run: (&fakeRunner{}).run})
	if err != nil || len(res.Updated) != 2 || len(res.Notes) != 0 {
		t.Fatalf("refresh: %+v %v", res, err)
	}
	both := []string{paths.AntigravityConfig, paths.AntigravityOldConfig}
	for _, path := range both {
		raw, _ := os.ReadFile(path)
		if command, ok := graiJSONEntry(raw, "antigravity"); !ok || command != installed {
			t.Fatalf("%s: %s", path, raw)
		}
	}

	opts.BinaryPath = installed
	notes, err := Disconnect(t.Context(), opts)
	if err != nil || len(notes) != 2 {
		t.Fatalf("disconnect: %v %v", notes, err)
	}
	for _, path := range both {
		if raw, err := os.ReadFile(path); err != nil || strings.Contains(string(raw), "grai") {
			t.Fatalf("GRAI is still in %s: %s %v", path, raw, err)
		}
	}
	if raw, _ := os.ReadFile(paths.AntigravityOldConfig); !strings.Contains(string(raw), `"keep"`) {
		t.Fatalf("lost another server: %s", raw)
	}
}
