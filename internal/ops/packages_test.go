package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/packages"
)

// Run with the packaged executable's overlay and its own distribution. This
// exercises the actual GPP stdio workers, including the default sandbox.
func TestPackagedConnectors(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	if root == "" {
		t.Skip("set GRAI_TEST_PACKAGE_DIR and use -overlay from scripts/build.sh")
	}
	idx := packages.Release()
	if len(idx.Assets) == 0 {
		t.Fatal("missing release overlay")
	}
	for _, pilot := range []bool{false, true} {
		label := "jdbc"
		if pilot {
			label = "go"
		}
		t.Run(label, func(t *testing.T) {
			t.Setenv("GRAI_RUNTIME_DIR", "")
			files := root
			if pilot {
				files = filepath.Join(root, "pilot")
			}
			var calls atomic.Int32
			fs := http.FileServer(http.Dir(files))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				fs.ServeHTTP(w, r)
			}))
			defer server.Close()
			t.Setenv("GRAI_BASE_URL", server.URL)
			t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
			home := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			eng, err := Open(Config{HomeDir: home})
			if err != nil {
				t.Fatal(err)
			}
			defer eng.Close(context.Background())
			var worker packages.Asset
			if pilot {
				worker = selectSQLPilot(t, eng, files)
			}
			types, cards := eng.ListConnectorTypes("")
			if len(types) < 53 || len(cards) < 124 {
				t.Fatalf("incomplete catalog %d, %d", len(types), len(cards))
			}
			for _, ct := range types {
				schema, err := eng.GetConnectorSchema(ct.Type)
				if err != nil || !schema.Available || len(schema.Schema) == 0 {
					t.Fatalf("missing schema for %s: %v", ct.Type, err)
				}
			}
			path := filepath.Join(t.TempDir(), "notes.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (42, 'hello')"); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "local-sqlite", Type: "sqlite", Env: "dev", Config: map[string]any{"connection": map[string]any{"file": path}}})
			if err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 0 {
				t.Fatal("listing or editing triggered download")
			}
			if pilot {
				err = packages.Prefetch(ctx, home, server.URL, worker)
			} else {
				err = eng.PrefetchConnector(ctx, "sqlite")
			}
			if err != nil {
				t.Fatal(err)
			}
			want := int32(2)
			if pilot {
				want = 1
			}
			if calls.Load() != want {
				t.Fatalf("got %d downloads, want %d", calls.Load(), want)
			}
			st, err := eng.ConnectorPackage("postgres")
			if err != nil || st.State != "cached" {
				t.Fatalf("shared package not cached: %v %v", st, err)
			}
			if len(eng.hosts.RunningHostIDs()) != 0 {
				t.Fatal("prefetch started a worker")
			}
			if _, err = os.Stat(filepath.Join(home, "packages", "active")); !os.IsNotExist(err) {
				t.Fatalf("prefetch activated packages: %v", err)
			}
			server.Close()
			test, err := eng.TestDraft(ctx, draft.ID)
			if err != nil || !test.OK {
				t.Fatalf("offline test failed: %v %+v", err, test.Error)
			}
			res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "test"})
			if err != nil || res.Status != "committed" {
				t.Fatalf("save: %v %s", err, res.Status)
			}
			for range 2 {
				read, err := eng.CallTool(ctx, ToolCallRequest{ClientName: "codex", Connection: "local-sqlite", ToolName: "sql_query", ReadOnlyCall: true, Arguments: json.RawMessage(`{"connection":"local-sqlite","sql":"SELECT id, body FROM notes"}`)})
				result, _ := json.Marshal(read)
				if err != nil || read.Status != "ok" || !strings.Contains(string(result), "hello") {
					t.Fatalf("query: %v %s", err, result)
				}
			}
			if st, err := eng.ConnectorPackage("mysql"); err != nil || st.State != "active" {
				t.Fatalf("active: %v,%v", st, err)
			}
			if host, ok := idx.Find("plugin-host"); pilot && ok && packages.Active(home, host) {
				t.Fatal("Go pilot started Java")
			}
			if st, _ := eng.ConnectorPackage("redis"); st.State != "missing" {
				t.Fatal("unrelated module activated")
			}
			if pilot {
				write, err := eng.CallTool(ctx, ToolCallRequest{ClientName: "codex", Connection: "local-sqlite", ToolName: "sql_execute", Arguments: json.RawMessage(`{"connection":"local-sqlite","sql":"DELETE FROM notes"}`)})
				if err == nil && write.Status == "ok" {
					t.Fatal("read-only pilot accepted a mutation")
				}
			}
		})
	}
}

// Only this test can replace production SQL descriptors with the read-only
// prototype. No release index or runtime setting can select that subset.
func selectSQLPilot(t *testing.T, eng *Engine, dir string) packages.Asset {
	t.Helper()
	d, home := eng.runtime, eng.homeDir
	b, err := os.ReadFile(filepath.Join(dir, "worker.json"))
	if err != nil {
		t.Fatal(err)
	}
	var worker packages.Asset
	if err := json.Unmarshal(b, &worker); err != nil || worker.ID != "go-sql" || packages.ActivePath(home, worker) == "" {
		t.Fatalf("invalid test worker: %v", err)
	}
	d.index.Assets = append(d.index.Assets[:len(d.index.Assets):len(d.index.Assets)], worker)
	var types []gpp.TypeTools
	if err := json.Unmarshal(worker.Manifest, &types); err != nil {
		t.Fatal(err)
	}
	if len(types) != 3 {
		t.Fatalf("incomplete SQL worker manifest")
	}
	for _, tt := range types {
		m, ok := d.ByType[tt.Type]
		if !ok || m.ModuleID != "sql" || len(tt.Tools) == 0 {
			t.Fatalf("unexpected SQL worker type %q", tt.Type)
		}
		m.ModuleID = worker.ID
		m.Version = d.index.Version
		m.Generation = worker.ID + "@" + d.index.Version
		m.JARPath = packages.ActivePath(home, worker)
		m.SHA256 = worker.RawSHA256
		m.ToolDefs = tt.Tools
		m.Capabilities = nil
		m.Manifest = nil
		d.ByType[tt.Type] = m
	}
	return worker
}
