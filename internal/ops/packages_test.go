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

	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/store"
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
	sqlite, _ := idx.Driver("sqlite")
	if sqlite.ID != "go-sql" || sqlite.Platform == "" {
		t.Fatal("SQLite must use the shared Go worker")
	}
	// A leftover runtime setting from an upgrade must not disable native workers.
	t.Setenv("GRAI_RUNTIME_DIR", t.TempDir())
	var calls atomic.Int32
	fs := http.FileServer(http.Dir(root))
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
	err = eng.PrefetchConnector(ctx, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	const want = 1
	if calls.Load() != want {
		t.Fatalf("got %d downloads, want %d", calls.Load(), want)
	}
	cachedKind, activeKind := "postgres", "mysql"
	st, err := eng.ConnectorPackage(cachedKind)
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
	if st, err := eng.ConnectorPackage(activeKind); err != nil || st.State != "active" {
		t.Fatalf("active: %v,%v", st, err)
	}
	if host, ok := idx.Find("plugin-host"); ok && packages.Active(home, host) {
		t.Fatal("native worker started Java")
	}
	if st, _ := eng.ConnectorPackage("redis"); st.State != "missing" {
		t.Fatal("unrelated module activated")
	}
	write, err := eng.CallTool(ctx, ToolCallRequest{ClientName: "codex", Connection: "local-sqlite", ToolName: "sql_execute", Arguments: json.RawMessage(`{"connection":"local-sqlite","sql":"UPDATE notes SET body='approved' WHERE id=42"}`)})
	if err != nil || write.Approval == nil || write.Status != "pending" {
		t.Fatalf("expected a pending write: %+v %v", write, err)
	}
	ap, err := eng.DecideApproval(ctx, DecideApprovalRequest{IDOrHandle: write.Approval.ID, Decision: "approve", DigestPrefix: write.Approval.Digest[:10], Via: "app"})
	if err != nil || ap.Status != store.ApprovalStatusCompleted {
		t.Fatalf("approved write: %s %s %v", ap.Status, ap.ErrorText, err)
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var body string
	if err := db.QueryRow("SELECT body FROM notes WHERE id=42").Scan(&body); err != nil || body != "approved" {
		t.Fatalf("write did not persist: %q %v", body, err)
	}
	if chain, err := eng.VerifyAuditChain(ctx); err != nil || !chain.Valid {
		t.Fatalf("audit chain: %v %v", chain, err)
	}
}

func TestPackageAccess(t *testing.T) {
	root := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	if root == "" {
		t.Skip("set GRAI_TEST_PACKAGE_DIR and use -overlay from scripts/build.sh")
	}
	t.Setenv("GRAI_RUNTIME_DIR", "")
	t.Setenv("GRAI_NO_AUTO_UPDATE", "1")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	eng, err := Open(Config{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	var requests atomic.Int32
	fs := http.FileServer(http.Dir(root))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			if err := eng.RevokeClientGrant(ctx, "codex", "test", "during download"); err != nil {
				t.Errorf("revoke: %v", err)
			}
		}
		fs.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("GRAI_BASE_URL", srv.URL)
	path := filepath.Join(t.TempDir(), "access.db")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "access-db", Type: "sqlite", Env: "dev", Config: map[string]any{"connection": map[string]any{"file": path}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.TightenToolMode(ctx, "default", "access-db", "sql_execute", "OFF", "test", "disabled"); err != nil {
		t.Fatal(err)
	}
	call := ToolCallRequest{ClientName: "codex", Connection: "access-db", ToolName: "sql_execute", Arguments: json.RawMessage(`{"connection":"access-db","sql":"SELECT 1"}`)}
	if out, err := eng.CallTool(ctx, call); err != nil || out.Status != "denied" || requests.Load() != 0 {
		t.Fatalf("disabled call: %+v, requests %d, %v", out, requests.Load(), err)
	}
	call.ToolName = "sql_query"
	want := int32(2)
	if a, ok := eng.runtime.index.Driver("sqlite"); ok && a.Platform != "" {
		want = 1
	}
	if out, err := eng.CallTool(ctx, call); err != nil || out.Status != "denied" || !strings.Contains(out.Reason, "client access changed") || requests.Load() != want {
		t.Fatalf("revoked call: %+v, requests %d, %v", out, requests.Load(), err)
	}
}

// Only this test can replace production SQL descriptors with the read-only
// prototype. No release index or runtime setting can select that subset.
