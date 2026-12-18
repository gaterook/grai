package ops

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/packages"
)

func TestIdleHelpersKeepLocalProbesAndSkipSecrets(t *testing.T) {
	e := newTestEngine(t)
	// A minimal local descriptor, with no worker available.
	e.runtime = &RuntimeDiscovery{
		index: packages.Index{Assets: []packages.Asset{{ID: "prometheus"}}},
		ByType: map[string]ModuleInfo{
			"prometheus": {
				ModuleID: "prometheus",
				ConfigSchema: map[string]any{
					"properties": map[string]any{"url": map[string]any{"pattern": "^https?://"}},
				},
			},
		},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer server.Close()

	// Resolving this source would fail even before starting a connector.
	req := HelperRequest{
		Type:   "prometheus",
		Config: map[string]any{"url": strings.TrimPrefix(server.URL, "https://")},
		Secrets: map[string]any{
			"/auth/token": map[string]any{"source": "file", "path": filepath.Join(t.TempDir(), "missing")},
		},
	}
	ctx := t.Context()
	local, err := e.SuggestConnection(ctx, req)
	if err != nil || !local.Skipped || local.Fields["/url"].Value != server.URL {
		t.Fatalf("local probe on idle worker: %+v, %v", local, err)
	}
	req.Scope = "service"
	service, err := e.SuggestConnection(ctx, req)
	if err != nil || !service.Skipped || len(service.Fields) != 0 {
		t.Fatalf("service suggestions on idle worker: %+v, %v", service, err)
	}
	req.Type, req.Automatic = "postgres", true
	dbs, err := e.DiscoverDatabases(ctx, req)
	if err != nil || !dbs.Skipped {
		t.Fatalf("automatic discovery on idle worker: %+v, %v", dbs, err)
	}
}

func TestPackagedConnectorsManualHealthAndSuggestions(t *testing.T) {
	dir := os.Getenv("GRAI_TEST_PACKAGE_DIR")
	if dir == "" {
		t.Skip("set GRAI_TEST_PACKAGE_DIR and use -overlay from scripts/build.sh")
	}
	var requests atomic.Int32
	files := http.FileServer(http.Dir(dir))
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		files.ServeHTTP(w, r)
	}))
	defer mirror.Close()
	t.Setenv("GRAI_BASE_URL", mirror.URL)
	t.Setenv("GRAI_JAVA_BASE_URL", mirror.URL+"/unexpected-java")
	t.Setenv("GRAI_RUNTIME_DIR", "")
	e, err := Open(Config{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	if !e.runtime.managed() {
		t.Fatal("missing release overlay")
	}
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "health.sqlite")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	draft, err := e.CreateDraft(ctx, CreateDraftRequest{
		Name: "managed-sqlite", Type: "sqlite", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"file": path}},
	})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := e.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	id := saved.Connection.ID
	if h := e.CheckActiveConnectionsHealth(ctx)[id]; h.State != "idle" {
		t.Fatalf("automatic check on an idle connector: %+v", h)
	}
	req := HelperRequest{
		Type: "http", Scope: "local",
		Config: map[string]any{"baseUrls": []any{"https://api.anthropic.com"}, "auth": map[string]any{"type": "apiKeyHeader"}},
	}
	if res, err := e.SuggestConnection(ctx, req); err != nil || !res.Skipped {
		t.Fatalf("automatic suggestions: %+v, %v", res, err)
	}
	if requests.Load() != 0 || len(e.hosts.RunningHostIDs()) != 0 {
		t.Fatal("automatic helpers downloaded packages or started a worker")
	}
	if h := e.CheckAllConnectionsHealth(ctx)[id]; h.State != "healthy" {
		t.Fatalf("manual check on an idle connector: %+v", h)
	}
	req.StartConnector = true
	if res, err := e.SuggestConnection(ctx, req); err != nil || res.Skipped || res.Fields["/auth/headerName"].Value != "x-api-key" {
		t.Fatalf("explicit connector suggestions: %+v, %v", res, err)
	}
	sqlite, httpModule := e.runtime.ByType["sqlite"], e.runtime.ByType["http"]
	want := int32(2)
	if !e.nativeModule(&sqlite) || !e.nativeModule(&httpModule) {
		want++
	} // shared JVM host
	if requests.Load() != want {
		t.Fatalf("expected %d requests for SQL, HTTP and their dependencies, got %d", want, requests.Load())
	}
}
