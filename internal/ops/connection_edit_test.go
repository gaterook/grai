package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

func TestConnectionEditLifecycleAndAuditIntegrity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	eng := newTestEngine(t)

	// 1. Create an initial PostgreSQL dev connection with a stored encrypted password.
	initialPW := "InitialEditSecretPass_1234!"
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name: "orders-pg",
		Type: "postgres",
		Env:  "dev",
		Config: map[string]any{
			"connection": map[string]any{
				"host":     "127.0.0.1",
				"port":     5432,
				"database": "orders",
			},
			"credentials": map[string]any{
				"user": "app_ro",
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateDraft: %v", err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "/credentials/password", []byte(initialPW), "cli-direct"); err != nil {
		t.Fatalf("SetDraftSecretDirect: %v", err)
	}
	committed, err := eng.CommitDraft(ctx, CommitDraftRequest{
		DraftID:     draft.ID,
		DirectHuman: true,
		Actor:       "test-user",
	})
	if err != nil || committed.Connection == nil {
		t.Fatalf("CommitDraft: err=%v res=%+v", err, committed)
	}
	connID := committed.Connection.ID

	// 2. GetConnectionDetail returns zero-secret detail view with schema, tools, and secret metadata.
	det, err := eng.GetConnectionDetail(ctx, connID)
	if err != nil {
		t.Fatalf("GetConnectionDetail: %v", err)
	}
	detRaw, _ := json.Marshal(det)
	if strings.Contains(string(detRaw), initialPW) {
		t.Fatalf("SECURITY FAILURE: GetConnectionDetail leaked raw secret!")
	}
	if det.Name != "orders-pg" || det.Type != "postgres" || det.Env != "dev" || !det.Enabled {
		t.Fatalf("unexpected GetConnectionDetail metadata: %+v", det)
	}
	if len(det.Secrets) != 1 || det.Secrets[0].Field != "/credentials/password" || det.Secrets[0].Version != 1 {
		t.Fatalf("unexpected secret metadata: %+v", det.Secrets)
	}
	if len(det.Tools) == 0 {
		t.Fatalf("expected registered postgres tools in detail view")
	}

	// 3. ReplaceConnectionSecret increments version, preserves config, and returns metadata only.
	replacedPW := "ReplacedEditSecretPass_5678!"
	newMeta, err := eng.ReplaceConnectionSecret(ctx, connID, "/credentials/password", []byte(replacedPW), "loopback")
	if err != nil {
		t.Fatalf("ReplaceConnectionSecret: %v", err)
	}
	if newMeta.Version != 2 || newMeta.Field != "/credentials/password" || newMeta.Source != "loopback" {
		t.Fatalf("unexpected ReplaceConnectionSecret meta: %+v", newMeta)
	}
	pt, _, err := secretOfConnection(ctx, eng.Store(), connID, "/credentials/password")
	if err != nil {
		t.Fatalf("GetSecret after replace: %v", err)
	}
	if string(pt) != replacedPW {
		vault.ZeroBytes(pt)
		t.Fatalf("replaced secret mismatch")
	}
	vault.ZeroBytes(pt)

	// 4. ReplaceConnectionSecretFromSource supports file import cleanly.
	secFile := filepath.Join(t.TempDir(), "db.env")
	filePW := "FileImportedEditSecret_9012!"
	if err := os.WriteFile(secFile, []byte("PG_PASS="+filePW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileMeta, err := eng.ReplaceConnectionSecretFromSource(ctx, connID, "/credentials/password", EditSecretSource{
		Source:   "file",
		Path:     secFile,
		Selector: "dotenv",
		Key:      "PG_PASS",
	})
	if err != nil {
		t.Fatalf("ReplaceConnectionSecretFromSource: %v", err)
	}
	if fileMeta.Version != 3 {
		t.Fatalf("expected version 3 after file replace, got %d", fileMeta.Version)
	}

	// 5. SetConnectionToolMode & SetAllConnectionToolModes update tool modes and refuse illegal modes.
	tpView, err := eng.SetConnectionToolMode(ctx, connID, "sql_query", "APPROVAL")
	if err != nil {
		t.Fatalf("SetConnectionToolMode sql_query->APPROVAL: %v", err)
	}
	if tpView.Mode != "APPROVAL" {
		t.Fatalf("expected APPROVAL, got %q", tpView.Mode)
	}
	if _, err := eng.SetConnectionToolMode(ctx, connID, "sql_execute", "READ_ONLY"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput setting mutation tool sql_execute to READ_ONLY, got %v", err)
	}
	allTools, err := eng.SetAllConnectionToolModes(ctx, connID, "OFF")
	if err != nil {
		t.Fatalf("SetAllConnectionToolModes OFF: %v", err)
	}
	for _, tl := range allTools {
		if tl.Mode != "OFF" {
			t.Fatalf("expected all tools OFF, got %s=%s", tl.ToolName, tl.Mode)
		}
	}
	allTools, err = eng.SetAllConnectionToolModes(ctx, connID, "DEFAULT")
	if err != nil {
		t.Fatalf("SetAllConnectionToolModes DEFAULT: %v", err)
	}
	foundReadOnly := false
	for _, tl := range allTools {
		if tl.ToolName == "sql_query" && tl.Mode == "READ_ONLY" {
			foundReadOnly = true
		}
	}
	if !foundReadOnly {
		t.Fatalf("expected sql_query restored to READ_ONLY on DEFAULT")
	}

	// Set sql_execute to BYPASS on dev, then update connection env dev -> prod to verify PROD clamping!
	if _, err := eng.SetConnectionToolMode(ctx, connID, "sql_execute", "BYPASS"); err != nil {
		t.Fatalf("SetConnectionToolMode sql_execute->BYPASS: %v", err)
	}

	// 6. UpdateConnectionFromUI renames, switches to PROD (clamping BYPASS -> APPROVAL), keeps untouched secrets!
	updated, err := eng.UpdateConnectionFromUI(ctx, connID, UpdateConnectionRequest{
		Name: "orders-pg-prod",
		Env:  "prod",
		Config: map[string]any{
			"connection": map[string]any{
				"host":     "127.0.0.1",
				"port":     5433,
				"database": "orders_prod",
			},
			"credentials": map[string]any{
				"user": "app_prod",
			},
		},
	})
	if err != nil {
		t.Fatalf("UpdateConnectionFromUI: %v", err)
	}
	if updated.Name != "orders-pg-prod" || updated.Env != "prod" {
		t.Fatalf("unexpected updated connection: name=%q env=%q", updated.Name, updated.Env)
	}
	// Verify untouched secret survived update unchanged.
	ptAfter, metaAfter, err := secretOfConnection(ctx, eng.Store(), connID, "/credentials/password")
	if err != nil {
		t.Fatalf("GetSecret after UpdateConnectionFromUI: %v", err)
	}
	if string(ptAfter) != filePW || metaAfter.Version != 3 {
		vault.ZeroBytes(ptAfter)
		t.Fatalf("expected untouched secret preserved (v3), got v%d", metaAfter.Version)
	}
	vault.ZeroBytes(ptAfter)

	// Verify sql_execute was clamped stricter than BYPASS when moving to PROD.
	for _, tl := range updated.Tools {
		if tl.ToolName == "sql_execute" && tl.Mode == "BYPASS" {
			t.Fatalf("expected sql_execute to be clamped out of BYPASS when moving to PROD")
		}
	}

	// 7. DisableConnection & EnableConnection toggle state cleanly.
	disConn, err := eng.DisableConnection(ctx, connID, "test-user", "maintenance")
	if err != nil || disConn.Enabled {
		t.Fatalf("DisableConnection: err=%v enabled=%v", err, disConn.Enabled)
	}
	enConn, err := eng.EnableConnection(ctx, connID, "test-user", "done")
	if err != nil || !enConn.Enabled {
		t.Fatalf("EnableConnection: err=%v enabled=%v", err, enConn.Enabled)
	}

	// 8. Queue a pending approval on this connection, then DeleteConnection -> pending approval auto-denied,
	//    connection & secrets erased, audit history preserved, and audit hash chain stays valid!
	_, pendingAp, err := eng.RequestPolicyChange(ctx, RequestPolicyChangeRequest{
		ClientName:     "codex",
		Connection:     "orders-pg-prod",
		ToolName:       "sql_execute",
		ChangeType:     "policy_change",
		LimitsOverride: map[string]any{"rowLimit": 10},
		Reason:         "pending change before delete",
	})
	if err != nil {
		t.Fatalf("RequestPolicyChange: %v", err)
	}
	detWithPending, err := eng.GetConnectionDetail(ctx, connID)
	if err != nil || detWithPending.PendingApprovalsCount != 1 {
		t.Fatalf("expected PendingApprovalsCount=1, got %d (err=%v)", detWithPending.PendingApprovalsCount, err)
	}

	if err := eng.DeleteConnection(ctx, connID, "test-user"); err != nil {
		t.Fatalf("DeleteConnection: %v", err)
	}
	if _, err := eng.GetConnectionDetail(ctx, connID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteConnection, got %v", err)
	}
	apAfter, err := eng.GetApproval(ctx, pendingAp.ID)
	if err != nil {
		t.Fatalf("GetApproval after delete: %v", err)
	}
	if apAfter.Status != store.ApprovalStatusRejected {
		t.Fatalf("expected pending approval automatically REJECTED on DeleteConnection, got %s", apAfter.Status)
	}
	if _, err := eng.Store().GetSecretMeta(ctx, connID, "/credentials/password"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected secret deleted atomically, got %v", err)
	}

	chain, err := eng.VerifyAuditChain(ctx)
	if err != nil || !chain.Valid {
		t.Fatalf("expected valid audit chain after full edit & delete lifecycle, got err=%v chain=%+v", err, chain)
	}
}

func TestTestConnectionEditSQLiteDoesNotMutateStoredConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	eng := newTestEngine(t)
	if eng.javaPath == "" || eng.Runtime().PluginHostJar == "" {
		t.Skip("Java 25+ or plugin-host.jar unavailable")
	}

	dir := t.TempDir()
	db1 := filepath.Join(dir, "one.sqlite")
	db2 := filepath.Join(dir, "two.sqlite")
	for _, p := range []string{db1, db2} {
		db, err := sql.Open("sqlite", p)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY)`)
		_ = db.Close()
	}

	d, err := eng.CreateDraft(ctx, CreateDraftRequest{
		Name:   "edit-sqlite",
		Type:   "sqlite",
		Env:    "dev",
		Config: map[string]any{"connection": map[string]any{"file": db1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	connID := res.Connection.ID

	// Test unsaved edit pointing at db2 without saving!
	testRes, err := eng.TestConnectionEdit(ctx, connID, TestConnectionEditRequest{
		Env:    "stage",
		Config: map[string]any{"connection": map[string]any{"file": db2}},
	})
	if err != nil {
		t.Fatalf("TestConnectionEdit: %v", err)
	}
	if !testRes.OK {
		t.Fatalf("expected TestConnectionEdit OK for db2, got %+v", testRes)
	}

	// Verify stored connection STILL points to db1 and env="dev"!
	det, err := eng.GetConnectionDetail(ctx, connID)
	if err != nil {
		t.Fatal(err)
	}
	connSec, _ := det.Config["connection"].(map[string]any)
	if det.Env != "dev" || connSec["file"] != db1 {
		t.Fatalf("TestConnectionEdit mutated stored connection! env=%q file=%v", det.Env, connSec["file"])
	}
}

func TestLiveJVMSuggestAndDiscoverDatabasesAndSchemeProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	eng := newTestEngine(t)
	if eng.javaPath == "" || eng.Runtime().PluginHostJar == "" {
		t.Skip("Java 25+ or plugin-host.jar unavailable")
	}

	// 1. Live JVM SuggestConnection (local) on SQLite, PostgreSQL, HTTP, and SSH!
	for _, tc := range []struct {
		name string
		req  HelperRequest
	}{
		{
			name: "postgres-local",
			req:  HelperRequest{Type: "postgres", Env: "dev", Scope: "local", Config: map[string]any{}},
		},
		{
			name: "ssh-local",
			req:  HelperRequest{Type: "ssh", Env: "dev", Scope: "local", Config: map[string]any{}},
		},
		{
			name: "http-anthropic-local",
			req: HelperRequest{
				Type:  "http",
				Env:   "dev",
				Scope: "local",
				Config: map[string]any{
					"baseUrls": []any{"https://api.anthropic.com"},
					"auth":     map[string]any{"type": "apiKeyHeader"},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sugg, err := eng.SuggestConnection(ctx, tc.req)
			if err != nil {
				t.Fatalf("SuggestConnection(%s): %v", tc.name, err)
			}
			if sugg == nil || sugg.Fields == nil || sugg.Notes == nil {
				t.Fatalf("SuggestConnection(%s) returned nil map/slice: %+v", tc.name, sugg)
			}
			if tc.name == "http-anthropic-local" {
				// HttpSuggestions knows api.anthropic.com expects x-api-key header & anthropic-version note!
				hdr, ok := sugg.Fields["/auth/headerName"]
				if !ok || (hdr.Value != "x-api-key" && len(hdr.Options) == 0) {
					t.Fatalf("expected Anthropic x-api-key suggestion from live JVM http module, got %+v", sugg)
				}
			}
		})
	}

	// 2. Fast Go TLS/HTTP scheme probe (probeScheme) on live HTTPS and HTTP servers!
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsHostPort := strings.TrimPrefix(tlsSrv.URL, "https://")

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()
	plainHostPort := strings.TrimPrefix(plainSrv.URL, "http://")

	suggTLS, err := eng.SuggestConnection(ctx, HelperRequest{
		Type:   "prometheus",
		Env:    "dev",
		Scope:  "local",
		Config: map[string]any{"url": tlsHostPort},
	})
	if err != nil {
		t.Fatalf("SuggestConnection prometheus TLS probe: %v", err)
	}
	if f, ok := suggTLS.Fields["/url"]; !ok || f.Value != "https://"+tlsHostPort {
		t.Fatalf("expected https:// scheme probe suggestion for %s, got %+v", tlsHostPort, suggTLS)
	}

	suggHTTP, err := eng.SuggestConnection(ctx, HelperRequest{
		Type:   "prometheus",
		Env:    "dev",
		Scope:  "local",
		Config: map[string]any{"url": plainHostPort},
	})
	if err != nil {
		t.Fatalf("SuggestConnection prometheus HTTP probe: %v", err)
	}
	if f, ok := suggHTTP.Fields["/url"]; !ok || f.Value != "http://"+plainHostPort {
		t.Fatalf("expected http:// scheme probe suggestion for %s, got %+v", plainHostPort, suggHTTP)
	}

	// Also verify mcp-server scheme probe works without a JVM module!
	suggMCP, err := eng.SuggestConnection(ctx, HelperRequest{
		Type:   "mcp-server",
		Env:    "dev",
		Scope:  "local",
		Config: map[string]any{"connection": map[string]any{"transport": "streamable-http", "url": plainHostPort + "/mcp"}},
	})
	if err != nil {
		t.Fatalf("SuggestConnection mcp-server HTTP probe: %v", err)
	}
	if f, ok := suggMCP.Fields["/connection/url"]; !ok || f.Value != "http://"+plainHostPort+"/mcp" {
		t.Fatalf("expected http:// scheme probe for mcp-server, got %+v", suggMCP)
	}

	// 3. Live JVM DiscoverDatabases round-trip on SQLite (returns structured ok=false with sql.database message).
	dbFile := filepath.Join(t.TempDir(), "disc.sqlite")
	_ = os.WriteFile(dbFile, nil, 0o600)
	discRes, err := eng.DiscoverDatabases(ctx, HelperRequest{
		Type:   "sqlite",
		Env:    "dev",
		Config: map[string]any{"connection": map[string]any{"file": dbFile}},
	})
	if err != nil {
		t.Fatalf("DiscoverDatabases(sqlite): %v", err)
	}
	if discRes == nil || discRes.Databases == nil || discRes.Error == nil || discRes.Error.Code != "sql.database" {
		t.Fatalf("unexpected DiscoverDatabases(sqlite) result: %+v", discRes)
	}

	// 4. Live JVM DiscoverProjects round-trip on logs (non-gcp backend returns structured discovery-unavailable).
	projRes, err := eng.DiscoverProjects(ctx, HelperRequest{
		Type:   "logs",
		Env:    "dev",
		Config: map[string]any{"backend": "loki", "url": plainSrv.URL},
	})
	if err != nil {
		t.Fatalf("DiscoverProjects(logs): %v", err)
	}
	if projRes == nil || projRes.Projects == nil || projRes.OK || projRes.Error == nil {
		t.Fatalf("unexpected DiscoverProjects(logs/loki) result: %+v", projRes)
	}

	// 5. BrowseRemoteFiles strictly validates path constraints.
	for _, badPath := range []string{
		"",
		"relative/path",
		"../etc/passwd",
		"/var/log\x00evil",
		"/var/log\ninjection",
		"/" + strings.Repeat("a", 4096),
	} {
		if _, err := eng.BrowseRemoteFiles(ctx, HelperRequest{Type: "ssh-logs", Path: badPath}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for bad path %q (len=%d), got %v", badPath[:min(len(badPath), 32)], len(badPath), err)
		}
	}
}

func TestSanitizeSuggestionsBoundsAndSecretOmission(t *testing.T) {
	eng := newTestEngine(t)

	taint := mask.NewTaint()
	defer taint.Clear()
	canary := "CanarySuggestSecret_778899!"
	taint.Add(canary)

	fields := make(map[string]gpp.SuggestedField, 75)
	// Add 70 benign fields -> must cap at 64.
	for i := 0; i < 70; i++ {
		ptr := fmt.Sprintf("/field_%02d", i)
		opts := make([]gpp.SuggestedOption, 0, 210)
		if i == 0 {
			// Inject 205 options + 1 tainted option + 1 secret-rule option -> must omit secret options and cap at 200!
			opts = append(opts,
				gpp.SuggestedOption{Value: canary, Label: "leaked"},
				gpp.SuggestedOption{Value: "ghp_1234567890abcdef1234567890abcdef1234", Label: "gh"},
				gpp.SuggestedOption{Value: "safe-with-tainted-detail", Detail: "token=" + canary},
			)
			for j := 0; j < 205; j++ {
				opts = append(opts, gpp.SuggestedOption{Value: fmt.Sprintf("opt-%03d", j)})
			}
		} else {
			opts = append(opts, gpp.SuggestedOption{Value: "ok"})
		}
		fields[ptr] = gpp.SuggestedField{
			Options: opts,
			Value:   canary, // mutated -> must be cleared to ""!
			Source:  "local",
		}
	}
	// Declared secret field pointer must never be returned!
	fields["/credentials/password"] = gpp.SuggestedField{
		Options: []gpp.SuggestedOption{{Value: "not-allowed"}},
	}

	notes := make([]string, 0, 12)
	notes = append(notes, "Contains "+canary+" inside note")
	for i := 0; i < 11; i++ {
		notes = append(notes, fmt.Sprintf("note-%02d", i))
	}

	res := eng.sanitizeSuggestions(
		gpp.Suggestions{Fields: fields, Notes: notes},
		taint,
		map[string]struct{}{"/credentials/password": {}},
	)

	if len(res.Fields) > suggestMaxFields {
		t.Fatalf("expected <= %d fields, got %d", suggestMaxFields, len(res.Fields))
	}
	if _, leaked := res.Fields["/credentials/password"]; leaked {
		t.Fatalf("secret pointer /credentials/password must never be suggested")
	}
	f0 := res.Fields["/field_00"]
	if f0.Value != "" {
		t.Fatalf("expected tainted field Value omitted, got %q", f0.Value)
	}
	if len(f0.Options) != suggestMaxOptionsPerField {
		t.Fatalf("expected %d bounded clean options, got %d", suggestMaxOptionsPerField, len(f0.Options))
	}
	rawJSON, _ := json.Marshal(res)
	if strings.Contains(string(rawJSON), canary) || strings.Contains(string(rawJSON), "ghp_1234567890") {
		t.Fatalf("SECURITY FAILURE: secret leaked in SuggestResult JSON: %s", string(rawJSON))
	}
	if len(res.Notes) != suggestMaxNotes {
		t.Fatalf("expected %d bounded notes, got %d", suggestMaxNotes, len(res.Notes))
	}
	if !strings.Contains(res.Notes[0], mask.Mask) {
		t.Fatalf("expected canary masked inside note, got %q", res.Notes[0])
	}
}
