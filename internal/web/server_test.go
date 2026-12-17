package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/vault"
)

func TestLoopbackServerAuthCSRFTicketsAndWebCryptoSave(t *testing.T) {
	ctx := context.Background()
	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	defer eng.Close(ctx)

	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	defer srv.Close(ctx)

	if srv.Port() != 0 {
		t.Fatalf("expected server to start lazily (port 0 before EnsureStarted), got %d", srv.Port())
	}

	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatalf("EnsureStarted: %v", err)
	}
	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") || srv.Port() == 0 {
		t.Fatalf("unexpected loopback URL %q port %d", baseURL, srv.Port())
	}

	// 1. Unauthenticated API call must return 401.
	resp, err := http.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session cookie, got %d", resp.StatusCode)
	}

	// 2. Authenticate via ticket entry /t/<ticketId> and capture session cookie + CSRF token.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	ft, err := eng.CreateFormTicket(ctx, "codex", "connection-form", "postgres", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ticketURL, err := srv.TicketURL(ft.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	tResp, err := client.Get(ticketURL)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(tResp.Body)
	tResp.Body.Close()
	if tResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /t/<ticket>, got %d", tResp.StatusCode)
	}
	if !strings.Contains(string(bodyBytes), "grai-bootstrap") {
		t.Fatalf("expected grai-bootstrap JSON in loopback HTML")
	}

	// 3. GET /api/status succeeds with session cookie.
	stResp, err := client.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/status with cookie, got %d", stResp.StatusCode)
	}

	// 4. POST /api/drafts/save WITHOUT X-GRAI-CSRF must return 403.
	reqNoCSRF, _ := http.NewRequest(http.MethodPost, baseURL+"/api/drafts/save", bytes.NewReader([]byte(`{}`)))
	noCSRFResp, err := client.Do(reqNoCSRF)
	if err != nil {
		t.Fatal(err)
	}
	noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", noCSRFResp.StatusCode)
	}

	// 5. POST /api/drafts/save WITH X-GRAI-CSRF and WebCrypto-encrypted secret envelope saves directly!
	env, err := vault.EncryptWidgetEnvelopeJWK(ft.EphemeralPublicKey, ft.Ticket, "/credentials/password", []byte("LoopbackWebCryptoPass!"))
	if err != nil {
		t.Fatal(err)
	}
	savePayload, _ := json.Marshal(map[string]any{
		"name":     "pg-web",
		"type":     "postgres",
		"env":      "dev",
		"endpoint": "default",
		"ticket":   ft.Ticket,
		"config": map[string]any{
			"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "app"},
		},
		"secrets": map[string]any{
			"/credentials/password": map[string]any{
				"source":   "encrypted_envelope",
				"envelope": env,
			},
		},
	})
	reqSave, _ := http.NewRequest(http.MethodPost, baseURL+"/api/drafts/save", bytes.NewReader(savePayload))
	reqSave.Header.Set("Content-Type", "application/json")
	reqSave.Header.Set(csrfHeaderName, srv.csrfToken)
	saveResp, err := client.Do(reqSave)
	if err != nil {
		t.Fatal(err)
	}
	saveBody, _ := io.ReadAll(saveResp.Body)
	saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/drafts/save, got %d: %s", saveResp.StatusCode, string(saveBody))
	}

	// Verify secret decrypted in vault matches and connection exists.
	detail, err := eng.DescribeConnection(ctx, "pg-web")
	if err != nil {
		t.Fatalf("DescribeConnection: %v", err)
	}
	pt, _, err := eng.Store().GetSecret(ctx, detail.ID, "/credentials/password")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	defer vault.ZeroBytes(pt)
	if string(pt) != "LoopbackWebCryptoPass!" {
		t.Fatalf("secret mismatch: got %q", string(pt))
	}

	// 6. Test approval decide via loopback API.
	card, ap, err := eng.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
		ClientName: "codex",
		Connection: "pg-web",
		ToolName:   "sql_execute",
		ChangeType: "bypass",
		TempBypassMinutes: 15,
		Reason:     "temporary migration window",
	})
	if err != nil {
		t.Fatalf("RequestPolicyChange: %v", err)
	}
	decideBody, _ := json.Marshal(map[string]any{
		"decision": "approve",
		"digest":   card.Digest[:10],
		"comment":  "approved in test",
	})
	reqDecide, _ := http.NewRequest(http.MethodPost, baseURL+"/api/approvals/"+ap.ID+"/decide", bytes.NewReader(decideBody))
	reqDecide.Header.Set("Content-Type", "application/json")
	reqDecide.Header.Set(csrfHeaderName, srv.csrfToken)
	decResp, err := client.Do(reqDecide)
	if err != nil {
		t.Fatal(err)
	}
	decBytes, _ := io.ReadAll(decResp.Body)
	decResp.Body.Close()
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on approval decide, got %d: %s", decResp.StatusCode, string(decBytes))
	}
	if !strings.Contains(string(decBytes), `"status":"completed"`) {
		t.Fatalf("expected completed status in approval response, got %s", string(decBytes))
	}

	// 7. Verify /approvals?token=... renders the interactive approval queue directly (queueMode=true)
	// and /t/<ticket> for an approval also includes pendingQueue!
	_, apPending, err := eng.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
		ClientName: "codex",
		Connection: "pg-web",
		ToolName:   "sql_execute",
		ChangeType: "policy_change",
		Reason:     "test queue rendering",
	})
	if err != nil {
		t.Fatalf("RequestPolicyChange #2: %v", err)
	}
	approvalsURL, err := srv.ApprovalsURL()
	if err != nil {
		t.Fatalf("ApprovalsURL: %v", err)
	}
	qResp, err := client.Get(approvalsURL)
	if err != nil {
		t.Fatalf("GET /approvals: %v", err)
	}
	qBodyBytes, _ := io.ReadAll(qResp.Body)
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /approvals, got %d", qResp.StatusCode)
	}
	qBody := string(qBodyBytes)
	if !strings.Contains(qBody, `"queueMode":true`) || !strings.Contains(qBody, `"pendingQueue"`) || !strings.Contains(qBody, apPending.ID) {
		t.Fatalf("expected /approvals to render interactive approval-card queue with %s, got snippet: %s", apPending.ID, qBody[:min(len(qBody), 400)])
	}

	apTicket, err := eng.CreateFormTicket(ctx, "codex", "approval", apPending.ID, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateFormTicket approval: %v", err)
	}
	apURL, err := srv.TicketURL(apTicket.Ticket)
	if err != nil {
		t.Fatalf("TicketURL: %v", err)
	}
	apResp, err := client.Get(apURL)
	if err != nil {
		t.Fatalf("GET /t/approval: %v", err)
	}
	apBodyBytes, _ := io.ReadAll(apResp.Body)
	apResp.Body.Close()
	if apResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /t/approval, got %d", apResp.StatusCode)
	}
	if !strings.Contains(string(apBodyBytes), `"pendingQueue"`) || !strings.Contains(string(apBodyBytes), `"action-banner"`) {
		t.Fatalf("expected /t/approval to include pendingQueue and action-banner")
	}
}

func TestIntegrationIconsAndHealthEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	defer eng.Close(ctx)

	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	defer srv.Close(ctx)

	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatalf("EnsureStarted: %v", err)
	}

	// 1. Static vendor icon endpoint returns 200 with SVG content type & public cache header without requiring cookie.
	iconResp, err := http.Get(baseURL + "/assets/integrations/mongodb.svg")
	if err != nil {
		t.Fatalf("GET mongodb.svg: %v", err)
	}
	iconBytes, _ := io.ReadAll(iconResp.Body)
	iconResp.Body.Close()
	if iconResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for mongodb.svg, got %d", iconResp.StatusCode)
	}
	if !strings.Contains(iconResp.Header.Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected image/svg+xml, got %q", iconResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(iconResp.Header.Get("Cache-Control"), "max-age=86400") {
		t.Fatalf("expected cache-control max-age=86400, got %q", iconResp.Header.Get("Cache-Control"))
	}
	if len(iconBytes) == 0 || !strings.Contains(string(iconBytes), "<svg") {
		t.Fatalf("expected SVG body for mongodb.svg")
	}

	// 2. Path traversal and non-image files are rejected with 404.
	for _, badPath := range []string{
		"/assets/integrations/..%2Fgw-kit.css",
		"/assets/integrations/..%2F..%2Fetc%2Fpasswd",
		"/assets/integrations/SOURCES.md",
		"/assets/integrations/nonexistent.svg",
	} {
		badResp, err := http.Get(baseURL + badPath)
		if err != nil {
			t.Fatalf("GET %s: %v", badPath, err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", badPath, badResp.StatusCode)
		}
	}

	// 3. Authenticate a loopback browser client.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	consoleURL, err := srv.ConsoleURL()
	if err != nil {
		t.Fatal(err)
	}
	cResp, err := client.Get(consoleURL)
	if err != nil {
		t.Fatal(err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on console URL, got %d", cResp.StatusCode)
	}

	// 4. Create a live SQLite connection and an unreachable MCP connection.
	dbPath := filepath.Join(t.TempDir(), "web-health.sqlite")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d1, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
		Name:   "web-sqlite",
		Type:   "sqlite",
		Env:    "dev",
		Config: map[string]any{"connection": map[string]any{"file": dbPath}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d1.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}

	d2, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
		Name: "web-dead-mcp",
		Type: "mcp-server",
		Env:  "dev",
		Config: map[string]any{
			"connection": map[string]any{"transport": "streamable-http", "url": "http://127.0.0.1:1/mcp"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d2.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// 5. POST /api/connections/health checks all connections and returns health map + enriched connections list.
	reqAll, _ := http.NewRequest(http.MethodPost, baseURL+"/api/connections/health", bytes.NewReader([]byte(`{}`)))
	reqAll.Header.Set("Content-Type", "application/json")
	reqAll.Header.Set(csrfHeaderName, srv.csrfToken)
	allResp, err := client.Do(reqAll)
	if err != nil {
		t.Fatalf("POST /api/connections/health: %v", err)
	}
	allBody, _ := io.ReadAll(allResp.Body)
	allResp.Body.Close()
	if allResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/connections/health, got %d: %s", allResp.StatusCode, string(allBody))
	}
	var allDoc struct {
		Health      map[string]ops.ConnectionHealth `json:"health"`
		Connections []ops.ConnectionSummary         `json:"connections"`
	}
	if err := json.Unmarshal(allBody, &allDoc); err != nil {
		t.Fatalf("decode /api/connections/health: %v", err)
	}
	if len(allDoc.Connections) != 2 {
		t.Fatalf("expected 2 connections, got %d", len(allDoc.Connections))
	}
	if h2, ok := allDoc.Health[c2.Connection.ID]; !ok || h2.State != "unhealthy" {
		t.Fatalf("expected web-dead-mcp unhealthy, got %+v", h2)
	}

	// 6. POST /api/connections/{id}/health checks single connection cleanly.
	reqOne, _ := http.NewRequest(http.MethodPost, baseURL+"/api/connections/"+c1.Connection.ID+"/health", bytes.NewReader([]byte(`{}`)))
	reqOne.Header.Set("Content-Type", "application/json")
	reqOne.Header.Set(csrfHeaderName, srv.csrfToken)
	oneResp, err := client.Do(reqOne)
	if err != nil {
		t.Fatalf("POST /api/connections/{id}/health: %v", err)
	}
	oneBody, _ := io.ReadAll(oneResp.Body)
	oneResp.Body.Close()
	if oneResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/connections/{id}/health, got %d: %s", oneResp.StatusCode, string(oneBody))
	}
	var oneDoc struct {
		Health     ops.ConnectionHealth  `json:"health"`
		Connection ops.ConnectionSummary `json:"connection"`
	}
	if err := json.Unmarshal(oneBody, &oneDoc); err != nil {
		t.Fatalf("decode single health response: %v", err)
	}
	if oneDoc.Connection.IconURL != "/assets/integrations/sqlite.svg" {
		t.Fatalf("expected sqlite iconUrl, got %q", oneDoc.Connection.IconURL)
	}
	if eng.Runtime().PluginHostJar != "" && oneDoc.Health.State != "healthy" {
		t.Fatalf("expected live SQLite healthy, got %+v", oneDoc.Health)
	}
}

func TestActivityDetailEndpointAllowedBlockedAndError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	eng, err := ops.Open(ops.Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	defer eng.Close(ctx)

	if eng.Runtime().PluginHostJar == "" {
		t.Skip("plugin-host.jar unavailable")
	}

	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	defer srv.Close(ctx)

	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatal(err)
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	consoleURL, err := srv.ConsoleURL()
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := client.Get(consoleURL); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}

	// Stage a live SQLite connection.
	dbPath := filepath.Join(t.TempDir(), "web-act.sqlite")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
		Name:   "act-sqlite",
		Type:   "sqlite",
		Env:    "dev",
		Config: map[string]any{"connection": map[string]any{"file": dbPath}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"}); err != nil {
		t.Fatal(err)
	}

	// 1. Allowed query
	if _, err := eng.CallTool(ctx, ops.ToolCallRequest{
		ClientName:   "codex",
		Connection:   "act-sqlite",
		ToolName:     "sql_query",
		Arguments:    json.RawMessage(`{"connection":"act-sqlite","sql":"SELECT 9001 AS answer"}`),
		ReadOnlyCall: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Blocked query (OFF mode)
	if _, err := eng.TightenToolMode(ctx, "default", "act-sqlite", "sql_execute", "OFF", "test", "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CallTool(ctx, ops.ToolCallRequest{
		ClientName: "codex",
		Connection: "act-sqlite",
		ToolName:   "sql_execute",
		Arguments:  json.RawMessage(`{"connection":"act-sqlite","sql":"DROP TABLE nope"}`),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Errored query
	if _, err := eng.CallTool(ctx, ops.ToolCallRequest{
		ClientName:   "codex",
		Connection:   "act-sqlite",
		ToolName:     "sql_query",
		Arguments:    json.RawMessage(`{"connection":"act-sqlite","sql":"SELECT * FROM missing_tbl_web"}`),
		ReadOnlyCall: true,
	}); err != nil {
		t.Fatal(err)
	}

	// GET /api/activity returns enriched rows with iconUrl & summaryReason.
	actResp, err := client.Get(baseURL + "/api/activity")
	if err != nil {
		t.Fatal(err)
	}
	actBytes, _ := io.ReadAll(actResp.Body)
	actResp.Body.Close()
	if actResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/activity status %d: %s", actResp.StatusCode, string(actBytes))
	}
	var rep ops.ActivityReport
	if err := json.Unmarshal(actBytes, &rep); err != nil {
		t.Fatal(err)
	}

	var gotAllowed, gotBlocked, gotError, gotSetup bool
	for _, item := range rep.Items {
		u := baseURL + "/api/activity/" + strings.TrimSpace(jsonNumber(item.ID)) + "?kind=" + item.Kind
		detResp, err := client.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		detBytes, _ := io.ReadAll(detResp.Body)
		detResp.Body.Close()
		if detResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status %d: %s", u, detResp.StatusCode, string(detBytes))
		}
		var det ops.ActivityDetail
		if err := json.Unmarshal(detBytes, &det); err != nil {
			t.Fatal(err)
		}
		if item.Kind == "setup_change" {
			gotSetup = true
			if det.SetupDetail == nil || det.SetupDetail.What == "" {
				t.Fatalf("expected setupDetail for setup_change: %+v", det)
			}
			continue
		}
		switch det.Outcome {
		case "allowed":
			gotAllowed = true
			if !strings.Contains(det.ActionText, "SELECT 9001") || !strings.Contains(det.ResultPreview, "9001") {
				t.Fatalf("unexpected allowed detail: %+v", det)
			}
		case "denied":
			gotBlocked = true
			if !strings.Contains(det.ActionText, "DROP TABLE nope") || det.PolicyReason == "" {
				t.Fatalf("unexpected blocked detail: %+v", det)
			}
		case "error":
			gotError = true
			if !strings.Contains(det.ActionText, "missing_tbl_web") || det.ErrorDetail == "" {
				t.Fatalf("unexpected errored detail: %+v", det)
			}
		}
	}
	if !gotAllowed || !gotBlocked || !gotError || !gotSetup {
		t.Fatalf("missing expected /api/activity/{id} results: allowed=%v blocked=%v error=%v setup=%v", gotAllowed, gotBlocked, gotError, gotSetup)
	}

	// Verify /api/audit/verify STILL resolves cleanly (not shadowed by /api/audit/{id}).
	verResp, err := client.Get(baseURL + "/api/audit/verify")
	if err != nil {
		t.Fatal(err)
	}
	verBytes, _ := io.ReadAll(verResp.Body)
	verResp.Body.Close()
	if verResp.StatusCode != http.StatusOK || !strings.Contains(string(verBytes), `"valid":true`) {
		t.Fatalf("GET /api/audit/verify failed: status=%d body=%s", verResp.StatusCode, string(verBytes))
	}

	// Unknown ID -> 404, invalid ID -> 400.
	if r404, err := client.Get(baseURL + "/api/activity/999999?kind=tool_call"); err != nil {
		t.Fatal(err)
	} else {
		r404.Body.Close()
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for unknown activity id, got %d", r404.StatusCode)
		}
	}
	if r400, err := client.Get(baseURL + "/api/activity/not-a-number"); err != nil {
		t.Fatal(err)
	} else {
		r400.Body.Close()
		if r400.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid activity id, got %d", r400.StatusCode)
		}
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
