package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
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

	// 2. A form ticket opens nothing at /t/: it never signs a browser in, and a signed-in
	// browser gets no page for it either. The form uses its ticket only through the API.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	ft, err := eng.CreateFormTicket(ctx, "codex", "connection-form", "postgres", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ticketURL, err := srv.ticketURL(ft.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	if code, cookies := getNoSession(t, ticketURL); code != http.StatusNotFound || cookies != 0 {
		t.Fatalf("a form ticket must not sign a browser in: status %d, %d cookies", code, cookies)
	}
	csrf := signIn(t, srv, client, "/connect?type=postgres")
	tResp, err := client.Get(ticketURL)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(tResp.Body)
	tResp.Body.Close()
	if tResp.StatusCode != http.StatusNotFound || strings.Contains(string(bodyBytes), "grai-bootstrap") ||
		strings.Contains(string(bodyBytes), ft.Ticket) || strings.Contains(string(bodyBytes), csrf) {
		t.Fatalf("a form ticket must open no page in a signed-in browser: status %d: %.200s", tResp.StatusCode, bodyBytes)
	}

	// 3. GET /api/status needs the session's CSRF token besides the cookie: the browser
	// sends the cookie to every server on 127.0.0.1.
	if code := getAPI(t, client, baseURL+"/api/status", "").StatusCode; code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/status with the cookie alone, got %d", code)
	}
	if code := getAPI(t, client, baseURL+"/api/status", csrf).StatusCode; code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status with cookie and CSRF token, got %d", code)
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
	reqSave.Header.Set(csrfHeaderName, csrf)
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
	secretConn, err := eng.Store().GetConnection(ctx, detail.ID)
	if err != nil {
		t.Fatalf("GetConnection: %v", err)
	}
	pt, _, err := eng.Store().GetSecret(ctx, secretConn, "/credentials/password")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	defer vault.ZeroBytes(pt)
	if string(pt) != "LoopbackWebCryptoPass!" {
		t.Fatalf("secret mismatch: got %q", string(pt))
	}

	// 6. Test approval decide via loopback API.
	card, ap, err := eng.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
		ClientName:        "codex",
		Connection:        "pg-web",
		ToolName:          "sql_execute",
		ChangeType:        "bypass",
		TempBypassMinutes: 15,
		Reason:            "temporary migration window",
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
	reqDecide.Header.Set(csrfHeaderName, csrf)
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

	// 7. /approvals is the interactive queue's shell (queueMode=true): its script reads the
	// pending requests through the API, and a ticket for an approval opens no page.
	_, apPending, err := eng.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
		ClientName:     "codex",
		Connection:     "pg-web",
		ToolName:       "sql_execute",
		ChangeType:     "policy_change",
		LimitsOverride: map[string]any{"rowLimit": 10},
		Reason:         "test queue rendering",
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
	if !strings.Contains(qBody, `id="approval-card"`) || !strings.Contains(qBody, `"queueMode":true`) ||
		strings.Contains(qBody, `"pendingQueue"`) || strings.Contains(qBody, apPending.ID) {
		t.Fatalf("expected /approvals to be the queue's shell without %s, got snippet: %s", apPending.ID, qBody[:min(len(qBody), 400)])
	}
	if body := getAPI(t, client, baseURL+"/api/approvals?status=PENDING", csrf); body.StatusCode != http.StatusOK ||
		!strings.Contains(readBody(t, body), apPending.ID) {
		t.Fatalf("the queue's script must find %s through the API", apPending.ID)
	}
	if strings.Contains(approvalsURL, "token") {
		t.Fatalf("ApprovalsURL must carry no credentials, got %s", approvalsURL)
	}
	if code, cookies := getNoSession(t, approvalsURL+"?token=anything"); code != http.StatusUnauthorized || cookies != 0 {
		t.Fatalf("a ?token= address must not sign a browser in: status %d, %d cookies", code, cookies)
	}

	apTicket, err := eng.CreateFormTicket(ctx, "codex", "approval", apPending.ID, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateFormTicket approval: %v", err)
	}
	apURL, err := srv.ticketURL(apTicket.Ticket)
	if err != nil {
		t.Fatalf("TicketURL: %v", err)
	}
	apResp, err := client.Get(apURL)
	if err != nil {
		t.Fatalf("GET /t/approval: %v", err)
	}
	apBodyBytes, _ := io.ReadAll(apResp.Body)
	apResp.Body.Close()
	if apResp.StatusCode != http.StatusNotFound || strings.Contains(string(apBodyBytes), apPending.ID) ||
		strings.Contains(string(apBodyBytes), "grai-bootstrap") {
		t.Fatalf("an approval ticket must open no page: status %d: %.200s", apResp.StatusCode, apBodyBytes)
	}
	if code, cookies := getNoSession(t, apURL); code != http.StatusNotFound || cookies != 0 {
		t.Fatalf("an approval ticket must not sign a browser in: status %d, %d cookies", code, cookies)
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
	csrf := signIn(t, srv, client, "/console")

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
	reqAll.Header.Set(csrfHeaderName, csrf)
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
	reqOne.Header.Set(csrfHeaderName, csrf)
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
	csrf := signIn(t, srv, client, "/console")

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
	actResp := getAPI(t, client, baseURL+"/api/activity", csrf)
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
		detResp := getAPI(t, client, u, csrf)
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
	verResp := getAPI(t, client, baseURL+"/api/audit/verify", csrf)
	verBytes, _ := io.ReadAll(verResp.Body)
	verResp.Body.Close()
	if verResp.StatusCode != http.StatusOK || !strings.Contains(string(verBytes), `"valid":true`) {
		t.Fatalf("GET /api/audit/verify failed: status=%d body=%s", verResp.StatusCode, string(verBytes))
	}

	// Unknown ID -> 404, invalid ID -> 400.
	if r404 := getAPI(t, client, baseURL+"/api/activity/999999?kind=tool_call", csrf); r404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown activity id, got %d", r404.StatusCode)
	}
	if r400 := getAPI(t, client, baseURL+"/api/activity/not-a-number", csrf); r400.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid activity id, got %d", r400.StatusCode)
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestConnectionEditAndHelperEndpoints(t *testing.T) {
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
		t.Fatal(err)
	}

	// 1. Seed a connection (postgres on dev with stored secret).
	initPW := "WebEditInitialPass_4242!"
	d, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{
		Name: "web-edit-pg",
		Type: "postgres",
		Env:  "dev",
		Config: map[string]any{
			"connection":  map[string]any{"host": "127.0.0.1", "port": 5432, "database": "app"},
			"credentials": map[string]any{"user": "devuser"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, d.ID, "/credentials/password", []byte(initPW), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	committed, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: d.ID, DirectHuman: true, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	connID := committed.Connection.ID

	for screen, suffix := range map[string]string{ScreenConnection: "", ScreenDeleteConnection: "?delete=1"} {
		path, err := srv.ScreenPath(ctx, screen, d.Name, "")
		if err != nil || path != "/connections/"+connID+suffix {
			t.Fatalf("target for %s: %q, %v", screen, path, err)
		}
	}
	if openKey(ScreenDeleteConnection, "a", "") == openKey(ScreenDeleteConnection, "b", "") {
		t.Fatal("different deletion requests must not share a deduplication key")
	}

	// 2. Unauthenticated GET /connections/{id} and POST /api/connections/suggest return 401.
	if resp, err := http.Get(baseURL + "/connections/" + connID); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated /connections/{id}, got %d", resp.StatusCode)
		}
	}

	// 3. Authenticate loopback browser client.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/console")

	doJSON := func(method, path string, payload any, withCSRF bool) (int, []byte) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.Header.Set(csrfHeaderName, csrf)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// 4. GET /connections/{id} is the edit page's shell: it names the connection its script
	// loads and holds nothing of it. The API says whether the connection exists.
	for _, id := range []string{connID, "cn_does_not_exist"} {
		status, pageBytes := doJSON(http.MethodGet, "/connections/"+id, nil, false)
		pageHTML := string(pageBytes)
		if status != http.StatusOK || !strings.Contains(pageHTML, `id="connection-edit-page"`) ||
			!strings.Contains(pageHTML, `"connectionId":"`+id+`"`) {
			t.Fatalf("GET /connections/%s: status=%d, want the edit page's shell", id, status)
		}
		if strings.Contains(pageHTML, "web-edit-pg") || strings.Contains(pageHTML, "devuser") || strings.Contains(pageHTML, initPW) {
			t.Fatalf("SECURITY FAILURE: /connections/%s HTML carries the connection", id)
		}
	}
	if status, _ := doJSON(http.MethodGet, "/api/connections/cn_does_not_exist", nil, true); status != http.StatusNotFound {
		t.Fatalf("expected 404 from the API for an unknown connection, got status=%d", status)
	}

	// 5. GET /api/connections/{id} works both with and without optional X-GRAI-CSRF header.
	status, detBytes := doJSON(http.MethodGet, "/api/connections/"+connID, nil, true)
	if status != http.StatusOK || strings.Contains(string(detBytes), initPW) {
		t.Fatalf("GET /api/connections/{id} failed: status=%d", status)
	}
	var det ops.ConnectionEditView
	if err := json.Unmarshal(detBytes, &det); err != nil || det.Name != "web-edit-pg" {
		t.Fatalf("unexpected detail JSON: err=%v det=%+v", err, det)
	}

	// 6. Mutations without CSRF return 403.
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/connections/" + connID},
		{http.MethodPost, "/api/connections/" + connID + "/test-edit"},
		{http.MethodPost, "/api/connections/" + connID + "/secrets"},
		{http.MethodPost, "/api/connections/" + connID + "/enable"},
		{http.MethodPost, "/api/connections/" + connID + "/tools/mode"},
		{http.MethodDelete, "/api/connections/" + connID},
		{http.MethodPost, "/api/connections/suggest"},
		{http.MethodPost, "/api/connections/databases"},
		{http.MethodPost, "/api/connections/projects"},
		{http.MethodPost, "/api/connections/browse-files"},
	} {
		st, _ := doJSON(ep.method, ep.path, map[string]any{}, false)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 without CSRF on %s %s, got %d", ep.method, ep.path, st)
		}
	}

	// 7. PUT /api/connections/{id} updates connection settings.
	status, putBytes := doJSON(http.MethodPut, "/api/connections/"+connID, map[string]any{
		"name": "web-edit-pg-renamed",
		"env":  "stage",
		"config": map[string]any{
			"connection":  map[string]any{"host": "127.0.0.1", "port": 5433, "database": "app_stage"},
			"credentials": map[string]any{"user": "stageuser"},
		},
	}, true)
	if status != http.StatusOK || !strings.Contains(string(putBytes), `"web-edit-pg-renamed"`) {
		t.Fatalf("PUT /api/connections/{id} failed: status=%d body=%s", status, string(putBytes))
	}

	// 8. POST /api/connections/{id}/secrets replaces secret in place.
	status, secBytes := doJSON(http.MethodPost, "/api/connections/"+connID+"/secrets", map[string]any{
		"field":  "/credentials/password",
		"value":  "WebReplacedPass_7777!",
		"source": "loopback",
	}, true)
	if status != http.StatusOK || !strings.Contains(string(secBytes), `"version":2`) || strings.Contains(string(secBytes), "WebReplacedPass_7777!") {
		t.Fatalf("POST /api/connections/{id}/secrets failed: status=%d body=%s", status, string(secBytes))
	}

	// 9. POST /api/connections/{id}/disable & /enable.
	status, _ = doJSON(http.MethodPost, "/api/connections/"+connID+"/disable", map[string]any{}, true)
	if status != http.StatusOK {
		t.Fatalf("POST disable status=%d", status)
	}
	status, enBytes := doJSON(http.MethodPost, "/api/connections/"+connID+"/enable", map[string]any{}, true)
	if status != http.StatusOK || !strings.Contains(string(enBytes), `"enabled":true`) {
		t.Fatalf("POST enable failed: status=%d body=%s", status, string(enBytes))
	}

	// 10. POST /api/connections/{id}/tools/mode (single & bulk).
	status, tmBytes := doJSON(http.MethodPost, "/api/connections/"+connID+"/tools/mode", map[string]any{
		"tool": "sql_query",
		"mode": "APPROVAL",
	}, true)
	if status != http.StatusOK || !strings.Contains(string(tmBytes), `"mode":"APPROVAL"`) {
		t.Fatalf("POST tools/mode single failed: status=%d body=%s", status, string(tmBytes))
	}
	status, bulkBytes := doJSON(http.MethodPost, "/api/connections/"+connID+"/tools/mode", map[string]any{
		"tool": "*",
		"mode": "DEFAULT",
	}, true)
	if status != http.StatusOK || !strings.Contains(string(bulkBytes), `"tools"`) {
		t.Fatalf("POST tools/mode bulk failed: status=%d body=%s", status, string(bulkBytes))
	}

	// 11. POST /api/connections/{id}/test-edit returns clean JSON TestResult (even when unreachable).
	status, testEditBytes := doJSON(http.MethodPost, "/api/connections/"+connID+"/test-edit", map[string]any{
		"env": "stage",
		"config": map[string]any{
			"connection": map[string]any{"host": "127.0.0.1", "port": 1, "database": "app_stage"},
		},
	}, true)
	if status != http.StatusOK || !strings.Contains(string(testEditBytes), `"ok":`) {
		t.Fatalf("POST test-edit failed: status=%d body=%s", status, string(testEditBytes))
	}

	if status, _ := doJSON(http.MethodGet, "/api/connection-logs", nil, false); status != http.StatusForbidden {
		t.Fatalf("diagnostics without CSRF: status %d", status)
	}
	status, logs := doJSON(http.MethodGet, "/api/connection-logs", nil, true)
	var report struct{ Items []ops.ConnectionLog }
	if status != http.StatusOK || json.Unmarshal(logs, &report) != nil || len(report.Items) == 0 ||
		report.Items[0].Operation != "test" || report.Items[0].Type != "postgres" ||
		strings.Contains(string(logs), "stageuser") || strings.Contains(string(logs), "WebReplacedPass_7777!") {
		t.Fatalf("unexpected connection diagnostics: status %d, %d entries", status, len(report.Items))
	}

	// 12. Helper APIs: /api/connections/{suggest,databases,projects,browse-files}.
	status, suggBytes := doJSON(http.MethodPost, "/api/connections/suggest", map[string]any{
		"type":   "http",
		"env":    "dev",
		"scope":  "local",
		"config": map[string]any{"baseUrls": []any{"https://api.anthropic.com"}, "auth": map[string]any{"type": "apiKeyHeader"}},
	}, true)
	if status != http.StatusOK || !strings.Contains(string(suggBytes), `"fields"`) || !strings.Contains(string(suggBytes), `"notes"`) {
		t.Fatalf("POST /api/connections/suggest failed: status=%d body=%s", status, string(suggBytes))
	}

	status, dbBytes := doJSON(http.MethodPost, "/api/connections/databases", map[string]any{
		"type":   "mcp-server",
		"env":    "dev",
		"config": map[string]any{},
	}, true)
	if status != http.StatusOK || !strings.Contains(string(dbBytes), `"databases":[]`) {
		t.Fatalf("POST /api/connections/databases failed: status=%d body=%s", status, string(dbBytes))
	}

	status, projBytes := doJSON(http.MethodPost, "/api/connections/projects", map[string]any{
		"type":   "mcp-server",
		"env":    "dev",
		"config": map[string]any{},
	}, true)
	if status != http.StatusOK || !strings.Contains(string(projBytes), `"projects":[]`) {
		t.Fatalf("POST /api/connections/projects failed: status=%d body=%s", status, string(projBytes))
	}

	status, badBrowse := doJSON(http.MethodPost, "/api/connections/browse-files", map[string]any{
		"type": "ssh-logs",
		"path": "relative/not-allowed",
	}, true)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 on relative browse-files path, got status=%d body=%s", status, string(badBrowse))
	}
	status, okBrowse := doJSON(http.MethodPost, "/api/connections/browse-files", map[string]any{
		"type": "mcp-server",
		"path": "/var/log",
	}, true)
	if status != http.StatusOK || !strings.Contains(string(okBrowse), `"entries":[]`) {
		t.Fatalf("POST /api/connections/browse-files failed: status=%d body=%s", status, string(okBrowse))
	}

	// 13. DELETE /api/connections/{id} deletes cleanly and subsequent GET returns 404.
	status, delBytes := doJSON(http.MethodDelete, "/api/connections/"+connID, nil, true)
	if status != http.StatusOK || !strings.Contains(string(delBytes), `"deleted":true`) {
		t.Fatalf("DELETE /api/connections/{id} failed: status=%d body=%s", status, string(delBytes))
	}
	status, _ = doJSON(http.MethodGet, "/api/connections/"+connID, nil, true)
	if status != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", status)
	}
}

// signIn opens a one-time sign-in link the way the person's browser does: it reads the
// CSRF token the sign-in page stores in GRAI's origin, then opens the target page.
func signIn(t *testing.T, srv *Server, client *http.Client, target string) string {
	t.Helper()
	link, err := srv.oneTimeSignInURL(context.Background(), target)
	if err != nil {
		t.Fatalf("oneTimeSignInURL: %v", err)
	}
	csrf, landed := openSignInPage(t, client, link)
	if landed != target {
		t.Fatalf("sign-in page leads to %q, want %q", landed, target)
	}
	base, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(base.Scheme + "://" + base.Host + target)
	if err != nil {
		t.Fatalf("GET %s after sign-in: %v", target, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s after sign-in: status %d", target, resp.StatusCode)
	}
	return csrf
}

// openSignInPage opens a sign-in link and returns the CSRF token and the target that
// the page hands to its script.
func openSignInPage(t *testing.T, client *http.Client, link string) (string, string) {
	t.Helper()
	resp, err := client.Get(link)
	if err != nil {
		t.Fatalf("GET sign-in link: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-in link: status %d: %s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src '"+signInScriptHash+"'") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("sign-in page must allow only its own script, got CSP %q", csp)
	}
	page := string(body)
	const open = `<script id="grai-signin" type="application/json">`
	i := strings.Index(page, open)
	j := strings.Index(page[i+len(open):], "</script>")
	if i < 0 || j < 0 || !strings.Contains(page, "<script>"+signInScript+"</script>") {
		t.Fatalf("unexpected sign-in page: %s", page)
	}
	var data struct {
		CSRF   string `json:"csrf"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal([]byte(page[i+len(open):i+len(open)+j]), &data); err != nil || data.CSRF == "" {
		t.Fatalf("sign-in page data: %v %+v", err, data)
	}
	return data.CSRF, data.Target
}

// getAPI calls a GET endpoint the way GRAI's page script does, with the CSRF header.
func getAPI(t *testing.T, client *http.Client, link, csrf string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		t.Fatal(err)
	}
	if csrf != "" {
		req.Header.Set(csrfHeaderName, csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", link, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp
}

// getNoSession requests a page from a browser that GRAI never signed in and returns the
// status and the number of cookies the answer sets.
func getNoSession(t *testing.T, link string) (int, int) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(link)
	if err != nil {
		t.Fatalf("GET %s: %v", link, err)
	}
	resp.Body.Close()
	return resp.StatusCode, len(resp.Cookies())
}

// X-01: GRAI's page shows the person the whole action and lets them approve only that;
// lists carry the shortened card, which cannot be approved.
func TestApprovalPageShowsTheWholeAction(t *testing.T) {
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
	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/approvals")

	draft, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{Name: "pg-x01", Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": "app"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "test"}); err != nil || res.Status != "committed" {
		t.Fatalf("commit: %+v %v", res, err)
	}
	_, ap, err := eng.RequestPolicyChange(ctx, ops.RequestPolicyChangeRequest{
		ClientName:     "codex",
		Connection:     "pg-x01",
		ToolName:       "sql_execute",
		LimitsOverride: map[string]any{"rowLimit": 10},
		Reason:         "keep " + strings.Repeat("a", 30000) + " TAIL-OF-THE-ACTION",
	})
	if err != nil {
		t.Fatal(err)
	}
	type cardView struct {
		Handle     string `json:"handle"`
		CanApprove bool   `json:"canApprove"`
		Request    struct {
			Text       string `json:"text"`
			Truncated  bool   `json:"truncated"`
			Reviewable bool   `json:"reviewable"`
		} `json:"request"`
	}

	var list struct {
		Items []cardView `json:"items"`
	}
	if err := json.NewDecoder(getAPI(t, client, baseURL+"/api/approvals?status=PENDING", csrf).Body).Decode(&list); err != nil || len(list.Items) != 1 {
		t.Fatalf("list: %v %d", err, len(list.Items))
	}
	if short := list.Items[0]; !short.Request.Truncated || !short.Request.Reviewable || short.CanApprove || strings.Contains(short.Request.Text, "TAIL-OF-THE-ACTION") {
		t.Fatalf("the list must carry the shortened card: %+v", short.Request.Truncated)
	}

	var full cardView
	if err := json.NewDecoder(getAPI(t, client, baseURL+"/api/approvals/"+ap.ID, csrf).Body).Decode(&full); err != nil {
		t.Fatal(err)
	}
	if full.Request.Truncated || !full.CanApprove || !strings.Contains(full.Request.Text, "TAIL-OF-THE-ACTION") {
		t.Fatalf("the request page must show the whole action: truncated=%v canApprove=%v", full.Request.Truncated, full.CanApprove)
	}

	// The pages are shells: their script reads the whole action above through the API.
	// /approvals?id= only names the request to show first.
	for page, focus := range map[string]string{"/approvals": "", "/approvals?id=" + ap.ID: ap.ID} {
		boot := pageBootstrap(t, client, baseURL+page)
		if got, _ := boot["focus"].(string); got != focus || boot["queueMode"] != true {
			t.Fatalf("%s: page parameters %v, want focus %q in queue mode", page, boot, focus)
		}
		if _, ok := boot["initialData"]; ok {
			t.Fatalf("%s must carry no request", page)
		}
	}
}

// pageBootstrap opens one of GRAI's pages with the session cookie alone, the way a
// browser navigates, and returns what the page says about itself.
func pageBootstrap(t *testing.T, client *http.Client, link string) map[string]any {
	t.Helper()
	resp, err := client.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	const open = `<script id="grai-bootstrap" type="application/json">`
	i := strings.Index(body, open)
	j := strings.Index(body[max(i, 0):], "</script>")
	if resp.StatusCode != http.StatusOK || i < 0 || j < 0 {
		t.Fatalf("%s: status %d, no page parameters", link, resp.StatusCode)
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(body[i+len(open):i+j]), &boot); err != nil {
		t.Fatalf("%s page parameters: %v", link, err)
	}
	return boot
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// K-06: GRAI's lists show the person the action and the digest the person approves by, also
// for a write whose connector wrote a version of it for the model.
func TestApprovalListsShowThePersonTheActionAndItsDigest(t *testing.T) {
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
	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/approvals")

	const oldLine = "server_name billing-7f2.internal.example;"
	grant, ep, err := eng.EnsureClientGrant(ctx, "codex", "default")
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := eng.Approvals().RequestOrReuse(ctx, approval.NewRequest{
		Kind: store.ApprovalKindToolCall, EndpointID: ep.ID, EndpointSlug: ep.Slug, ClientID: grant.ID, ClientLabel: grant.ClientName,
		Connection: "box", Env: gpp.EnvDev, CallID: "call-k06", ToolName: "ssh_write_file", ToolKey: "ssh_write_file",
		Arguments: json.RawMessage(`{"path":"/srv/app/site.conf","content":"server_name app.example;\n"}`),
		Preview: gpp.ActionPreview{Kind: "TEXT", Language: "diff", Summary: "replace /srv/app/site.conf",
			Text:        "--- /srv/app/site.conf\n+++ /srv/app/site.conf\n-" + oldLine + "\n+server_name app.example;\n",
			ModelText:   "--- /srv/app/site.conf\n+++ /srv/app/site.conf\nThe current file (42 bytes) is shown to the person only.\n+server_name app.example;\n",
			ModelHidden: []string{"sha256Before"},
			Payload:     json.RawMessage(`{"path":"/srv/app/site.conf","sha256Before":"9b74c9897bac770ffc029102a200c5de4f1a7b2c3d4e5f60718293a4b5c6d7e8"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap := ticket.Approval
	type cardView struct {
		Handle     string `json:"handle"`
		Digest     string `json:"digest"`
		CanApprove bool   `json:"canApprove"`
		Request    struct {
			Text       string `json:"text"`
			Reviewable bool   `json:"reviewable"`
		} `json:"request"`
	}
	check := func(where string, c cardView) {
		t.Helper()
		if ap.Digest == "" || c.Handle != ap.ID || c.Digest != ap.Digest || !strings.Contains(c.Request.Text, "-"+oldLine) ||
			strings.Contains(c.Request.Text, "shown to the person only") || !c.Request.Reviewable || !c.CanApprove {
			t.Fatalf("%s: handle %q digest %q reviewable=%v canApprove=%v text %q", where, c.Handle, c.Digest, c.Request.Reviewable, c.CanApprove, c.Request.Text)
		}
	}

	// The queue reads the pending requests, the console reads all of them: both through
	// the API, since the pages carry none.
	for where, path := range map[string]string{"the queue": "/api/approvals?status=PENDING", "the console": "/api/approvals"} {
		var list struct {
			Items []cardView `json:"items"`
		}
		if err := json.NewDecoder(getAPI(t, client, baseURL+path, csrf).Body).Decode(&list); err != nil || len(list.Items) != 1 {
			t.Fatalf("%s: %v %d", where, err, len(list.Items))
		}
		check(where, list.Items[0])
	}
	for _, page := range []string{"/approvals", "/console"} {
		if body := readBody(t, getAPI(t, client, baseURL+page, "")); strings.Contains(body, ap.Digest) || strings.Contains(body, oldLine) {
			t.Fatalf("%s must carry no request", page)
		}
	}
}
