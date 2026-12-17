package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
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
