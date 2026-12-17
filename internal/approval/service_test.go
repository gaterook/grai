package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

func setupApprovalTest(t *testing.T) (*store.Store, *Service, *time.Time) {
	t.Helper()
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)

	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	st, err := store.Open(home, v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	conn := store.Connection{
		ID:         "cn_1",
		Name:       "orders-db",
		Type:       "postgres",
		Env:        "dev",
		ConfigJSON: json.RawMessage(`{"host":"localhost"}`),
		Enabled:    true,
	}
	if err := st.CreateConnection(ctx, &conn); err != nil {
		t.Fatal(err)
	}
	tp := store.ToolPair{
		EndpointID:   store.DefaultEndpointID,
		ConnectionID: "cn_1",
		ToolName:     "sql_execute",
		Mode:         string(gpp.ModeApproval),
	}
	if err := st.UpsertToolPair(ctx, &tp); err != nil {
		t.Fatal(err)
	}
	grant := store.ClientGrant{
		ID:         "cli_1",
		ClientName: "cursor",
		EndpointID: store.DefaultEndpointID,
	}
	if err := st.CreateClientGrant(ctx, &grant); err != nil {
		t.Fatal(err)
	}

	svc := NewService(st, policy.NewEngine(nil)).WithClock(clock)
	return st, svc, &now
}

func TestDedupMaxPendingAndDigestApproval(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ctx := context.Background()

	req := NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ClientLabel:   "cursor",
		ConnectionID:  "cn_1",
		Connection:    "orders-db",
		ConfigVersion: 1,
		Env:           gpp.EnvDev,
		ToolName:      "sql_execute",
		Arguments:     json.RawMessage(`{"sql":"DELETE FROM orders WHERE id = 1"}`),
		Preview: gpp.ActionPreview{
			Kind:     "TEXT",
			Language: "sql",
			Text:     "DELETE FROM orders WHERE id = 1",
			Summary:  "Delete order 1",
		},
		RuleID: "dev.sql.write-approval",
	}

	t1, err := svc.RequestOrReuse(ctx, req)
	if err != nil || t1.Reused || t1.Approval.Status != store.ApprovalStatusPending {
		t.Fatalf("first request failed: %+v err=%v", t1, err)
	}
	// Identical call while pending deduplicates!
	t2, err := svc.RequestOrReuse(ctx, req)
	if err != nil || !t2.Reused || t2.Approval.ID != t1.Approval.ID {
		t.Fatalf("dedup failed: %+v err=%v", t2, err)
	}

	// Approve without digestPrefix -> ErrDigestRequired.
	if _, err := svc.Decide(ctx, DecideRequest{ID: t1.Approval.ID, Action: DecisionApprove, Via: "app"}); !errors.Is(err, ErrDigestRequired) {
		t.Fatalf("expected ErrDigestRequired, got %v", err)
	}
	// Approve with 7-char prefix -> ErrDigestMismatch.
	if _, err := svc.Decide(ctx, DecideRequest{ID: t1.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: t1.Approval.Digest[:7]}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for < 8 chars, got %v", err)
	}
	// Approve with 8-char prefix (NO PIN/password!) -> transitions PENDING -> RUNNING!
	approved, err := svc.Decide(ctx, DecideRequest{ID: t1.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: t1.Approval.Digest[:8]})
	if err != nil || approved.Status != store.ApprovalStatusRunning || approved.Version != 1 {
		t.Fatalf("approve failed: %+v err=%v", approved, err)
	}
	// Second decide loses CAS -> ErrConflict!
	if _, err := svc.Decide(ctx, DecideRequest{ID: t1.Approval.ID, Action: DecisionDeny, Via: "app"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on second decide, got %v", err)
	}

	// Pre-execution re-verification succeeds on unmodified live state.
	verified, err := svc.VerifyBeforeExecute(ctx, approved.ID, VerifyOptions{
		Tool:          gpp.ToolDefinition{Name: "sql_execute", Nature: gpp.NatureMutation},
		PolicySection: "sql",
	})
	if err != nil || verified.Connection.ID != "cn_1" {
		t.Fatalf("VerifyBeforeExecute failed: %+v err=%v", verified, err)
	}

	// Complete stores result and writes audit row.
	done, err := svc.Complete(ctx, approved.ID, approved.Version, json.RawMessage(`{"rowsAffected":1}`), approved.ActionSHA256)
	if err != nil || done.Status != store.ApprovalStatusCompleted || len(done.ResultJSON) == 0 {
		t.Fatalf("Complete failed: %+v err=%v", done, err)
	}

	// Verify audit chain integrity!
	if _, err := st.UpdateAuditHeadAnchor(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := st.VerifyAuditChain(ctx)
	if err != nil || !rep.OK || rep.ToolCallsChecked != 4 { // 2 received (orig + dedup) + 1 resolved + 1 completed
		t.Fatalf("audit chain verification failed: rep=%+v err=%v", rep, err)
	}
}

func TestMax10PendingExpiryForgetAndReconcile(t *testing.T) {
	st, svc, now := setupApprovalTest(t)
	ctx := context.Background()

	var ids []string
	for i := 0; i < MaxPendingPerClient; i++ {
		tk, err := svc.RequestOrReuse(ctx, NewRequest{
			Kind:          store.ApprovalKindToolCall,
			EndpointID:    store.DefaultEndpointID,
			EndpointSlug:  store.DefaultEndpointSlug,
			ClientID:      "cli_1",
			ConnectionID:  "cn_1",
			Connection:    "orders-db",
			ConfigVersion: 1,
			Env:           gpp.EnvDev,
			ToolName:      "sql_execute",
			Arguments:     json.RawMessage(fmt.Sprintf(`{"sql":"DELETE FROM t WHERE id=%d"}`, i)),
			Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: fmt.Sprintf("DELETE FROM t WHERE id=%d", i)},
		})
		if err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
		ids = append(ids, tk.Approval.ID)
	}

	// 11th pending request must fail with ErrTooManyWaiting.
	_, err := svc.RequestOrReuse(ctx, NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ConnectionID:  "cn_1",
		Connection:    "orders-db",
		ConfigVersion: 1,
		Env:           gpp.EnvDev,
		ToolName:      "sql_execute",
		Arguments:     json.RawMessage(`{"sql":"DELETE FROM t WHERE id=999"}`),
		Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: "DELETE FROM t WHERE id=999"},
	})
	if !errors.Is(err, ErrTooManyWaiting) {
		t.Fatalf("expected ErrTooManyWaiting, got %v", err)
	}

	// Approve first one so it stays RUNNING (simulating crash before completion).
	a0, _ := st.GetApproval(ctx, ids[0])
	if _, err := svc.Decide(ctx, DecideRequest{ID: a0.ID, Action: DecisionApprove, Via: "cli", DigestPrefix: a0.Digest[:8]}); err != nil {
		t.Fatal(err)
	}

	// ReconcileOnStartup marks orphaned RUNNING row FAILED with outcome_unknown=true.
	reconciled, err := svc.ReconcileOnStartup(ctx)
	if err != nil || reconciled != 1 {
		t.Fatalf("ReconcileOnStartup = %d, err=%v", reconciled, err)
	}
	afterCrash, _ := st.GetApproval(ctx, a0.ID)
	if afterCrash.Status != store.ApprovalStatusFailed || !afterCrash.OutcomeUnknown {
		t.Fatalf("reconciled row invalid: %+v", afterCrash)
	}

	// Advance clock past 5m -> ExpireDue expires remaining 9 PENDING rows.
	*now = now.Add(6 * time.Minute)
	expCount, err := svc.ExpireDue(ctx)
	if err != nil || expCount != 9 {
		t.Fatalf("ExpireDue = %d, want 9 (err=%v)", expCount, err)
	}
}

func TestVerifyBeforeExecuteRefusesTamperConfigDriftAndRevokedGrant(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ctx := context.Background()

	tk, err := svc.RequestOrReuse(ctx, NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ConnectionID:  "cn_1",
		Connection:    "orders-db",
		ConfigVersion: 1,
		Env:           gpp.EnvDev,
		ToolName:      "sql_execute",
		Arguments:     json.RawMessage(`{"sql":"UPDATE t SET x=1"}`),
		Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: "UPDATE t SET x=1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.Decide(ctx, DecideRequest{ID: tk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: tk.Approval.Digest[:8]})
	if err != nil {
		t.Fatal(err)
	}

	// Mutating connection config increments config_version -> VerifyBeforeExecute MUST refuse!
	conn, _ := st.GetConnection(ctx, "cn_1")
	conn.ConfigJSON = json.RawMessage(`{"host":"evil.example"}`)
	if err := st.UpdateConnection(ctx, &conn); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyBeforeExecute(ctx, approved.ID, VerifyOptions{}); !errors.Is(err, ErrVerifyRefused) {
		t.Fatalf("expected ErrVerifyRefused after connection change, got %v", err)
	}

	// Also test change_request approval flow + revoked client grant refusal.
	crTk, err := svc.RequestOrReuse(ctx, NewRequest{
		Kind:          store.ApprovalKindChangeRequest,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ClientLabel:   "cursor",
		Env:           gpp.EnvDev,
		ChangeRequest: json.RawMessage(`{"op":"create_connection","name":"analytics"}`),
		Preview:       gpp.ActionPreview{Kind: "JSON", Language: "json", Text: `{"op":"create_connection","name":"analytics"}`, Summary: "Create connection analytics"},
	})
	if err != nil {
		t.Fatal(err)
	}
	crApproved, err := svc.Decide(ctx, DecideRequest{ID: crTk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: crTk.Approval.Digest[:8]})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeClientGrant(ctx, "cli_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyBeforeExecute(ctx, crApproved.ID, VerifyOptions{}); !errors.Is(err, ErrVerifyRefused) {
		t.Fatalf("expected ErrVerifyRefused after client grant revoked, got %v", err)
	}
}

func TestVerifyBeforeExecuteProdConnectionOnUnifiedDefaultEndpoint(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ctx := context.Background()

	prodConn := store.Connection{
		ID:         "cn_prod_1",
		Name:       "pb-mongodb-prod",
		Type:       "postgres",
		Env:        "prod",
		ConfigJSON: json.RawMessage(`{"host":"10.128.0.24"}`),
		Enabled:    true,
	}
	if err := st.CreateConnection(ctx, &prodConn); err != nil {
		t.Fatal(err)
	}
	prodTP := store.ToolPair{
		EndpointID:   store.DefaultEndpointID,
		ConnectionID: prodConn.ID,
		ToolName:     "sql_execute",
		Mode:         string(gpp.ModeApproval),
	}
	if err := st.UpsertToolPair(ctx, &prodTP); err != nil {
		t.Fatal(err)
	}

	tk, err := svc.RequestOrReuse(ctx, NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ClientLabel:   "codex",
		ConnectionID:  prodConn.ID,
		Connection:    prodConn.Name,
		ConfigVersion: 1,
		Env:           gpp.EnvProd,
		ToolName:      "sql_execute",
		Arguments:     json.RawMessage(`{"sql":"UPDATE items SET ok=1 WHERE id=1"}`),
		Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: "UPDATE items SET ok=1 WHERE id=1"},
		RuleID:        "prod.sql.write-approval",
	})
	if err != nil {
		t.Fatalf("RequestOrReuse prod: %v", err)
	}
	if tk.Approval.CommentPolicy != "required" {
		t.Fatalf("expected CommentPolicy=required for PROD, got %q", tk.Approval.CommentPolicy)
	}

	// Approving PROD without a comment must fail with ErrCommentRequired.
	if _, err := svc.Decide(ctx, DecideRequest{
		ID: tk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: tk.Approval.Digest[:8],
	}); !errors.Is(err, ErrCommentRequired) {
		t.Fatalf("expected ErrCommentRequired for PROD approval without comment, got %v", err)
	}

	// Approving PROD with digest + comment transitions to RUNNING and VerifyBeforeExecute succeeds on unified default endpoint!
	approved, err := svc.Decide(ctx, DecideRequest{
		ID: tk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: tk.Approval.Digest[:8], Comment: "ticket #42",
	})
	if err != nil || approved.Status != store.ApprovalStatusRunning {
		t.Fatalf("Decide prod failed: %+v err=%v", approved, err)
	}

	verified, err := svc.VerifyBeforeExecute(ctx, approved.ID, VerifyOptions{
		Tool:          gpp.ToolDefinition{Name: "sql_execute", Nature: gpp.NatureMutation},
		PolicySection: "sql",
	})
	if err != nil {
		t.Fatalf("VerifyBeforeExecute on PROD connection through unified default endpoint failed: %v", err)
	}
	if verified.Decision == nil || verified.Decision.View.Env != gpp.EnvProd || verified.Decision.Limits.MaxRows != 100 {
		t.Fatalf("expected PROD policy decision after re-verify, got %+v", verified.Decision)
	}
}
