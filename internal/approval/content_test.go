package approval

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
)

// requestBypassChange asks for a change request on cn_1 that bypasses sql_execute
// for 30 minutes, as the engine's RequestPolicyChange does.
func requestBypassChange(t *testing.T, svc *Service, summary string) store.Approval {
	t.Helper()
	ticket, err := svc.RequestOrReuse(context.Background(), NewRequest{
		Kind:          store.ApprovalKindChangeRequest,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ClientLabel:   "cursor",
		ConnectionID:  "cn_1",
		Connection:    "orders-db",
		ConfigVersion: 1,
		Env:           gpp.EnvDev,
		ToolName:      "sql_execute",
		ChangeRequest: json.RawMessage(`{"changeType":"policy_change","toolName":"sql_execute","tempBypassMinutes":30,` +
			`"changes":[{"field":"mode","from":"APPROVAL","to":"BYPASS for 30 minutes"}]}`),
		Preview: gpp.ActionPreview{Kind: "TEXT", Text: "Bypass sql_execute on orders-db for 30 minutes: " + summary, Summary: summary},
		RuleID:  "core.change-request",
	})
	if err != nil {
		t.Fatal(err)
	}
	return ticket.Approval
}

func TestNewRequestsDoNotStoreTheChangeRequestColumn(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ctx := context.Background()
	ap := requestBypassChange(t, svc, "bypass")

	var column string
	if err := st.DB().QueryRowContext(ctx, `SELECT change_request_json FROM approvals WHERE id = ?`, ap.ID).Scan(&column); err != nil {
		t.Fatal(err)
	}
	if column != "" {
		t.Fatalf("change_request_json holds %q", column)
	}
	// The received audit row keeps what was asked, from the request itself.
	changes, err := st.ListSetupChanges(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range changes {
		if c.What == "change-request" && c.Subject == ap.ID {
			found = strings.Contains(string(c.DetailsJSON), `"tempBypassMinutes":30`)
		}
	}
	if !found {
		t.Fatal("the received audit row lost the change request")
	}

	// Whatever the old column says, the change request is the digest-covered one.
	if _, err := st.DB().ExecContext(ctx, `UPDATE approvals SET change_request_json = ? WHERE id = ?`,
		`{"changeType":"limits","changes":[{"field":"rowLimit","from":"1000","to":"10"}]}`, ap.ID); err != nil {
		t.Fatal(err)
	}
	row, err := st.GetApproval(ctx, ap.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyContent(st.Vault(), row); err != nil {
		t.Fatalf("the unread column made the request fail: %v", err)
	}
	cr, err := ChangeRequestOf(row)
	if err != nil {
		t.Fatal(err)
	}
	if cr["changeType"] != "policy_change" || cr["tempBypassMinutes"] != float64(30) {
		t.Fatalf("change request = %v", cr)
	}
	if _, err := ChangeRequestOf(store.Approval{ID: "ap_x", Kind: store.ApprovalKindToolCall, CallJSON: row.CallJSON}); err == nil {
		t.Fatal("a tool call has no change request")
	}
}

func TestTamperedRequestCannotBeApproved(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, st *store.Store, ap, other store.Approval)
	}{
		{"longer bypass in call_json", func(t *testing.T, st *store.Store, ap, _ store.Approval) {
			execSQL(t, st, `UPDATE approvals SET call_json = replace(call_json, '"tempBypassMinutes":30', '"tempBypassMinutes":1440') WHERE id = ?`, ap.ID)
		}},
		{"prepared state added", func(t *testing.T, st *store.Store, ap, _ store.Approval) {
			execSQL(t, st, `UPDATE approvals SET prepared_state_json = '{"grant":"all"}' WHERE id = ?`, ap.ID)
		}},
		{"harmless action text", func(t *testing.T, st *store.Store, ap, _ store.Approval) {
			execSQL(t, st, `UPDATE approvals SET action_preview_json = replace(action_preview_json, 'Bypass', 'Lower the row limit of') WHERE id = ?`, ap.ID)
		}},
		{"comment policy relaxed", func(t *testing.T, st *store.Store, ap, _ store.Approval) {
			execSQL(t, st, `UPDATE approvals SET comment_policy = 'none' WHERE id = ?`, ap.ID)
		}},
		{"row MAC of another request", func(t *testing.T, st *store.Store, ap, other store.Approval) {
			execSQL(t, st, `UPDATE approvals SET row_mac = ? WHERE id = ?`, other.RowMAC, ap.ID)
		}},
		{"action hash re-signed by a key holder", func(t *testing.T, st *store.Store, ap, _ store.Approval) {
			// Only a holder of the vault key can do this; the action hash check
			// still refuses a row whose hash doesn't match its action.
			ap.ActionSHA256 = strings.Repeat("0", 64)
			if err := store.SignApproval(st.Vault(), &ap); err != nil {
				t.Fatal(err)
			}
			execSQL(t, st, `UPDATE approvals SET action_sha256 = ?, row_mac = ? WHERE id = ?`, ap.ActionSHA256, ap.RowMAC, ap.ID)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, svc, _ := setupApprovalTest(t)
			ctx := context.Background()
			ap := requestBypassChange(t, svc, "bypass")
			other := requestBypassChange(t, svc, "another bypass")
			if err := VerifyContent(st.Vault(), ap); err != nil {
				t.Fatalf("an untouched request failed: %v", err)
			}
			tc.tamper(t, st, ap, other)

			row, err := st.GetApproval(ctx, ap.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyContent(st.Vault(), row); !errors.Is(err, ErrTampered) {
				t.Fatalf("VerifyContent = %v", err)
			}
			_, err = svc.Decide(ctx, DecideRequest{ID: ap.ID, Action: DecisionApprove, Via: "app", DigestPrefix: ap.Digest[:10], Comment: "ok"})
			if !errors.Is(err, ErrTampered) {
				t.Fatalf("approve = %v", err)
			}
			if after, _ := st.GetApproval(ctx, ap.ID); after.Status != store.ApprovalStatusPending || after.Version != ap.Version {
				t.Fatalf("a refused approval moved to %s v%d", after.Status, after.Version)
			}
			declined, err := svc.Decide(ctx, DecideRequest{ID: ap.ID, Action: DecisionDeny, Via: "app"})
			if err != nil || declined.Status != store.ApprovalStatusRejected {
				t.Fatalf("decline = %s %v", declined.Status, err)
			}
			// The untouched request is still approved as usual.
			ok, err := svc.Decide(ctx, DecideRequest{ID: other.ID, Action: DecisionApprove, Via: "app", DigestPrefix: other.Digest[:10]})
			if err != nil || ok.Status != store.ApprovalStatusRunning {
				t.Fatalf("approve untouched = %s %v", ok.Status, err)
			}
		})
	}
}

func TestVerifyBeforeExecuteRefusesTamperedContent(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ctx := context.Background()
	ap := requestBypassChange(t, svc, "bypass")
	running, err := svc.Decide(ctx, DecideRequest{ID: ap.ID, Action: DecisionApprove, Via: "app", DigestPrefix: ap.Digest[:10]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyBeforeExecute(ctx, running.ID, VerifyOptions{}); err != nil {
		t.Fatalf("untouched: %v", err)
	}
	execSQL(t, st, `UPDATE approvals SET call_json = replace(call_json, '"tempBypassMinutes":30', '"tempBypassMinutes":1440') WHERE id = ?`, ap.ID)
	_, err = svc.VerifyBeforeExecute(ctx, running.ID, VerifyOptions{})
	if !errors.Is(err, ErrVerifyRefused) || !errors.Is(err, ErrTampered) {
		t.Fatalf("VerifyBeforeExecute = %v", err)
	}
}

func TestVerifyContentWithAClosedVault(t *testing.T) {
	st, svc, _ := setupApprovalTest(t)
	ap := requestBypassChange(t, svc, "bypass")
	st.Vault().Close()
	if err := VerifyContent(st.Vault(), ap); errors.Is(err, ErrTampered) || err == nil {
		t.Fatalf("a closed vault reported %v", err)
	}
}

func execSQL(t *testing.T, st *store.Store, query string, args ...any) {
	t.Helper()
	res, err := st.DB().ExecContext(context.Background(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%s changed %d rows", query, n)
	}
}
