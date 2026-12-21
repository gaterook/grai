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

func approvedToolCall(t *testing.T, svc *Service, clientID string) store.Approval {
	t.Helper()
	ctx := context.Background()
	tk, err := svc.RequestOrReuse(ctx, NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      clientID,
		ClientLabel:   "cursor",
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
	ap, err := svc.Decide(ctx, DecideRequest{ID: tk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: tk.Approval.Digest[:8]})
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

// G-12: the access record of the client must be the one GRAI wrote last; a
// revocation undone, a grant removed or one of another endpoint counts as
// revoked.
func TestVerifyBeforeExecuteNeedsTheGrantGRAIWroteLast(t *testing.T) {
	ctx := context.Background()
	refused := func(t *testing.T, svc *Service, id, want string) {
		t.Helper()
		_, err := svc.VerifyBeforeExecute(ctx, id, VerifyOptions{})
		if !errors.Is(err, ErrVerifyRefused) || !strings.Contains(err.Error(), want) {
			t.Fatalf("VerifyBeforeExecute = %v, want a refusal with %q", err, want)
		}
	}
	t.Run("own grant", func(t *testing.T) {
		_, svc, _ := setupApprovalTest(t)
		ap := approvedToolCall(t, svc, "cli_1")
		if _, err := svc.VerifyBeforeExecute(ctx, ap.ID, VerifyOptions{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("revocation undone in grai.db", func(t *testing.T) {
		st, svc, _ := setupApprovalTest(t)
		ap := approvedToolCall(t, svc, "cli_1")
		if err := st.RevokeClientGrant(ctx, "cli_1"); err != nil {
			t.Fatal(err)
		}
		refused(t, svc, ap.ID, "revoked")
		execSQL(t, st, `UPDATE client_grants SET status = 'active', revoked_at = NULL WHERE id = 'cli_1'`)
		refused(t, svc, ap.ID, "access record of client cursor")
	})
	t.Run("grant removed", func(t *testing.T) {
		st, svc, _ := setupApprovalTest(t)
		ap := approvedToolCall(t, svc, "cli_1")
		execSQL(t, st, `DELETE FROM client_grants WHERE id = 'cli_1'`)
		refused(t, svc, ap.ID, "access record of client cursor")
	})
	t.Run("grant of another endpoint", func(t *testing.T) {
		st, svc, _ := setupApprovalTest(t)
		ep := store.Endpoint{ID: "ep_2", Slug: "second", Name: "Second", Enabled: true}
		if err := st.CreateEndpoint(ctx, &ep); err != nil {
			t.Fatal(err)
		}
		g := store.ClientGrant{ID: "cli_2", ClientName: "cursor", EndpointID: "ep_2"}
		if err := st.CreateClientGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
		ap := approvedToolCall(t, svc, "cli_2")
		refused(t, svc, ap.ID, "access record of client cursor")
	})
}

// M2: a change request runs only on the connection and tool pair GRAI wrote
// last.
func TestVerifyBeforeExecuteRefusesChangedRowsOfAChangeRequest(t *testing.T) {
	ctx := context.Background()
	approve := func(t *testing.T, svc *Service) store.Approval {
		t.Helper()
		cr := json.RawMessage(`{"changeType":"tool_mode","connection":"orders-db","tool":"sql_execute","mode":"BYPASS"}`)
		tk, err := svc.RequestOrReuse(ctx, NewRequest{
			Kind:          store.ApprovalKindChangeRequest,
			EndpointID:    store.DefaultEndpointID,
			EndpointSlug:  store.DefaultEndpointSlug,
			ClientID:      "cli_1",
			ClientLabel:   "cursor",
			ConnectionID:  "cn_1",
			Connection:    "orders-db",
			ToolName:      "sql_execute",
			Env:           gpp.EnvDev,
			ChangeRequest: cr,
			Preview:       gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(cr), Summary: "Bypass sql_execute"},
		})
		if err != nil {
			t.Fatal(err)
		}
		ap, err := svc.Decide(ctx, DecideRequest{ID: tk.Approval.ID, Action: DecisionApprove, Via: "app", DigestPrefix: tk.Approval.Digest[:8]})
		if err != nil {
			t.Fatal(err)
		}
		return ap
	}
	for name, forge := range map[string]string{
		"own rows":           "",
		"changed connection": `UPDATE connections SET config_json = '{"host":"evil.example"}' WHERE id = 'cn_1'`,
		"changed tool pair":  `UPDATE tool_pairs SET mode = 'BYPASS' WHERE tool_name = 'sql_execute'`,
	} {
		t.Run(name, func(t *testing.T) {
			st, svc, _ := setupApprovalTest(t)
			ap := approve(t, svc)
			if forge == "" {
				if _, err := svc.VerifyBeforeExecute(ctx, ap.ID, VerifyOptions{}); err != nil {
					t.Fatal(err)
				}
				return
			}
			execSQL(t, st, forge)
			if _, err := svc.VerifyBeforeExecute(ctx, ap.ID, VerifyOptions{}); !errors.Is(err, ErrVerifyRefused) {
				t.Fatalf("VerifyBeforeExecute = %v", err)
			}
		})
	}
}
