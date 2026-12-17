package approval

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
)

func TestConformanceApprovalTransitions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "approval-transitions.json"))
	if err != nil {
		t.Fatalf("read approval-transitions.json: %v", err)
	}
	var corpus struct {
		Scenarios []struct {
			Name  string `json:"name"`
			Kind  string `json:"kind"`
			Steps []struct {
				Op                    string `json:"op"`
				SQL                   string `json:"sql"`
				Action                string `json:"action"`
				Via                   string `json:"via"`
				DigestPrefixLen       int    `json:"digestPrefixLen"`
				Minutes               int    `json:"minutes"`
				ExpectReused          *bool  `json:"expectReused"`
				ExpectStatus          string `json:"expectStatus"`
				ExpectError           string `json:"expectError"`
				ExpectExpiredCount    int    `json:"expectExpiredCount"`
				ExpectReconciledCount int    `json:"expectReconciledCount"`
				ExpectStatusAfter     string `json:"expectStatusAfter"`
				ExpectOutcomeUnknown  bool   `json:"expectOutcomeUnknown"`
			} `json:"steps"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse approval-transitions.json: %v", err)
	}
	if len(corpus.Scenarios) == 0 {
		t.Fatal("empty approval-transitions.json")
	}

	ctx := context.Background()
	for _, sc := range corpus.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			st, svc, now := setupApprovalTest(t)
			var lastApproval store.Approval

			for idx, step := range sc.Steps {
				switch step.Op {
				case "request":
					req := NewRequest{
						Kind:          store.ApprovalKind(sc.Kind),
						EndpointID:    store.DefaultEndpointID,
						EndpointSlug:  store.DefaultEndpointSlug,
						ClientID:      "cli_1",
						ClientLabel:   "cursor",
						ConnectionID:  "cn_1",
						Connection:    "orders-db",
						ConfigVersion: 1,
						Env:           gpp.EnvDev,
						ToolName:      "sql_execute",
						Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: step.SQL},
					}
					if req.Kind == store.ApprovalKindChangeRequest {
						req.ChangeRequest = json.RawMessage(step.SQL)
						req.Preview.Language = "json"
					} else {
						b, _ := json.Marshal(map[string]any{"sql": step.SQL})
						req.Arguments = b
					}
					tk, err := svc.RequestOrReuse(ctx, req)
					if err != nil {
						t.Fatalf("step %d request: %v", idx, err)
					}
					if step.ExpectReused != nil && tk.Reused != *step.ExpectReused {
						t.Fatalf("step %d reused = %v, want %v", idx, tk.Reused, *step.ExpectReused)
					}
					if step.ExpectStatus != "" && string(tk.Approval.Status) != step.ExpectStatus {
						t.Fatalf("step %d status = %s, want %s", idx, tk.Approval.Status, step.ExpectStatus)
					}
					lastApproval = tk.Approval

				case "decide":
					prefix := ""
					if step.DigestPrefixLen > 0 && step.DigestPrefixLen <= len(lastApproval.Digest) {
						prefix = lastApproval.Digest[:step.DigestPrefixLen]
					}
					res, err := svc.Decide(ctx, DecideRequest{
						ID:           lastApproval.ID,
						Action:       DecisionAction(step.Action),
						Via:          step.Via,
						DigestPrefix: prefix,
					})
					if step.ExpectError != "" {
						checkExpectedApprovalErr(t, idx, step.ExpectError, err)
						continue
					}
					if err != nil {
						t.Fatalf("step %d decide unexpected err: %v", idx, err)
					}
					if step.ExpectStatus != "" && string(res.Status) != step.ExpectStatus {
						t.Fatalf("step %d status = %s, want %s", idx, res.Status, step.ExpectStatus)
					}
					lastApproval = res

				case "advanceMinutes":
					*now = now.Add(time.Duration(step.Minutes) * time.Minute)

				case "expireDue":
					n, err := svc.ExpireDue(ctx)
					if err != nil || n != step.ExpectExpiredCount {
						t.Fatalf("step %d expireDue = %d (err=%v), want %d", idx, n, err, step.ExpectExpiredCount)
					}

				case "reconcileStartup":
					n, err := svc.ReconcileOnStartup(ctx)
					if err != nil || n != step.ExpectReconciledCount {
						t.Fatalf("step %d reconcileStartup = %d (err=%v), want %d", idx, n, err, step.ExpectReconciledCount)
					}
					reloaded, err := st.GetApproval(ctx, lastApproval.ID)
					if err != nil {
						t.Fatal(err)
					}
					if string(reloaded.Status) != step.ExpectStatusAfter || reloaded.OutcomeUnknown != step.ExpectOutcomeUnknown {
						t.Fatalf("step %d after reconcile: status=%s outcomeUnknown=%v", idx, reloaded.Status, reloaded.OutcomeUnknown)
					}
				}
			}
		})
	}
}

func checkExpectedApprovalErr(t *testing.T, step int, want string, err error) {
	t.Helper()
	var target error
	switch want {
	case "digest_required":
		target = ErrDigestRequired
	case "digest_mismatch":
		target = ErrDigestMismatch
	case "invalid_channel":
		target = ErrInvalidChannel
	case "conflict":
		target = ErrConflict
	case "expired":
		target = ErrExpired
	default:
		t.Fatalf("step %d unknown expected error %q", step, want)
	}
	if !errors.Is(err, target) {
		t.Fatalf("step %d expected error %v, got %v", step, target, err)
	}
}
