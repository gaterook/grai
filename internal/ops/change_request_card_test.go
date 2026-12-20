package ops

import (
	"context"
	"strings"
	"testing"
)

// V-04.2: the card shows the change request inside the digest-covered call, never the
// old change_request_json column, which no MAC or digest covers.
func TestCardIgnoresChangeRequestColumn(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	newPolicyTestConnection(t, eng, "card-pg", "dev")
	_, ap, err := eng.RequestPolicyChange(ctx, RequestPolicyChangeRequest{ClientName: "codex", Connection: "card-pg", ToolName: "sql_execute", TempBypassMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.store.DB().ExecContext(ctx, `UPDATE approvals SET change_request_json = ? WHERE id = ?`,
		`{"changeType":"limits","type":"sqlite","changes":[{"field":"rowLimit","from":"1000","to":"10"}]}`, ap.ID); err != nil {
		t.Fatal(err)
	}
	ap, err = eng.store.GetApproval(ctx, ap.ID)
	if err != nil {
		t.Fatal(err)
	}
	card := eng.BuildApprovalCardForPerson(ctx, ap)
	if card.ChangeType != "bypass" {
		t.Fatalf("changeType = %q", card.ChangeType)
	}
	if card.ConnectorType == "sqlite" {
		t.Fatal("the card took the connector type from the column")
	}
	bypassShown := false
	for _, c := range card.Changes {
		if c.Field == "rowLimit" {
			t.Fatalf("the card shows the column's change list: %+v", card.Changes)
		}
		if strings.HasPrefix(c.Field, "temporary bypass") {
			bypassShown = true
		}
	}
	if !bypassShown {
		t.Fatalf("the card lost the requested bypass: %+v", card.Changes)
	}
}
