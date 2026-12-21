package audit

import (
	"encoding/json"
	"testing"

	"github.com/gaterook/grai/internal/vault"
)

func TestHashChainAndAnchorVerification(t *testing.T) {
	v, err := vault.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	ts1 := int64(1765980000000)
	r1 := ToolCallRow{
		ID:             1,
		CallID:         "tc_1",
		Phase:          "received",
		CreatedAtMs:    ts1,
		HourBucket:     HourBucket(ts1),
		EndpointSlug:   "default",
		ToolName:       "sql_query",
		ToolKey:        "sql_query",
		ConnectionName: "orders-db",
		Env:            "dev",
		ArgsMaskedJSON: json.RawMessage(`{"sql":"SELECT 1"}`),
		Decision:       "allowed",
		PrevSHA256:     Genesis,
	}
	r1.RowSHA256, err = HashToolCall(r1.PrevSHA256, r1)
	if err != nil {
		t.Fatal(err)
	}

	r2 := r1
	r2.ID = 2
	r2.CallID = "tc_2"
	r2.PrevSHA256 = r1.RowSHA256
	r2.RowSHA256, err = HashToolCall(r2.PrevSHA256, r2)
	if err != nil {
		t.Fatal(err)
	}

	sc1 := SetupChangeRow{
		ID:          1,
		CreatedAtMs: ts1,
		What:        "connection",
		Subject:     "orders-db",
		ChangeTo:    "created",
		ByActor:     "local",
		Env:         "dev",
		DetailsJSON: json.RawMessage(`{"type":"postgres"}`),
		PrevSHA256:  Genesis,
	}
	sc1.RowSHA256, err = HashSetupChange(sc1.PrevSHA256, sc1)
	if err != nil {
		t.Fatal(err)
	}

	heads := legacyPositions{
		ToolCallID:     2,
		ToolCallSHA:    r2.RowSHA256,
		SetupChangeID:  1,
		SetupChangeSHA: sc1.RowSHA256,
	}
	from := legacyPositions{
		ToolCallID:     1,
		ToolCallSHA:    Genesis,
		SetupChangeID:  1,
		SetupChangeSHA: Genesis,
	}
	anchor, err := signLegacyAnchor(v, heads, from, ts1)
	if err != nil {
		t.Fatal(err)
	}

	rep, _ := VerifyLegacyChain(v, legacyJSON(t, anchor), []ToolCallRow{r1, r2}, []SetupChangeRow{sc1})
	if !rep.OK || !rep.AnchorValid || rep.ToolCallsChecked != 2 || rep.SetupChangesChecked != 1 {
		t.Fatalf("expected clean chain report, got %+v", rep)
	}

	// Tamper hour_bucket -> must fail!
	r1BadBucket := r1
	r1BadBucket.HourBucket++
	repBadBucket, _ := VerifyLegacyChain(v, legacyJSON(t, anchor), []ToolCallRow{r1BadBucket, r2}, []SetupChangeRow{sc1})
	if repBadBucket.OK || repBadBucket.BrokenTable != "audit_tool_calls" || repBadBucket.BrokenRowID != 1 {
		t.Fatalf("expected broken hour_bucket detection, got %+v", repBadBucket)
	}

	// Tamper anchor MAC -> must fail!
	badAnchor := anchor
	badAnchor.MAC = "tampered"
	repBadAnchor, _ := VerifyLegacyChain(v, legacyJSON(t, badAnchor), []ToolCallRow{r1, r2}, []SetupChangeRow{sc1})
	if repBadAnchor.OK || repBadAnchor.AnchorValid {
		t.Fatalf("expected invalid anchor detection, got %+v", repBadAnchor)
	}

	// Delete row 2 (anchored head missing) -> must fail!
	repDeleted, _ := VerifyLegacyChain(v, legacyJSON(t, anchor), []ToolCallRow{r1}, []SetupChangeRow{sc1})
	if repDeleted.OK || repDeleted.BrokenRowID != 2 {
		t.Fatalf("expected missing anchored row detection, got %+v", repDeleted)
	}
}

// signLegacyAnchor creates an HMAC-authenticated legacyAnchor over heads and verifiedFrom.
func signLegacyAnchor(v *vault.Vault, heads, verifiedFrom legacyPositions, atMs int64) (legacyAnchor, error) {
	anchor := legacyAnchor{
		Heads:        heads,
		VerifiedFrom: verifiedFrom,
		Links:        true,
		AtMs:         atMs,
	}
	payload, err := unsignedAnchorBytes(anchor)
	if err != nil {
		return legacyAnchor{}, err
	}
	anchor.MAC = v.AuditHeadMAC(payload)
	return anchor, nil
}

func legacyJSON(t *testing.T, a legacyAnchor) []byte {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
