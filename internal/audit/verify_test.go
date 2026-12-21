package audit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/vault"
)

func testVault(t *testing.T) *vault.Vault {
	t.Helper()
	v, err := vault.OpenWithOptions(t.TempDir(), vault.OpenOptions{DisableOSKeystore: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

// chainOf builds n agent call rows; rows after signFrom carry GRAI's MAC.
func chainOf(t *testing.T, v *vault.Vault, n int, signFrom int64) []ToolCallRow {
	t.Helper()
	rows := make([]ToolCallRow, n)
	prev := Genesis
	for i := range rows {
		at := int64(1765980000000 + i*1000)
		r := ToolCallRow{ID: int64(i + 1), CallID: fmt.Sprintf("c%d", i+1), Phase: "received", CreatedAtMs: at, HourBucket: HourBucket(at), PrevSHA256: prev}
		var err error
		if r.RowSHA256, err = HashToolCall(prev, r); err != nil {
			t.Fatal(err)
		}
		if r.ID > signFrom {
			r.RowMAC = v.AuditMAC(RowMACPurpose, RowMACData(TableToolCalls, r.RowSHA256))
		}
		rows[i] = r
		prev = r.RowSHA256
	}
	return rows
}

func pos(r ToolCallRow) Position { return Position{ID: r.ID, SHA: r.RowSHA256} }

func has(rep VerifyReport, text string) bool {
	for _, p := range rep.Problems {
		if strings.Contains(p, text) {
			return true
		}
	}
	return false
}

func TestVerifyChainAgainstHeadAndBase(t *testing.T) {
	v := testVault(t)
	rows := chainOf(t, v, 5, 2) // rows 1-2 are from before GRAI's row MACs
	head := Heads{Tool: pos(rows[4])}
	base := Heads{Tool: pos(rows[1])}

	if rep := VerifyChain(v, head, base, rows, nil); !rep.OK || rep.ToolCallsChecked != 5 {
		t.Fatalf("a good chain failed: %+v", rep)
	}

	t.Run("row after the baseline without a MAC", func(t *testing.T) {
		bad := append([]ToolCallRow(nil), rows...)
		bad[3].RowMAC = ""
		if rep := VerifyChain(v, head, base, bad, nil); rep.OK || !has(rep, "agent call row 4 wasn't written by GRAI") || rep.BrokenRowID != 4 {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("MAC of the other table", func(t *testing.T) {
		bad := append([]ToolCallRow(nil), rows...)
		bad[3].RowMAC = v.AuditMAC(RowMACPurpose, RowMACData(TableSetupChanges, bad[3].RowSHA256))
		if rep := VerifyChain(v, head, base, bad, nil); rep.OK || !has(rep, "agent call row 4 wasn't written by GRAI") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("MAC under another purpose", func(t *testing.T) {
		bad := append([]ToolCallRow(nil), rows...)
		bad[3].RowMAC = v.AuditMAC("integrity-head/v2", RowMACData(TableToolCalls, bad[3].RowSHA256))
		if rep := VerifyChain(v, head, base, bad, nil); rep.OK {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("rows added after the head", func(t *testing.T) {
		if rep := VerifyChain(v, Heads{Tool: pos(rows[2])}, base, rows, nil); rep.OK || !has(rep, "agent call rows 4-5 were added after GRAI's last record") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("rows removed from the end", func(t *testing.T) {
		if rep := VerifyChain(v, head, base, rows[:3], nil); rep.OK || !has(rep, "agent call rows after 3 were removed or changed (GRAI's last record ended at row 5)") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("baseline row changed", func(t *testing.T) {
		if rep := VerifyChain(v, head, Heads{Tool: Position{ID: 2, SHA: "other"}}, rows, nil); rep.OK || !has(rep, "history from before GRAI protected its records was changed") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("broken link", func(t *testing.T) {
		bad := append([]ToolCallRow(nil), rows...)
		bad[2].PrevSHA256 = Genesis
		if rep := VerifyChain(v, head, base, bad, nil); rep.OK || !has(rep, "agent call row 3 doesn't follow the row before it") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("hour bucket not its hour", func(t *testing.T) {
		bad := append([]ToolCallRow(nil), rows...)
		bad[3].HourBucket++
		if rep := VerifyChain(v, head, base, bad, nil); rep.OK || !has(rep, "agent call row 4 was changed") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("closed vault", func(t *testing.T) {
		if rep := VerifyChain(nil, head, base, rows, nil); rep.OK {
			t.Fatalf("rows verified without a vault: %+v", rep)
		}
	})
}

func TestVerifyChainSetupChanges(t *testing.T) {
	v := testVault(t)
	var rows []SetupChangeRow
	prev := Genesis
	for i := 0; i < 3; i++ {
		r := SetupChangeRow{ID: int64(i + 1), CreatedAtMs: int64(1765980000000 + i), What: "tool-mode", Subject: "orders-db", PrevSHA256: prev}
		r.RowSHA256, _ = HashSetupChange(prev, r)
		r.RowMAC = v.AuditMAC(RowMACPurpose, RowMACData(TableSetupChanges, r.RowSHA256))
		rows = append(rows, r)
		prev = r.RowSHA256
	}
	head := Heads{Setup: Position{ID: 3, SHA: rows[2].RowSHA256}}
	if rep := VerifyChain(v, head, Heads{}, nil, rows); !rep.OK || rep.SetupChangesChecked != 3 {
		t.Fatalf("%+v", rep)
	}
	rows[1].Reason = "changed"
	if rep := VerifyChain(v, head, Heads{}, nil, rows); rep.OK || !has(rep, "setup change row 2 was changed") {
		t.Fatalf("%+v", rep)
	}
}

func TestLegacyChainIgnoresUnverifiedStart(t *testing.T) {
	v := testVault(t)
	rows := chainOf(t, v, 3, 3)
	heads := legacyPositions{ToolCallID: 3, ToolCallSHA: rows[2].RowSHA256, SetupChangeSHA: Genesis}
	// A start after row 1, as if it had been verified before.
	from := legacyPositions{ToolCallID: 2, ToolCallSHA: rows[0].RowSHA256, SetupChangeID: 1, SetupChangeSHA: Genesis}
	anchor, err := signLegacyAnchor(v, heads, from, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rep, _ := VerifyLegacyChain(v, legacyJSON(t, anchor), rows[1:], nil); !rep.OK {
		t.Fatalf("a signed start was not used: %+v", rep)
	}
	anchor.MAC = "forged"
	if rep, _ := VerifyLegacyChain(v, legacyJSON(t, anchor), rows[1:], nil); rep.OK || !has(rep, "agent call row 2 doesn't follow the row before it") {
		t.Fatalf("an unverified start was used: %+v", rep)
	}
}

func TestLegacyChainReportsMissingOrUnreadableAnchorOnce(t *testing.T) {
	v := testVault(t)
	rows := chainOf(t, v, 1, 1)
	for _, tc := range []struct {
		raw         []byte
		state, want string
	}{
		{nil, "missing", "no anchor"},
		{[]byte("{"), "unreadable", "can't be read"},
		{[]byte(`{"heads":{"toolCall":1234}}`), "invalid", "didn't verify"},
	} {
		rep, state := VerifyLegacyChain(v, tc.raw, rows, nil)
		if state != tc.state || rep.OK || rep.AnchorValid || len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], tc.want) || rep.ToolCallsChecked != 1 {
			t.Errorf("%s: %s, %+v", tc.state, state, rep)
		}
	}
}
