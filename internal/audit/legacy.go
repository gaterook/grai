package audit

import (
	"encoding/json"
	"fmt"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

// Earlier releases wrote a signed snapshot of the two audit chains in
// meta["audit.head-mac"]. Only the first upgrade reads this format.

// legacyPositions captures the (id, sha256) tip or verified start of both audit chains
// in the anchor of earlier releases.
type legacyPositions struct {
	ToolCallID     int64  `json:"toolCall"`
	ToolCallSHA    string `json:"toolCallSha"`
	SetupChangeID  int64  `json:"setupChange"`
	SetupChangeSHA string `json:"setupChangeSha"`
}

type legacyAnchor struct {
	Heads        legacyPositions `json:"heads"`
	VerifiedFrom legacyPositions `json:"verifiedFrom"`
	Links        bool            `json:"links"`
	AtMs         int64           `json:"at"`
	MAC          string          `json:"mac"`
}

// verifyLegacyAnchor checks the vault HMAC on anchor.
func verifyLegacyAnchor(v *vault.Vault, anchor legacyAnchor) bool {
	if v == nil || anchor.MAC == "" {
		return false
	}
	payload, err := unsignedAnchorBytes(anchor)
	if err != nil {
		return false
	}
	return v.VerifyAuditHeadMAC(payload, anchor.MAC)
}

func unsignedAnchorBytes(a legacyAnchor) ([]byte, error) {
	doc := map[string]any{
		"heads": map[string]any{
			"toolCall":       a.Heads.ToolCallID,
			"toolCallSha":    a.Heads.ToolCallSHA,
			"setupChange":    a.Heads.SetupChangeID,
			"setupChangeSha": a.Heads.SetupChangeSHA,
		},
		"verifiedFrom": map[string]any{
			"toolCall":       a.VerifiedFrom.ToolCallID,
			"toolCallSha":    a.VerifiedFrom.ToolCallSHA,
			"setupChange":    a.VerifiedFrom.SetupChangeID,
			"setupChangeSha": a.VerifiedFrom.SetupChangeSHA,
		},
		"links": a.Links,
		"at":    a.AtMs,
	}
	return canonical.Marshal(doc)
}

// VerifyLegacyChain checks both hash chains and the anchor of an earlier release
// (meta "audit.head-mac"). GRAI runs it once, when it first protects such a
// database, and keeps what it finds as open alarms.
func VerifyLegacyChain(v *vault.Vault, raw []byte, toolCalls []ToolCallRow, setupChanges []SetupChangeRow) (VerifyReport, string) {
	report := VerifyReport{OK: true}
	addProblem := func(table string, rowID int64, msg string) {
		report.OK = false
		if report.BrokenTable == "" {
			report.BrokenTable = table
			report.BrokenRowID = rowID
		}
		report.Problems = append(report.Problems, msg)
	}

	// Never use either the start or the end positions of an invalid anchor.
	var decoded legacyAnchor
	var anchor *legacyAnchor
	state := "missing"
	report.AnchorPresent = raw != nil
	switch {
	case raw == nil:
		if len(toolCalls) > 0 || len(setupChanges) > 0 {
			addProblem("meta", 0, "the audit history has no anchor yet")
		}
	case json.Unmarshal(raw, &decoded) != nil:
		state = "unreadable"
		addProblem("meta", 0, "the stored head of the audit chain can't be read")
	case !verifyLegacyAnchor(v, decoded):
		state = "invalid"
		addProblem("meta", 0, "the stored head of the audit chain didn't verify")
	default:
		state = "valid"
		anchor = &decoded
		report.AnchorValid = true
	}

	// Walk audit_tool_calls.
	expectedPrev := Genesis
	// verifiedFrom counts only when the anchor's MAC verifies.
	if anchor != nil && anchor.Links && anchor.VerifiedFrom.ToolCallSHA != "" {
		expectedPrev = anchor.VerifiedFrom.ToolCallSHA
	}
	var anchoredTCFound bool
	for _, row := range toolCalls {
		report.ToolCallsChecked++
		if row.PrevSHA256 != expectedPrev {
			addProblem("audit_tool_calls", row.ID, fmt.Sprintf("agent call row %d doesn't follow the row before it", row.ID))
		}
		computed, err := HashStoredToolCall(row.PrevSHA256, row)
		if err != nil || computed != row.RowSHA256 {
			addProblem("audit_tool_calls", row.ID, fmt.Sprintf("agent call row %d was changed", row.ID))
		}
		if anchor != nil && anchor.Heads.ToolCallID > 0 && row.ID == anchor.Heads.ToolCallID {
			anchoredTCFound = true
			if row.RowSHA256 != anchor.Heads.ToolCallSHA {
				addProblem("audit_tool_calls", row.ID, fmt.Sprintf("agent call row %d was removed or changed", row.ID))
			}
		}
		expectedPrev = row.RowSHA256
	}
	if anchor != nil && anchor.Heads.ToolCallID > 0 && !anchoredTCFound {
		addProblem("audit_tool_calls", anchor.Heads.ToolCallID, fmt.Sprintf("agent call row %d was removed or changed", anchor.Heads.ToolCallID))
	}

	// Walk audit_setup_changes.
	expectedSetupPrev := Genesis
	if anchor != nil && anchor.Links && anchor.VerifiedFrom.SetupChangeSHA != "" {
		expectedSetupPrev = anchor.VerifiedFrom.SetupChangeSHA
	}
	var anchoredSCFound bool
	for _, row := range setupChanges {
		report.SetupChangesChecked++
		if row.PrevSHA256 != expectedSetupPrev {
			addProblem("audit_setup_changes", row.ID, fmt.Sprintf("setup change row %d doesn't follow the row before it", row.ID))
		}
		computed, err := HashSetupChange(row.PrevSHA256, row)
		if err != nil || computed != row.RowSHA256 {
			addProblem("audit_setup_changes", row.ID, fmt.Sprintf("setup change row %d was changed", row.ID))
		}
		if anchor != nil && anchor.Heads.SetupChangeID > 0 && row.ID == anchor.Heads.SetupChangeID {
			anchoredSCFound = true
			if row.RowSHA256 != anchor.Heads.SetupChangeSHA {
				addProblem("audit_setup_changes", row.ID, fmt.Sprintf("setup change row %d was removed or changed", row.ID))
			}
		}
		expectedSetupPrev = row.RowSHA256
	}
	if anchor != nil && anchor.Heads.SetupChangeID > 0 && !anchoredSCFound {
		addProblem("audit_setup_changes", anchor.Heads.SetupChangeID, fmt.Sprintf("setup change row %d was removed or changed", anchor.Heads.SetupChangeID))
	}

	return report, state
}
