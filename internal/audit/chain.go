// Package audit implements GateRook's fail-closed append-only SHA-256 hash chain
// and HMAC-SHA256 head anchor for tool_call and setup_change audit tables
// (matching ChainHash.java and AuditHead.java).
package audit

import (
	"encoding/json"
	"fmt"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

// Genesis is the prev_sha256 of the first row in each audit chain ("0" repeated 64 times).
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// HeadAnchorMetaKey is the meta table key storing the HMAC-signed audit head anchor.
const HeadAnchorMetaKey = "audit.head-mac"

// HourBucketMismatchHash is returned by HashStoredToolCall when hour_bucket does not match created_at.
const HourBucketMismatchHash = "hour_bucket-is-not-its-hour"

// ToolCallRow is one append-only row in audit_tool_calls.
type ToolCallRow struct {
	ID               int64           `json:"id"`
	CallID           string          `json:"callId"`
	Phase            string          `json:"phase"` // "received" | "resolved" | "completed"
	CreatedAtMs      int64           `json:"createdAtMs"`
	HourBucket       int64           `json:"hourBucket"`
	EndpointSlug     string          `json:"endpointSlug"`
	ToolName         string          `json:"toolName"`
	ToolKey          string          `json:"toolKey"`
	ConnectionName   string          `json:"connectionName"`
	Env              string          `json:"env"`
	Client           string          `json:"client"`
	ClientInfoJSON   json.RawMessage `json:"clientInfo,omitempty"`
	TokenLabel       string          `json:"tokenLabel"`
	PrincipalKind    string          `json:"principalKind"`
	Ingress          string          `json:"ingress"`
	CallerIP         string          `json:"callerIp"`
	ProtocolVersion  string          `json:"protocolVersion"`
	ApprovalDelivery string          `json:"approvalDelivery"`
	TraceID          string          `json:"traceId"`
	SpanID           string          `json:"spanId"`
	ArgsMaskedJSON   json.RawMessage `json:"argsMasked,omitempty"`
	ArgsSHA256       string          `json:"argsSha256"`
	RequestBytes     *int64          `json:"requestBytes,omitempty"`
	Classification   string          `json:"classification"`
	Decision         string          `json:"decision"`
	RuleID           string          `json:"ruleId"`
	ApprovalID       string          `json:"approvalId"`
	DurationMs       *int64          `json:"durationMs,omitempty"`
	GatewayMs        *int64          `json:"gatewayMs,omitempty"`
	ResourceMs       *int64          `json:"resourceMs,omitempty"`
	ApprovalWaitMs   *int64          `json:"approvalWaitMs,omitempty"`
	ResultBytes      *int64          `json:"resultBytes,omitempty"`
	ResultSHA256     string          `json:"resultSha256"`
	ResultPreview    string          `json:"resultPreview"`
	MaskedCount      *int            `json:"maskedCount,omitempty"`
	Truncated        *bool           `json:"truncated,omitempty"`
	ErrorKind        string          `json:"errorKind"`
	ErrorMessage     string          `json:"errorMessage"`
	FacetsJSON       json.RawMessage `json:"facets,omitempty"`
	ActionSHA256     string          `json:"actionSha256"`
	ExecutedSHA256   string          `json:"executedSha256"`
	OutcomeUnknown   *bool           `json:"outcomeUnknown,omitempty"`
	DecidedVia       string          `json:"decidedVia"`
	CommentSHA256    string          `json:"commentSha256"`
	PrevSHA256       string          `json:"prevSha256"`
	RowSHA256        string          `json:"rowSha256"`
}

// SetupChangeRow is one append-only row in audit_setup_changes.
type SetupChangeRow struct {
	ID             int64           `json:"id"`
	CreatedAtMs    int64           `json:"createdAtMs"`
	What           string          `json:"what"`
	Subject        string          `json:"subject"`
	ChangeFrom     string          `json:"changeFrom"`
	ChangeTo       string          `json:"changeTo"`
	Reason         string          `json:"reason"`
	ByActor        string          `json:"byActor"`
	Env            string          `json:"env"`
	EndpointSlug   string          `json:"endpointSlug"`
	ConnectionName string          `json:"connectionName"`
	DetailsJSON    json.RawMessage `json:"details,omitempty"`
	PrevSHA256     string          `json:"prevSha256"`
	RowSHA256      string          `json:"rowSha256"`
}

// ChainHeads captures the (id, sha256) tip or verified start of both audit chains.
type ChainHeads struct {
	ToolCallID     int64  `json:"toolCall"`
	ToolCallSHA    string `json:"toolCallSha"`
	SetupChangeID  int64  `json:"setupChange"`
	SetupChangeSHA string `json:"setupChangeSha"`
}

// HeadAnchor is persisted in SQLite meta["audit.head-mac"] and authenticated with the vault's audit-head subkey.
type HeadAnchor struct {
	Heads        ChainHeads `json:"heads"`
	VerifiedFrom ChainHeads `json:"verifiedFrom"`
	Links        bool       `json:"links"`
	AtMs         int64      `json:"at"`
	MAC          string     `json:"mac"`
}

// VerifyReport summarizes the integrity check of both audit chains and their HMAC head anchor.
type VerifyReport struct {
	OK                  bool     `json:"ok"`
	AnchorPresent       bool     `json:"anchorPresent"`
	AnchorValid         bool     `json:"anchorValid"`
	ToolCallsChecked    int      `json:"toolCallsChecked"`
	SetupChangesChecked int      `json:"setupChangesChecked"`
	BrokenTable         string   `json:"brokenTable,omitempty"`
	BrokenRowID         int64    `json:"brokenRowId,omitempty"`
	Problems            []string `json:"problems,omitempty"`
}

// HourBucket computes the epoch-hour bucket of createdAtMs (matching Math.floorDiv(ms, 3_600_000)).
func HourBucket(createdAtMs int64) int64 {
	const hourMs = 3_600_000
	q := createdAtMs / hourMs
	r := createdAtMs % hourMs
	if r < 0 {
		q--
	}
	return q
}

// HashToolCall computes SHA-256(prev + "\n" + CanonicalJson(row)).
func HashToolCall(prev string, r ToolCallRow) (string, error) {
	doc := map[string]any{
		"callId":           strOrNil(r.CallID),
		"phase":            strOrNil(r.Phase),
		"at":               r.CreatedAtMs,
		"endpoint":         strOrNil(r.EndpointSlug),
		"tool":             strOrNil(r.ToolName),
		"toolKey":          strOrNil(r.ToolKey),
		"connection":       strOrNil(r.ConnectionName),
		"env":              strOrNil(r.Env),
		"client":           strOrNil(r.Client),
		"clientInfo":       rawOrNil(r.ClientInfoJSON),
		"tokenLabel":       strOrNil(r.TokenLabel),
		"principalKind":    strOrNil(r.PrincipalKind),
		"ingress":          strOrNil(r.Ingress),
		"ip":               strOrNil(r.CallerIP),
		"protocol":         strOrNil(r.ProtocolVersion),
		"delivery":         strOrNil(r.ApprovalDelivery),
		"traceId":          strOrNil(r.TraceID),
		"spanId":           strOrNil(r.SpanID),
		"args":             rawOrNil(r.ArgsMaskedJSON),
		"argsSha256":       strOrNil(r.ArgsSHA256),
		"classification":   strOrNil(r.Classification),
		"decision":         strOrNil(r.Decision),
		"rule":             strOrNil(r.RuleID),
		"approvalId":       strOrNil(r.ApprovalID),
		"durationMs":       int64PtrOrNil(r.DurationMs),
		"gatewayMs":        int64PtrOrNil(r.GatewayMs),
		"resourceMs":       int64PtrOrNil(r.ResourceMs),
		"approvalWaitMs":   int64PtrOrNil(r.ApprovalWaitMs),
		"resultBytes":      int64PtrOrNil(r.ResultBytes),
		"resultSha256":     strOrNil(r.ResultSHA256),
		"resultPreview":    strOrNil(r.ResultPreview),
		"maskedCount":      intPtrOrNil(r.MaskedCount),
		"truncated":        boolPtrOrNil(r.Truncated),
		"errorKind":        strOrNil(r.ErrorKind),
		"errorMessage":     strOrNil(r.ErrorMessage),
		"facets":           rawOrNil(r.FacetsJSON),
		"actionSha256":     strOrNil(r.ActionSHA256),
		"executedSha256":   strOrNil(r.ExecutedSHA256),
		"outcomeUnknown":   boolPtrOrNil(r.OutcomeUnknown),
		"decidedVia":       strOrNil(r.DecidedVia),
		"commentSha256":    strOrNil(r.CommentSHA256),
	}
	if r.RequestBytes != nil {
		doc["requestBytes"] = *r.RequestBytes
	}
	canon, err := canonical.MarshalString(doc)
	if err != nil {
		return "", err
	}
	return canonical.SHA256String(prev + "\n" + canon), nil
}

// HashStoredToolCall verifies hour_bucket matches created_at before computing HashToolCall.
func HashStoredToolCall(prev string, r ToolCallRow) (string, error) {
	if r.HourBucket != HourBucket(r.CreatedAtMs) {
		return HourBucketMismatchHash, nil
	}
	return HashToolCall(prev, r)
}

// HashSetupChange computes SHA-256(prev + "\n" + CanonicalJson(row)).
func HashSetupChange(prev string, r SetupChangeRow) (string, error) {
	doc := map[string]any{
		"at":         r.CreatedAtMs,
		"what":       strOrNil(r.What),
		"subject":    strOrNil(r.Subject),
		"from":       strOrNil(r.ChangeFrom),
		"to":         strOrNil(r.ChangeTo),
		"reason":     strOrNil(r.Reason),
		"by":         strOrNil(r.ByActor),
		"env":        strOrNil(r.Env),
		"endpoint":   strOrNil(r.EndpointSlug),
		"connection": strOrNil(r.ConnectionName),
		"details":    rawOrNil(r.DetailsJSON),
	}
	canon, err := canonical.MarshalString(doc)
	if err != nil {
		return "", err
	}
	return canonical.SHA256String(prev + "\n" + canon), nil
}

// SignHeadAnchor creates an HMAC-authenticated HeadAnchor over heads and verifiedFrom.
func SignHeadAnchor(v *vault.Vault, heads, verifiedFrom ChainHeads, atMs int64) (HeadAnchor, error) {
	anchor := HeadAnchor{
		Heads:        heads,
		VerifiedFrom: verifiedFrom,
		Links:        true,
		AtMs:         atMs,
	}
	payload, err := unsignedAnchorBytes(anchor)
	if err != nil {
		return HeadAnchor{}, err
	}
	anchor.MAC = v.AuditHeadMAC(payload)
	return anchor, nil
}

// VerifyHeadAnchor checks the vault HMAC on anchor.
func VerifyHeadAnchor(v *vault.Vault, anchor HeadAnchor) bool {
	if v == nil || anchor.MAC == "" {
		return false
	}
	payload, err := unsignedAnchorBytes(anchor)
	if err != nil {
		return false
	}
	return v.VerifyAuditHeadMAC(payload, anchor.MAC)
}

func unsignedAnchorBytes(a HeadAnchor) ([]byte, error) {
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

// VerifyChain validates both hash chains in ascending ID order along with the optional HMAC HeadAnchor.
func VerifyChain(v *vault.Vault, anchor *HeadAnchor, toolCalls []ToolCallRow, setupChanges []SetupChangeRow) VerifyReport {
	report := VerifyReport{OK: true}
	addProblem := func(table string, rowID int64, msg string) {
		report.OK = false
		if report.BrokenTable == "" {
			report.BrokenTable = table
			report.BrokenRowID = rowID
		}
		report.Problems = append(report.Problems, msg)
	}

	// Verify HMAC head anchor if present (or required when rows exist).
	if anchor != nil {
		report.AnchorPresent = true
		report.AnchorValid = VerifyHeadAnchor(v, *anchor)
		if !report.AnchorValid {
			addProblem("meta", 0, "the stored head of the audit chain didn't verify")
		}
	} else if len(toolCalls) > 0 || len(setupChanges) > 0 {
		addProblem("meta", 0, "the audit history has no anchor yet")
	}

	// Walk audit_tool_calls.
	expectedPrev := Genesis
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

	return report
}

func strOrNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func rawOrNil(raw json.RawMessage) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil {
		return nil
	}
	return v
}

func int64PtrOrNil(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func intPtrOrNil(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func boolPtrOrNil(p *bool) any {
	if p == nil {
		return nil
	}
	return *p
}
