// Package audit implements GateRook's fail-closed append-only SHA-256 hash chain
// for the tool_call and setup_change audit tables (matching ChainHash.java), the
// row MACs GRAI adds to every row it writes, and the chain verifier that checks
// both against GRAI's integrity head.
package audit

import (
	"encoding/json"
	"fmt"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

// Genesis is the prev_sha256 of the first row in each audit chain ("0" repeated 64 times).
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// HeadAnchorMetaKey is the meta table key of the audit anchor of earlier releases.
// GRAI reads it once, when it first protects a database of an earlier release.
const HeadAnchorMetaKey = "audit.head-mac"

// RowMACPurpose is the vault MAC purpose of an audit row's row_mac.
const RowMACPurpose = "audit-row/v2"

// Table names, as the row MAC payload names them.
const (
	TableToolCalls    = "audit_tool_calls"
	TableSetupChanges = "audit_setup_changes"
)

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
	// RowMAC is the vault MAC GRAI wrote with the row (empty for rows of
	// earlier releases). It is not part of the row's hash.
	RowMAC string `json:"-"`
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
	// RowMAC is the vault MAC GRAI wrote with the row (empty for rows of
	// earlier releases). It is not part of the row's hash.
	RowMAC string `json:"-"`
}

// Position is a row of one audit chain: its id and row_sha256. The zero
// Position (id 0) stands for an empty chain.
type Position struct {
	ID  int64  `json:"id"`
	SHA string `json:"sha"`
}

// Heads holds a Position in each audit chain.
type Heads struct {
	Tool  Position `json:"tool"`
	Setup Position `json:"setup"`
}

// RowMACData is the payload of an audit row's MAC: the table and the row's
// hash, which already covers the row and every row before it.
func RowMACData(table, rowSHA string) []byte {
	return []byte(table + "\n" + rowSHA)
}

// ChainHeads captures the (id, sha256) tip or verified start of both audit chains
// in the anchor of earlier releases.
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

// VerifyReport summarizes the integrity check of both audit chains. AnchorPresent
// and AnchorValid describe GRAI's integrity head; Alarms and Hold are the open
// alarms and the hold the head carries.
type VerifyReport struct {
	OK                  bool     `json:"ok"`
	AnchorPresent       bool     `json:"anchorPresent"`
	AnchorValid         bool     `json:"anchorValid"`
	ToolCallsChecked    int      `json:"toolCallsChecked"`
	SetupChangesChecked int      `json:"setupChangesChecked"`
	BrokenTable         string   `json:"brokenTable,omitempty"`
	BrokenRowID         int64    `json:"brokenRowId,omitempty"`
	Problems            []string `json:"problems,omitempty"`
	Alarms              []string `json:"alarms,omitempty"`
	Hold                string   `json:"hold,omitempty"`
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
		"callId":         strOrNil(r.CallID),
		"phase":          strOrNil(r.Phase),
		"at":             r.CreatedAtMs,
		"endpoint":       strOrNil(r.EndpointSlug),
		"tool":           strOrNil(r.ToolName),
		"toolKey":        strOrNil(r.ToolKey),
		"connection":     strOrNil(r.ConnectionName),
		"env":            strOrNil(r.Env),
		"client":         strOrNil(r.Client),
		"clientInfo":     rawOrNil(r.ClientInfoJSON),
		"tokenLabel":     strOrNil(r.TokenLabel),
		"principalKind":  strOrNil(r.PrincipalKind),
		"ingress":        strOrNil(r.Ingress),
		"ip":             strOrNil(r.CallerIP),
		"protocol":       strOrNil(r.ProtocolVersion),
		"delivery":       strOrNil(r.ApprovalDelivery),
		"traceId":        strOrNil(r.TraceID),
		"spanId":         strOrNil(r.SpanID),
		"args":           rawOrNil(r.ArgsMaskedJSON),
		"argsSha256":     strOrNil(r.ArgsSHA256),
		"classification": strOrNil(r.Classification),
		"decision":       strOrNil(r.Decision),
		"rule":           strOrNil(r.RuleID),
		"approvalId":     strOrNil(r.ApprovalID),
		"durationMs":     int64PtrOrNil(r.DurationMs),
		"gatewayMs":      int64PtrOrNil(r.GatewayMs),
		"resourceMs":     int64PtrOrNil(r.ResourceMs),
		"approvalWaitMs": int64PtrOrNil(r.ApprovalWaitMs),
		"resultBytes":    int64PtrOrNil(r.ResultBytes),
		"resultSha256":   strOrNil(r.ResultSHA256),
		"resultPreview":  strOrNil(r.ResultPreview),
		"maskedCount":    intPtrOrNil(r.MaskedCount),
		"truncated":      boolPtrOrNil(r.Truncated),
		"errorKind":      strOrNil(r.ErrorKind),
		"errorMessage":   strOrNil(r.ErrorMessage),
		"facets":         rawOrNil(r.FacetsJSON),
		"actionSha256":   strOrNil(r.ActionSHA256),
		"executedSha256": strOrNil(r.ExecutedSHA256),
		"outcomeUnknown": boolPtrOrNil(r.OutcomeUnknown),
		"decidedVia":     strOrNil(r.DecidedVia),
		"commentSha256":  strOrNil(r.CommentSHA256),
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

// VerifyChain checks both audit chains, each in ascending id order from Genesis,
// against GRAI's integrity head. head is the last row of each chain as GRAI
// wrote it; base is the last row of each chain from before GRAI protected its
// records (rows up to it carry no MAC and are pinned by its hash).
//
// For each row: it follows the row before it; its hash is right (with the hour
// bucket check); after base, its MAC verifies; after head, it is reported as
// added. The rows at base and at head must exist with the recorded hashes.
func VerifyChain(v *vault.Vault, head, base Heads, toolCalls []ToolCallRow, setupChanges []SetupChangeRow) VerifyReport {
	report := VerifyReport{OK: true}
	calls := make([]chainRow, len(toolCalls))
	for i, r := range toolCalls {
		computed, err := HashStoredToolCall(r.PrevSHA256, r)
		calls[i] = chainRow{id: r.ID, prev: r.PrevSHA256, sha: r.RowSHA256, mac: r.RowMAC, computed: computed, hashErr: err}
	}
	changes := make([]chainRow, len(setupChanges))
	for i, r := range setupChanges {
		computed, err := HashSetupChange(r.PrevSHA256, r)
		changes[i] = chainRow{id: r.ID, prev: r.PrevSHA256, sha: r.RowSHA256, mac: r.RowMAC, computed: computed, hashErr: err}
	}
	report.ToolCallsChecked = len(calls)
	report.SetupChangesChecked = len(changes)
	walkChain(v, &report, TableToolCalls, "agent call row", "agent call rows", head.Tool, base.Tool, calls)
	walkChain(v, &report, TableSetupChanges, "setup change row", "setup change rows", head.Setup, base.Setup, changes)
	return report
}

// chainRow is what the walk needs of an audit row.
type chainRow struct {
	id             int64
	prev, sha, mac string
	computed       string
	hashErr        error
}

func walkChain(v *vault.Vault, report *VerifyReport, table, label, plural string, head, base Position, rows []chainRow) {
	add := func(rowID int64, msg string) {
		report.OK = false
		if report.BrokenTable == "" {
			report.BrokenTable = table
			report.BrokenRowID = rowID
		}
		report.Problems = append(report.Problems, msg)
	}
	expectedPrev := Genesis
	baseFound, headFound := base.ID == 0, head.ID == 0
	var added []int64
	var lastBeforeHead int64
	for _, r := range rows {
		if r.prev != expectedPrev {
			add(r.id, fmt.Sprintf("%s %d doesn't follow the row before it", label, r.id))
		}
		if r.hashErr != nil || r.computed != r.sha {
			add(r.id, fmt.Sprintf("%s %d was changed", label, r.id))
		}
		if r.id > base.ID && (v == nil || !v.VerifyAuditMAC(RowMACPurpose, RowMACData(table, r.sha), r.mac)) {
			add(r.id, fmt.Sprintf("%s %d wasn't written by GRAI", label, r.id))
		}
		if r.id > head.ID {
			added = append(added, r.id)
		} else if r.id < head.ID {
			lastBeforeHead = r.id
		}
		if r.id == base.ID {
			baseFound = r.sha == base.SHA
		}
		if r.id == head.ID {
			headFound = r.sha == head.SHA
		}
		expectedPrev = r.sha
	}
	if len(added) > 0 {
		add(added[0], fmt.Sprintf("%s %s were added after GRAI's last record", plural, idRange(added[0], added[len(added)-1])))
	}
	if !baseFound {
		add(base.ID, fmt.Sprintf("%s: history from before GRAI protected its records was changed", plural))
	}
	if !headFound {
		add(head.ID, fmt.Sprintf("%s after %d were removed or changed (GRAI's last record ended at row %d)", plural, lastBeforeHead, head.ID))
	}
}

func idRange(a, b int64) string {
	if a == b {
		return fmt.Sprintf("%d", a)
	}
	return fmt.Sprintf("%d-%d", a, b)
}

// VerifyLegacyChain checks both hash chains and the anchor of an earlier release
// (meta "audit.head-mac"). GRAI runs it once, when it first protects such a
// database, and keeps what it finds as open alarms.
func VerifyLegacyChain(v *vault.Vault, anchor *HeadAnchor, toolCalls []ToolCallRow, setupChanges []SetupChangeRow) VerifyReport {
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
	// verifiedFrom counts only when the anchor's MAC verifies.
	if anchor != nil && report.AnchorValid && anchor.Links && anchor.VerifiedFrom.ToolCallSHA != "" {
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
	if anchor != nil && report.AnchorValid && anchor.Links && anchor.VerifiedFrom.SetupChangeSHA != "" {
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
