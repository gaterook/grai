package store

import (
	"encoding/json"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

const (
	// DefaultEndpointID is the primary key of the auto-created unified default endpoint.
	DefaultEndpointID = "ep_default"
	// DefaultEndpointSlug is the slug of the auto-created unified default endpoint.
	DefaultEndpointSlug = "default"
	// KeyringGenerationMetaKey tracks the vault's keyring generation MAC in SQLite meta.
	KeyringGenerationMetaKey = "vault.keyring-generation-mac"
)

// ApprovalKind distinguishes tool call approvals from control-plane change request approvals.
type ApprovalKind string

const (
	ApprovalKindToolCall      ApprovalKind = "tool_call"
	ApprovalKindChangeRequest ApprovalKind = "change_request"
)

// ApprovalStatus represents the lifecycle state of an approval row.
type ApprovalStatus string

const (
	ApprovalStatusPending   ApprovalStatus = "PENDING"
	ApprovalStatusRunning   ApprovalStatus = "RUNNING"
	ApprovalStatusCompleted ApprovalStatus = "COMPLETED"
	ApprovalStatusRejected  ApprovalStatus = "REJECTED"
	ApprovalStatusExpired   ApprovalStatus = "EXPIRED"
	ApprovalStatusFailed    ApprovalStatus = "FAILED"
	ApprovalStatusCancelled ApprovalStatus = "CANCELLED"
)

// IsTerminal reports whether an approval status will never transition further.
func (s ApprovalStatus) IsTerminal() bool {
	return s != ApprovalStatusPending && s != ApprovalStatusRunning
}

// Endpoint is one MCP endpoint (GRAI uses a single unified "default" endpoint with env = "").
type Endpoint struct {
	ID         string          `json:"id"`
	Slug       string          `json:"slug"`
	Name       string          `json:"name"`
	Env        string          `json:"env"`
	ReadOnly   bool            `json:"readOnly"`
	Enabled    bool            `json:"enabled"`
	LimitsJSON json.RawMessage `json:"limits"`
	CreatedAt  int64           `json:"createdAt"`
	UpdatedAt  int64           `json:"updatedAt"`
	RowMAC     string          `json:"rowMac,omitempty"`
	// Stale: the row isn't the one GRAI wrote last (an older copy put back, or a
	// row GRAI never wrote). VerifyEndpoint fails for it.
	Stale bool `json:"stale,omitempty"`
}

// Connection is one configured connector connection (non-secret config only).
type Connection struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	Env           string          `json:"env"`
	ConfigJSON    json.RawMessage `json:"config"`
	ConfigVersion int64           `json:"configVersion"`
	Enabled       bool            `json:"enabled"`
	MetadataJSON  json.RawMessage `json:"metadata"`
	CreatedAt     int64           `json:"createdAt"`
	UpdatedAt     int64           `json:"updatedAt"`
	RowMAC        string          `json:"rowMac,omitempty"`
	// Stale: see Endpoint.Stale.
	Stale bool `json:"stale,omitempty"`
}

// SecretMeta describes an encrypted secret stored in the secrets table (without plaintext).
type SecretMeta struct {
	ID           string          `json:"id"`
	ConnectionID string          `json:"connectionId"`
	Field        string          `json:"field"`
	Version      int             `json:"version"`
	Source       string          `json:"source"`
	MetadataJSON json.RawMessage `json:"metadata"`
	UpdatedAt    int64           `json:"updatedAt"`
}

// ToolPair binds one tool of one connection to an endpoint with mode & stricter limits.
type ToolPair struct {
	ID                     string          `json:"id"`
	EndpointID             string          `json:"endpointId"`
	ConnectionID           string          `json:"connectionId"`
	ToolName               string          `json:"toolName"`
	Mode                   string          `json:"mode"`
	ProdMode               string          `json:"prodMode,omitempty"`
	LimitsJSON             json.RawMessage `json:"limits"`
	DefinitionHash         string          `json:"definitionHash"`
	ReviewedDefinitionJSON string          `json:"reviewedDefinition,omitempty"`
	TempBypassUntil        *int64          `json:"tempBypassUntil,omitempty"`
	UpdatedAt              int64           `json:"updatedAt"`
	RowMAC                 string          `json:"rowMac,omitempty"`
	// Stale: see Endpoint.Stale.
	Stale bool `json:"stale,omitempty"`
}

// Approval is a unified approval record for either a tool_call or a change_request.
type Approval struct {
	ID                string          `json:"id"`
	Handle            string          `json:"handle"`
	Kind              ApprovalKind    `json:"kind"`
	EndpointID        string          `json:"endpointId"`
	EndpointSlug      string          `json:"endpointSlug"`
	ClientID          string          `json:"clientId"`
	ClientLabel       string          `json:"clientLabel"`
	ConnectionID      string          `json:"connectionId,omitempty"`
	ConnectionName    string          `json:"connectionName,omitempty"`
	Env               string          `json:"env"`
	ToolName          string          `json:"toolName,omitempty"`
	ToolKey           string          `json:"toolKey,omitempty"`
	Status            ApprovalStatus  `json:"status"`
	Version           int64           `json:"version"`
	Digest            string          `json:"digest"`
	ActionSHA256      string          `json:"actionSha256"`
	RuleID            string          `json:"ruleId,omitempty"`
	CommentPolicy     string          `json:"commentPolicy"`
	CallJSON          json.RawMessage `json:"call,omitempty"`
	ActionPreviewJSON json.RawMessage `json:"actionPreview"`
	PreparedStateJSON json.RawMessage `json:"preparedState,omitempty"`
	ResultJSON        json.RawMessage `json:"result,omitempty"`
	ResultExpiresAt   *int64          `json:"resultExpiresAt,omitempty"`
	ErrorText         string          `json:"error,omitempty"`
	OutcomeUnknown    bool            `json:"outcomeUnknown,omitempty"`
	CreatedAt         int64           `json:"createdAt"`
	ExpiresAt         int64           `json:"expiresAt"`
	ResolvedAt        *int64          `json:"resolvedAt,omitempty"`
	ResolvedBy        string          `json:"resolvedBy,omitempty"`
	DecidedVia        string          `json:"decidedVia,omitempty"`
	Comment           string          `json:"comment,omitempty"`
	RowMAC            string          `json:"rowMac,omitempty"`
}

// ClientGrant tracks an MCP client's active or revoked access grant to an endpoint.
// Its MAC covers status and revoked_at, not last_seen_at.
type ClientGrant struct {
	ID         string `json:"id"`
	ClientName string `json:"clientName"`
	EndpointID string `json:"endpointId"`
	Status     string `json:"status"` // "active" | "revoked"
	CreatedAt  int64  `json:"createdAt"`
	LastSeenAt int64  `json:"lastSeenAt"`
	RevokedAt  *int64 `json:"revokedAt,omitempty"`
	RowMAC     string `json:"rowMac,omitempty"`
	// Stale: see Endpoint.Stale.
	Stale bool `json:"stale,omitempty"`
}

// FormTicket is a one-time TTL-bound ticket for browser widget or loopback secret forms.
type FormTicket struct {
	ID        string `json:"id"`
	ClientID  string `json:"clientId"`
	Kind      string `json:"kind"`
	TargetID  string `json:"targetId,omitempty"`
	Field     string `json:"field,omitempty"`
	Consumed  bool   `json:"consumed"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

// ConnectionDraft stages a new or edited connection before final submission.
type ConnectionDraft struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Type             string          `json:"type"`
	Env              string          `json:"env"`
	ConfigJSON       json.RawMessage `json:"config"`
	SecretFieldsJSON json.RawMessage `json:"secretFields"`
	Status           string          `json:"status"`
	CreatedAt        int64           `json:"createdAt"`
	UpdatedAt        int64           `json:"updatedAt"`
	ExpiresAt        int64           `json:"expiresAt"`
	RowMAC           string          `json:"rowMac,omitempty"`
	// Stale: see Endpoint.Stale.
	Stale bool `json:"stale,omitempty"`
}

// AuditCallDetail stores bounded, masked execution details alongside append-only audit_tool_calls
// without altering any hashed column of the tamper-evident audit chain.
type AuditCallDetail struct {
	CallID         string `json:"callId"`
	ConnectionType string `json:"connectionType"`
	ConnectionEnv  string `json:"connectionEnv"`
	ClientName     string `json:"clientName"`
	ActionLanguage string `json:"actionLanguage"`
	ActionText     string `json:"actionText"`
	ArgumentsJSON  string `json:"argumentsJson"`
	ResultPreview  string `json:"resultPreview"`
	PolicyReason   string `json:"policyReason"`
	ErrorDetail    string `json:"errorDetail"`
	ApprovalID     string `json:"approvalId"`
	CreatedAtMs    int64  `json:"createdAtMs"`
}

// AuditSetupDetail stores companion masked details alongside append-only audit_setup_changes.
type AuditSetupDetail struct {
	ChangeID    string `json:"changeId"`
	DetailJSON  string `json:"detailJson"`
	ErrorDetail string `json:"errorDetail"`
}

// ── Row MAC Helpers ─────────────────────────────────────────────────────────────────────────────

// Row MAC purposes. The v2 purposes mark rows GRAI signed since it keeps a
// registry of the rows it wrote; the payloads of endpoints, connections and
// tool pairs are those of earlier releases, which signed them under the v1
// purposes (still verified once, when GRAI first protects such a database).
const (
	purposeEndpoint    = "endpoint/v2"
	purposeConnection  = "connection/v2"
	purposeToolPair    = "tool_pair/v2"
	purposeClientGrant = "client_grant/v2"
	purposeDraft       = "draft/v2"

	purposeEndpointV1   = "endpoint"
	purposeConnectionV1 = "connection"
	purposeToolPairV1   = "tool_pair"
)

// signed fails when the vault gave no MAC (it is closed), so that no row is
// written without one.
func signed(mac string) error {
	if mac == "" {
		return vault.ErrClosed
	}
	return nil
}

func endpointMACPayload(e Endpoint) ([]byte, error) {
	return canonical.Marshal(map[string]any{
		"t":  "endpoints",
		"id": e.ID,
		"f": map[string]any{
			"slug":     e.Slug,
			"name":     e.Name,
			"env":      e.Env,
			"readOnly": e.ReadOnly,
			"enabled":  e.Enabled,
			"limits":   decodeOrEmptyObj(e.LimitsJSON),
		},
	})
}

func SignEndpoint(v *vault.Vault, e *Endpoint) error {
	payload, err := endpointMACPayload(*e)
	if err != nil {
		return err
	}
	e.RowMAC = v.RowMAC(purposeEndpoint, payload)
	return signed(e.RowMAC)
}

// VerifyEndpoint says whether e is the endpoint row GRAI wrote last: its MAC
// verifies and the row isn't stale.
func VerifyEndpoint(v *vault.Vault, e Endpoint) bool {
	return !e.Stale && verifyEndpointMAC(v, e, purposeEndpoint)
}

func verifyEndpointMAC(v *vault.Vault, e Endpoint, purpose string) bool {
	payload, err := endpointMACPayload(e)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC(purpose, payload, e.RowMAC)
}

func connectionMACPayload(c Connection) ([]byte, error) {
	return canonical.Marshal(map[string]any{
		"t":  "connections",
		"id": c.ID,
		"v":  c.ConfigVersion,
		"f": map[string]any{
			"name":     c.Name,
			"type":     c.Type,
			"env":      c.Env,
			"config":   decodeOrEmptyObj(c.ConfigJSON),
			"enabled":  c.Enabled,
			"metadata": decodeOrEmptyObj(c.MetadataJSON),
		},
	})
}

func SignConnection(v *vault.Vault, c *Connection) error {
	payload, err := connectionMACPayload(*c)
	if err != nil {
		return err
	}
	c.RowMAC = v.RowMAC(purposeConnection, payload)
	return signed(c.RowMAC)
}

// VerifyConnection says whether c is the connection row GRAI wrote last: its
// MAC verifies and the row isn't stale.
func VerifyConnection(v *vault.Vault, c Connection) bool {
	return !c.Stale && verifyConnectionMAC(v, c, purposeConnection)
}

func verifyConnectionMAC(v *vault.Vault, c Connection, purpose string) bool {
	payload, err := connectionMACPayload(c)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC(purpose, payload, c.RowMAC)
}

func toolPairMACPayload(p ToolPair) ([]byte, error) {
	var bypass any
	if p.TempBypassUntil != nil {
		bypass = *p.TempBypassUntil
	}
	return canonical.Marshal(map[string]any{
		"t":  "tool_pairs",
		"id": p.ID,
		"f": map[string]any{
			"endpointId":         p.EndpointID,
			"connectionId":       p.ConnectionID,
			"toolName":           p.ToolName,
			"mode":               p.Mode,
			"prodMode":           p.ProdMode,
			"limits":             decodeOrEmptyObj(p.LimitsJSON),
			"definitionHash":     p.DefinitionHash,
			"reviewedDefinition": p.ReviewedDefinitionJSON,
			"tempBypassUntil":    bypass,
		},
	})
}

func SignToolPair(v *vault.Vault, p *ToolPair) error {
	payload, err := toolPairMACPayload(*p)
	if err != nil {
		return err
	}
	p.RowMAC = v.RowMAC(purposeToolPair, payload)
	return signed(p.RowMAC)
}

// VerifyToolPair says whether p is the tool pair row GRAI wrote last: its MAC
// verifies and the row isn't stale.
func VerifyToolPair(v *vault.Vault, p ToolPair) bool {
	return !p.Stale && verifyToolPairMAC(v, p, purposeToolPair)
}

func verifyToolPairMAC(v *vault.Vault, p ToolPair, purpose string) bool {
	payload, err := toolPairMACPayload(p)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC(purpose, payload, p.RowMAC)
}

// clientGrantMACPayload covers what decides access: the name, the endpoint,
// the status and when it was revoked (not when the client was last seen).
func clientGrantMACPayload(g ClientGrant) ([]byte, error) {
	var revoked any
	if g.RevokedAt != nil {
		revoked = *g.RevokedAt
	}
	return canonical.Marshal(map[string]any{
		"t":  "client_grants",
		"id": g.ID,
		"f": map[string]any{
			"clientName": g.ClientName,
			"endpointId": g.EndpointID,
			"status":     g.Status,
			"createdAt":  g.CreatedAt,
			"revokedAt":  revoked,
		},
	})
}

// SignClientGrant sets g's row MAC.
func SignClientGrant(v *vault.Vault, g *ClientGrant) error {
	payload, err := clientGrantMACPayload(*g)
	if err != nil {
		return err
	}
	g.RowMAC = v.RowMAC(purposeClientGrant, payload)
	return signed(g.RowMAC)
}

// VerifyClientGrant says whether g is the grant row GRAI wrote last: its MAC
// (over name, endpoint, status and revocation) verifies and the row isn't
// stale. GRAI treats a client whose grant fails as revoked.
func VerifyClientGrant(v *vault.Vault, g ClientGrant) bool {
	if g.Stale {
		return false
	}
	payload, err := clientGrantMACPayload(g)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC(purposeClientGrant, payload, g.RowMAC)
}

// connectionDraftMACPayload refuses settings that aren't JSON, so that no two
// different drafts share a MAC.
func connectionDraftMACPayload(d ConnectionDraft) ([]byte, error) {
	config, err := decodeStrict(d.ConfigJSON, map[string]any{})
	if err != nil {
		return nil, err
	}
	fields, err := decodeStrict(d.SecretFieldsJSON, []any{})
	if err != nil {
		return nil, err
	}
	return canonical.Marshal(map[string]any{
		"t":  "connection_drafts",
		"id": d.ID,
		"f": map[string]any{
			"name":         d.Name,
			"type":         d.Type,
			"env":          d.Env,
			"config":       config,
			"secretFields": fields,
			"status":       d.Status,
			"createdAt":    d.CreatedAt,
			"expiresAt":    d.ExpiresAt,
		},
	})
}

// SignConnectionDraft sets d's row MAC.
func SignConnectionDraft(v *vault.Vault, d *ConnectionDraft) error {
	payload, err := connectionDraftMACPayload(*d)
	if err != nil {
		return err
	}
	d.RowMAC = v.RowMAC(purposeDraft, payload)
	return signed(d.RowMAC)
}

// VerifyConnectionDraft says whether d is the draft row GRAI wrote last.
func VerifyConnectionDraft(v *vault.Vault, d ConnectionDraft) bool {
	if d.Stale {
		return false
	}
	payload, err := connectionDraftMACPayload(d)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC(purposeDraft, payload, d.RowMAC)
}

// approvalMACPayload covers immutable security fields fixed at creation (matching ApprovalRows.java).
func approvalMACPayload(a Approval) ([]byte, error) {
	previewSHA, err := canonical.SHA256Hex(decodeOrEmptyObj(a.ActionPreviewJSON))
	if err != nil {
		return nil, err
	}
	return canonical.Marshal(map[string]any{
		"t":  "approvals",
		"id": a.ID,
		"v":  0,
		"f": map[string]any{
			"handle":        a.Handle,
			"kind":          string(a.Kind),
			"endpointId":    a.EndpointID,
			"endpointSlug":  a.EndpointSlug,
			"clientId":      a.ClientID,
			"clientLabel":   a.ClientLabel,
			"connectionId":  a.ConnectionID,
			"connection":    a.ConnectionName,
			"env":           a.Env,
			"toolName":      a.ToolName,
			"toolKey":       a.ToolKey,
			"digest":        a.Digest,
			"actionSha256":  a.ActionSHA256,
			"actionHash":    previewSHA,
			"ruleId":        a.RuleID,
			"commentPolicy": a.CommentPolicy,
			"createdAt":     a.CreatedAt,
			"expiresAt":     a.ExpiresAt,
		},
	})
}

func SignApproval(v *vault.Vault, a *Approval) error {
	payload, err := approvalMACPayload(*a)
	if err != nil {
		return err
	}
	a.RowMAC = v.RowMAC("approval", payload)
	return nil
}

func VerifyApproval(v *vault.Vault, a Approval) bool {
	payload, err := approvalMACPayload(a)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC("approval", payload, a.RowMAC)
}

func decodeOrEmptyObj(raw json.RawMessage) any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil || v == nil {
		return map[string]any{}
	}
	return v
}

// decodeStrict decodes raw JSON; empty means def, and anything else that isn't
// JSON is an error.
func decodeStrict(raw json.RawMessage, def any) (any, error) {
	if len(raw) == 0 {
		return def, nil
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return def, nil
	}
	return v, nil
}
