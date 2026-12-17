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
	ChangeRequestJSON json.RawMessage `json:"changeRequest,omitempty"`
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
type ClientGrant struct {
	ID         string `json:"id"`
	ClientName string `json:"clientName"`
	EndpointID string `json:"endpointId"`
	Status     string `json:"status"` // "active" | "revoked"
	CreatedAt  int64  `json:"createdAt"`
	LastSeenAt int64  `json:"lastSeenAt"`
	RevokedAt  *int64 `json:"revokedAt,omitempty"`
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
	e.RowMAC = v.RowMAC("endpoint", payload)
	return nil
}

func VerifyEndpoint(v *vault.Vault, e Endpoint) bool {
	payload, err := endpointMACPayload(e)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC("endpoint", payload, e.RowMAC)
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
	c.RowMAC = v.RowMAC("connection", payload)
	return nil
}

func VerifyConnection(v *vault.Vault, c Connection) bool {
	payload, err := connectionMACPayload(c)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC("connection", payload, c.RowMAC)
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
	p.RowMAC = v.RowMAC("tool_pair", payload)
	return nil
}

func VerifyToolPair(v *vault.Vault, p ToolPair) bool {
	payload, err := toolPairMACPayload(p)
	if err != nil {
		return false
	}
	return v.VerifyRowMAC("tool_pair", payload, p.RowMAC)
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
