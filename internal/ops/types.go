package ops

import (
	"encoding/json"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/inspect"
	"github.com/gaterook/grai/internal/secretimport"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/vault"
)

// StatusReport summarizes local GRAI daemon, vault, runtime, connections, and update state.
type StatusReport struct {
	EnvironmentSettings []string              `json:"environmentSettings,omitempty"`
	Integrity           store.IntegrityStatus `json:"integrity"`
	Running             bool                  `json:"running"`
	PID                 int                   `json:"pid"`
	Version             string                `json:"version"`
	ProtocolVersion     int                   `json:"protocolVersion"`
	HomeDir             string                `json:"homeDir"`
	SocketPath          string                `json:"socketPath"`
	VaultStatus         string                `json:"vaultStatus"`
	VaultProtection     string                `json:"vaultProtection"`
	VaultFallbackReason string                `json:"vaultFallbackReason,omitempty"`
	VaultID             string                `json:"vaultId"`
	VaultGeneration     int64                 `json:"vaultGeneration"`
	JavaPath            string                `json:"javaPath,omitempty"`
	JavaMajor           int                   `json:"javaMajor,omitempty"`
	PluginHostJar       string                `json:"pluginHostJar,omitempty"`
	ModulesDiscovered   int                   `json:"modulesDiscovered"`
	ModuleTypesLoaded   int                   `json:"moduleTypesLoaded"`
	RunningGoWorkers    []string              `json:"runningGoWorkers"`
	RunningJVMHosts     []string              `json:"runningJvmHosts"`
	JVMHostStatus       string                `json:"jvmHostStatus"`
	ConnectionCount     int                   `json:"connectionCount"`
	PendingApprovals    int                   `json:"pendingApprovals"`
	ActiveClients       int                   `json:"activeClients"`
	Update              *updater.CheckResult  `json:"update,omitempty"`
	AutomaticUpdates    *AutomaticUpdates     `json:"automaticUpdates,omitempty"`
	QuickActions        []QuickAction         `json:"quickActions,omitempty"`
}

// DoctorCheck is one diagnostic check item in DoctorReport.
type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// DoctorReport reports the health of every GRAI subsystem.
type DoctorReport struct {
	OK     bool          `json:"ok"`
	Checks []DoctorCheck `json:"checks"`
}

// ConnectionHealth captures the latest health probe status for a configured connection.
type ConnectionHealth struct {
	State         string    `json:"state"` // "healthy" | "degraded" | "unhealthy" | "disabled" | "unknown"
	LatencyMs     int64     `json:"latencyMs"`
	ServerVersion string    `json:"serverVersion,omitempty"`
	Message       string    `json:"message,omitempty"`
	CheckedAt     time.Time `json:"checkedAt,omitzero"`
}

// ConnectionSummary is the zero-secret summary returned by ListConnections.
type ConnectionSummary struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Type              string            `json:"type"`
	TypeName          string            `json:"typeName"`
	Icon              string            `json:"icon,omitempty"`
	Mark              string            `json:"mark,omitempty"`
	IconURL           string            `json:"iconUrl,omitempty"`
	IconDataURI       string            `json:"iconDataUri,omitempty"`
	Env               string            `json:"env"`
	Enabled           bool              `json:"enabled"`
	Host              string            `json:"host,omitempty"`
	Target            string            `json:"target,omitempty"`
	ConfigVersion     int64             `json:"configVersion"`
	HasCredentials    bool              `json:"hasCredentials"`
	CredentialsStatus string            `json:"credentialsStatus"`
	SecretFields      []string          `json:"secretFields"`
	ToolCount         int               `json:"toolCount"`
	Health            *ConnectionHealth `json:"health,omitempty"`
	HealthLatencyMs   int64             `json:"healthLatencyMs,omitempty"`
	HealthMessage     string            `json:"healthMessage,omitempty"`
	HealthCheckedAt   string            `json:"healthCheckedAt,omitempty"`
	CreatedAt         int64             `json:"createdAt"`
	UpdatedAt         int64             `json:"updatedAt"`
}

// ConnectionDetail includes non-secret configuration, secret metadata (never values!), and tool pairs.
type ConnectionDetail struct {
	ConnectionSummary
	Config      map[string]any     `json:"config"`
	SecretMetas []store.SecretMeta `json:"secretMetas"`
	Tools       []ToolSummary      `json:"tools"`
}

// SecretMetaView exposes write-only encrypted secret metadata for the Connection Edit screen (NEVER plaintext!).
type SecretMetaView struct {
	Field     string `json:"field"`
	Version   int    `json:"version"`
	Source    string `json:"source"`
	UpdatedAt string `json:"updatedAt"`
}

// ToolPairView describes one tool mode configuration on the Connection Edit Tools tab.
type ToolPairView struct {
	ToolName              string `json:"toolName"`
	Title                 string `json:"title,omitempty"`
	Description           string `json:"description,omitempty"`
	Mode                  string `json:"mode"`
	DefaultMode           string `json:"defaultMode"`
	ProdDefaultMode       string `json:"prodDefaultMode"`
	Nature                string `json:"nature,omitempty"`
	ReadOnlyAllowed       bool   `json:"readOnlyAllowed"`
	RequiresHumanApproval bool   `json:"requiresHumanApproval,omitempty"`
}

// ConnectionEditView is the full zero-secret payload returned by GetConnectionDetail and PUT /api/connections/{id}.
type ConnectionEditView struct {
	IntegrityWarning      string           `json:"integrityWarning,omitempty"`
	ID                    string           `json:"id"`
	Name                  string           `json:"name"`
	Type                  string           `json:"type"`
	TypeName              string           `json:"typeName"`
	Env                   string           `json:"env"`
	Enabled               bool             `json:"enabled"`
	Host                  string           `json:"host,omitempty"`
	Target                string           `json:"target,omitempty"`
	IconURL               string           `json:"iconUrl,omitempty"`
	IconDataURI           string           `json:"iconDataUri,omitempty"`
	Config                map[string]any   `json:"config"`
	ConfigVersion         int64            `json:"configVersion"`
	Secrets               []SecretMetaView `json:"secrets"`
	SecretFields          []string         `json:"secretFields"`
	Health                ConnectionHealth `json:"health"`
	Schema                map[string]any   `json:"schema"`
	Tools                 []ToolPairView   `json:"tools"`
	PendingApprovalsCount int              `json:"pendingApprovalsCount"`
	RecentCallsCount      int              `json:"recentCallsCount"`
	CreatedAt             int64            `json:"createdAt"`
	UpdatedAt             int64            `json:"updatedAt"`
}

// EditSecretSource specifies an optional file, env, store, or direct secret override during edit/test/replace.
type EditSecretSource struct {
	Source   string `json:"source"` // "loopback_value" | "direct" | "file" | "env" | "store"
	Value    string `json:"value,omitempty"`
	Path     string `json:"path,omitempty"`
	Selector string `json:"selector,omitempty"`
	Key      string `json:"key,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

// TestConnectionEditRequest tests unsaved edits against an existing connection without mutating stored state.
type TestConnectionEditRequest struct {
	Env           string                      `json:"env,omitempty"`
	Config        map[string]any              `json:"config,omitempty"`
	Secrets       map[string]string           `json:"secrets,omitempty"`
	SecretSources map[string]EditSecretSource `json:"secretSources,omitempty"`
	TrustHostKey  bool                        `json:"trustHostKey,omitempty"`
}

// UpdateConnectionRequest updates an existing connection's name, env, non-secret config, and any overridden secrets.
type UpdateConnectionRequest struct {
	Name          string                      `json:"name,omitempty"`
	Env           string                      `json:"env,omitempty"`
	Config        map[string]any              `json:"config,omitempty"`
	Secrets       map[string]string           `json:"secrets,omitempty"`
	SecretSources map[string]EditSecretSource `json:"secretSources,omitempty"`
}

// ConnectorTypeSummary describes a connector type or compatible card.
type ConnectorTypeSummary struct {
	Type           string   `json:"type"`
	Name           string   `json:"name"`
	Group          string   `json:"group"`
	Description    string   `json:"description"`
	Delivery       string   `json:"delivery"`
	Kind           string   `json:"kind"`
	Icon           string   `json:"icon,omitempty"`
	Mark           string   `json:"mark,omitempty"`
	IconURL        string   `json:"iconUrl,omitempty"`
	Available      bool     `json:"available"`
	ToolCount      int      `json:"toolCount"`
	SecretPointers []string `json:"secretPointers,omitempty"`
}

// ConnectorSchemaResponse returns schema, secret pointers, and catalog info for a connector type.
type ConnectorSchemaResponse struct {
	Type            string         `json:"type"`
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	Available       bool           `json:"available"`
	Schema          map[string]any `json:"schema"`
	PolicySchema    map[string]any `json:"policySchema,omitempty"`
	SecretFields    []string       `json:"secretFields"`
	Capabilities    []string       `json:"capabilities,omitempty"`
	Tools           []string       `json:"tools,omitempty"`
	CompatibleCards []catalog.Card `json:"compatibleCards,omitempty"`
}

// ToolSummary describes one configured tool × connection pair on an endpoint.
type ToolSummary struct {
	EndpointSlug   string          `json:"endpointSlug"`
	ConnectionID   string          `json:"connectionId"`
	ConnectionName string          `json:"connectionName"`
	ConnectorType  string          `json:"connectorType"`
	Env            string          `json:"env"`
	ToolName       string          `json:"toolName"`
	Title          string          `json:"title,omitempty"`
	Description    string          `json:"description,omitempty"`
	Mode           string          `json:"mode"`
	Nature         string          `json:"nature,omitempty"`
	ReadOnlyHint   bool            `json:"readOnlyHint"`
	RequiresReview bool            `json:"requiresApproval"`
	InputSchema    json.RawMessage `json:"inputSchema,omitempty"`
	TempBypassMs   *int64          `json:"tempBypassUntil,omitempty"`
}

// ToolCallRequest specifies a connector tool invocation from MCP or CLI.
type ToolCallRequest struct {
	EndpointSlug string          `json:"endpointSlug,omitempty"`
	ClientName   string          `json:"clientName"`
	Connection   string          `json:"connection"`
	ToolName     string          `json:"toolName"`
	Arguments    json.RawMessage `json:"arguments"`
	ReadOnlyCall bool            `json:"readOnlyCall,omitempty"`
}

// ToolCallResponse is the outcome of CallTool (completed result, pending approval, or denial).
type ToolCallResponse struct {
	Status       string              `json:"status"` // "ok" | "pending" | "denied" | "error"
	Result       *gpp.ToolResult     `json:"result,omitempty"`
	Approval     *store.Approval     `json:"approval,omitempty"`
	ApprovalCard *ApprovalCardView   `json:"approvalCard,omitempty"`
	Inspection   *inspect.Inspection `json:"inspection,omitempty"`
	ReviewURL    string              `json:"reviewUrl,omitempty"`
	ApprovalsURL string              `json:"approvalsUrl,omitempty"`
	PendingCount int                 `json:"pendingCount,omitempty"`
	RuleID       string              `json:"ruleId,omitempty"`
	Reason       string              `json:"reason,omitempty"`
	Hint         string              `json:"hint,omitempty"`
	MaskedCount  int                 `json:"maskedCount,omitempty"`
	Truncated    bool                `json:"truncated,omitempty"`
	Reused       bool                `json:"reused,omitempty"`
}

// CreateDraftRequest creates a staged non-secret connection draft.
type CreateDraftRequest struct {
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	Env    string         `json:"env,omitempty"`
	Config map[string]any `json:"config,omitempty"`
	// ByPerson is true only when a caller that proves the person asks (GRAI's own
	// signed-in page). Over MCP and from the CLI it stays false, and the draft may not
	// carry person-only settings (see draft_guard.go).
	ByPerson bool `json:"-"`
}

// DraftSummary is the zero-secret representation of a ConnectionDraft.
type DraftSummary struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Type            string         `json:"type"`
	Env             string         `json:"env"`
	Status          string         `json:"status"`
	Config          map[string]any `json:"config"`
	SecretFieldsSet []string       `json:"secretFieldsSet"`
	MissingSecrets  []string       `json:"missingSecrets,omitempty"`
	CLISecretHint   string         `json:"cliSecretHint,omitempty"`
	Notice          string         `json:"notice,omitempty"`
	CreatedAt       int64          `json:"createdAt"`
	UpdatedAt       int64          `json:"updatedAt"`
	ExpiresAt       int64          `json:"expiresAt"`
}

// ImportDraftSecretRequest imports a secret from local file, env, or secret store ref directly into a draft.
type ImportDraftSecretRequest struct {
	DraftID      string                    `json:"draftId"`
	Field        string                    `json:"field,omitempty"`
	FromFile     string                    `json:"fromFile,omitempty"`
	SelectorType secretimport.SelectorType `json:"selectorType,omitempty"`
	Selector     string                    `json:"selector,omitempty"`
	FromEnv      string                    `json:"fromEnv,omitempty"`
	FromRef      string                    `json:"fromRef,omitempty"`
	ParseDSN     bool                      `json:"parseDsn,omitempty"`
}

// ImportDraftSecretResult returns only non-secret metadata after importing a secret.
type ImportDraftSecretResult struct {
	DraftID         string         `json:"draftId"`
	Type            string         `json:"type"`
	FieldsImported  []string       `json:"fieldsImported"`
	Source          string         `json:"source"`
	NonSecretConfig map[string]any `json:"nonSecretConfig,omitempty"`
	SecretFieldsSet []string       `json:"secretFieldsSet"`
	Notice          string         `json:"notice,omitempty"`
}

// CommitDraftRequest commits a tested draft either directly (the person) or via 1-click
// change_request (every other channel).
type CommitDraftRequest struct {
	DraftID      string `json:"draftId"`
	EndpointSlug string `json:"endpointSlug,omitempty"`
	ClientName   string `json:"clientName,omitempty"`
	// DirectHuman commits at once, as the person. Only GRAI's own signed-in page sets
	// it; it is never read from JSON, so no caller of the daemon's socket can set it.
	DirectHuman bool   `json:"-"`
	Actor       string `json:"actor,omitempty"`
}

// CommitDraftResult describes the committed connection or queued change request.
type CommitDraftResult struct {
	Status              string             `json:"status"` // "committed" | "pending_approval"
	Handle              string             `json:"handle,omitempty"`
	ApprovalHandle      string             `json:"approvalHandle,omitempty"`
	ActionRequired      bool               `json:"actionRequired,omitempty"`
	Connection          *ConnectionSummary `json:"connection,omitempty"`
	Approval            *store.Approval    `json:"approval,omitempty"`
	ApprovalCard        *ApprovalCardView  `json:"approvalCard,omitempty"`
	ChangeRequestHandle string             `json:"changeRequestHandle,omitempty"`
	ReviewURL           string             `json:"reviewUrl,omitempty"`
	FallbackReviewURL   string             `json:"fallbackReviewUrl,omitempty"`
	ApprovalsURL        string             `json:"approvalsUrl,omitempty"`
	PendingCount        int                `json:"pendingCount,omitempty"`
	WhatToConfirm       string             `json:"whatToConfirm,omitempty"`
	UserInstructions    string             `json:"userInstructions,omitempty"`
	NextStep            string             `json:"nextStep,omitempty"`
	ToolCount           int                `json:"toolCount,omitempty"`
}

// SubmittedSecret matches the 4 secret submission shapes sent by ui/screens/connection-form.js.
type SubmittedSecret struct {
	Source   string                `json:"source"` // "encrypted_envelope" | "loopback_value" | "file" | "env" | "store"
	Envelope *vault.WidgetEnvelope `json:"envelope,omitempty"`
	Value    string                `json:"value,omitempty"`
	Path     string                `json:"path,omitempty"`
	Selector string                `json:"selector,omitempty"`
	Key      string                `json:"key,omitempty"`
	Ref      string                `json:"ref,omitempty"`
}

// DirectConnectionSubmission is sent by the loopback connection form or WebCrypto MCP App widget.
type DirectConnectionSubmission struct {
	Name        string                     `json:"name"`
	Type        string                     `json:"type"`
	Variant     string                     `json:"variant,omitempty"`
	Env         string                     `json:"env,omitempty"`
	Endpoint    string                     `json:"endpoint,omitempty"`
	Config      map[string]any             `json:"config"`
	Secrets     map[string]SubmittedSecret `json:"secrets"`
	Ticket      string                     `json:"ticket,omitempty"`
	ClientName  string                     `json:"clientName,omitempty"`
	DirectHuman bool                       `json:"-"`
}

// DecideApprovalRequest applies a human Approve/Decline decision (no PIN/password).
type DecideApprovalRequest struct {
	IDOrHandle   string `json:"id"`
	Decision     string `json:"decision"` // "approve" | "decline" | "deny" | "reject"
	DigestPrefix string `json:"digest,omitempty"`
	Comment      string `json:"comment,omitempty"`
	Via          string `json:"via,omitempty"`   // "app" | "cli"
	Actor        string `json:"actor,omitempty"` // e.g. "local-user"
}

// RequestPolicyChangeRequest queues a 1-click change_request approval for privilege expansion.
type RequestPolicyChangeRequest struct {
	EndpointSlug      string         `json:"endpointSlug,omitempty"`
	ClientName        string         `json:"clientName"`
	Connection        string         `json:"connection,omitempty"`
	ToolName          string         `json:"toolName,omitempty"`
	ChangeType        string         `json:"changeType"` // "mode_weakening" | "bypass" | "policy_change"
	TargetMode        string         `json:"targetMode,omitempty"`
	TempBypassMinutes int            `json:"tempBypassMinutes,omitempty"`
	LimitsOverride    map[string]any `json:"limitsOverride,omitempty"`
	Reason            string         `json:"reason,omitempty"`
}

// FormTicketInfo is returned when creating a one-time WebCrypto / loopback form ticket.
type FormTicketInfo struct {
	Ticket             string            `json:"ticket"`
	ExpiresAt          string            `json:"expiresAt"`
	EphemeralPublicKey map[string]string `json:"ephemeralPublicKey"`
}

// ApprovalCardRequestView matches ui/screens/approval-card.js `request` block.
type ApprovalCardRequestView struct {
	Language  string `json:"language"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
	// Reviewable says whether GRAI's page can show the person all of the action, which
	// approving needs. ShownInFull says whether Text is all of it as the person reviews it:
	// neither cut nor masked beyond the secrets GRAI holds. Masked counts the parts shown as
	// ‹masked›; BlankRuns counts the runs of blank space long enough to push part of the
	// action out of view (blankRunPattern).
	Reviewable  bool              `json:"reviewable"`
	ShownInFull bool              `json:"shownInFull"`
	Masked      int               `json:"masked,omitempty"`
	BlankRuns   int               `json:"blankRuns,omitempty"`
	Segments    []inspect.Segment `json:"segments"`
	HiddenChars int               `json:"hiddenChars"`
	Confusables int               `json:"confusables"`
}

// ApprovalCardChangeItem matches ui/screens/approval-card.js `changes[]`.
type ApprovalCardChangeItem struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// ApprovalCardView strictly conforms to ui/screens/approval-card.js readApprovalCard().
type ApprovalCardView struct {
	Tampered          bool                     `json:"tampered,omitempty"`
	Kind              string                   `json:"kind"`        // "grai.approval-card"
	Version           int                      `json:"version"`     // 1
	RequestKind       string                   `json:"requestKind"` // "tool_approval" | "change_request"
	ChangeType        string                   `json:"changeType,omitempty"`
	Summary           string                   `json:"summary,omitempty"`
	WhatToConfirm     string                   `json:"whatToConfirm,omitempty"`
	ActionRequired    bool                     `json:"actionRequired"`
	Handle            string                   `json:"handle"` // matches ^(?:ap|cr)_
	ApprovalHandle    string                   `json:"approvalHandle,omitempty"`
	Tool              string                   `json:"tool"`
	Connection        string                   `json:"connection"`
	ConnectorType     string                   `json:"connectorType,omitempty"`
	IconURL           string                   `json:"iconUrl,omitempty"`
	IconDataURI       string                   `json:"iconDataUri,omitempty"`
	Environment       string                   `json:"environment"` // "dev" | "stage" | "prod"
	Endpoint          string                   `json:"endpoint,omitempty"`
	Client            string                   `json:"client,omitempty"`
	Status            string                   `json:"status"` // lowercase: pending|running|completed|rejected|expired|failed|cancelled
	Digest            string                   `json:"digest"`
	ExpiresAt         string                   `json:"expiresAt"`
	ServerTime        string                   `json:"serverTime"`
	Request           ApprovalCardRequestView  `json:"request"`
	Changes           []ApprovalCardChangeItem `json:"changes"`
	CommentRequired   bool                     `json:"commentRequired"`
	CanApprove        bool                     `json:"canApprove"`
	CanDecline        bool                     `json:"canDecline"`
	ReviewURL         string                   `json:"reviewUrl,omitempty"`
	FallbackReviewURL string                   `json:"fallbackReviewUrl,omitempty"`
	ApprovalsURL      string                   `json:"approvalsUrl,omitempty"`
	PendingCount      int                      `json:"pendingCount,omitempty"`
	UserInstructions  string                   `json:"userInstructions,omitempty"`
	Result            json.RawMessage          `json:"result,omitempty"`
	ErrorText         string                   `json:"errorText,omitempty"`
	WhatYouCanDoNow   []QuickAction            `json:"whatYouCanDoNow,omitempty"`
}

// ActivityEntry is a unified activity row rendered by CLI, MCP, and Console UI.
type ActivityEntry struct {
	*BrowserActivityFields
	NotByGrai      bool   `json:"notByGrai,omitempty"`
	ID             int64  `json:"id"`
	Kind           string `json:"kind"` // "tool_call" | "setup_change"
	CallID         string `json:"callId,omitempty"`
	Timestamp      string `json:"timestamp"`
	CreatedMs      int64  `json:"createdAt"`
	Tool           string `json:"tool,omitempty"`
	Event          string `json:"event,omitempty"`
	Connection     string `json:"connection,omitempty"`
	ConnectionType string `json:"connectionType,omitempty"`
	ConnectionEnv  string `json:"connectionEnv,omitempty"`
	IconURL        string `json:"iconUrl,omitempty"`
	IconDataURI    string `json:"iconDataUri,omitempty"`
	Env            string `json:"env,omitempty"`
	Client         string `json:"client,omitempty"`
	Decision       string `json:"decision,omitempty"`
	Outcome        string `json:"outcome"`
	RuleID         string `json:"ruleId,omitempty"`
	ApprovalID     string `json:"approvalId,omitempty"`
	DurationMs     *int64 `json:"durationMs,omitempty"`
	Hash           string `json:"hash,omitempty"` // left out of a model's views
	Detail         string `json:"detail,omitempty"`
	SummaryReason  string `json:"summaryReason,omitempty"`
	HasDetails     bool   `json:"hasDetails"`
	// quotesAction says SummaryReason quotes the action text the log keeps, which a
	// model's session reads in the version its connector wrote for the model.
	quotesAction bool
}

// SetupDetailView captures structured metadata for setup_change audit entries.
type SetupDetailView struct {
	What         string `json:"what"`
	Subject      string `json:"subject"`
	ChangeFrom   string `json:"changeFrom,omitempty"`
	ChangeTo     string `json:"changeTo,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ByActor      string `json:"byActor,omitempty"`
	EndpointSlug string `json:"endpointSlug,omitempty"`
	DetailsJSON  string `json:"detailsJson,omitempty"`
}

// ActivityDetail is returned by GetActivityDetail / GET /api/activity/{id} when expanding an audit row.
type ActivityDetail struct {
	*BrowserMeasurements
	NotByGrai      bool             `json:"notByGrai,omitempty"`
	ID             int64            `json:"id"`
	Kind           string           `json:"kind"` // "tool_call" | "setup_change"
	CallID         string           `json:"callId,omitempty"`
	Phase          string           `json:"phase,omitempty"`
	Timestamp      string           `json:"timestamp"`
	CreatedMs      int64            `json:"createdAt"`
	Client         string           `json:"client,omitempty"`
	Connection     string           `json:"connection,omitempty"`
	ConnectionType string           `json:"connectionType,omitempty"`
	ConnectionEnv  string           `json:"connectionEnv,omitempty"`
	IconURL        string           `json:"iconUrl,omitempty"`
	IconDataURI    string           `json:"iconDataUri,omitempty"`
	Tool           string           `json:"tool,omitempty"`
	Event          string           `json:"event,omitempty"`
	Decision       string           `json:"decision,omitempty"`
	Outcome        string           `json:"outcome"`
	Classification string           `json:"classification,omitempty"`
	RuleID         string           `json:"ruleId,omitempty"`
	ActionLanguage string           `json:"actionLanguage,omitempty"`
	ActionText     string           `json:"actionText,omitempty"`
	Arguments      string           `json:"arguments,omitempty"`
	ResultPreview  string           `json:"resultPreview,omitempty"`
	PolicyReason   string           `json:"policyReason,omitempty"`
	ErrorKind      string           `json:"errorKind,omitempty"`
	ErrorDetail    string           `json:"errorDetail,omitempty"`
	ApprovalID     string           `json:"approvalId,omitempty"`
	ApprovalStatus string           `json:"approvalStatus,omitempty"`
	DecidedVia     string           `json:"decidedVia,omitempty"`
	DurationMs     *int64           `json:"durationMs,omitempty"`
	ResultBytes    *int64           `json:"resultBytes,omitempty"`
	MaskedCount    *int             `json:"maskedCount,omitempty"`
	Truncated      *bool            `json:"truncated,omitempty"`
	ResultSHA256   string           `json:"resultSha256,omitempty"`
	RowSHA256      string           `json:"rowSha256,omitempty"`  // left out of a model's views
	PrevSHA256     string           `json:"prevSha256,omitempty"` // left out of a model's views
	SetupDetail    *SetupDetailView `json:"setupDetail,omitempty"`
}

// ActivityReport bundles recent activity entries and optional audit chain verification summary.
type ActivityReport struct {
	Items []ActivityEntry `json:"items"`
	Chain *AuditChainUI   `json:"chain,omitempty"`
}

// AuditChainUI matches ui/screens/console.js renderAuditChainBadge().
type AuditChainUI struct {
	Valid    bool               `json:"valid"`
	Entries  int                `json:"entries"`
	HeadHash string             `json:"headHash,omitempty"` // left out of a model's views
	BrokenAt *int64             `json:"brokenAt,omitempty"`
	Report   audit.VerifyReport `json:"report"`
}

// ClientSummary matches ui/screens/console.js renderClients().
type ClientSummary struct {
	Own        bool   `json:"own,omitempty"`
	ID         string `json:"id"`
	GrantID    string `json:"grantId"`
	Name       string `json:"name"`
	Endpoint   string `json:"endpoint"`
	EndpointID string `json:"endpointId"`
	Status     string `json:"status"`
	GrantedAt  string `json:"grantedAt"`
	LastSeenAt string `json:"lastSeenAt"`
	RevokedAt  string `json:"revokedAt,omitempty"`
}

// ConsoleSnapshot matches ui/screens/console.js applySnapshot().
type ConsoleSnapshot struct {
	Status      StatusReport        `json:"status"`
	Connections []ConnectionSummary `json:"connections"`
	Approvals   []ApprovalCardView  `json:"approvals"`
	Activity    []ActivityEntry     `json:"activity"`
	AuditChain  AuditChainUI        `json:"auditChain"`
	Clients     []ClientSummary     `json:"clients"`
}

// RepoScanResult wraps secretimport.RepoScanReport with configured delta and onboarding quick actions.
type RepoScanResult struct {
	*secretimport.RepoScanReport
	ConfiguredCount   int           `json:"configuredCount"`
	UnconfiguredCount int           `json:"unconfiguredCount"`
	MissingConnectors []string      `json:"missingConnectors"`
	QuickActions      []QuickAction `json:"quickActions,omitempty"`
	NextSteps         []string      `json:"nextSteps,omitempty"`
}
