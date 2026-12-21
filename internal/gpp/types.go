package gpp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/canonical"
)

// Env is a GateRook deployment environment.
type Env string

const (
	EnvDev   Env = "dev"
	EnvStage Env = "stage"
	EnvProd  Env = "prod"
)

// ParseEnv normalizes an environment string, defaulting to EnvDev if unknown.
func ParseEnv(s string) Env {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "prod", "production":
		return EnvProd
	case "stage", "staging":
		return EnvStage
	default:
		return EnvDev
	}
}

// ParseEndpointEnv normalizes an endpoint's environment scope.
// Empty, "all", or "unified" returns "" (GRAI's unified single endpoint serving DEV, STAGE, and PROD connections).
func ParseEndpointEnv(s string) Env {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "all", "unified":
		return ""
	case "prod", "production":
		return EnvProd
	case "stage", "staging":
		return EnvStage
	case "dev", "development":
		return EnvDev
	default:
		return ""
	}
}

// IsUnified reports whether an endpoint environment scope is unified (serves DEV, STAGE, and PROD connections).
func (e Env) IsUnified() bool {
	switch strings.ToLower(strings.TrimSpace(string(e))) {
	case "", "all", "unified":
		return true
	default:
		return false
	}
}

// Mode is the execution mode of a tool × connection pair on an endpoint.
type Mode string

const (
	ModeOff      Mode = "OFF"
	ModeReadOnly Mode = "READ_ONLY"
	ModeApproval Mode = "APPROVAL"
	ModeBypass   Mode = "BYPASS"
)

// Nature describes whether a tool only reads, always mutates, or can do either.
type Nature string

const (
	NatureRead     Nature = "READ"
	NatureMutation Nature = "MUTATION"
	NatureMixed    Nature = "MIXED"
)

// ResultShape describes the primary result format of a tool.
type ResultShape string

const (
	ResultShapeTable ResultShape = "TABLE"
	ResultShapeJSON  ResultShape = "JSON"
	ResultShapeText  ResultShape = "TEXT"
	ResultShapeLogs  ResultShape = "LOGS"
)

// Egress classifies a tool's network egress risk.
type Egress string

const (
	EgressNone    Egress = "NONE"
	EgressLimited Egress = "LIMITED"
	EgressChannel Egress = "CHANNEL"
)

// ClassificationKind is the connector classification outcome of a call.
type ClassificationKind string

const (
	ClassificationRead     ClassificationKind = "READ"
	ClassificationMutation ClassificationKind = "MUTATION"
	ClassificationDeny     ClassificationKind = "DENY"
)

// PreparedOutcome is the outcome of connector/prepare.
type PreparedOutcome string

const (
	PreparedApproval PreparedOutcome = "APPROVAL"
	PreparedNoChange PreparedOutcome = "NO_CHANGE"
	PreparedReject   PreparedOutcome = "REJECT"
)

// SuggestScope specifies where connector/suggest may inspect.
type SuggestScope string

const (
	SuggestScopeLocal   SuggestScope = "LOCAL"
	SuggestScopeService SuggestScope = "SERVICE"
)

// ParseSuggestScope reads a scope string, failing closed to LOCAL for unknown values.
func ParseSuggestScope(s string) SuggestScope {
	if s == string(SuggestScopeService) {
		return SuggestScopeService
	}
	return SuggestScopeLocal
}

// ── JSON-RPC 2.0 Envelope ───────────────────────────────────────────────────────────────────────

// RequestID preserves JSON-RPC numeric vs string IDs across round-trips.
type RequestID struct {
	IsString bool
	Num      int64
	Str      string
}

func NumID(n int64) RequestID  { return RequestID{Num: n} }
func StrID(s string) RequestID { return RequestID{IsString: true, Str: s} }
func (id RequestID) Key() string {
	if id.IsString {
		return "s:" + id.Str
	}
	return "#" + strconv.FormatInt(id.Num, 10)
}

func (id RequestID) MarshalJSON() ([]byte, error) {
	if id.IsString {
		return json.Marshal(id.Str)
	}
	return []byte(strconv.FormatInt(id.Num, 10)), nil
}

func (id *RequestID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		id.IsString = true
		id.Str = s
		id.Num = 0
		return nil
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return fmt.Errorf("gpp: invalid request id %q: %w", string(trimmed), err)
	}
	id.IsString = false
	id.Num = n
	id.Str = ""
	return nil
}

// RPCError is a JSON-RPC 2.0 error object and Go error.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("gpp rpc error %d: %s", e.Code, e.Message)
}

// Envelope is a single GPP/1 JSON-RPC 2.0 message frame.
type Envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *RequestID      `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// ── Core SPI Types ──────────────────────────────────────────────────────────────────────────────

type ToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint"`
	DestructiveHint *bool `json:"destructiveHint"`
	IdempotentHint  *bool `json:"idempotentHint"`
	OpenWorldHint   *bool `json:"openWorldHint"`
}

type ToolRisk struct {
	PrivateData      bool   `json:"privateData"`
	UntrustedContent bool   `json:"untrustedContent"`
	Egress           Egress `json:"egress"`
}

type ToolDefinition struct {
	Name            string          `json:"name"`
	Title           string          `json:"title"`
	Description     string          `json:"description"`
	InputSchema     json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema    json.RawMessage `json:"outputSchema,omitempty"`
	Annotations     ToolAnnotations `json:"annotations"`
	Nature          Nature          `json:"nature"`
	DefaultMode     Mode            `json:"defaultMode"`
	ProdDefaultMode Mode            `json:"prodDefaultMode"`
	ResultShape     ResultShape     `json:"resultShape"`
	Risk            ToolRisk        `json:"risk"`
	Meta            json.RawMessage `json:"meta,omitempty"`
}

// RequiresHumanApproval reports whether inputSchema carries "x-requires-human-approval": true.
func (t ToolDefinition) RequiresHumanApproval() bool {
	if len(t.InputSchema) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(t.InputSchema, &m); err != nil {
		return false
	}
	b, _ := m["x-requires-human-approval"].(bool)
	return b
}

// ReadOnlyModeAllowed reports whether the tool can be placed in READ_ONLY mode.
func (t ToolDefinition) ReadOnlyModeAllowed() bool {
	return t.Nature != NatureMutation && !t.RequiresHumanApproval()
}

// DefinitionHash computes the canonical SHA-256 of what a plugin declares for a tool
// (matching WireCodec.definitionHash: excludes defaultMode, prodDefaultMode, risk).
func DefinitionHash(t ToolDefinition) (string, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	v, err := canonical.DecodeValue(raw)
	if err != nil {
		return "", err
	}
	if obj, ok := v.(map[string]any); ok {
		delete(obj, "defaultMode")
		delete(obj, "prodDefaultMode")
		delete(obj, "risk")
		delete(obj, "meta")
	}
	return canonical.SHA256Hex(v)
}

// PublishedDefinitionHash computes the canonical SHA-256 of a tool's published definition
// (matching ToolPairs.definitionHash, including meta if set).
func PublishedDefinitionHash(t ToolDefinition) (string, error) {
	return canonical.SHA256Hex(t)
}

type TemplateBinding struct {
	TemplateID string          `json:"templateId"`
	Version    int             `json:"version"`
	OpKey      string          `json:"opKey,omitempty"`
	Binding    json.RawMessage `json:"binding,omitempty"`
}

type ToolCall struct {
	CallID     string           `json:"callId"`
	Tool       string           `json:"tool"`
	Connection string           `json:"connection,omitempty"`
	Arguments  json.RawMessage  `json:"arguments"`
	Template   *TemplateBinding `json:"template,omitempty"`
}

type Content struct {
	Type     string          `json:"type"`
	Text     *string         `json:"text,omitempty"`
	URI      *string         `json:"uri,omitempty"`
	MimeType *string         `json:"mimeType,omitempty"`
	Name     *string         `json:"name,omitempty"`
	Data     *string         `json:"data,omitempty"`
	Meta     json.RawMessage `json:"meta,omitempty"`
}

// Binary reports whether this content block carries raw Base64 data (image, audio, blob).
func (c Content) Binary() bool {
	return c.Data != nil && *c.Data != ""
}

// TextContent constructs a text Content block.
func TextContent(s string) Content {
	return Content{Type: "text", Text: &s}
}

// ImageContent constructs an image Content block.
func ImageContent(base64Data, mimeType string) Content {
	return Content{Type: "image", Data: &base64Data, MimeType: &mimeType}
}

// ResourceLinkContent constructs a resource_link Content block.
func ResourceLinkContent(uri, mimeType, name string) Content {
	c := Content{Type: "resource_link", URI: &uri}
	if mimeType != "" {
		c.MimeType = &mimeType
	}
	if name != "" {
		c.Name = &name
	}
	return c
}

type Column struct {
	Name         string `json:"name"`
	Type         string `json:"type,omitempty"`
	SourceSchema string `json:"sourceSchema,omitempty"`
	SourceTable  string `json:"sourceTable,omitempty"`
	SourceColumn string `json:"sourceColumn,omitempty"`
}

type Table struct {
	Columns    []Column `json:"columns"`
	Rows       []any    `json:"rows"`
	NextCursor string   `json:"nextCursor,omitempty"`
}

type ResultStats struct {
	DurationMs int64 `json:"durationMs"`
}

type ToolResult struct {
	Content           []Content       `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError"`
	Table             *Table          `json:"table,omitempty"`
	Truncated         bool            `json:"truncated"`
	TruncatedReason   string          `json:"truncatedReason,omitempty"`
	MaskPaths         []string        `json:"maskPaths"`
	Meta              json.RawMessage `json:"meta,omitempty"`
	Stats             *ResultStats    `json:"stats,omitempty"`
	MaskedCount       int             `json:"-"`
	ResultBytes       int64           `json:"-"`
}

func (r ToolResult) MarshalJSON() ([]byte, error) {
	type alias ToolResult
	a := alias(r)
	if a.Content == nil {
		a.Content = []Content{}
	}
	if a.MaskPaths == nil {
		a.MaskPaths = []string{}
	}
	return json.Marshal(a)
}

type Classification struct {
	Kind   ClassificationKind `json:"kind"`
	RuleID string             `json:"ruleId,omitempty"`
	Reason string             `json:"reason,omitempty"`
	Hint   string             `json:"hint,omitempty"`
	Facts  json.RawMessage    `json:"facts,omitempty"`
}

type ActionField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type ActionPreview struct {
	Kind     string `json:"kind"`
	Language string `json:"language,omitempty"`
	Text     string `json:"text,omitempty"`
	// ModelText, when set, is what the model's card and every other model channel
	// show in place of Text, because Text holds data read from the backend that
	// the model may not see without approval, such as the current content of a
	// file a write replaces. The person's card always shows Text.
	ModelText string `json:"modelText,omitempty"`
	// ModelHidden names the top-level payload keys whose values the model may
	// not see, such as the digest of the file a write replaces. GRAI masks those
	// values in the action's result and errors on every model channel, whatever
	// the call's arguments hold: the model could otherwise plant guesses in them.
	ModelHidden []string          `json:"modelHidden,omitempty"`
	Target      string            `json:"target,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	Fields      []ActionField     `json:"fields"`
	Impact      []ActionField     `json:"impact"`
	Warnings    []string          `json:"warnings"`
	AuditFacets map[string]string `json:"auditFacets"`
	Payload     json.RawMessage   `json:"payload,omitempty"`
	Extra       json.RawMessage   `json:"extra,omitempty"`
}

func (a ActionPreview) MarshalJSON() ([]byte, error) {
	type alias ActionPreview
	al := alias(a)
	if al.Fields == nil {
		al.Fields = []ActionField{}
	}
	if al.Impact == nil {
		al.Impact = []ActionField{}
	}
	if al.Warnings == nil {
		al.Warnings = []string{}
	}
	if al.AuditFacets == nil {
		al.AuditFacets = map[string]string{}
	}
	return json.Marshal(al)
}

type Limits struct {
	MaxRows            int   `json:"maxRows"`
	MaxLines           int   `json:"maxLines"`
	MaxResponseBytes   int64 `json:"maxResponseBytes"`
	MaxRequestBytes    int64 `json:"maxRequestBytes"`
	MaxOutputBytes     int64 `json:"maxOutputBytes"`
	MaxStderrBytes     int64 `json:"maxStderrBytes"`
	MaxCellChars       int   `json:"maxCellChars"`
	StatementTimeoutMs int64 `json:"statementTimeoutMs"`
	CommandTimeoutMs   int64 `json:"commandTimeoutMs"`
	ToolTimeoutMs      int64 `json:"toolTimeoutMs"`
	MaxRangeMs         int64 `json:"maxRangeMs"`
}

func (l Limits) StatementTimeout() time.Duration {
	return time.Duration(l.StatementTimeoutMs) * time.Millisecond
}
func (l Limits) CommandTimeout() time.Duration {
	return time.Duration(l.CommandTimeoutMs) * time.Millisecond
}
func (l Limits) ToolTimeout() time.Duration { return time.Duration(l.ToolTimeoutMs) * time.Millisecond }
func (l Limits) MaxRange() time.Duration    { return time.Duration(l.MaxRangeMs) * time.Millisecond }

type PolicyView struct {
	Env        Env             `json:"env"`
	RulePrefix string          `json:"rulePrefix,omitempty"`
	Section    json.RawMessage `json:"section"`
	Limits     *Limits         `json:"limits,omitempty"`
}

// Rule builds "<rulePrefix>.<id>".
func (p PolicyView) Rule(id string) string {
	if p.RulePrefix == "" {
		return id
	}
	return p.RulePrefix + "." + id
}

type ConnectionConfig struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Env          Env             `json:"env"`
	Version      int64           `json:"version"`
	ConfigHash   string          `json:"configHash,omitempty"`
	Config       json.RawMessage `json:"config"`
	SecretFields []string        `json:"secretFields"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
}

// WithComputedHash returns a copy with ConfigHash set to "sha256:<CanonicalJson SHA256 of Config>"
// and SecretFields sorted.
func (c ConnectionConfig) WithComputedHash() (ConnectionConfig, error) {
	out := c
	if len(out.Config) == 0 {
		out.Config = json.RawMessage(`{}`)
	}
	canon, err := canonical.MarshalJSONRaw(out.Config)
	if err != nil {
		return out, err
	}
	out.ConfigHash = "sha256:" + canonical.SHA256Bytes(canon)
	fields := make([]string, len(c.SecretFields))
	copy(fields, c.SecretFields)
	sort.Strings(fields)
	out.SecretFields = fields
	return out, nil
}

func (c ConnectionConfig) MarshalJSON() ([]byte, error) {
	type alias ConnectionConfig
	a := alias(c)
	if a.SecretFields == nil {
		a.SecretFields = []string{}
	}
	if len(a.Config) == 0 {
		a.Config = json.RawMessage(`{}`)
	}
	if a.ConfigHash == "" {
		if canon, err := canonical.MarshalJSONRaw(a.Config); err == nil {
			a.ConfigHash = "sha256:" + canonical.SHA256Bytes(canon)
		}
	}
	return json.Marshal(a)
}

type EndpointContribution struct {
	ConnectionID string          `json:"connectionId"`
	TemplateID   string          `json:"templateId"`
	Version      int             `json:"version"`
	Value        json.RawMessage `json:"value,omitempty"`
}

type EndpointView struct {
	Slug               string                 `json:"slug"`
	Env                Env                    `json:"env"`
	Connections        []ConnectionConfig     `json:"connections"`
	LimitsByConnection map[string]Limits      `json:"limitsByConnection"`
	Contributions      []EndpointContribution `json:"contributions"`
}

func (v EndpointView) MarshalJSON() ([]byte, error) {
	type alias EndpointView
	a := alias(v)
	if a.Connections == nil {
		a.Connections = []ConnectionConfig{}
	}
	if a.LimitsByConnection == nil {
		a.LimitsByConnection = map[string]Limits{}
	}
	if a.Contributions == nil {
		a.Contributions = []EndpointContribution{}
	}
	return json.Marshal(a)
}

// ── Test, Suggestions, Health, Prepare, Template Types ──────────────────────────────────────────

type TestPermissions struct {
	Level   string          `json:"level"`
	Read    string          `json:"read,omitempty"`
	Write   string          `json:"write,omitempty"`
	Admin   []string        `json:"admin"`
	Details json.RawMessage `json:"details,omitempty"`
}

func (p TestPermissions) MarshalJSON() ([]byte, error) {
	type alias TestPermissions
	a := alias(p)
	if a.Admin == nil {
		a.Admin = []string{}
	}
	return json.Marshal(a)
}

type TestHint struct {
	Severity string `json:"severity"`
	Code     string `json:"code,omitempty"`
	Field    string `json:"field,omitempty"`
	Text     string `json:"text"`
}

type TestCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Ms     int64  `json:"ms"`
	Detail string `json:"detail,omitempty"`
}

type TestError struct {
	Code      string `json:"code,omitempty"`
	Message   string `json:"message,omitempty"`
	Technical string `json:"technical,omitempty"`
}

type TestConfirmation struct {
	Kind        string          `json:"kind"`
	Text        string          `json:"text,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
	ConfigPatch json.RawMessage `json:"configPatch,omitempty"`
}

// AutoTrustedHostKey records an SSH host key automatically pinned on first use (TOFU).
type AutoTrustedHostKey struct {
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	KeyType     string `json:"keyType,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Bastion     bool   `json:"bastion,omitempty"`
	Tunnel      bool   `json:"tunnel,omitempty"`
}

type TestResult struct {
	OK                     bool                 `json:"ok"`
	LatencyMs              int64                `json:"latencyMs"`
	ServerVersion          string               `json:"serverVersion,omitempty"`
	Identity               string               `json:"identity,omitempty"`
	Permissions            *TestPermissions     `json:"permissions,omitempty"`
	Hints                  []TestHint           `json:"hints"`
	Checks                 []TestCheck          `json:"checks"`
	Error                  *TestError           `json:"error,omitempty"`
	NeedsConfirmation      *TestConfirmation    `json:"needsConfirmation,omitempty"`
	MetadataUpdate         json.RawMessage      `json:"metadataUpdate,omitempty"`
	SuggestedPolicyChange  json.RawMessage      `json:"suggestedPolicyChange,omitempty"`
	Details                json.RawMessage      `json:"details,omitempty"`
	AutoTrustedHostKeys    []AutoTrustedHostKey `json:"autoTrustedHostKeys,omitempty"`
	AutoTrustedConfigPatch json.RawMessage      `json:"autoTrustedConfigPatch,omitempty"`
}

func (r TestResult) MarshalJSON() ([]byte, error) {
	type alias TestResult
	a := alias(r)
	if a.Hints == nil {
		a.Hints = []TestHint{}
	}
	if a.Checks == nil {
		a.Checks = []TestCheck{}
	}
	return json.Marshal(a)
}

type SuggestedOption struct {
	Value  string `json:"value"`
	Label  string `json:"label,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type SuggestedField struct {
	Options  []SuggestedOption `json:"options"`
	Value    string            `json:"value,omitempty"`
	Source   string            `json:"source,omitempty"`
	Complete bool              `json:"complete"`
}

func (f SuggestedField) MarshalJSON() ([]byte, error) {
	type alias SuggestedField
	a := alias(f)
	if a.Options == nil {
		a.Options = []SuggestedOption{}
	}
	return json.Marshal(a)
}

type Suggestions struct {
	Fields map[string]SuggestedField `json:"fields"`
	Notes  []string                  `json:"notes"`
}

func (s Suggestions) MarshalJSON() ([]byte, error) {
	type alias Suggestions
	a := alias(s)
	if a.Fields == nil {
		a.Fields = map[string]SuggestedField{}
	}
	if a.Notes == nil {
		a.Notes = []string{}
	}
	return json.Marshal(a)
}

type HealthResult struct {
	State     string `json:"state"`
	LatencyMs int64  `json:"latencyMs"`
	Message   string `json:"message,omitempty"`
}

type PreparedAction struct {
	Outcome       PreparedOutcome `json:"outcome"`
	Preview       *ActionPreview  `json:"preview,omitempty"`
	PreparedState json.RawMessage `json:"preparedState,omitempty"`
	Message       string          `json:"message,omitempty"`
}

type CompiledTool struct {
	OpKey      string          `json:"opKey,omitempty"`
	Definition ToolDefinition  `json:"definition"`
	Binding    json.RawMessage `json:"binding,omitempty"`
}

type CompileResult struct {
	Tools         []CompiledTool    `json:"tools"`
	Contributions []json.RawMessage `json:"contributions"`
	Errors        []string          `json:"errors"`
	Warnings      []string          `json:"warnings"`
	Digest        string            `json:"digest,omitempty"`
}

func (r CompileResult) MarshalJSON() ([]byte, error) {
	type alias CompileResult
	a := alias(r)
	if a.Tools == nil {
		a.Tools = []CompiledTool{}
	}
	if a.Contributions == nil {
		a.Contributions = []json.RawMessage{}
	}
	if a.Errors == nil {
		a.Errors = []string{}
	}
	if a.Warnings == nil {
		a.Warnings = []string{}
	}
	return json.Marshal(a)
}

// ── GPP/1 Message Payloads ──────────────────────────────────────────────────────────────────────

type HelloCore struct {
	Version      string `json:"version"`
	ConnectorAPI string `json:"connectorApi"`
	Native       bool   `json:"native"`
}

type HelloLimits struct {
	MaxFrameBytes int `json:"maxFrameBytes"`
	MaxInFlight   int `json:"maxInFlight"`
}

type HelloParams struct {
	Protocol int         `json:"protocol"`
	Core     HelloCore   `json:"core"`
	Limits   HelloLimits `json:"limits"`
	LogLevel string      `json:"logLevel"`
}

type HelloHost struct {
	Version      string `json:"version"`
	ConnectorAPI string `json:"connectorApi"`
}

type HelloJava struct {
	Version  string `json:"version,omitempty"`
	AOTCache bool   `json:"aotCache"`
}

type HelloResult struct {
	Protocol     int       `json:"protocol"`
	Host         HelloHost `json:"host"`
	PID          int64     `json:"pid"`
	Java         HelloJava `json:"java"`
	Capabilities []string  `json:"capabilities"`
	ReadyMs      int64     `json:"readyMs"`
}

func (r HelloResult) MarshalJSON() ([]byte, error) {
	type alias HelloResult
	a := alias(r)
	if a.Capabilities == nil {
		a.Capabilities = []string{}
	}
	return json.Marshal(a)
}

type SandboxSpec struct {
	Enabled        bool     `json:"enabled"`
	ReadOnly       []string `json:"readOnly"`
	ReadWrite      []string `json:"readWrite"`
	ReadWriteFiles []string `json:"readWriteFiles,omitempty"`
}

func (s SandboxSpec) MarshalJSON() ([]byte, error) {
	type alias SandboxSpec
	a := alias(s)
	if a.ReadOnly == nil {
		a.ReadOnly = []string{}
	}
	if a.ReadWrite == nil {
		a.ReadWrite = []string{}
	}
	return json.Marshal(a)
}

type LoadParams struct {
	Generation string      `json:"generation"`
	Instance   int         `json:"instance"`
	Jar        string      `json:"jar"`
	SHA256     string      `json:"sha256"`
	DataDir    string      `json:"dataDir"`
	Sandbox    SandboxSpec `json:"sandbox"`
}

type TypeTools struct {
	Type  string           `json:"type"`
	Tools []ToolDefinition `json:"tools"`
}

type LoadedResult struct {
	Generation   string           `json:"generation"`
	Type         string           `json:"type"`
	ConnectorAPI string           `json:"connectorApi"`
	LoadMs       int64            `json:"loadMs"`
	Tools        []ToolDefinition `json:"tools"`
	Sandbox      string           `json:"sandbox,omitempty"`
	Types        []TypeTools      `json:"types,omitempty"`
}

func (r LoadedResult) MarshalJSON() ([]byte, error) {
	type alias LoadedResult
	a := alias(r)
	if a.Tools == nil {
		a.Tools = []ToolDefinition{}
	}
	// Per GPP/1 golden rule: "types" travels only when > 1 type is present.
	if len(a.Types) <= 1 {
		a.Types = nil
	}
	return json.Marshal(a)
}

type EgressGrant struct {
	Hosts        []string `json:"hosts"`
	AllowPrivate []string `json:"allowPrivate"`
	CorePorts    []int    `json:"corePorts"`
	TCP          []string `json:"tcp,omitempty"`
}

func (g EgressGrant) MarshalJSON() ([]byte, error) {
	type alias EgressGrant
	a := alias(g)
	if a.Hosts == nil {
		a.Hosts = []string{}
	}
	if a.AllowPrivate == nil {
		a.AllowPrivate = []string{}
	}
	if a.CorePorts == nil {
		a.CorePorts = []int{}
	}
	return json.Marshal(a)
}

type ExecuteParams struct {
	Policy          PolicyView       `json:"policy,omitzero"`
	Generation      string           `json:"generation"`
	CallID          string           `json:"callId"`
	CallToken       string           `json:"callToken"`
	Tool            string           `json:"tool"`
	Arguments       json.RawMessage  `json:"arguments"`
	Template        *TemplateBinding `json:"template,omitempty"`
	Connection      ConnectionConfig `json:"connection"`
	TimeoutMs       int64            `json:"timeoutMs"`
	Approved        bool             `json:"approved"`
	ApprovalID      string           `json:"approvalId,omitempty"`
	PreparedState   json.RawMessage  `json:"preparedState,omitempty"`
	ApprovedPayload json.RawMessage  `json:"approvedPayload,omitempty"`
	Limits          Limits           `json:"limits"`
	TraceID         string           `json:"traceId,omitempty"`
	Traceparent     string           `json:"traceparent,omitempty"`
	Egress          EgressGrant      `json:"egress"`
	WantsProgress   bool             `json:"wantsProgress,omitempty"`
	ClientLogLevel  string           `json:"clientLogLevel,omitempty"`
}

type TestParams struct {
	Generation string           `json:"generation"`
	CallID     string           `json:"callId"`
	CallToken  string           `json:"callToken"`
	Connection ConnectionConfig `json:"connection"`
	TimeoutMs  int64            `json:"timeoutMs"`
	Limits     Limits           `json:"limits"`
	Egress     EgressGrant      `json:"egress"`
}

type SuggestParams struct {
	Generation string           `json:"generation"`
	CallID     string           `json:"callId"`
	CallToken  string           `json:"callToken"`
	Connection ConnectionConfig `json:"connection"`
	TimeoutMs  int64            `json:"timeoutMs"`
	Limits     Limits           `json:"limits"`
	Egress     EgressGrant      `json:"egress"`
	Scope      SuggestScope     `json:"scope"`
}

type DescribeConnectionParams struct {
	Generation string           `json:"generation"`
	CallID     string           `json:"callId"`
	CallToken  string           `json:"callToken"`
	Connection ConnectionConfig `json:"connection"`
	TimeoutMs  int64            `json:"timeoutMs"`
	Limits     Limits           `json:"limits"`
	Egress     EgressGrant      `json:"egress"`
	Object     string           `json:"object,omitempty"`
}

type DescribeConnectionResult struct {
	Value json.RawMessage `json:"value"`
}

type ClassifyParams struct {
	Generation string           `json:"generation"`
	Call       ToolCall         `json:"call"`
	Connection ConnectionConfig `json:"connection"`
	Policy     PolicyView       `json:"policy"`
}

type DescribeActionParams struct {
	Generation string           `json:"generation"`
	Call       ToolCall         `json:"call"`
	Connection ConnectionConfig `json:"connection"`
}

type ToolsParams struct {
	Generation string       `json:"generation"`
	CallToken  string       `json:"callToken"`
	Type       string       `json:"type,omitempty"`
	Endpoint   EndpointView `json:"endpoint"`
}

type ToolsResult struct {
	Tools []ToolDefinition `json:"tools"`
}

type PrepareParams struct {
	Policy      PolicyView       `json:"policy,omitzero"`
	Generation  string           `json:"generation"`
	CallToken   string           `json:"callToken"`
	Call        ToolCall         `json:"call"`
	Connection  ConnectionConfig `json:"connection"`
	TimeoutMs   int64            `json:"timeoutMs"`
	Limits      Limits           `json:"limits"`
	TraceID     string           `json:"traceId,omitempty"`
	Traceparent string           `json:"traceparent,omitempty"`
	Egress      EgressGrant      `json:"egress"`
}

type SupportsToolParams struct {
	Generation string           `json:"generation"`
	Connection ConnectionConfig `json:"connection"`
	Tools      []string         `json:"tools"`
}

type SupportsToolResult struct {
	Supported []string `json:"supported"`
}

type TemplateParams struct {
	Generation string           `json:"generation"`
	Kind       string           `json:"kind"`
	Definition json.RawMessage  `json:"definition"`
	Arguments  json.RawMessage  `json:"arguments,omitempty"`
	RunsOn     ConnectionConfig `json:"runsOn"`
}

// ── Host -> Core Message Payloads ───────────────────────────────────────────────────────────────

type SecretFieldParams struct {
	CallToken string `json:"callToken"`
	Field     string `json:"field"`
}

type SecretResult struct {
	Value    string `json:"value"`
	Encoding string `json:"encoding"` // "utf8" | "base64"
	Version  string `json:"version,omitempty"`
	NotAfter string `json:"notAfter,omitempty"`
}

type SecretLoginResult struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Encoding string `json:"encoding"`
	Version  string `json:"version,omitempty"`
	NotAfter string `json:"notAfter,omitempty"`
}

type SecretMetaResult struct {
	Set      bool   `json:"set"`
	Source   string `json:"source,omitempty"`
	Version  string `json:"version,omitempty"`
	NotAfter string `json:"notAfter,omitempty"`
}

type SecretSSHCertParams struct {
	CallToken  string            `json:"callToken"`
	Field      string            `json:"field"`
	PublicKey  string            `json:"publicKey"`
	Algorithm  string            `json:"algorithm"`
	Principal  string            `json:"principal,omitempty"`
	TTLSeconds int64             `json:"ttlSeconds"`
	KeyID      string            `json:"keyId,omitempty"`
	Extensions map[string]string `json:"extensions"`
}

func (p SecretSSHCertParams) MarshalJSON() ([]byte, error) {
	type alias SecretSSHCertParams
	a := alias(p)
	if a.Extensions == nil {
		a.Extensions = map[string]string{}
	}
	return json.Marshal(a)
}

type SecretSSHCertResult struct {
	Certificate string `json:"certificate"`
	Serial      string `json:"serial,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
}

type TaintAddParams struct {
	CallToken string `json:"callToken"`
	Value     string `json:"value"`
}

type HandlesSealParams struct {
	CallToken  string          `json:"callToken"`
	Purpose    string          `json:"purpose"`
	Payload    json.RawMessage `json:"payload"`
	TTLSeconds int64           `json:"ttlSeconds,omitempty"`
}

type HandlesSealResult struct {
	Handle string `json:"handle"`
}

type HandlesOpenParams struct {
	CallToken string `json:"callToken"`
	Purpose   string `json:"purpose"`
	Handle    string `json:"handle"`
}

type HandlesOpenResult struct {
	Payload json.RawMessage `json:"payload"`
}

type LogParams struct {
	Level   string `json:"level"`
	Logger  string `json:"logger"`
	CallID  string `json:"callId,omitempty"`
	Message string `json:"message"`
}

type QuotaAcquireParams struct {
	CallToken        string `json:"callToken"`
	Key              string `json:"key"`
	PermitsPerMinute int    `json:"permitsPerMinute"`
}

type QuotaAcquireResult struct {
	Granted bool `json:"granted"`
}

type MaskPreviewParams struct {
	CallToken string          `json:"callToken"`
	Tree      json.RawMessage `json:"tree"`
}

type MaskPreviewResult struct {
	Tree json.RawMessage `json:"tree"`
}

type ProgressParams struct {
	CallToken string   `json:"callToken"`
	Progress  float64  `json:"progress"`
	Total     *float64 `json:"total,omitempty"`
	Message   string   `json:"message,omitempty"`
}

type ClientLogParams struct {
	CallToken string          `json:"callToken"`
	Level     string          `json:"level"`
	Logger    string          `json:"logger,omitempty"`
	Data      json.RawMessage `json:"data"`
}

type CancelParams struct {
	ID     RequestID `json:"id"`
	Reason string    `json:"reason,omitempty"`
}

type InvalidateParams struct {
	ConnectionID string `json:"connectionId"`
}

// ── Optional Extension Payloads ─────────────────────────────────────────────────────────────────

type BrowseFilesParams struct {
	Generation string           `json:"generation"`
	CallID     string           `json:"callId,omitempty"`
	CallToken  string           `json:"callToken"`
	Connection ConnectionConfig `json:"connection"`
	Path       string           `json:"path,omitempty"`
	TimeoutMs  int64            `json:"timeoutMs"`
	Limits     Limits           `json:"limits"`
	Egress     EgressGrant      `json:"egress"`
}

type ReadResourceParams struct {
	Generation string           `json:"generation"`
	CallID     string           `json:"callId,omitempty"`
	CallToken  string           `json:"callToken"`
	Connection ConnectionConfig `json:"connection"`
	URI        string           `json:"uri"`
	TimeoutMs  int64            `json:"timeoutMs"`
	Limits     Limits           `json:"limits"`
	Egress     EgressGrant      `json:"egress"`
}
