package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

// IntegrityRule is the rule ID when an environment policy failed integrity verification.
const IntegrityRule = "core.integrity"

// Outcome is the PolicyEngine decision outcome for one classified tool call.
type Outcome string

const (
	OutcomeAllow       Outcome = "ALLOW"
	OutcomeApproval    Outcome = "APPROVAL"
	OutcomeDeny        Outcome = "DENY"
	OutcomeUnknownTool Outcome = "UNKNOWN_TOOL"
)

// Decision is the complete policy verdict for one call.
type Decision struct {
	Outcome      Outcome
	RuleID       string
	Reason       string
	Hint         string
	View         gpp.PolicyView
	Limits       gpp.Limits
	RatePerToken int
	RatePerTool  int
	Mask         mask.MaskPolicy
}

// PairView describes one tool × connection pair on an endpoint as seen by PolicyEngine.
type PairView struct {
	EndpointID       string
	EndpointSlug     string
	EndpointEnv      gpp.Env
	EndpointReadOnly bool
	ConnectionID     string
	ConnectionName   string
	ConnectionEnv    gpp.Env
	ConnectorType    string
	PolicySection    string // e.g. "sql", "http", "logs", "ssh", "kubernetes", "cloud"
	ConfigSchema     map[string]any
	Tool             gpp.ToolDefinition
	ToolKey          string
	Mode             gpp.Mode
	TempBypassUntil  *time.Time
	EndpointLimits   map[string]any
	Overrides        map[string]any
}

// KeySpec defines the narrowing semantics of one policy key.
type KeySpec struct {
	Stricter string       // x-stricter: min|max|min-positive|and|or|union|intersect
	Empty    EmptyMeaning // x-empty: all|none|connector-default
	Defaults map[gpp.Env]any
	Default  any
}

// SectionSchema holds the keys of one policy section.
type SectionSchema struct {
	Keys map[string]KeySpec
}

// SchemaRegistry maps policy section names and connector types to their schemas.
type SchemaRegistry struct {
	Sections      map[string]SectionSchema
	SectionOfType map[string]string
}

// DefaultSchemas builds GateRook's standard built-in policy schemas (masking, limits,
// approvals, sql, ssh, http, logs, kubernetes, cloud).
func DefaultSchemas() *SchemaRegistry {
	return &SchemaRegistry{
		SectionOfType: map[string]string{
			"postgres": "sql", "mysql": "sql", "sqlite": "sql", "oracle": "sql", "sqlserver": "sql",
			"clickhouse": "sql", "duckdb": "sql", "h2": "sql", "msaccess": "sql",
			"ssh": "ssh", "ssh-logs": "ssh",
			"http": "http",
			"logs": "logs", "gcp-logging": "logs", "loki": "logs", "cloudwatch": "logs",
			"azure-monitor": "logs", "opensearch": "logs", "elasticsearch": "logs",
			"kubernetes": "kubernetes",
			"aws": "cloud", "gcp": "cloud", "azure": "cloud",
		},
		Sections: map[string]SectionSchema{
			"masking": {Keys: map[string]KeySpec{
				"secrets": {Default: true}, // const true, no x-stricter
				"entropy": {Stricter: "or", Default: true},
				"pii":     {Stricter: "union", Default: []any{}, Defaults: map[gpp.Env]any{gpp.EnvProd: []any{"email", "phone", "card", "iban"}}},
				"fields":  {Stricter: "union", Default: []any{}},
			}},
			"limits": {Keys: map[string]KeySpec{
				"rateLimitPerToken":  {Stricter: "min", Default: 120, Defaults: map[gpp.Env]any{gpp.EnvProd: 60}},
				"rateLimitPerTool":   {Stricter: "min", Default: 30, Defaults: map[gpp.Env]any{gpp.EnvProd: 20}},
				"maxResponseKb":      {Stricter: "min", Default: 512, Defaults: map[gpp.Env]any{gpp.EnvProd: 256}},
				"toolTimeoutSeconds": {Stricter: "min", Default: 30, Defaults: map[gpp.Env]any{gpp.EnvProd: 5}},
				"logLines":           {Stricter: "min", Default: 1000, Defaults: map[gpp.Env]any{gpp.EnvProd: 200}},
			}},
			"approvals": {Keys: map[string]KeySpec{
				"timeoutMinutes": {Stricter: "min", Default: 5, Defaults: map[gpp.Env]any{gpp.EnvStage: 10, gpp.EnvProd: 10}},
				"approvers":      {Default: 1},
				"comment":        {Default: "optional", Defaults: map[gpp.Env]any{gpp.EnvProd: "required"}},
			}},
			"sql": {Keys: map[string]KeySpec{
				"rowLimit":             {Stricter: "min", Default: 1000, Defaults: map[gpp.Env]any{gpp.EnvProd: 100}},
				"statementTimeoutMs":   {Stricter: "min", Default: 5000, Defaults: map[gpp.Env]any{gpp.EnvProd: 3000}},
				"maxResponseKb":        {Stricter: "min", Default: 1024},
				"denyDdl":              {Stricter: "or", Default: false, Defaults: map[gpp.Env]any{gpp.EnvStage: true, gpp.EnvProd: true}},
				"readOnlyTransactions": {Default: true}, // no x-stricter: locked
				"allowlist":            {Stricter: "intersect", Empty: EmptyAll, Default: []any{}},
				"deniedFunctions":      {Stricter: "union", Default: []any{}},
			}},
			"ssh": {Keys: map[string]KeySpec{
				"maxOutputKb":           {Stricter: "min", Default: 256},
				"maxStderrKb":           {Stricter: "min", Default: 64},
				"commandTimeoutSeconds": {Stricter: "min", Default: 30},
				"allowExec":             {Stricter: "and", Default: false},
			}},
			"http": {Keys: map[string]KeySpec{
				"maxRequestKb":       {Stricter: "min", Default: 256, Defaults: map[gpp.Env]any{gpp.EnvProd: 64}},
				"maxResponseKb":      {Stricter: "min", Default: 1024},
				"toolTimeoutSeconds": {Stricter: "min", Default: 10},
				"allowedBaseUrls":    {Stricter: "intersect", Empty: EmptyNone, Default: []any{}},
			}},
			"logs": {Keys: map[string]KeySpec{
				"maxRangeHours": {Stricter: "min-positive", Default: 0},
			}},
			"kubernetes": {Keys: map[string]KeySpec{
				"namespaces": {Stricter: "intersect", Empty: EmptyConnectorDefault, Default: []any{}},
				"allowExec":  {Stricter: "and", Default: false},
			}},
			"cloud": {Keys: map[string]KeySpec{
				"services": {Stricter: "intersect", Empty: EmptyConnectorDefault, Default: []any{}},
			}},
		},
	}
}

// DefaultsFor returns default values for all registered sections on env.
func (r *SchemaRegistry) DefaultsFor(env gpp.Env) map[string]any {
	out := make(map[string]any, len(r.Sections))
	for secName, sec := range r.Sections {
		secMap := make(map[string]any, len(sec.Keys))
		for k, spec := range sec.Keys {
			if v, ok := spec.Defaults[env]; ok {
				secMap[k] = deepCopyValue(v)
			} else if spec.Default != nil {
				secMap[k] = deepCopyValue(spec.Default)
			}
		}
		out[secName] = secMap
	}
	return out
}

// SectionOf resolves the policy section for a connector type.
func (r *SchemaRegistry) SectionOf(connectorType string) string {
	if r == nil {
		return connectorType
	}
	if sec, ok := r.SectionOfType[connectorType]; ok {
		return sec
	}
	return connectorType
}

// PolicySource supplies environment-level effective policies and integrity verification status.
type PolicySource interface {
	Verified(env gpp.Env) bool
	Effective(env gpp.Env) map[string]any
	Schemas() *SchemaRegistry
}

// StaticPolicySource is an in-memory PolicySource backed by SchemaRegistry defaults
// plus optional per-environment overrides and simulated integrity failures.
type StaticPolicySource struct {
	Schema    *SchemaRegistry
	Overrides map[gpp.Env]map[string]map[string]any
	Tampered  map[gpp.Env]bool
}

func NewStaticPolicySource() *StaticPolicySource {
	return &StaticPolicySource{
		Schema:    DefaultSchemas(),
		Overrides: make(map[gpp.Env]map[string]map[string]any),
		Tampered:  make(map[gpp.Env]bool),
	}
}

func (s *StaticPolicySource) Verified(env gpp.Env) bool {
	return s == nil || !s.Tampered[env]
}

func (s *StaticPolicySource) Schemas() *SchemaRegistry {
	if s == nil || s.Schema == nil {
		return DefaultSchemas()
	}
	return s.Schema
}

func (s *StaticPolicySource) Effective(env gpp.Env) map[string]any {
	out := s.Schemas().DefaultsFor(env)
	if s != nil && s.Overrides != nil {
		for secName, fields := range s.Overrides[env] {
			secMap, ok := out[secName].(map[string]any)
			if !ok {
				secMap = make(map[string]any)
				out[secName] = secMap
			}
			for k, v := range fields {
				secMap[k] = deepCopyValue(v)
			}
		}
	}
	return out
}

// Engine evaluates calls against GateRook's 7-step policy truth table and StricterMerge.
type Engine struct {
	source PolicySource
	now    func() time.Time
}

// NewEngine creates a PolicyEngine backed by source (defaults to StaticPolicySource if nil).
func NewEngine(source PolicySource) *Engine {
	if source == nil {
		source = NewStaticPolicySource()
	}
	return &Engine{source: source, now: time.Now}
}

// WithClock overrides the clock used for temporary bypass expiration checks.
func (e *Engine) WithClock(clock func() time.Time) *Engine {
	e.now = clock
	return e
}

// IntegrityReason formats the message shown when an environment policy fails verification.
func IntegrityReason(env gpp.Env) string {
	return fmt.Sprintf("The %s policy was changed outside GateRook. Ask the user to review it in GateRook.", env)
}

// EffectiveMode resolves the active mode of a pair taking temporary bypass into account.
// A temporary bypass never applies to OFF pairs, read-only endpoints, or human-approval tools.
func EffectiveMode(stored gpp.Mode, tempBypassUntil *time.Time, now time.Time, tool gpp.ToolDefinition, endpointReadOnly bool) gpp.Mode {
	if stored == gpp.ModeOff {
		return gpp.ModeOff
	}
	if tempBypassUntil != nil && now.Before(*tempBypassUntil) && !endpointReadOnly && !tool.RequiresHumanApproval() {
		return gpp.ModeBypass
	}
	return stored
}

// View returns the merged PolicyView passed to a connector's classify call.
func (e *Engine) View(pair PairView, cfg *gpp.ConnectionConfig) gpp.PolicyView {
	sections := e.Merged(pair, cfg)
	return e.viewFrom(pair, sections)
}

// MaskPolicy returns the effective MaskPolicy for pair narrowed by endpoint and pair overrides.
func (e *Engine) MaskPolicy(pair PairView, cfg *gpp.ConnectionConfig) mask.MaskPolicy {
	sections := e.Merged(pair, cfg)
	return mask.PolicyFromSection(subMap(sections, "masking"), mask.DefaultPolicy(pair.ConnectionEnv))
}

// Decide evaluates GateRook's exact 7-step truth table plus integrity, prod-isolation,
// and mandatory human-approval invariants.
func (e *Engine) Decide(pair PairView, cfg *gpp.ConnectionConfig, cls *gpp.Classification) Decision {
	sections := e.Merged(pair, cfg)
	view := e.viewFrom(pair, sections)
	maskPol := mask.PolicyFromSection(subMap(sections, "masking"), mask.DefaultPolicy(pair.ConnectionEnv))
	env := pair.ConnectionEnv
	perToken := RatePerToken(sections, env)
	perTool := RatePerTool(sections, env)
	limits := *view.Limits

	// Step 0: Policy integrity check (connection env, plus explicit endpoint env if scoped).
	checkEnvs := []gpp.Env{env}
	if !pair.EndpointEnv.IsUnified() {
		checkEnvs = append(checkEnvs, pair.EndpointEnv)
	}
	for _, checkEnv := range checkEnvs {
		if checkEnv != "" && !e.source.Verified(checkEnv) {
			return Decision{
				Outcome: OutcomeDeny, RuleID: IntegrityRule, Reason: IntegrityReason(checkEnv),
				View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
			}
		}
	}

	mode := EffectiveMode(pair.Mode, pair.TempBypassUntil, e.now(), pair.Tool, pair.EndpointReadOnly)

	// Step 1: OFF -> UNKNOWN_TOOL
	if mode == gpp.ModeOff {
		return Decision{
			Outcome: OutcomeUnknownTool, Reason: "Unknown tool " + pair.Tool.Name,
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 2: nil classification -> DENY (fail closed)
	if cls == nil {
		return Decision{
			Outcome: OutcomeDeny, RuleID: "core.classify-error",
			Reason: "The call couldn't be classified, so it was not run.",
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 3: Classification DENY -> DENY
	if cls.Kind == gpp.ClassificationDeny {
		rule := cls.RuleID
		if rule == "" {
			rule = view.Rule("deny")
		}
		return Decision{
			Outcome: OutcomeDeny, RuleID: rule, Reason: cls.Reason, Hint: cls.Hint,
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 4: Prod isolation — enforced only when an endpoint is explicitly scoped to a single
	// environment (DEV/STAGE/PROD). GRAI's single unified endpoint (EndpointEnv == "" / "ALL" / "UNIFIED")
	// serves DEV, STAGE, and PROD connections together, applying each connection's own env policy,
	// limits, masking, tool modes, and approval badges.
	if !pair.EndpointEnv.IsUnified() && (pair.EndpointEnv == gpp.EnvProd) != (pair.ConnectionEnv == gpp.EnvProd) {
		return Decision{
			Outcome: OutcomeDeny, RuleID: "core.prod-isolation",
			Reason: "Prod connections are used only through prod endpoints.",
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	mutation := cls.Kind == gpp.ClassificationMutation || pair.Tool.Nature == gpp.NatureMutation

	// Step 5: Read-only endpoint denies any mutation and any BYPASS.
	if pair.EndpointReadOnly && (mutation || mode == gpp.ModeBypass) {
		ruleEnv := pair.EndpointEnv
		if ruleEnv.IsUnified() {
			ruleEnv = pair.ConnectionEnv
		}
		return Decision{
			Outcome: OutcomeDeny, RuleID: string(ruleEnv) + ".endpoint.read-only",
			Reason: pair.EndpointSlug + " is read only: it doesn't allow Bypass or anything that changes data.",
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 6: Mandatory human approval overrides even BYPASS.
	if pair.Tool.RequiresHumanApproval() || (mutation && factBool(cls.Facts, "requiresHumanApproval")) {
		return Decision{
			Outcome: OutcomeApproval, RuleID: view.Rule("human-approval"),
			Reason: "A person must approve this action on " + pair.ConnectionName + ".",
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 7: BYPASS -> ALLOW
	if mode == gpp.ModeBypass {
		return Decision{
			Outcome: OutcomeAllow, RuleID: "core.bypass",
			Reason: "Bypass is enabled for this tool on " + pair.EndpointSlug,
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 8: MUTATION -> APPROVAL
	if mutation {
		reason := cls.Reason
		if reason == "" {
			reason = "Changes data"
		}
		return Decision{
			Outcome: OutcomeApproval, RuleID: view.Rule("write-approval"), Reason: reason,
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 9: APPROVAL mode -> APPROVAL (for READs too)
	if mode == gpp.ModeApproval {
		return Decision{
			Outcome: OutcomeApproval, RuleID: view.Rule("approval-mode"),
			Reason: "The tool is set to Approval on " + pair.EndpointSlug,
			View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
		}
	}

	// Step 10: READ on READ_ONLY -> ALLOW
	return Decision{
		Outcome: OutcomeAllow,
		View: view, Limits: limits, RatePerToken: perToken, RatePerTool: perTool, Mask: maskPol,
	}
}

// Merged computes environment sections narrowed by connection config x-stricter fields,
// endpoint limits, and pair overrides.
func (e *Engine) Merged(pair PairView, cfg *gpp.ConnectionConfig) map[string]any {
	schemas := e.source.Schemas()
	sections := deepCopyValue(e.source.Effective(pair.ConnectionEnv)).(map[string]any)

	section := pair.PolicySection
	if section == "" {
		section = schemas.SectionOf(pair.ConnectorType)
	}

	// Narrow by connection config fields declaring x-stricter in ConfigSchema.
	if section != "" && cfg != nil && len(cfg.Config) > 0 && pair.ConfigSchema != nil {
		if secSchema, ok := schemas.Sections[section]; ok {
			var cfgMap map[string]any
			if err := json.Unmarshal(cfg.Config, &cfgMap); err == nil {
				own, ok := sections[section].(map[string]any)
				if !ok {
					own = make(map[string]any)
					sections[section] = own
				}
				for _, f := range StricterConfigFields(pair.ConfigSchema) {
					val, exists := lookupPointer(cfgMap, f[0])
					if !exists {
						continue
					}
					if ks, hasKey := secSchema.Keys[f[1]]; hasKey {
						own[f[1]] = Merge(ks.Stricter, ks.Empty, own[f[1]], val)
					}
				}
			}
		}
	}

	narrowSections(schemas, sections, pair.EndpointLimits)
	narrowSections(schemas, sections, pair.Overrides)
	return sections
}

func (e *Engine) viewFrom(pair PairView, sections map[string]any) gpp.PolicyView {
	schemas := e.source.Schemas()
	section := pair.PolicySection
	if section == "" {
		section = schemas.SectionOf(pair.ConnectorType)
	}
	own := subMap(sections, section)
	if own == nil {
		own = map[string]any{}
	}
	rawSec, _ := json.Marshal(own)
	lim := LimitsFrom(sections, pair.ConnectionEnv, section)
	return gpp.PolicyView{
		Env:        pair.ConnectionEnv,
		RulePrefix: string(pair.ConnectionEnv) + "." + section,
		Section:    json.RawMessage(rawSec),
		Limits:     &lim,
	}
}

func narrowSections(schemas *SchemaRegistry, sections map[string]any, overrides map[string]any) {
	if len(overrides) == 0 {
		return
	}
	// Deterministic section order.
	secNames := make([]string, 0, len(schemas.Sections))
	for name := range schemas.Sections {
		secNames = append(secNames, name)
	}
	sort.Strings(secNames)

	for k, candVal := range overrides {
		// Older endpoint limits used the connection field name.
		if k == "baseUrls" {
			k = "allowedBaseUrls"
		}
		for _, secName := range secNames {
			secSchema := schemas.Sections[secName]
			ks, ok := secSchema.Keys[k]
			if !ok {
				continue
			}
			secValues, ok := sections[secName].(map[string]any)
			if !ok {
				continue
			}
			secValues[k] = Merge(ks.Stricter, ks.Empty, secValues[k], candVal)
		}
	}
}

// StricterConfigFields collects [jsonPointer, keyName] for every property in a
// connector configSchema declaring "x-stricter".
func StricterConfigFields(schema map[string]any) [][2]string {
	var out [][2]string
	collectStricterFields(schema, "", &out)
	return out
}

func collectStricterFields(schema map[string]any, ptr string, out *[][2]string) {
	props, _ := schema["properties"].(map[string]any)
	for k, raw := range props {
		prop, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		child := ptr + "/" + k
		if _, has := prop["x-stricter"]; has {
			*out = append(*out, [2]string{child, k})
		}
		if _, hasSub := prop["properties"].(map[string]any); hasSub {
			collectStricterFields(prop, child, out)
		}
	}
}

func lookupPointer(m map[string]any, ptr string) (any, bool) {
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	segs := strings.Split(ptr[1:], "/")
	var cur any = m
	for _, s := range segs {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := obj[s]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func factBool(facts json.RawMessage, key string) bool {
	if len(facts) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(facts, &m); err != nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

// ── Tool Pair Mode Derivation (matching ToolPairs.java) ─────────────────────────────────────────

// InitialMode computes the starting mode of a tool for a connection environment on an endpoint.
// kind is "built-in", "plugin", or "mcp-server"; declaredBy is non-empty when unverified.
func InitialMode(tool gpp.ToolDefinition, kind, declaredBy string, connEnv gpp.Env, readOnlyEndpoint bool) gpp.Mode {
	mode := tool.DefaultMode
	if connEnv == gpp.EnvProd {
		mode = tool.ProdDefaultMode
	}
	if kind != "built-in" || declaredBy != "" {
		autoRO := false
		declaredRead := tool.ReadOnlyModeAllowed() && tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint
		switch kind {
		case "mcp-server":
			autoRO = declaredRead
		case "plugin":
			autoRO = declaredBy == "" && declaredRead && tool.Nature == gpp.NatureRead
		}
		if autoRO {
			mode = gpp.ModeReadOnly
		} else {
			mode = gpp.ModeApproval
		}
	} else if mode == gpp.ModeOff || mode == gpp.ModeBypass {
		mode = gpp.ModeApproval
	}
	if readOnlyEndpoint {
		return ClampReadOnly(tool, mode)
	}
	return mode
}

// ClampReadOnly restricts mode for a read-only endpoint: never APPROVAL, BYPASS, or MUTATION.
func ClampReadOnly(tool gpp.ToolDefinition, mode gpp.Mode) gpp.Mode {
	if tool.Nature == gpp.NatureMutation || mode == gpp.ModeApproval || mode == gpp.ModeBypass {
		return gpp.ModeOff
	}
	if mode == gpp.ModeReadOnly && !tool.ReadOnlyModeAllowed() {
		return gpp.ModeOff
	}
	return mode
}

// ModeRefusal returns a user-facing refusal message if mode cannot be set on this pair, or "".
func ModeRefusal(tool gpp.ToolDefinition, kind, declaredBy string, mode gpp.Mode, readOnlyEndpoint, roConfirmed bool, slug string) string {
	if readOnlyEndpoint && mode != gpp.ModeOff && ClampReadOnly(tool, mode) == gpp.ModeOff {
		return fmt.Sprintf("%s is read only: %s can only be Off there", slug, tool.Name)
	}
	if tool.RequiresHumanApproval() && mode == gpp.ModeBypass {
		return fmt.Sprintf("%s requires human approval for every call.", tool.Name)
	}
	if mode == gpp.ModeReadOnly && !tool.ReadOnlyModeAllowed() {
		if tool.RequiresHumanApproval() {
			return fmt.Sprintf("%s requires human approval. Choose Approval or Off.", tool.Name)
		}
		return fmt.Sprintf("%s changes data, so Read only isn't available: choose Approval, Bypass or Off", tool.Name)
	}
	if mode == gpp.ModeReadOnly && kind != "mcp-server" && declaredBy != "" && !roConfirmed {
		return fmt.Sprintf("Confirm that %s only reads before you set it to Read only: its annotations were declared by %s, not verified", tool.Name, declaredBy)
	}
	return ""
}
