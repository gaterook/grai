package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/secretimport"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

func (e *Engine) invalidateConnectionCache(connID string) {
	if connID == "" {
		return
	}
	if e.extmcp != nil {
		e.extmcp.Invalidate(connID)
	}
	if e.hosts != nil {
		e.hosts.InvalidateConnection(connID)
	}
}

// GetConnectionDetail returns the complete zero-secret edit view for a configured connection.
func (e *Engine) GetConnectionDetail(ctx context.Context, idOrName string) (ConnectionEditView, error) {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return ConnectionEditView{}, err
	}

	storedFields, err := e.store.ListSecretFields(ctx, conn.ID)
	if err != nil {
		return ConnectionEditView{}, err
	}
	if storedFields == nil {
		storedFields = []string{}
	}

	secrets := make([]SecretMetaView, 0, len(storedFields))
	for _, f := range storedFields {
		if m, merr := e.store.GetSecretMeta(ctx, conn.ID, f); merr == nil {
			secrets = append(secrets, secretMetaToView(m))
		}
	}

	schemaResp, schemaErr := e.GetConnectorSchema(conn.Type)
	var schemaMap map[string]any
	var schemaSecretFields []string
	if schemaErr == nil {
		schemaMap = schemaResp.Schema
		schemaSecretFields = schemaResp.SecretFields
	}
	if schemaMap == nil {
		schemaMap = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if schemaSecretFields == nil {
		schemaSecretFields = []string{}
	}

	var cfgMap map[string]any
	_ = json.Unmarshal(conn.ConfigJSON, &cfgMap)
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}
	// Strip any declared secret pointers and sensitive keys, then mask known secret patterns
	// WITHOUT high-entropy redaction so public SSH host keys & CA certificates survive round-trip editing.
	cfgMap = stripSecretFieldsFromMap(cfgMap, mergeFieldLists(schemaSecretFields, storedFields))
	if maskedCfg, ok := e.masker.Tree(cfgMap, nil, mask.MaskPolicy{Entropy: false}).Tree.(map[string]any); ok && maskedCfg != nil {
		cfgMap = maskedCfg
	}

	tools, err := e.listConnectionToolPairViews(ctx, conn)
	if err != nil {
		return ConnectionEditView{}, err
	}

	pendingApprovals, _ := e.store.ListPendingApprovalsForConnection(ctx, conn.ID, conn.Name)
	since24h := e.store.Now().Add(-24 * time.Hour).UnixMilli()
	recentCalls, _ := e.store.CountRecentCallsForConnection(ctx, conn.Name, since24h)

	sum := e.summarizeConnection(conn, storedFields, len(tools), true)
	health := ConnectionHealth{State: "unknown"}
	if sum.Health != nil {
		health = *sum.Health
	}

	warning := ""
	if !store.VerifyConnection(e.vault, conn) {
		warning = "This connection changed outside GRAI. Review its settings under Integrity before editing it."
	}
	return ConnectionEditView{
		IntegrityWarning:      warning,
		ID:                    conn.ID,
		Name:                  conn.Name,
		Type:                  conn.Type,
		TypeName:              sum.TypeName,
		Env:                   conn.Env,
		Enabled:               conn.Enabled,
		Host:                  sum.Host,
		Target:                sum.Target,
		IconURL:               sum.IconURL,
		IconDataURI:           sum.IconDataURI,
		Config:                cfgMap,
		ConfigVersion:         conn.ConfigVersion,
		Secrets:               secrets,
		SecretFields:          schemaSecretFields,
		Health:                health,
		Schema:                schemaMap,
		Tools:                 tools,
		PendingApprovalsCount: len(pendingApprovals),
		RecentCallsCount:      recentCalls,
		CreatedAt:             conn.CreatedAt,
		UpdatedAt:             conn.UpdatedAt,
	}, nil
}

// TestConnectionEdit tests unsaved edits against an existing connection without mutating
// SQLite or the vault. Unoverridden secret fields are resolved from the connection's stored
// encrypted secrets; overridden secrets use per-call Taint only and are always zeroed.
func (e *Engine) TestConnectionEdit(ctx context.Context, idOrName string, req TestConnectionEditRequest) (gpp.TestResult, error) {
	conn, err := e.savedConnection(ctx, idOrName)
	if err != nil {
		return gpp.TestResult{}, err
	}
	var res gpp.TestResult
	diagnostic := newConnectionLog("test", conn.Type)
	defer e.logTest(diagnostic, &res)

	testEnv := conn.Env
	if strings.TrimSpace(req.Env) != "" {
		parsedEnv, ok := parseStrictEnv(req.Env)
		if !ok {
			return gpp.TestResult{}, fmt.Errorf("%w: invalid environment %q (want dev, stage, or prod)", ErrInvalidInput, req.Env)
		}
		testEnv = string(parsedEnv)
	}

	var cfgMap map[string]any
	if req.Config != nil {
		cfgMap = cloneMap(req.Config)
		stripEmptyOptionalHostSections(cfgMap)
		if err := e.rejectPlaintextSecretsInConfig(conn.Type, cfgMap); err != nil {
			return gpp.TestResult{}, err
		}
	} else {
		_ = json.Unmarshal(conn.ConfigJSON, &cfgMap)
		if cfgMap == nil {
			cfgMap = map[string]any{}
		}
	}

	if err := e.checkLocalPathSettings(conn.Type, cfgMap); err != nil {
		res.Error = &gpp.TestError{Code: "LOCAL_FILE", Message: err.Error()}
		return res, nil
	}
	overrides, overrideSources, _, cleanup, err := e.resolveEditSecrets(ctx, req.Secrets, req.SecretSources)
	if err != nil {
		return gpp.TestResult{}, err
	}
	defer cleanup()

	storedFields, _ := e.store.ListSecretFields(ctx, conn.ID)
	overrideFieldList := make([]string, 0, len(overrides))
	for ptr := range overrides {
		overrideFieldList = append(overrideFieldList, ptr)
	}
	allSecretFields := mergeFieldLists(storedFields, overrideFieldList)

	var trustedKeys []gpp.AutoTrustedHostKey
	var mergedPatch map[string]any

	for hop := 0; hop <= maxSSHAutoTrustHops; hop++ {
		cfgBytes, merr := json.Marshal(cfgMap)
		if merr != nil {
			return gpp.TestResult{}, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
		}
		provider := &overlaySecretProvider{
			base:            &connSecretProvider{store: e.store, conn: conn},
			overrides:       overrides,
			overrideSources: overrideSources,
			configJSON:      json.RawMessage(cfgBytes),
		}
		connCfg := gpp.ConnectionConfig{
			ID:           conn.ID + ":edit-test",
			Name:         conn.Name,
			Type:         conn.Type,
			Env:          gpp.ParseEnv(testEnv),
			Version:      conn.ConfigVersion + int64(hop) + 1,
			Config:       json.RawMessage(cfgBytes),
			SecretFields: allSecretFields,
		}
		if hop == 0 {
			diagnostic.targets(cfgBytes)
		}
		// A draft test keeps its secrets in a per-call mask.Taint only (never in the
		// process-wide SecretFingerprints) and runs on a disposable worker.
		res, err = e.runConnectorTest(ctx, connCfg, provider, draftByPerson, diagnostic)
		if err != nil {
			return res, err
		}
		if res.OK || res.NeedsConfirmation == nil || res.NeedsConfirmation.Kind != "host-key" || len(res.NeedsConfirmation.ConfigPatch) == 0 {
			break
		}
		if hop == maxSSHAutoTrustHops {
			break
		}

		var patchMap map[string]any
		if uerr := json.Unmarshal(res.NeedsConfirmation.ConfigPatch, &patchMap); uerr != nil || len(patchMap) == 0 {
			break
		}
		allowTOFU := autoTrustHostKeyEnabled(cfgMap) && !hasExistingPinnedHostKey(cfgMap, patchMap)
		if !req.TrustHostKey && !allowTOFU {
			break
		}

		// Merge in memory ONLY — never mutate the stored connection during TestConnectionEdit!
		cfgMap = deepMergeMap(cfgMap, patchMap)
		mergedPatch = deepMergeMap(mergedPatch, patchMap)
		trustedKeys = append(trustedKeys, parseAutoTrustedHostKey(res.NeedsConfirmation))
	}

	if len(trustedKeys) > 0 {
		res.AutoTrustedHostKeys = trustedKeys
		if b, merr := json.Marshal(mergedPatch); merr == nil {
			res.AutoTrustedConfigPatch = json.RawMessage(b)
		}
	}
	return res, nil
}

// UpdateConnectionFromUI validates and saves changes to an existing connection from the
// authenticated loopback Connection Edit UI, preserving untouched stored secrets, invalidating
// running connector caches, clamping tool modes when moving to PROD, and writing an audited setup_change row.
func (e *Engine) UpdateConnectionFromUI(ctx context.Context, idOrName string, req UpdateConnectionRequest) (ConnectionEditView, error) {
	conn, err := e.verifiedConnection(ctx, idOrName)
	if err != nil {
		return ConnectionEditView{}, err
	}

	oldName := conn.Name
	oldEnv := conn.Env

	newName := conn.Name
	if strings.TrimSpace(req.Name) != "" {
		newName = strings.ToLower(strings.TrimSpace(req.Name))
		if !connNameRe.MatchString(newName) {
			return ConnectionEditView{}, fmt.Errorf("%w: connection name %q must match ^[a-z0-9][a-z0-9_-]{0,63}$", ErrInvalidInput, req.Name)
		}
		if newName != conn.Name {
			if existing, gerr := e.store.GetConnectionByName(ctx, newName); gerr == nil && existing.ID != conn.ID {
				return ConnectionEditView{}, fmt.Errorf("%w: connection named %q already exists", ErrInvalidInput, newName)
			}
		}
	}

	newEnv := conn.Env
	if strings.TrimSpace(req.Env) != "" {
		parsedEnv, ok := parseStrictEnv(req.Env)
		if !ok {
			return ConnectionEditView{}, fmt.Errorf("%w: invalid environment %q (want dev, stage, or prod)", ErrInvalidInput, req.Env)
		}
		newEnv = string(parsedEnv)
	}

	cfgBytes := conn.ConfigJSON
	if req.Config != nil {
		cfgMap := cloneMap(req.Config)
		stripEmptyOptionalHostSections(cfgMap)
		if err := e.rejectPlaintextSecretsInConfig(conn.Type, cfgMap); err != nil {
			return ConnectionEditView{}, err
		}
		b, merr := json.Marshal(cfgMap)
		if merr != nil {
			return ConnectionEditView{}, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
		}
		cfgBytes = json.RawMessage(b)
	}

	if err := e.checkLocalPathJSON(conn.Type, cfgBytes); err != nil {
		return ConnectionEditView{}, err
	}
	resolvedSecrets, secretSources, secretMetas, cleanup, err := e.resolveEditSecrets(ctx, req.Secrets, req.SecretSources)
	if err != nil {
		return ConnectionEditView{}, err
	}
	defer cleanup()

	conn.Name = newName
	if string(conn.ConfigJSON) != string(cfgBytes) || len(resolvedSecrets) != 0 || newEnv != conn.Env {
		conn.MetadataJSON = json.RawMessage(`{}`)
	}
	conn.Env = newEnv
	conn.ConfigJSON = cfgBytes
	if err := e.store.UpdateConnection(ctx, &conn); writeFailure(err) != nil {
		return ConnectionEditView{}, err
	}

	updatedSecretFields := make([]string, 0, len(resolvedSecrets))
	for ptr, pt := range resolvedSecrets {
		learnConnectionSecret(conn.Name, conn.Type, conn.ConfigJSON, pt)
		if _, perr := e.store.PutSecret(ctx, conn.ID, ptr, pt, secretSources[ptr], secretMetas[ptr]); writeFailure(perr) != nil {
			return ConnectionEditView{}, perr
		}
		updatedSecretFields = append(updatedSecretFields, ptr)
	}
	sort.Strings(updatedSecretFields)

	// Clamp tool modes to stricter PROD defaults when moving a connection to PROD.
	clampedTools := 0
	if oldEnv != newEnv && gpp.ParseEnv(newEnv) == gpp.EnvProd {
		clampedTools = e.clampConnectionToolsForProd(ctx, conn)
	}

	e.invalidateConnectionCache(conn.ID)
	e.deleteConnectionHealth(conn.ID)
	if !conn.Enabled {
		e.setConnectionHealth(conn.ID, ConnectionHealth{
			State:     "disabled",
			CheckedAt: e.store.Now().UTC(),
		})
	}

	changeFrom := fmt.Sprintf("%s (%s)", oldName, oldEnv)
	changeTo := fmt.Sprintf("%s (%s, v%d)", conn.Name, conn.Env, conn.ConfigVersion)
	details := map[string]any{
		"connectionId":        conn.ID,
		"oldName":             oldName,
		"newName":             conn.Name,
		"oldEnv":              oldEnv,
		"newEnv":              conn.Env,
		"configVersion":       conn.ConfigVersion,
		"updatedSecretFields": updatedSecretFields,
		"clampedTools":        clampedTools,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           "connection_updated",
		Subject:        conn.Name,
		ChangeFrom:     changeFrom,
		ChangeTo:       changeTo,
		Reason:         "updated via connection edit UI",
		ByActor:        "local-user",
		Env:            conn.Env,
		EndpointSlug:   store.DefaultEndpointSlug,
		ConnectionName: conn.Name,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, details, "")
	e.emitToolsChanged()

	return e.GetConnectionDetail(ctx, conn.ID)
}

// ReplaceConnectionSecret replaces a single encrypted secret pointer in vault (incrementing its
// version), invalidates connection caches, audits "connection_secret_replaced", and returns metadata only.
func (e *Engine) ReplaceConnectionSecret(ctx context.Context, idOrName, field string, rawValue []byte, source string) (SecretMetaView, error) {
	defer vault.ZeroBytes(rawValue)
	conn, err := e.verifiedConnection(ctx, idOrName)
	if err != nil {
		return SecretMetaView{}, err
	}
	ptr := normalizePointer(field)
	if ptr == "" {
		return SecretMetaView{}, fmt.Errorf("%w: secret field pointer is required", ErrInvalidInput)
	}
	if len(rawValue) == 0 {
		return SecretMetaView{}, fmt.Errorf("%w: secret value must not be empty", ErrInvalidInput)
	}
	if strings.TrimSpace(source) == "" {
		source = "loopback"
	}

	learnConnectionSecret(conn.Name, conn.Type, conn.ConfigJSON, rawValue)
	meta, err := e.store.PutSecret(ctx, conn.ID, ptr, rawValue, source, nil)
	if writeFailure(err) != nil {
		return SecretMetaView{}, err
	}

	e.invalidateConnectionCache(conn.ID)

	details := map[string]any{
		"connectionId": conn.ID,
		"field":        meta.Field,
		"version":      meta.Version,
		"source":       meta.Source,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           "connection_secret_replaced",
		Subject:        conn.Name + " " + meta.Field,
		ChangeFrom:     fmt.Sprintf("v%d", meta.Version-1),
		ChangeTo:       fmt.Sprintf("v%d (%s)", meta.Version, meta.Source),
		Reason:         "secret replaced via connection edit UI",
		ByActor:        "local-user",
		Env:            conn.Env,
		EndpointSlug:   store.DefaultEndpointSlug,
		ConnectionName: conn.Name,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, details, "")

	return secretMetaToView(meta), nil
}

// ReplaceConnectionSecretFromSource resolves a secret from a file, env var, store ref, or direct
// loopback value and stores it in place via ReplaceConnectionSecret (zeroing all secret bytes).
func (e *Engine) ReplaceConnectionSecretFromSource(ctx context.Context, idOrName, field string, src EditSecretSource) (SecretMetaView, error) {
	switch strings.ToLower(strings.TrimSpace(src.Source)) {
	case "", "direct", "loopback_value", "loopback":
		return e.ReplaceConnectionSecret(ctx, idOrName, field, []byte(src.Value), "loopback")
	case "file":
		res, err := secretimport.Import(ctx, secretimport.ImportRequest{
			FromFile:     src.Path,
			SelectorType: secretimport.SelectorType(src.Selector),
			Selector:     src.Key,
			GraiHome:     e.homeDir,
		})
		if err != nil {
			return SecretMetaView{}, err
		}
		valCopy := append([]byte(nil), res.Value...)
		source := res.Source
		res.Zero()
		return e.ReplaceConnectionSecret(ctx, idOrName, field, valCopy, source)
	case "env":
		res, err := secretimport.Import(ctx, secretimport.ImportRequest{
			FromEnv:  src.Ref,
			GraiHome: e.homeDir,
		})
		if err != nil {
			return SecretMetaView{}, err
		}
		valCopy := append([]byte(nil), res.Value...)
		source := res.Source
		res.Zero()
		return e.ReplaceConnectionSecret(ctx, idOrName, field, valCopy, source)
	case "store":
		res, err := secretimport.Import(ctx, secretimport.ImportRequest{
			FromRef:  src.Ref,
			GraiHome: e.homeDir,
		})
		if err != nil {
			return SecretMetaView{}, err
		}
		valCopy := append([]byte(nil), res.Value...)
		source := res.Source
		res.Zero()
		return e.ReplaceConnectionSecret(ctx, idOrName, field, valCopy, source)
	default:
		return SecretMetaView{}, fmt.Errorf("%w: unsupported secret source %q", ErrInvalidInput, src.Source)
	}
}

// SetConnectionToolMode directly updates a single tool pair's mode for human operators in the
// loopback Connection Edit UI, re-signing row_mac and writing a "tool_mode_updated" audit row.
func (e *Engine) SetConnectionToolMode(ctx context.Context, idOrName, toolName, mode string) (ToolPairView, error) {
	conn, err := e.verifiedConnection(ctx, idOrName)
	if err != nil {
		return ToolPairView{}, err
	}
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		return ToolPairView{}, err
	}
	tn := strings.TrimSpace(toolName)
	if tn == "" {
		return ToolPairView{}, fmt.Errorf("%w: tool name is required", ErrInvalidInput)
	}
	tp, err := e.store.GetToolPair(ctx, ep.ID, conn.ID, tn)
	if errors.Is(err, store.ErrNotFound) {
		return ToolPairView{}, fmt.Errorf("%w: tool %q on connection %q", ErrNotFound, tn, conn.Name)
	}
	if err != nil {
		return ToolPairView{}, err
	}

	if !store.VerifyEndpoint(e.vault, ep) || !store.VerifyToolPair(e.vault, tp) {
		return ToolPairView{}, store.ErrRowChanged
	}
	wantMode, ok := parseToolMode(mode)
	if !ok {
		return ToolPairView{}, fmt.Errorf("%w: invalid mode %q (want OFF, READ_ONLY, APPROVAL, or BYPASS)", ErrInvalidInput, mode)
	}

	td := e.resolveToolDefForPair(conn, tp)
	if refusal := modeRefusalForDirectOperator(td, conn.Type, wantMode, ep.ReadOnly, ep.Slug); refusal != "" {
		return ToolPairView{}, fmt.Errorf("%w: %s", ErrInvalidInput, refusal)
	}

	prev := tp.Mode
	tp.Mode = string(wantMode)
	tp.TempBypassUntil = nil
	if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) != nil {
		return ToolPairView{}, err
	}

	details := map[string]any{
		"connectionId": conn.ID,
		"toolName":     tp.ToolName,
		"from":         prev,
		"to":           tp.Mode,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           "tool_mode_updated",
		Subject:        conn.Name + "/" + tp.ToolName,
		ChangeFrom:     prev,
		ChangeTo:       tp.Mode,
		Reason:         "updated via connection edit UI",
		ByActor:        "local-user",
		Env:            conn.Env,
		EndpointSlug:   ep.Slug,
		ConnectionName: conn.Name,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, details, "")
	e.emitToolsChanged()

	return e.buildToolPairView(conn, tp), nil
}

// SetAllConnectionToolModes updates all eligible tools of a connection to mode
// (OFF | READ_ONLY | APPROVAL | BYPASS | DEFAULT) and writes a "tool_mode_updated" audit row.
func (e *Engine) SetAllConnectionToolModes(ctx context.Context, idOrName, mode string) ([]ToolPairView, error) {
	conn, err := e.verifiedConnection(ctx, idOrName)
	if err != nil {
		return nil, err
	}
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		return nil, err
	}

	upper := strings.ToUpper(strings.TrimSpace(mode))
	restoreDefaults := upper == "DEFAULT"
	var wantMode gpp.Mode
	if !restoreDefaults {
		var ok bool
		wantMode, ok = parseToolMode(upper)
		if !ok {
			return nil, fmt.Errorf("%w: invalid mode %q (want OFF, READ_ONLY, APPROVAL, BYPASS, or DEFAULT)", ErrInvalidInput, mode)
		}
	}

	pairs, err := e.store.ListToolPairs(ctx, ep.ID)
	if err != nil {
		return nil, err
	}

	if !store.VerifyEndpoint(e.vault, ep) {
		return nil, store.ErrRowChanged
	}
	// Refuse a damaged selection before making even the first change.
	for _, tp := range pairs {
		if tp.ConnectionID == conn.ID && !store.VerifyToolPair(e.vault, tp) {
			return nil, store.ErrRowChanged
		}
	}
	updated := 0
	skipped := 0
	for _, tp := range pairs {
		if tp.ConnectionID != conn.ID {
			continue
		}
		td := e.resolveToolDefForPair(conn, tp)
		target := wantMode
		if restoreDefaults {
			target = defaultToolModeForEnv(td, conn.Type, gpp.ParseEnv(conn.Env), ep.ReadOnly)
		} else if modeRefusalForDirectOperator(td, conn.Type, target, ep.ReadOnly, ep.Slug) != "" {
			skipped++
			continue
		}
		if tp.Mode == string(target) && tp.TempBypassUntil == nil {
			continue
		}
		tp.Mode = string(target)
		tp.TempBypassUntil = nil
		if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) != nil {
			return nil, err
		}
		updated++
	}

	details := map[string]any{
		"connectionId": conn.ID,
		"targetMode":   upper,
		"updated":      updated,
		"skipped":      skipped,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           "tool_mode_updated",
		Subject:        conn.Name + "/*",
		ChangeFrom:     "bulk",
		ChangeTo:       fmt.Sprintf("%s (%d updated, %d skipped)", upper, updated, skipped),
		Reason:         "bulk tool mode update via connection edit UI",
		ByActor:        "local-user",
		Env:            conn.Env,
		EndpointSlug:   ep.Slug,
		ConnectionName: conn.Name,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, details, "")
	e.emitToolsChanged()

	return e.listConnectionToolPairViews(ctx, conn)
}

// DeleteConnection rejects any PENDING approvals belonging to the connection, invalidates
// JVM/extmcp caches, deletes encrypted secrets, tool pairs, and the connection row atomically,
// preserves append-only Activity/Audit history, and writes a "connection_deleted" audit row.
func (e *Engine) DeleteConnection(ctx context.Context, idOrName, actor string) error {
	conn, err := e.resolveConnection(ctx, idOrName)
	if err != nil {
		return err
	}
	if strings.TrimSpace(actor) == "" {
		actor = "local-user"
	}

	pending, _ := e.store.ListPendingApprovalsForConnection(ctx, conn.ID, conn.Name)
	rejectedCount := 0
	for _, ap := range pending {
		if _, derr := e.approvals.Decide(ctx, approval.DecideRequest{
			ID:         ap.ID,
			Action:     approval.DecisionDeny,
			Via:        "app",
			ResolvedBy: actor,
			Comment:    fmt.Sprintf("Connection %q was deleted.", conn.Name),
		}); derr == nil {
			rejectedCount++
			e.notifyApproval(ap.ID, ap.Handle)
		}
	}

	e.invalidateConnectionCache(conn.ID)
	e.deleteConnectionHealth(conn.ID)

	if err := e.store.DeleteConnectionAtomic(ctx, conn.ID); writeFailure(err) != nil {
		return err
	}

	details := map[string]any{
		"connectionId":      conn.ID,
		"name":              conn.Name,
		"type":              conn.Type,
		"env":               conn.Env,
		"rejectedApprovals": rejectedCount,
	}
	detBytes, _ := json.Marshal(details)
	scRow := &audit.SetupChangeRow{
		What:           "connection_deleted",
		Subject:        conn.Name,
		ChangeFrom:     conn.Type + " (" + conn.Env + ")",
		ChangeTo:       "deleted",
		Reason:         fmt.Sprintf("deleted (%d pending approval(s) denied)", rejectedCount),
		ByActor:        actor,
		Env:            conn.Env,
		EndpointSlug:   store.DefaultEndpointSlug,
		ConnectionName: conn.Name,
		DetailsJSON:    json.RawMessage(detBytes),
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, details, "")
	e.emitToolsChanged()
	return nil
}

// ── Internal Helpers for Connection Edit ────────────────────────────────────────────────────────

func secretMetaToView(m store.SecretMeta) SecretMetaView {
	updated := ""
	if m.UpdatedAt > 0 {
		updated = time.UnixMilli(m.UpdatedAt).UTC().Format(time.RFC3339)
	}
	return SecretMetaView{
		Field:     m.Field,
		Version:   m.Version,
		Source:    m.Source,
		UpdatedAt: updated,
	}
}

func parseStrictEnv(raw string) (gpp.Env, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dev":
		return gpp.EnvDev, true
	case "stage":
		return gpp.EnvStage, true
	case "prod":
		return gpp.EnvProd, true
	default:
		return "", false
	}
}

func parseToolMode(raw string) (gpp.Mode, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(gpp.ModeOff):
		return gpp.ModeOff, true
	case string(gpp.ModeReadOnly):
		return gpp.ModeReadOnly, true
	case string(gpp.ModeApproval):
		return gpp.ModeApproval, true
	case string(gpp.ModeBypass):
		return gpp.ModeBypass, true
	default:
		return "", false
	}
}

func (e *Engine) listConnectionToolPairViews(ctx context.Context, conn store.Connection) ([]ToolPairView, error) {
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		return []ToolPairView{}, nil
	}
	pairs, err := e.store.ListToolPairs(ctx, ep.ID)
	if err != nil {
		return nil, err
	}
	out := make([]ToolPairView, 0)
	for _, p := range pairs {
		if p.ConnectionID != conn.ID || !store.VerifyToolPair(e.vault, p) {
			continue
		}
		out = append(out, e.buildToolPairView(conn, p))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ToolName < out[j].ToolName
	})
	return out, nil
}

func (e *Engine) resolveToolDefForPair(conn store.Connection, tp store.ToolPair) gpp.ToolDefinition {
	if conn.Type == "mcp-server" {
		if tp.ReviewedDefinitionJSON != "" {
			if snap, err := extmcp.ParseReviewedSnapshot(tp.ReviewedDefinitionJSON); err == nil && snap != nil && snap.Definition != nil {
				return *snap.Definition
			}
		}
		return gpp.ToolDefinition{Name: tp.ToolName, Nature: gpp.NatureMixed}
	}
	return e.lookupToolDef(conn.Type, tp.ToolName)
}

func defaultToolModeForEnv(td gpp.ToolDefinition, connType string, env gpp.Env, readOnlyEp bool) gpp.Mode {
	if connType == "mcp-server" {
		return policy.InitialMode(td, "mcp-server", "external-mcp", env, readOnlyEp)
	}
	if td.DefaultMode == "" && td.ProdDefaultMode == "" {
		return gpp.ModeApproval
	}
	return policy.InitialMode(td, "built-in", "", env, readOnlyEp)
}

func modeRefusalForDirectOperator(td gpp.ToolDefinition, connType string, want gpp.Mode, readOnlyEp bool, epSlug string) string {
	kind := "built-in"
	if connType == "mcp-server" {
		kind = "mcp-server"
	}
	return policy.ModeRefusal(td, kind, "", want, readOnlyEp, true, epSlug)
}

func (e *Engine) buildToolPairView(conn store.Connection, tp store.ToolPair) ToolPairView {
	td := e.resolveToolDefForPair(conn, tp)
	defMode := defaultToolModeForEnv(td, conn.Type, gpp.EnvDev, false)
	prodMode := gpp.Mode(tp.ProdMode)
	if prodMode == "" {
		prodMode = defaultToolModeForEnv(td, conn.Type, gpp.EnvProd, false)
	}
	readOnlyAllowed := td.ReadOnlyModeAllowed()
	if conn.Type == "mcp-server" && td.Nature == "" {
		readOnlyAllowed = true
	}
	return ToolPairView{
		ToolName:              tp.ToolName,
		Title:                 td.Title,
		Description:           td.Description,
		Mode:                  tp.Mode,
		DefaultMode:           string(defMode),
		ProdDefaultMode:       string(prodMode),
		Nature:                string(td.Nature),
		ReadOnlyAllowed:       readOnlyAllowed,
		RequiresHumanApproval: td.RequiresHumanApproval(),
	}
}

func (e *Engine) clampConnectionToolsForProd(ctx context.Context, conn store.Connection) int {
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil || !store.VerifyEndpoint(e.vault, ep) || !store.VerifyConnection(e.vault, conn) {
		return 0
	}
	pairs, err := e.store.ListToolPairs(ctx, ep.ID)
	if err != nil {
		return 0
	}
	clamped := 0
	for _, tp := range pairs {
		if tp.ConnectionID != conn.ID || !store.VerifyToolPair(e.vault, tp) {
			continue
		}
		td := e.resolveToolDefForPair(conn, tp)
		prodMode := gpp.Mode(tp.ProdMode)
		if prodMode == "" {
			prodMode = defaultToolModeForEnv(td, conn.Type, gpp.EnvProd, ep.ReadOnly)
		}
		curRank, okCur := modeStrictnessRank(gpp.Mode(tp.Mode))
		prodRank, okProd := modeStrictnessRank(prodMode)
		if !okCur || !okProd {
			continue
		}
		if curRank < prodRank || tp.TempBypassUntil != nil {
			if curRank < prodRank {
				tp.Mode = string(prodMode)
			}
			tp.TempBypassUntil = nil
			if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) == nil {
				clamped++
			}
		}
	}
	return clamped
}

func stripSecretFieldsFromMap(cfg map[string]any, secretPointers []string) map[string]any {
	out := cloneMap(cfg)
	if out == nil {
		return map[string]any{}
	}
	for _, rawPtr := range secretPointers {
		ptr := normalizePointer(rawPtr)
		if ptr == "" {
			continue
		}
		deletePointerFromMap(out, ptr)
	}
	var stripSensitive func(node map[string]any)
	stripSensitive = func(node map[string]any) {
		for k, v := range node {
			if sub, ok := v.(map[string]any); ok {
				stripSensitive(sub)
				continue
			}
			if mask.IsSensitiveKey(k) {
				delete(node, k)
			}
		}
	}
	stripSensitive(out)
	return out
}

func deletePointerFromMap(root map[string]any, ptr string) {
	if root == nil || !strings.HasPrefix(ptr, "/") {
		return
	}
	rawParts := strings.Split(ptr[1:], "/")
	parts := make([]string, len(rawParts))
	for i, p := range rawParts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
	}
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur[parts[i]].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	if len(parts) > 0 {
		delete(cur, parts[len(parts)-1])
	}
}

func stripEmptyOptionalHostSections(cfg map[string]any) {
	if cfg == nil {
		return
	}
	for _, secKey := range []string{"sshTunnel", "jump"} {
		raw, ok := cfg[secKey]
		if !ok {
			continue
		}
		sub, ok := raw.(map[string]any)
		if !ok {
			delete(cfg, secKey)
			continue
		}
		host, _ := sub["host"].(string)
		if strings.TrimSpace(host) == "" {
			delete(cfg, secKey)
		}
	}
}

func (e *Engine) resolveEditSecrets(
	ctx context.Context,
	direct map[string]string,
	sources map[string]EditSecretSource,
) (map[string][]byte, map[string]string, map[string]json.RawMessage, func(), error) {
	resolved := make(map[string][]byte)
	sourceNames := make(map[string]string)
	metas := make(map[string]json.RawMessage)

	cleanup := func() {
		for k, b := range resolved {
			vault.ZeroBytes(b)
			delete(resolved, k)
		}
	}

	for rawPtr, val := range direct {
		ptr := normalizePointer(rawPtr)
		if ptr == "" || val == "" {
			continue
		}
		resolved[ptr] = []byte(val)
		sourceNames[ptr] = "loopback"
	}

	for rawPtr, src := range sources {
		ptr := normalizePointer(rawPtr)
		if ptr == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(src.Source)) {
		case "", "direct", "loopback_value", "loopback":
			if src.Value != "" {
				if prev, ok := resolved[ptr]; ok {
					vault.ZeroBytes(prev)
				}
				resolved[ptr] = []byte(src.Value)
				sourceNames[ptr] = "loopback"
			}
		case "file":
			res, err := secretimport.Import(ctx, secretimport.ImportRequest{
				FromFile:     src.Path,
				SelectorType: secretimport.SelectorType(src.Selector),
				Selector:     src.Key,
				GraiHome:     e.homeDir,
			})
			if err != nil {
				cleanup()
				return nil, nil, nil, func() {}, err
			}
			if prev, ok := resolved[ptr]; ok {
				vault.ZeroBytes(prev)
			}
			resolved[ptr] = append([]byte(nil), res.Value...)
			sourceNames[ptr] = res.Source
			metaB, _ := json.Marshal(map[string]any{"sourceFile": src.Path, "selectorType": src.Selector, "selector": src.Key})
			metas[ptr] = json.RawMessage(metaB)
			res.Zero()
		case "env":
			res, err := secretimport.Import(ctx, secretimport.ImportRequest{
				FromEnv:  src.Ref,
				GraiHome: e.homeDir,
			})
			if err != nil {
				cleanup()
				return nil, nil, nil, func() {}, err
			}
			if prev, ok := resolved[ptr]; ok {
				vault.ZeroBytes(prev)
			}
			resolved[ptr] = append([]byte(nil), res.Value...)
			sourceNames[ptr] = res.Source
			metaB, _ := json.Marshal(map[string]any{"fromEnv": src.Ref})
			metas[ptr] = json.RawMessage(metaB)
			res.Zero()
		case "store":
			res, err := secretimport.Import(ctx, secretimport.ImportRequest{
				FromRef:  src.Ref,
				GraiHome: e.homeDir,
			})
			if err != nil {
				cleanup()
				return nil, nil, nil, func() {}, err
			}
			if prev, ok := resolved[ptr]; ok {
				vault.ZeroBytes(prev)
			}
			resolved[ptr] = append([]byte(nil), res.Value...)
			sourceNames[ptr] = res.Source
			metaB, _ := json.Marshal(map[string]any{"fromRef": src.Ref})
			metas[ptr] = json.RawMessage(metaB)
			res.Zero()
		default:
			cleanup()
			return nil, nil, nil, func() {}, fmt.Errorf("%w: unsupported secret source %q for %s", ErrInvalidInput, src.Source, ptr)
		}
	}

	return resolved, sourceNames, metas, cleanup, nil
}

type overlaySecretProvider struct {
	base            *connSecretProvider
	denyBaseReads   bool
	overrides       map[string][]byte
	overrideSources map[string]string
	configJSON      json.RawMessage
}

func (p *overlaySecretProvider) GetSecret(ctx context.Context, connID, field string) (gpp.ResolvedSecret, error) {
	ptr := normalizePointer(field)
	if ov, ok := p.overrides[ptr]; ok {
		return gpp.ResolvedSecret{
			Text:    append([]byte(nil), ov...),
			Version: "edit-draft",
		}, nil
	}
	if p.base == nil || p.denyBaseReads {
		return gpp.ResolvedSecret{}, store.ErrNotFound
	}
	return p.base.GetSecret(ctx, connID, field)
}

func (p *overlaySecretProvider) GetLogin(ctx context.Context, connID, field string) (gpp.ResolvedLogin, error) {
	sec, err := p.GetSecret(ctx, connID, field)
	if err != nil {
		return gpp.ResolvedLogin{}, err
	}
	user := ""
	if uOv, ok := p.overrides["/credentials/user"]; ok {
		user = string(uOv)
	} else if p.base != nil && !p.denyBaseReads {
		if uBytes, _, uerr := p.base.store.GetSecret(ctx, p.base.conn, "/credentials/user"); uerr == nil {
			user = string(uBytes)
			vault.ZeroBytes(uBytes)
		} else if errors.Is(uerr, store.ErrNotFound) {
			user = extractConfigUsername(p.configJSON)
		} else {
			vault.ZeroBytes(sec.Text)
			return gpp.ResolvedLogin{}, uerr
		}
	} else {
		user = extractConfigUsername(p.configJSON)
	}
	return gpp.ResolvedLogin{
		Username: user,
		Password: sec.Text,
		Version:  sec.Version,
	}, nil
}

func (p *overlaySecretProvider) GetMeta(ctx context.Context, connID, field string) (gpp.SecretMetaResult, error) {
	ptr := normalizePointer(field)
	if _, ok := p.overrides[ptr]; ok {
		src := p.overrideSources[ptr]
		if src == "" {
			src = "loopback"
		}
		return gpp.SecretMetaResult{
			Set:     true,
			Source:  src,
			Version: "edit-draft",
		}, nil
	}
	if p.base == nil {
		return gpp.SecretMetaResult{Set: false}, nil
	}
	return p.base.GetMeta(ctx, connID, field)
}
