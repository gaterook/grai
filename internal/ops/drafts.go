package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/secretimport"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

const draftTTL = 2 * time.Hour

// directSubmissionTTL is the life of the temporary draft of a direct submission. It
// holds secrets the person typed, so a crash must not keep them for draftTTL.
const directSubmissionTTL = 15 * time.Minute

// approvalDraftMargin keeps a draft alive this long past its change request's expiry,
// and past the start of its approved commit.
const approvalDraftMargin = 30 * time.Minute

// CreateDraft stages a new non-secret connection draft.
// Any attempt to pass plaintext values at secret schema pointers is refused.
func (e *Engine) CreateDraft(ctx context.Context, req CreateDraftRequest) (DraftSummary, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !connNameRe.MatchString(name) {
		return DraftSummary{}, fmt.Errorf("%w: connection name %q must match ^[a-z0-9][a-z0-9_-]{0,63}$", ErrInvalidInput, req.Name)
	}
	if err := e.refuseExistingConnection(ctx, name); err != nil {
		return DraftSummary{}, err
	}
	connType := strings.ToLower(strings.TrimSpace(req.Type))
	if card, ok := catalog.FindCard(connType); ok {
		connType = card.Type
	}
	if _, ok := catalog.FindConnectorType(connType); !ok {
		return DraftSummary{}, fmt.Errorf("%w: unknown connector type %q", ErrInvalidInput, req.Type)
	}
	env := string(gpp.ParseEnv(req.Env))

	cfgMap := req.Config
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}
	if err := e.rejectPlaintextSecretsInConfig(connType, cfgMap); err != nil {
		return DraftSummary{}, err
	}
	if !req.ByPerson {
		if err := e.refuseNonCanonicalKeys(connType, cfgMap); err != nil {
			return DraftSummary{}, err
		}
		if err := refusePersonOnlyChanges(nil, cfgMap); err != nil {
			return DraftSummary{}, err
		}
	}

	if err := e.checkLocalPathSettings(connType, cfgMap); err != nil {
		return DraftSummary{}, err
	}
	cfgBytes, err := json.Marshal(cfgMap)
	if err != nil {
		return DraftSummary{}, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, err)
	}

	id, err := randomPrefixedID("dr_")
	if err != nil {
		return DraftSummary{}, err
	}
	now := e.store.Now()
	d := store.ConnectionDraft{
		ID:               id,
		Name:             name,
		Type:             connType,
		Env:              env,
		ConfigJSON:       json.RawMessage(cfgBytes),
		SecretFieldsJSON: json.RawMessage(`[]`),
		Status:           "draft",
		CreatedAt:        now.UnixMilli(),
		UpdatedAt:        now.UnixMilli(),
		ExpiresAt:        now.Add(draftTTL).UnixMilli(),
	}
	if err := e.store.CreateConnectionDraft(ctx, &d); writeFailure(err) != nil {
		return DraftSummary{}, err
	}
	return e.summarizeDraft(ctx, d), nil
}

// GetDraft returns the zero-secret summary of a staged connection draft.
func (e *Engine) GetDraft(ctx context.Context, draftID string) (DraftSummary, error) {
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(draftID))
	if err != nil {
		return DraftSummary{}, err
	}
	return e.summarizeDraft(ctx, d), nil
}

// PatchDraft deep-merges a non-secret config patch (e.g. adding sshTunnel) into an existing
// connection draft. It refuses any plaintext secret values in configPatch. byPerson is true
// only for a caller that proves the person (GRAI's own signed-in page), never for MCP or the
// CLI. Any other patch may not set, change or remove person-only settings such as pinned host
// keys (see draft_guard.go), may not change a draft whose change request is open, and removes
// the secrets the person imported when it changes where the connection goes (see
// draft_binding.go). A change by the person keeps the secrets and declines an open request.
func (e *Engine) PatchDraft(ctx context.Context, draftID string, configPatch map[string]any, byPerson bool) (DraftSummary, error) {
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(draftID))
	if err != nil {
		return DraftSummary{}, err
	}
	if len(configPatch) == 0 {
		return e.summarizeDraft(ctx, d), nil
	}
	if err := e.rejectPlaintextSecretsInConfig(d.Type, configPatch); err != nil {
		return DraftSummary{}, err
	}
	var cfgMap map[string]any
	_ = json.Unmarshal(d.ConfigJSON, &cfgMap)
	merged := deepMergeMap(cfgMap, configPatch)
	if !byPerson {
		if err := e.refuseNonCanonicalKeys(d.Type, configPatch); err != nil {
			return DraftSummary{}, err
		}
		if err := refusePersonOnlyChanges(cfgMap, merged); err != nil {
			return DraftSummary{}, err
		}
	}
	if err := e.checkLocalPathSettings(d.Type, merged); err != nil {
		return DraftSummary{}, err
	}
	cfgBytes, err := json.Marshal(merged)
	if err != nil {
		return DraftSummary{}, fmt.Errorf("%w: invalid patched config JSON: %v", ErrInvalidInput, err)
	}
	if err := e.holdDraft(ctx, d, byPerson, "change the draft"); err != nil {
		return DraftSummary{}, err
	}
	notice := ""
	if !byPerson {
		if notice, err = e.dropSecretsOnRetarget(ctx, &d, cfgMap, merged); err != nil {
			return DraftSummary{}, err
		}
	}
	d.ConfigJSON = json.RawMessage(cfgBytes)
	if d.Status == "tested" {
		d.Status = "draft"
	}
	if err := e.store.UpdateConnectionDraft(ctx, &d); writeFailure(err) != nil {
		return DraftSummary{}, err
	}
	if !byPerson {
		// A secret imported while the settings were saved was imported for the earlier ones.
		again, err := e.dropSecretsOnRetarget(ctx, &d, cfgMap, merged)
		if err != nil {
			return DraftSummary{}, err
		}
		if notice == "" {
			notice = again
		}
	}
	sum := e.summarizeDraft(ctx, d)
	sum.Notice = notice
	return sum, nil
}

// ImportDraftSecret reads a secret directly in the daemon from a local file, env var,
// or external secret store ref, optionally parsing a DSN to merge non-secret fields,
// encrypts the secret(s) into SQLite draft_secrets, zeroes all plaintext, and returns metadata only.
func (e *Engine) ImportDraftSecret(ctx context.Context, req ImportDraftSecretRequest) (ImportDraftSecretResult, error) {
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(req.DraftID))
	if err != nil {
		return ImportDraftSecretResult{}, err
	}
	res, err := secretimport.Import(ctx, secretimport.ImportRequest{
		FromFile:     req.FromFile,
		SelectorType: req.SelectorType,
		Selector:     req.Selector,
		FromEnv:      req.FromEnv,
		FromRef:      req.FromRef,
		ParseDSN:     req.ParseDSN,
		GraiHome:     e.homeDir,
	})
	if err != nil {
		return ImportDraftSecretResult{}, err
	}
	defer res.Zero()
	if err := e.holdDraft(ctx, d, true, "import a secret into the draft"); err != nil {
		return ImportDraftSecretResult{}, err
	}
	startConfig := d.ConfigJSON

	var cfgMap map[string]any
	_ = json.Unmarshal(d.ConfigJSON, &cfgMap)
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}

	metaJSON, _ := json.Marshal(map[string]any{
		"sourceFile":   req.FromFile,
		"selectorType": req.SelectorType,
		"selector":     req.Selector,
		"fromEnv":      req.FromEnv,
		"fromRef":      req.FromRef,
		"parseDsn":     req.ParseDSN,
	})

	var imported []string
	if req.ParseDSN && res.DSN != nil {
		mergeConfigMaps(cfgMap, res.DSN.NonSecretConfig)
		if d.Type == "" && res.DSN.Type != "" {
			d.Type = res.DSN.Type
		}
		if err := e.checkLocalPathSettings(d.Type, cfgMap); err != nil {
			return ImportDraftSecretResult{}, err
		}
		for ptr, secBytes := range res.DSN.Secrets {
			fieldPtr := ptr
			if req.Field != "" && len(res.DSN.Secrets) == 1 {
				fieldPtr = normalizePointer(req.Field)
			}
			if _, err := e.store.PutDraftSecret(ctx, d.ID, fieldPtr, secBytes, res.Source, metaJSON); writeFailure(err) != nil {
				return ImportDraftSecretResult{}, err
			}
			imported = append(imported, fieldPtr)
		}
		if len(res.DSN.Secrets) == 0 && req.Field != "" && len(res.Value) > 0 {
			// DSN had no embedded password (e.g. local passwordless redis), nothing secret to store unless requested.
			imported = append(imported, "(no password in DSN; non-secret config merged)")
		}
	} else {
		fieldPtr := normalizePointer(req.Field)
		if fieldPtr == "" {
			fieldPtr = defaultSecretPointer(d.Type)
		}
		if _, err := e.store.PutDraftSecret(ctx, d.ID, fieldPtr, res.Value, res.Source, metaJSON); writeFailure(err) != nil {
			return ImportDraftSecretResult{}, err
		}
		imported = append(imported, fieldPtr)
	}

	sort.Strings(imported)
	metas, _ := e.store.ListDraftSecretMetas(ctx, d.ID)
	fieldsSet := make([]string, 0, len(metas))
	for _, m := range metas {
		fieldsSet = append(fieldsSet, m.Field)
	}

	cfgBytes, _ := json.Marshal(cfgMap)
	sfBytes, _ := json.Marshal(fieldsSet)
	if err := e.recordDraftSecrets(ctx, d, startConfig, cfgBytes, sfBytes); err != nil {
		return ImportDraftSecretResult{}, err
	}
	d.ConfigJSON = json.RawMessage(cfgBytes)
	d.SecretFieldsJSON = json.RawMessage(sfBytes)

	return ImportDraftSecretResult{
		DraftID:         d.ID,
		Type:            d.Type,
		FieldsImported:  imported,
		Source:          res.Source,
		NonSecretConfig: cfgMap,
		SecretFieldsSet: fieldsSet,
	}, nil
}

// SetDraftSecretDirect stores a secret submitted via a human-only channel (terminal hidden
// prompt, authenticated loopback form, or WebCrypto-decrypted widget envelope).
// Plaintext is zeroed before returning. NEVER expose this to model-callable MCP tools!
func (e *Engine) SetDraftSecretDirect(ctx context.Context, draftID, field string, plaintext []byte, source string) (DraftSummary, error) {
	defer vault.ZeroBytes(plaintext)
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(draftID))
	if err != nil {
		return DraftSummary{}, err
	}
	if err := e.holdDraft(ctx, d, true, "set a secret of the draft"); err != nil {
		return DraftSummary{}, err
	}
	fieldPtr := normalizePointer(field)
	if fieldPtr == "" {
		fieldPtr = defaultSecretPointer(d.Type)
	}
	if source == "" {
		source = "direct"
	}
	if _, err := e.store.PutDraftSecret(ctx, d.ID, fieldPtr, plaintext, source, nil); writeFailure(err) != nil {
		return DraftSummary{}, err
	}
	metas, _ := e.store.ListDraftSecretMetas(ctx, d.ID)
	fieldsSet := make([]string, 0, len(metas))
	for _, m := range metas {
		fieldsSet = append(fieldsSet, m.Field)
	}
	sfBytes, _ := json.Marshal(fieldsSet)
	if err := e.recordDraftSecrets(ctx, d, d.ConfigJSON, d.ConfigJSON, sfBytes); err != nil {
		return DraftSummary{}, err
	}
	d.SecretFieldsJSON = json.RawMessage(sfBytes)
	return e.summarizeDraft(ctx, d), nil
}

// TestDraft tests connectivity & permissions of a staged draft for the person, using its encrypted
// draft secrets. By default, first-time SSH host keys are automatically pinned via TOFU (unless
// GRAI_SSH_STRICT_HOST_KEY=1 or strictHostKey: true or a conflicting key was already pinned).
func (e *Engine) TestDraft(ctx context.Context, draftID string) (gpp.TestResult, error) {
	return e.TestDraftWithOptions(ctx, draftID, DraftTestOptions{ByPerson: true})
}

// TestDraftWithOptions tests a staged draft. For a caller that does not decide for the person
// (opts.ByPerson false: MCP and the CLI) it never forces trust in a host key and does not test
// past an open approval. It refuses a draft that uses this computer with a *LocalAccessError,
// unless the caller already has this computer (opts.UsesThisComputer, the CLI).
func (e *Engine) TestDraftWithOptions(ctx context.Context, draftID string, opts DraftTestOptions) (gpp.TestResult, error) {
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(draftID))
	if err != nil {
		return gpp.TestResult{}, err
	}
	forceTrust := opts.ForceTrust && opts.ByPerson
	if !opts.ByPerson {
		if err := e.holdDraft(ctx, d, false, "test the draft"); err != nil {
			return gpp.TestResult{}, err
		}
	}
	if !opts.ByPerson && !opts.UsesThisComputer {
		var cfgMap map[string]any
		_ = json.Unmarshal(d.ConfigJSON, &cfgMap)
		if access := e.localAccessOf(d.Type, cfgMap); len(access) > 0 {
			return gpp.TestResult{}, &LocalAccessError{DraftID: d.ID, Access: access}
		}
	}
	metas, _ := e.store.ListDraftSecretMetas(ctx, d.ID)
	storedFields := make([]string, 0, len(metas))
	for _, m := range metas {
		storedFields = append(storedFields, m.Field)
	}
	provider := &draftSecretProvider{store: e.store, draftID: d.ID}

	var trustedKeys []gpp.AutoTrustedHostKey
	var mergedPatch map[string]any
	var res gpp.TestResult
	diagnostic := newConnectionLog("test", d.Type)
	diagnostic.targets(d.ConfigJSON)
	defer e.logTest(diagnostic, &res)

	for hop := 0; hop <= maxSSHAutoTrustHops; hop++ {
		connCfg := gpp.ConnectionConfig{
			ID:           d.ID,
			Name:         d.Name,
			Type:         d.Type,
			Env:          gpp.ParseEnv(d.Env),
			Version:      int64(hop + 1),
			Config:       d.ConfigJSON,
			SecretFields: storedFields,
		}
		caller := draftByModel
		if opts.ByPerson {
			caller = draftByPerson
		}
		res, err = e.runConnectorTest(ctx, connCfg, provider, caller, diagnostic)
		if err != nil {
			return res, err
		}
		if res.OK || res.NeedsConfirmation == nil || res.NeedsConfirmation.Kind != "host-key" || len(res.NeedsConfirmation.ConfigPatch) == 0 {
			break
		}
		if hop == maxSSHAutoTrustHops {
			break
		}

		var cfgMap, patchMap map[string]any
		_ = json.Unmarshal(d.ConfigJSON, &cfgMap)
		if err := json.Unmarshal(res.NeedsConfirmation.ConfigPatch, &patchMap); err != nil || len(patchMap) == 0 {
			break
		}
		allowTOFU := autoTrustHostKeyEnabled(cfgMap) && !hasExistingPinnedHostKey(cfgMap, patchMap)
		if !forceTrust && !allowTOFU {
			break
		}

		updatedCfg := deepMergeMap(cfgMap, patchMap)
		if err := e.checkLocalPathSettings(d.Type, updatedCfg); err != nil {
			return res, err
		}
		cfgBytes, merr := json.Marshal(updatedCfg)
		if merr != nil {
			break
		}
		if herr := e.holdDraft(ctx, d, opts.ByPerson, "pin a host key in the draft"); herr != nil {
			return res, herr
		}
		pinned, uerr := e.store.UpdateTestedConnectionDraft(ctx, d.ID, d.ConfigJSON, cfgBytes, d.Status)
		if writeFailure(uerr) != nil {
			return res, uerr
		}
		if !pinned {
			// The draft changed while it was tested: the change wins, and no key is pinned.
			break
		}
		d.ConfigJSON = json.RawMessage(cfgBytes)
		mergedPatch = deepMergeMap(mergedPatch, patchMap)

		tk := parseAutoTrustedHostKey(res.NeedsConfirmation)
		trustedKeys = append(trustedKeys, tk)
		what := "ssh_host_key_auto_trusted"
		actor := "grai:tofu"
		reason := "TOFU auto-trusted SSH host key on first connection (draft)"
		if forceTrust && !allowTOFU {
			what = "ssh_host_key_trusted"
			actor = "local-user"
			reason = "Explicitly trusted SSH host key via --trust (draft)"
		}
		e.recordSSHHostKeyTrustAudit(ctx, what, d.Name, d.Env, actor, reason, tk)
	}

	if len(trustedKeys) > 0 {
		res.AutoTrustedHostKeys = trustedKeys
		if b, merr := json.Marshal(mergedPatch); merr == nil {
			res.AutoTrustedConfigPatch = json.RawMessage(b)
		}
	}

	e.setDraftHealth(d.ID, e.healthFromTestResult(res, nil))
	if res.OK {
		// Only the settings that were tested count as tested.
		_, _ = e.store.UpdateTestedConnectionDraft(ctx, d.ID, d.ConfigJSON, d.ConfigJSON, "tested")
	}
	return res, nil
}

// TestConnection tests an already-committed connection by ID or name.
// By default, first-time SSH host keys are automatically pinned via TOFU (bumping ConfigVersion,
// re-signing RowMAC, and auditing ssh_host_key_auto_trusted).
func (e *Engine) TestConnection(ctx context.Context, idOrName string) (gpp.TestResult, error) {
	return e.TestConnectionWithOptions(ctx, idOrName, false)
}

// TestConnectionWithOptions tests a committed connection, optionally forcing explicit trust of a host-key confirmation patch.
func (e *Engine) TestConnectionWithOptions(ctx context.Context, idOrName string, forceTrust bool) (gpp.TestResult, error) {
	return e.testConnection(ctx, idOrName, forceTrust, true)
}

func (e *Engine) testConnection(ctx context.Context, idOrName string, forceTrust, explicit bool) (gpp.TestResult, error) {
	conn, err := e.savedConnection(ctx, idOrName)
	if err != nil {
		return gpp.TestResult{}, err
	}
	fields, _ := e.store.ListSecretFields(ctx, conn.ID)

	var trustedKeys []gpp.AutoTrustedHostKey
	var mergedPatch map[string]any
	var res gpp.TestResult
	var diagnostic *ConnectionLog
	if explicit {
		diagnostic = newConnectionLog("test", conn.Type)
		diagnostic.targets(conn.ConfigJSON)
		defer e.logTest(diagnostic, &res)
	}

	for hop := 0; hop <= maxSSHAutoTrustHops; hop++ {
		connCfg := gpp.ConnectionConfig{
			ID:           conn.ID,
			Name:         conn.Name,
			Type:         conn.Type,
			Env:          gpp.ParseEnv(conn.Env),
			Version:      conn.ConfigVersion,
			Config:       conn.ConfigJSON,
			Metadata:     conn.MetadataJSON,
			SecretFields: fields,
		}
		provider := &connSecretProvider{store: e.store, conn: conn}
		res, err = e.runConnectorTest(ctx, connCfg, provider, savedConnection, diagnostic)
		if err != nil {
			return res, err
		}
		if res.OK || res.NeedsConfirmation == nil || res.NeedsConfirmation.Kind != "host-key" || len(res.NeedsConfirmation.ConfigPatch) == 0 {
			break
		}
		if hop == maxSSHAutoTrustHops {
			break
		}

		var cfgMap, patchMap map[string]any
		_ = json.Unmarshal(conn.ConfigJSON, &cfgMap)
		if err := json.Unmarshal(res.NeedsConfirmation.ConfigPatch, &patchMap); err != nil || len(patchMap) == 0 {
			break
		}
		allowTOFU := autoTrustHostKeyEnabled(cfgMap) && !hasExistingPinnedHostKey(cfgMap, patchMap)
		if !forceTrust && !allowTOFU {
			break
		}

		updatedCfg := deepMergeMap(cfgMap, patchMap)
		if err := e.checkLocalPathSettings(conn.Type, updatedCfg); err != nil {
			return res, err
		}
		cfgBytes, merr := json.Marshal(updatedCfg)
		if merr != nil {
			break
		}
		conn.ConfigJSON = json.RawMessage(cfgBytes)
		// UpdateConnection increments ConfigVersion and re-signs RowMAC atomically!
		if uerr := e.store.UpdateConnection(ctx, &conn); writeFailure(uerr) != nil {
			return res, uerr
		}
		mergedPatch = deepMergeMap(mergedPatch, patchMap)

		tk := parseAutoTrustedHostKey(res.NeedsConfirmation)
		trustedKeys = append(trustedKeys, tk)
		what := "ssh_host_key_auto_trusted"
		actor := "grai:tofu"
		reason := "TOFU auto-trusted SSH host key on first connection"
		if forceTrust && !allowTOFU {
			what = "ssh_host_key_trusted"
			actor = "local-user"
			reason = "Explicitly trusted SSH host key via --trust"
		}
		e.recordSSHHostKeyTrustAudit(ctx, what, conn.Name, conn.Env, actor, reason, tk)
	}

	if len(trustedKeys) > 0 {
		res.AutoTrustedHostKeys = trustedKeys
		if b, merr := json.Marshal(mergedPatch); merr == nil {
			res.AutoTrustedConfigPatch = json.RawMessage(b)
		}
	}

	if res.OK && len(res.MetadataUpdate) > 0 {
		if metadata := discoveryMetadata(conn, res.MetadataUpdate); metadata != nil {
			if err := e.store.UpdateDiscovery(ctx, conn, metadata); writeFailure(err) != nil {
				return gpp.TestResult{}, err
			}
		}
	}
	e.setConnectionHealth(conn.ID, e.healthFromTestResult(res, nil))
	return res, nil
}

// CommitDraft commits a connection draft:
//   - directHuman=true (the person, in GRAI's own signed-in page; never read from JSON):
//     immediately creates the connection, migrates encrypted secrets into vault-backed
//     secrets table, registers tool pairs, and audits.
//   - directHuman=false (MCP, the CLI, the form inside an AI app): queues a 1-click
//     change_request approval showing target host, non-secret config, and secret source
//     metadata (NEVER secret values!).
func (e *Engine) CommitDraft(ctx context.Context, req CommitDraftRequest) (CommitDraftResult, error) {
	d, err := e.store.GetConnectionDraft(ctx, strings.TrimSpace(req.DraftID))
	if err != nil {
		return CommitDraftResult{}, err
	}
	if err := e.refuseExistingConnection(ctx, d.Name); err != nil {
		return CommitDraftResult{}, err
	}
	epSlug := strings.TrimSpace(req.EndpointSlug)
	if epSlug == "" {
		epSlug = store.DefaultEndpointSlug
	}
	ep, err := e.store.GetEndpointBySlug(ctx, epSlug)
	if err != nil {
		return CommitDraftResult{}, err
	}
	if !store.VerifyEndpoint(e.vault, ep) {
		return CommitDraftResult{}, store.ErrRowChanged
	}
	if req.DirectHuman {
		actor := req.Actor
		if actor == "" {
			actor = "local-user"
		}
		sum, toolCount, err := e.commitDraftDirect(ctx, d, ep, actor)
		if err != nil {
			return CommitDraftResult{}, err
		}
		return CommitDraftResult{
			Status:     "committed",
			Connection: &sum,
			ToolCount:  toolCount,
		}, nil
	}

	if err := e.checkLocalPathJSON(d.Type, d.ConfigJSON); err != nil {
		return CommitDraftResult{}, err
	}

	// AI channel: create 1-click change_request approval.
	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "mcp-client"
	}
	grant, _, err := e.EnsureClientGrant(ctx, clientName, ep.Slug)
	if err != nil {
		return CommitDraftResult{}, err
	}

	metas, _ := e.store.ListDraftSecretMetas(ctx, d.ID)
	// The request covers the draft exactly as the approval shows it.
	digest, err := e.draftDigest(ctx, d)
	if err != nil {
		return CommitDraftResult{}, err
	}
	host, target := extractHostTarget(d.ConfigJSON)
	if target == "" {
		target = host
	}
	if target == "" {
		target = d.Type
	}

	changes := []map[string]any{
		{"field": "connection", "to": d.Name},
		{"field": "type", "to": d.Type},
		{"field": "environment", "to": d.Env},
		{"field": "target", "to": target},
		{"field": "endpoint", "to": ep.Slug},
	}
	for _, m := range metas {
		changes = append(changes, map[string]any{
			"field": "secret " + m.Field,
			"to":    fmt.Sprintf("encrypted (%s, v%d)", m.Source, m.Version),
		})
	}
	var cfgObj map[string]any
	_ = json.Unmarshal(d.ConfigJSON, &cfgObj)
	// Show the person everything the connection would use on this computer: GRAI did not
	// test such a draft for the model, so the approval is the first time it runs.
	access := e.localAccessOf(d.Type, cfgObj)
	accessText := make([]string, 0, len(access))
	for _, a := range access {
		changes = append(changes, map[string]any{"field": "uses this computer", "to": a.What})
		accessText = append(accessText, a.What)
	}

	// A verified profile makes GRAI trust the server's read-only marks, so the person sees
	// which profile matched and what that lets run without them.
	var profile *verifiedProfileNote
	profileNotMatched := ""
	if strings.EqualFold(d.Type, "mcp-server") {
		if cfg, err := parseExtMCPConfig(d.Name, d.ConfigJSON, nil); err == nil {
			if prof, ok := extmcp.ResolveVerifiedProfile(cfg); ok {
				profile = newVerifiedProfileNote(prof)
				changes = append(changes, map[string]any{"field": "verified profile", "to": profile.Trust})
			} else if id := strings.TrimSpace(cfg.ProfileID); id != "" {
				profileNotMatched = fmt.Sprintf("The configuration names the verified profile %s, but its address or command does not match that profile: GRAI does not take the server's read-only marks on trust, and every tool waits for approval",
					strconv.QuoteToASCII(id))
				changes = append(changes, map[string]any{"field": "verified profile", "to": "not matched: every tool waits for approval"})
			}
		}
	}

	crDoc := map[string]any{
		"changeType":   "new_connection",
		"draftId":      d.ID,
		"draftDigest":  digest,
		"name":         d.Name,
		"type":         d.Type,
		"env":          d.Env,
		"endpointSlug": ep.Slug,
		"target":       target,
		"changes":      changes,
	}
	crBytes, _ := canonical.Marshal(crDoc)

	// Build clean non-secret preview JSON for exact inspection.
	previewDoc := map[string]any{
		"action":       "create_connection",
		"name":         d.Name,
		"type":         d.Type,
		"env":          d.Env,
		"endpoint":     ep.Slug,
		"config":       e.masker.Tree(cfgObj, nil, mask.SecretsOnly).Tree,
		"secretFields": summarizeSecretMetas(metas),
	}
	if len(access) > 0 {
		previewDoc["usesThisComputer"] = access
	}
	if profile != nil {
		previewDoc["verifiedProfile"] = profile
	}
	if profileNotMatched != "" {
		previewDoc["profileNotMatched"] = profileNotMatched
	}
	previewTextBytes, _ := json.MarshalIndent(previewDoc, "", "  ")
	summary := fmt.Sprintf("Add %s connection %q (%s) targeting %s with %d encrypted secret field(s).", d.Type, d.Name, strings.ToUpper(d.Env), target, len(metas))
	if len(accessText) > 0 {
		summary += " It " + strings.Join(accessText, "; it ") + "."
	}
	if profile != nil {
		summary += " " + profile.Trust + "."
	}
	if profileNotMatched != "" {
		summary += " " + profileNotMatched + "."
	}

	ticket, err := e.approvals.RequestOrReuse(ctx, approval.NewRequest{
		Kind:          store.ApprovalKindChangeRequest,
		EndpointID:    ep.ID,
		EndpointSlug:  ep.Slug,
		ClientID:      grant.ID,
		ClientLabel:   grant.ClientName,
		ConnectionID:  d.ID,
		Connection:    d.Name,
		Env:           gpp.ParseEnv(d.Env),
		ToolName:      "create_connection",
		ToolKey:       "create_connection",
		ChangeRequest: json.RawMessage(crBytes),
		Preview: gpp.ActionPreview{
			Kind:     "change_request",
			Language: "json",
			Text:     string(previewTextBytes),
			Target:   target,
			Summary:  summary,
		},
		RuleID:      "core.change-request.new-connection",
		DraftMargin: approvalDraftMargin,
	})
	if writeFailure(err) != nil {
		return CommitDraftResult{}, err
	}
	card := e.BuildApprovalCard(ctx, ticket.Approval)
	return CommitDraftResult{
		Status:              "pending_approval",
		Handle:              ticket.Approval.ID,
		ApprovalHandle:      ticket.Approval.Handle,
		ActionRequired:      true,
		Approval:            &ticket.Approval,
		ApprovalCard:        &card,
		ChangeRequestHandle: ticket.Approval.ID,
		ReviewURL:           card.ReviewURL,
		FallbackReviewURL:   card.ReviewURL,
		ApprovalsURL:        card.ApprovalsURL,
		PendingCount:        card.PendingCount,
		WhatToConfirm:       card.WhatToConfirm,
		UserInstructions:    card.UserInstructions,
		NextStep:            card.UserInstructions,
	}, nil
}

func (e *Engine) commitDraftDirect(ctx context.Context, d store.ConnectionDraft, ep store.Endpoint, actor string) (ConnectionSummary, int, error) {
	if !store.VerifyEndpoint(e.vault, ep) {
		return ConnectionSummary{}, 0, store.ErrRowChanged
	}
	if err := e.checkLocalPathJSON(d.Type, d.ConfigJSON); err != nil {
		return ConnectionSummary{}, 0, err
	}
	connID, err := randomPrefixedID("cn_")
	if err != nil {
		return ConnectionSummary{}, 0, err
	}
	// A draft only adds a connection: replacing one would keep its stored secrets and
	// reset its tool modes without the person seeing either.
	if err := e.refuseExistingConnection(ctx, d.Name); err != nil {
		return ConnectionSummary{}, 0, err
	}
	conn := store.Connection{
		ID:           connID,
		Name:         d.Name,
		Type:         d.Type,
		Env:          d.Env,
		ConfigJSON:   d.ConfigJSON,
		Enabled:      true,
		MetadataJSON: json.RawMessage(`{}`),
	}
	if err := e.store.CreateConnection(ctx, &conn); writeFailure(err) != nil {
		return ConnectionSummary{}, 0, err
	}

	// Copy encrypted draft secrets into the real connection's vault-backed secrets table.
	metas, err := e.store.ListDraftSecretMetas(ctx, d.ID)
	if err != nil {
		return ConnectionSummary{}, 0, err
	}
	var secretFields []string
	for _, m := range metas {
		pt, meta, err := e.store.GetDraftSecret(ctx, d.ID, m.Field)
		if err != nil {
			return ConnectionSummary{}, 0, err
		}
		learnConnectionSecret(conn.Name, conn.Type, conn.ConfigJSON, pt)
		_, putErr := e.store.PutSecret(ctx, conn.ID, m.Field, pt, meta.Source, meta.MetadataJSON)
		vault.ZeroBytes(pt)
		if writeFailure(putErr) != nil {
			return ConnectionSummary{}, 0, putErr
		}
		secretFields = append(secretFields, m.Field)
	}
	if secretFields == nil {
		secretFields = []string{}
	}

	// Register tool pairs for the connection on the target endpoint.
	toolCount, _ := e.registerConnectionToolPairs(ctx, conn, ep)

	// Carry forward recent draft health check result into the committed connection's health cache.
	if dh, ok := e.takeDraftHealth(d.ID); ok {
		e.setConnectionHealth(conn.ID, dh)
	}

	// Delete the draft (cascades to draft_secrets).
	_ = e.store.DeleteConnectionDraft(ctx, d.ID)

	what := "create-connection"
	scRow := &audit.SetupChangeRow{
		What:           what,
		Subject:        conn.Name,
		ChangeTo:       fmt.Sprintf("%s (%s, %d tools)", conn.Type, conn.Env, toolCount),
		ByActor:        actor,
		Env:            conn.Env,
		EndpointSlug:   ep.Slug,
		ConnectionName: conn.Name,
	}
	_ = e.store.AppendSetupChange(ctx, scRow)
	e.recordSetupDetail(ctx, scRow.ID, map[string]any{
		"action":       what,
		"connection":   conn.Name,
		"type":         conn.Type,
		"env":          conn.Env,
		"endpoint":     ep.Slug,
		"toolCount":    toolCount,
		"secretFields": secretFields,
	}, "")
	e.emitToolsChanged()

	return e.summarizeConnection(conn, secretFields, toolCount, false), toolCount, nil
}

// TestDirectSubmission stages a temporary draft from loopback/WebCrypto form submission,
// decrypts/imports its secrets, runs connector test, deletes the temporary draft, and returns the TestResult + fresh ticket.
//
// personChannel is true only for GRAI's own signed-in page. There a person may type a
// secret in plain text or point GRAI at a local file, an environment variable or a
// secret store. A submission that arrives over MCP may come from the model, so it may
// carry only secrets encrypted in the form: GRAI never reads local secrets for it.
func (e *Engine) TestDirectSubmission(ctx context.Context, sub DirectConnectionSubmission, personChannel bool) (gpp.TestResult, FormTicketInfo, error) {
	if !personChannel {
		// Refuse before the form's ticket is used, so the person can still finish in GRAI.
		connType := strings.ToLower(strings.TrimSpace(sub.Type))
		if card, ok := catalog.FindCard(connType); ok {
			connType = card.Type
		}
		if access := e.localAccessOf(connType, sub.Config); len(access) > 0 {
			return gpp.TestResult{}, FormTicketInfo{}, &LocalAccessError{Access: access}
		}
	}
	d, err := e.stageDirectSubmission(ctx, sub, personChannel)
	if err != nil {
		return gpp.TestResult{}, FormTicketInfo{}, err
	}
	defer func() { _ = e.store.DeleteConnectionDraft(context.Background(), d.ID) }()

	res, err := e.TestDraftWithOptions(ctx, d.ID, DraftTestOptions{ByPerson: personChannel})
	nextTicket, _ := e.CreateFormTicket(ctx, sub.ClientName, FormTicketKindConnection, sub.Type, "", 10*time.Minute)
	return res, nextTicket, err
}

// SaveDirectSubmission stages and commits a connection submitted from the loopback UI or WebCrypto widget.
// sub.DirectHuman commits at once and is set only by GRAI's own signed-in page; any
// other submission becomes a change request that a person approves in GRAI.
func (e *Engine) SaveDirectSubmission(ctx context.Context, sub DirectConnectionSubmission, personChannel bool) (CommitDraftResult, error) {
	if sub.DirectHuman && !personChannel {
		return CommitDraftResult{}, fmt.Errorf("%w: only GRAI's own page can save a connection without approval", ErrAccessDenied)
	}
	d, err := e.stageDirectSubmission(ctx, sub, personChannel)
	if err != nil {
		return CommitDraftResult{}, err
	}
	commitRes, err := e.CommitDraft(ctx, CommitDraftRequest{
		DraftID:      d.ID,
		EndpointSlug: sub.Endpoint,
		ClientName:   sub.ClientName,
		DirectHuman:  sub.DirectHuman,
		Actor:        "local-user",
	})
	if err != nil {
		_ = e.store.DeleteConnectionDraft(context.Background(), d.ID)
		return CommitDraftResult{}, err
	}
	return commitRes, nil
}

func (e *Engine) stageDirectSubmission(ctx context.Context, sub DirectConnectionSubmission, personChannel bool) (store.ConnectionDraft, error) {
	name := strings.ToLower(strings.TrimSpace(sub.Name))
	if !connNameRe.MatchString(name) {
		return store.ConnectionDraft{}, fmt.Errorf("%w: invalid connection name %q", ErrInvalidInput, sub.Name)
	}
	// Check every secret source before anything is decrypted or read.
	for rawPtr, sec := range sub.Secrets {
		switch sec.Source {
		case "encrypted_envelope":
		case "loopback_value":
			if !personChannel {
				return store.ConnectionDraft{}, fmt.Errorf("%w: plaintext secret submission is only permitted on authenticated loopback HTTP", ErrAccessDenied)
			}
		case "file", "env", "store":
			if !personChannel {
				return store.ConnectionDraft{}, fmt.Errorf("%w: %s reads a local file, environment variable or secret store; choose it in GRAI's own page (open_in_grai screen \"connect\") or with `grai secret import`", ErrAccessDenied, normalizePointer(rawPtr))
			}
		default:
			return store.ConnectionDraft{}, fmt.Errorf("%w: unsupported secret source %q for %s", ErrInvalidInput, sec.Source, normalizePointer(rawPtr))
		}
	}
	connType := strings.ToLower(strings.TrimSpace(sub.Type))
	if card, ok := catalog.FindCard(connType); ok {
		connType = card.Type
	}
	if _, ok := catalog.FindConnectorType(connType); !ok {
		return store.ConnectionDraft{}, fmt.Errorf("%w: unknown connector type %q", ErrInvalidInput, sub.Type)
	}
	if !personChannel {
		if err := e.refuseNonCanonicalKeys(connType, sub.Config); err != nil {
			return store.ConnectionDraft{}, err
		}
		if err := refusePersonOnlyChanges(nil, sub.Config); err != nil {
			return store.ConnectionDraft{}, err
		}
	}

	if err := e.checkLocalPathSettings(connType, sub.Config); err != nil {
		return store.ConnectionDraft{}, err
	}

	// Collect any WebCrypto encrypted envelopes so they share one atomic ticket consumption.
	envelopes := make(map[string]vault.WidgetEnvelope)
	for ptr, sec := range sub.Secrets {
		if sec.Source == "encrypted_envelope" && sec.Envelope != nil {
			envelopes[normalizePointer(ptr)] = *sec.Envelope
		}
	}

	var decrypted map[string][]byte
	if len(envelopes) > 0 {
		var err error
		decrypted, err = e.DecryptWidgetSecrets(ctx, sub.Ticket, envelopes)
		if err != nil {
			return store.ConnectionDraft{}, err
		}
		defer func() {
			for _, b := range decrypted {
				vault.ZeroBytes(b)
			}
		}()
	}

	cfgBytes, _ := json.Marshal(sub.Config)
	if len(cfgBytes) == 0 || string(cfgBytes) == "null" {
		cfgBytes = []byte(`{}`)
	}
	id, err := randomPrefixedID("dr_")
	if err != nil {
		return store.ConnectionDraft{}, err
	}
	now := e.store.Now()
	d := store.ConnectionDraft{
		ID:               id,
		Name:             name,
		Type:             connType,
		Env:              string(gpp.ParseEnv(sub.Env)),
		ConfigJSON:       json.RawMessage(cfgBytes),
		SecretFieldsJSON: json.RawMessage(`[]`),
		Status:           "draft",
		CreatedAt:        now.UnixMilli(),
		UpdatedAt:        now.UnixMilli(),
		ExpiresAt:        now.Add(directSubmissionTTL).UnixMilli(),
	}
	if err := e.store.CreateConnectionDraft(ctx, &d); writeFailure(err) != nil {
		return store.ConnectionDraft{}, err
	}

	for rawPtr, sec := range sub.Secrets {
		ptr := normalizePointer(rawPtr)
		switch sec.Source {
		case "encrypted_envelope":
			pt, ok := decrypted[ptr]
			if !ok {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, fmt.Errorf("%w: missing decrypted secret for %s", ErrInvalidInput, ptr)
			}
			if _, err := e.store.PutDraftSecret(ctx, d.ID, ptr, pt, "widget-webcrypto", nil); writeFailure(err) != nil {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, err
			}
		case "loopback_value":
			pt := []byte(sec.Value)
			_, err := e.store.PutDraftSecret(ctx, d.ID, ptr, pt, "loopback", nil)
			vault.ZeroBytes(pt)
			if writeFailure(err) != nil {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, err
			}
		case "file":
			if _, err := e.ImportDraftSecret(ctx, ImportDraftSecretRequest{
				DraftID:      d.ID,
				Field:        ptr,
				FromFile:     sec.Path,
				SelectorType: secretimport.SelectorType(sec.Selector),
				Selector:     sec.Key,
			}); err != nil {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, err
			}
		case "env":
			if _, err := e.ImportDraftSecret(ctx, ImportDraftSecretRequest{
				DraftID: d.ID,
				Field:   ptr,
				FromEnv: sec.Ref,
			}); err != nil {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, err
			}
		case "store":
			if _, err := e.ImportDraftSecret(ctx, ImportDraftSecretRequest{
				DraftID: d.ID,
				Field:   ptr,
				FromRef: sec.Ref,
			}); err != nil {
				_ = e.store.DeleteConnectionDraft(ctx, d.ID)
				return store.ConnectionDraft{}, err
			}
		}
	}
	return e.store.GetConnectionDraft(ctx, d.ID)
}

// ── Tool Pair Registration & Helpers ────────────────────────────────────────────────────────────

func (e *Engine) registerConnectionToolPairs(ctx context.Context, conn store.Connection, ep store.Endpoint) (int, error) {
	connEnv := gpp.ParseEnv(conn.Env)

	if conn.Type == "mcp-server" {
		fields, _ := e.store.ListSecretFields(ctx, conn.ID)
		cfg, err := parseExtMCPConfig(conn.Name, conn.ConfigJSON, fields)
		if err != nil {
			return 0, err
		}
		secResolver := e.extMCPSecretResolver(conn)
		cl, err := e.extmcp.GetOrConnect(ctx, conn.ID, fmt.Sprintf("v%d", conn.ConfigVersion), cfg, secResolver)
		if err != nil {
			return 0, err
		}
		snaps, err := cl.ListToolSnapshots(ctx)
		if err != nil {
			return 0, err
		}
		_, hasProfile := cl.MatchedProfile()
		declaredBy := "external-mcp"
		if hasProfile {
			declaredBy = ""
		}
		count := 0
		for _, snap := range snaps {
			if snap.Definition == nil {
				continue
			}
			mode := policy.InitialMode(*snap.Definition, "mcp-server", declaredBy, connEnv, ep.ReadOnly)
			revJSON, ok := safeToolReview(snap)
			if !ok {
				// Preserve only the hashes and UI restrictions when the definition echoes a secret.
				metadata := snap
				metadata.Definition = nil
				if revJSON, ok = safeToolReview(metadata); !ok {
					continue
				}
			}
			tp := store.ToolPair{
				EndpointID:             ep.ID,
				ConnectionID:           conn.ID,
				ToolName:               snap.ToolName,
				Mode:                   string(mode),
				ProdMode:               string(policy.InitialMode(*snap.Definition, "mcp-server", declaredBy, gpp.EnvProd, false)),
				LimitsJSON:             json.RawMessage(`{}`),
				DefinitionHash:         snap.DefinitionHash,
				ReviewedDefinitionJSON: revJSON,
			}
			if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) == nil {
				count++
			}
		}
		return count, nil
	}

	mod, ok := e.runtime.ByType[strings.ToLower(conn.Type)]
	if !ok {
		return 0, nil
	}
	count := 0
	for _, td := range mod.ToolDefs {
		mode := policy.InitialMode(td, "built-in", "", connEnv, ep.ReadOnly)
		prodMode := policy.InitialMode(td, "built-in", "", gpp.EnvProd, false)
		hash, _ := gpp.DefinitionHash(td)
		tp := store.ToolPair{
			EndpointID:     ep.ID,
			ConnectionID:   conn.ID,
			ToolName:       td.Name,
			Mode:           string(mode),
			ProdMode:       string(prodMode),
			LimitsJSON:     json.RawMessage(`{}`),
			DefinitionHash: hash,
		}
		if err := e.store.UpsertToolPair(ctx, &tp); writeFailure(err) == nil {
			count++
		}
	}
	return count, nil
}

func (e *Engine) summarizeDraft(ctx context.Context, d store.ConnectionDraft) DraftSummary {
	var cfg map[string]any
	_ = json.Unmarshal(d.ConfigJSON, &cfg)
	if cfg == nil {
		cfg = map[string]any{}
	}
	metas, _ := e.store.ListDraftSecretMetas(ctx, d.ID)
	setMap := make(map[string]bool, len(metas))
	setList := make([]string, 0, len(metas))
	for _, m := range metas {
		setMap[m.Field] = true
		setList = append(setList, m.Field)
	}

	var missing []string
	if schemaResp, err := e.GetConnectorSchema(d.Type); err == nil {
		for _, ptr := range schemaResp.SecretFields {
			if !setMap[ptr] {
				missing = append(missing, ptr)
			}
		}
	}
	hintField := defaultSecretPointer(d.Type)
	if len(missing) > 0 {
		hintField = missing[0]
	}

	return DraftSummary{
		ID:              d.ID,
		Name:            d.Name,
		Type:            d.Type,
		Env:             d.Env,
		Status:          d.Status,
		Config:          cfg,
		SecretFieldsSet: setList,
		MissingSecrets:  missing,
		CLISecretHint:   fmt.Sprintf("grai secret import --draft %s --field %s --from-file /abs/path/.env --dotenv SECRET_KEY", d.ID, hintField),
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
		ExpiresAt:       d.ExpiresAt,
	}
}

func (e *Engine) rejectPlaintextSecretsInConfig(connType string, cfg map[string]any) error {
	if len(cfg) == 0 {
		return nil
	}
	secretPtrs := make(map[string]bool)
	if resp, err := e.GetConnectorSchema(connType); err == nil {
		for _, p := range resp.SecretFields {
			secretPtrs[p] = true
		}
	}
	var walk func(node any, ptr string) error
	walk = func(node any, ptr string) error {
		switch m := node.(type) {
		case map[string]any:
			for k, v := range m {
				child := ptr + "/" + escapeJSONPointer(k)
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					if secretPtrs[child] || mask.IsSensitiveKey(k) {
						return fmt.Errorf("%w (field %s)", ErrSecretInConfig, child)
					}
				}
				if err := walk(v, child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(cfg, "")
}

// verifiedProfileNote tells the person, on a connection's commit card, which verified
// profile the server matched and what GRAI then runs without asking them.
type verifiedProfileNote struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Publisher string   `json:"publisher"`
	Trust     string   `json:"trust"`
	AlwaysAsk []string `json:"alwaysAsk,omitempty"`
}

func newVerifiedProfileNote(prof catalog.VerifiedProfile) *verifiedProfileNote {
	note := &verifiedProfileNote{
		ID:        prof.ID,
		Name:      prof.Name,
		Publisher: prof.Publisher,
		Trust: fmt.Sprintf("GRAI trusts it as the verified %s server by %s: tools it marks read-only start READ_ONLY and run without approval",
			prof.Name, prof.Publisher),
	}
	for _, rule := range prof.Tools {
		if strings.EqualFold(rule.Start, "approval") {
			note.AlwaysAsk = append(note.AlwaysAsk, rule.Tool)
		}
	}
	return note
}

func parseExtMCPConfig(name string, raw json.RawMessage, secretFields []string) (extmcp.Config, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return extmcp.Config{}, fmt.Errorf("ops: invalid mcp-server config: %w", err)
	}
	// Flatten optional nested "connection" and "auth" objects from UI/schema form.
	flat := make(map[string]any, len(top))
	for k, v := range top {
		flat[k] = v
	}
	if connObj, ok := top["connection"].(map[string]any); ok {
		for k, v := range connObj {
			if _, exists := flat[k]; !exists {
				flat[k] = v
			}
		}
	}
	hasField := func(want string) bool {
		for _, f := range secretFields {
			if normalizePointer(f) == want {
				return true
			}
		}
		return false
	}
	b, _ := json.Marshal(flat)
	var cfg extmcp.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return extmcp.Config{}, err
	}
	if cfg.Name == "" {
		cfg.Name = name
	}
	if cfg.BearerToken == "" && hasField("/auth/token") {
		cfg.BearerToken = "/auth/token"
	}
	if cfg.AuthHeader == "" && hasField("/auth/authHeader") {
		cfg.AuthHeader = "/auth/authHeader"
	}
	return cfg, nil
}

func normalizePointer(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func defaultSecretPointer(connType string) string {
	switch strings.ToLower(strings.TrimSpace(connType)) {
	case "http", "mcp-server":
		return "/auth/token"
	case "s3":
		return "/credentials/secretAccessKey"
	case "qdrant", "weaviate", "meilisearch", "typesense", "chroma", "influxdb":
		return "/auth/apiKey"
	default:
		return "/credentials/password"
	}
}

func mergeConfigMaps(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			sub, ok := dst[k].(map[string]any)
			if !ok {
				sub = make(map[string]any)
				dst[k] = sub
			}
			mergeConfigMaps(sub, sm)
			continue
		}
		dst[k] = v
	}
}

func summarizeSecretMetas(metas []store.SecretMeta) []map[string]any {
	out := make([]map[string]any, 0, len(metas))
	for _, m := range metas {
		out = append(out, map[string]any{
			"field":   m.Field,
			"source":  m.Source,
			"version": m.Version,
		})
	}
	return out
}

// ── Secret Providers for GPP & ExtMCP ───────────────────────────────────────────────────────────

// savedConnection checks the target before any probe, including a probe with
// no secrets. Store.GetSecret then checks that this exact row is still current.
func (e *Engine) savedConnection(ctx context.Context, key string) (store.Connection, error) {
	if e.store.IntegrityHold() != nil {
		return store.Connection{}, NeedsPersonf("GRAI paused saved connection checks. Review the changes under Integrity in GRAI before using this connection.")
	}
	return e.verifiedConnection(ctx, key)
}

func (e *Engine) verifiedConnection(ctx context.Context, key string) (store.Connection, error) {
	conn, err := e.resolveConnection(ctx, key)
	if err != nil {
		return store.Connection{}, err
	}
	if !store.VerifyConnection(e.vault, conn) {
		return store.Connection{}, fmt.Errorf("%w: review the connection in GRAI before using it", store.ErrRowChanged)
	}
	return conn, nil
}

type connSecretProvider struct {
	store *store.Store
	conn  store.Connection
}

func (p *connSecretProvider) GetSecret(ctx context.Context, connID, field string) (gpp.ResolvedSecret, error) {
	pt, meta, err := p.store.GetSecret(ctx, p.conn, field)
	if err != nil {
		return gpp.ResolvedSecret{}, err
	}
	return gpp.ResolvedSecret{
		Text:    pt,
		Version: fmt.Sprintf("%d", meta.Version),
	}, nil
}

func (p *connSecretProvider) GetLogin(ctx context.Context, connID, field string) (gpp.ResolvedLogin, error) {
	pt, meta, err := p.store.GetSecret(ctx, p.conn, field)
	if err != nil {
		return gpp.ResolvedLogin{}, err
	}
	user := ""
	if uBytes, _, uerr := p.store.GetSecret(ctx, p.conn, "/credentials/user"); uerr == nil {
		user = string(uBytes)
		vault.ZeroBytes(uBytes)
	} else if errors.Is(uerr, store.ErrNotFound) {
		user = extractConfigUsername(p.conn.ConfigJSON)
	} else {
		vault.ZeroBytes(pt)
		return gpp.ResolvedLogin{}, uerr
	}
	return gpp.ResolvedLogin{
		Username: user,
		Password: pt,
		Version:  fmt.Sprintf("%d", meta.Version),
	}, nil
}

func (p *connSecretProvider) GetMeta(ctx context.Context, connID, field string) (gpp.SecretMetaResult, error) {
	meta, err := p.store.GetSecretMeta(ctx, p.conn.ID, field)
	if errors.Is(err, store.ErrNotFound) {
		return gpp.SecretMetaResult{Set: false}, nil
	}
	if err != nil {
		return gpp.SecretMetaResult{}, err
	}
	return gpp.SecretMetaResult{
		Set:     true,
		Source:  meta.Source,
		Version: fmt.Sprintf("%d", meta.Version),
	}, nil
}

type draftSecretProvider struct {
	store   *store.Store
	draftID string
}

func (p *draftSecretProvider) GetSecret(ctx context.Context, _ string, field string) (gpp.ResolvedSecret, error) {
	pt, meta, err := p.store.GetDraftSecret(ctx, p.draftID, field)
	if err != nil {
		return gpp.ResolvedSecret{}, err
	}
	return gpp.ResolvedSecret{
		Text:    pt,
		Version: fmt.Sprintf("%d", meta.Version),
	}, nil
}

func (p *draftSecretProvider) GetLogin(ctx context.Context, _ string, field string) (gpp.ResolvedLogin, error) {
	pt, meta, err := p.store.GetDraftSecret(ctx, p.draftID, field)
	if err != nil {
		return gpp.ResolvedLogin{}, err
	}
	user := ""
	if uBytes, _, uerr := p.store.GetDraftSecret(ctx, p.draftID, "/credentials/user"); uerr == nil {
		user = string(uBytes)
		vault.ZeroBytes(uBytes)
	} else {
		if !errors.Is(uerr, store.ErrNotFound) {
			vault.ZeroBytes(pt)
			return gpp.ResolvedLogin{}, uerr
		}
		d, err := p.store.GetConnectionDraft(ctx, p.draftID)
		if err != nil {
			vault.ZeroBytes(pt)
			return gpp.ResolvedLogin{}, err
		}
		user = extractConfigUsername(d.ConfigJSON)
	}
	return gpp.ResolvedLogin{
		Username: user,
		Password: pt,
		Version:  fmt.Sprintf("%d", meta.Version),
	}, nil
}

func (p *draftSecretProvider) GetMeta(ctx context.Context, _ string, field string) (gpp.SecretMetaResult, error) {
	meta, err := p.store.GetDraftSecretMeta(ctx, p.draftID, field)
	if errors.Is(err, store.ErrNotFound) {
		return gpp.SecretMetaResult{Set: false}, nil
	}
	if err != nil {
		return gpp.SecretMetaResult{}, err
	}
	return gpp.SecretMetaResult{
		Set:     true,
		Source:  meta.Source,
		Version: fmt.Sprintf("%d", meta.Version),
	}, nil
}

func (e *Engine) extMCPSecretResolver(conn store.Connection) extmcp.SecretResolver {
	return extmcp.SecretResolverFunc(func(ctx context.Context, field string) ([]byte, error) {
		pt, _, err := e.store.GetSecret(ctx, conn, normalizePointer(field))
		if err != nil {
			return nil, err
		}
		learnConnectionSecret(conn.Name, conn.Type, conn.ConfigJSON, pt)
		return pt, nil
	})
}

func extractConfigUsername(raw json.RawMessage) string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	if cred, ok := m["credentials"].(map[string]any); ok {
		for _, k := range []string{"user", "username"} {
			if s, ok := cred[k].(string); ok && s != "" {
				return s
			}
		}
	}
	if s, ok := m["user"].(string); ok {
		return s
	}
	return ""
}
