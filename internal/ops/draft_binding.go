package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/store"
)

// A connection draft is bound to what the person approved and to the settings its
// secrets were imported for:
//
//   - The change request for a draft records a digest of the draft as the approval
//     shows it: name, type, environment, settings and the version of every secret.
//     GRAI commits the draft only while it still has that digest.
//   - While a change request for a draft waits for the person, the model can neither
//     change nor test the draft. A change by the person declines the request instead,
//     so the person sees a new one when the draft is committed again. While a request
//     is being carried out, nobody can change the draft.
//   - When the model, or a connection string that is imported, changes a setting that can
//     decide where the connection goes or as whom it signs in, the secrets imported into
//     the draft before are removed (see settingsOutsideScope). A test or an import writes
//     only over the settings it started from, and an import saves its secrets and settings
//     in one step, so neither pairs secrets with settings they were not meant for.
//   - A draft never replaces an existing connection: the person changes a connection
//     on its page in GRAI, where its stored secrets and tool modes are shown.

// draftDigest identifies a draft as an approval shows it.
func (e *Engine) draftDigest(ctx context.Context, d store.ConnectionDraft) (string, error) {
	metas, err := e.store.ListDraftSecretMetas(ctx, d.ID)
	if err != nil {
		return "", err
	}
	raw := []byte(d.ConfigJSON)
	if len(raw) == 0 {
		raw = []byte(`{}`)
	}
	cfg, err := canonical.DecodeValue(raw)
	if err != nil {
		return "", err
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].Field < metas[j].Field })
	secrets := make([]any, 0, len(metas))
	for _, m := range metas {
		secrets = append(secrets, map[string]any{
			"field":     m.Field,
			"version":   m.Version,
			"source":    m.Source,
			"updatedAt": m.UpdatedAt,
		})
	}
	return canonical.SHA256Hex(map[string]any{
		"name":    d.Name,
		"type":    d.Type,
		"env":     d.Env,
		"config":  cfg,
		"secrets": secrets,
	})
}

// holdDraft lets a draft change only while no change request for it is open. The model
// is refused while a request waits for the person; a change by the person declines the
// waiting request. Nobody may change a draft while its request is being carried out.
// what says what the caller wanted to do, such as "change the draft".
func (e *Engine) holdDraft(ctx context.Context, d store.ConnectionDraft, byPerson bool, what string) error {
	open, err := e.store.ListOpenApprovalsForDraft(ctx, d.ID)
	if err != nil {
		return err
	}
	if len(open) == 0 {
		return nil
	}
	for _, ap := range open {
		if ap.Status == store.ApprovalStatusRunning {
			return fmt.Errorf("%w: connection draft %s is being committed now; %s after that finishes", ErrDraftAwaitingApproval, d.ID, what)
		}
	}
	if !byPerson {
		return fmt.Errorf("%w: connection draft %s waits for the person's decision on approval %s, which covers the draft as it is now. Wait for the decision, or ask the person to decline it in GRAI, before you %s", ErrDraftAwaitingApproval, d.ID, open[0].Handle, what)
	}
	for _, ap := range open {
		if _, err := e.approvals.Decide(ctx, approval.DecideRequest{
			ID:         ap.ID,
			Action:     approval.DecisionDeny,
			Via:        "app",
			ResolvedBy: "local-user",
			Comment:    "The draft changed after this approval was requested. Commit it again to ask for a new approval.",
		}); errors.Is(err, approval.ErrExpired) {
			continue
		} else if err != nil {
			return fmt.Errorf("%w: approval %s for connection draft %s could not be declined, so the draft was not changed: %v", ErrDraftAwaitingApproval, ap.Handle, d.ID, err)
		}
		e.notifyApproval(ap.ID, ap.Handle)
	}
	return nil
}

// refuseExistingConnection refuses a draft whose name belongs to a connection: committing
// it would replace that connection, keep its stored secrets and reset its tool modes.
func (e *Engine) refuseExistingConnection(ctx context.Context, name string) error {
	_, err := e.store.GetConnectionByName(ctx, name)
	switch {
	case err == nil:
		return fmt.Errorf("%w: a connection named %q already exists. Choose another name; the person changes an existing connection on its page in GRAI", ErrInvalidInput, name)
	case errors.Is(err, store.ErrNotFound):
		return nil
	default:
		return err
	}
}

// scopeSettings only narrow what a connection reads, or how much, on the same server
// and as the same identity: the model may change them and keep the secrets the person
// imported. Every other setting may decide where the connection goes, as whom it signs
// in, what runs, or how it checks that it reached the right server. Names are compared
// under Unicode case folding.
var scopeSettings = func() map[string]bool {
	m := map[string]bool{}
	for _, name := range []string{
		"database", "databases", "schema", "schemas", "defaultSchema", "catalog", "catalogs",
		"keyspace", "keyspaces", "namespace", "collections", "tables", "testTables", "datasets",
		"buckets", "containers", "indexes", "logGroups", "warehouse", "warehouseId", "workgroup",
		"readPreference", "readConsistency", "consistency", "consistentReads", "timezone",
		"poolSize", "threads", "connectionsPerNode", "keepaliveSeconds",
	} {
		m[foldKey(name)] = true
	}
	return m
}()

var (
	limitPrefix     = foldKey("max")
	timeoutSuffixes = []string{foldKey("TimeoutMs"), foldKey("TimeoutSeconds")}
)

// scopeSetting says whether the model may change a setting and keep imported secrets:
// a scope setting, a limit (max…) or a timeout.
func scopeSetting(name string) bool {
	k := foldKey(name)
	if scopeSettings[k] || strings.HasPrefix(k, limitPrefix) {
		return true
	}
	for _, suffix := range timeoutSuffixes {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// settingsOutsideScope lists, as paths such as sshTunnel/host, the settings that differ
// between two configurations and are not scope settings. Sections are compared setting
// by setting, also when one of them is new or removed. A setting counts as scope only
// where the connector's schema declares it by that exact name (connection/database), so
// an entry of a free-form map such as env or headers never does, and only while its old
// and new values are plain values: an object under a scope name may hold anything. An
// empty section that appears or goes away always counts, since its presence alone may
// matter. Without a schema nothing is scope.
func settingsOutsideScope(schema, before, after map[string]any) []string {
	var out []string
	var walk func(nodes []map[string]any, prefix string, a, b map[string]any, depth int)
	walk = func(nodes []map[string]any, prefix string, a, b map[string]any, depth int) {
		if depth > 32 {
			out = append(out, prefix)
			return
		}
		nodes, complete := expandSchemaNodes(schema, nodes)
		if !complete {
			nodes = nil
		}
		keys := make(map[string]bool, len(a)+len(b))
		for k := range a {
			keys[k] = true
		}
		for k := range b {
			keys[k] = true
		}
		for k := range keys {
			path := k
			if prefix != "" {
				path = prefix + "/" + k
			}
			var declared []map[string]any
			for _, n := range nodes {
				if props, ok := n["properties"].(map[string]any); ok {
					if c, ok := props[k].(map[string]any); ok {
						declared = append(declared, c)
					}
				}
			}
			av, inA := a[k]
			bv, inB := b[k]
			am, aIsMap := av.(map[string]any)
			bm, bIsMap := bv.(map[string]any)
			switch {
			case (aIsMap || !inA) && (bIsMap || !inB):
				if inA != inB && len(am) == 0 && len(bm) == 0 {
					out = append(out, path)
					continue
				}
				walk(declared, path, am, bm, depth+1)
			case reflect.DeepEqual(av, bv):
			case len(declared) == 0 || !scopeSetting(k) || !plainValue(av) || !plainValue(bv):
				out = append(out, path)
			}
		}
	}
	var root []map[string]any
	if len(schema) > 0 {
		root = []map[string]any{schema}
	}
	walk(root, "", before, after, 0)
	sort.Strings(out)
	return out
}

// plainValue says whether a JSON value is a scalar or a list of scalars.
func plainValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	if k := rv.Kind(); k == reflect.Slice || k == reflect.Array {
		for i := 0; i < rv.Len(); i++ {
			if item := rv.Index(i).Interface(); item != nil && !scalarKind(reflect.ValueOf(item).Kind()) {
				return false
			}
		}
		return true
	}
	return scalarKind(rv.Kind())
}

func scalarKind(k reflect.Kind) bool {
	switch k {
	case reflect.String, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return true
	}
	return false
}

// dropSecretsOnRetarget removes the secrets the person imported into a draft when the
// model changes a setting outside scope, and returns a notice for the model. It runs
// before the new settings are saved, so a failure never leaves the old secrets with
// the new settings.
func (e *Engine) dropSecretsOnRetarget(ctx context.Context, d *store.ConnectionDraft, before, after map[string]any) (string, error) {
	moved := e.retargetedSettings(d.Type, before, after)
	if len(moved) == 0 {
		return "", nil
	}
	n, err := e.store.DeleteDraftSecrets(ctx, d.ID)
	if writeFailure(err) != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	d.SecretFieldsJSON = json.RawMessage(`[]`)
	return fmt.Sprintf("GRAI removed the %d secret(s) the person imported into this draft: %s can change where the connection goes, and the secrets were imported for the earlier settings. Ask the person to import them again.", n, shortList(moved)), nil
}

// saveDraftSecrets saves imported secrets together with config, the settings they belong to,
// over the settings of d that the import started from. If config goes elsewhere, the secrets
// the draft had before are removed in the same step, and notice names them. If the draft's
// settings changed meanwhile, the secrets belong to settings the draft no longer has: GRAI
// saves nothing and asks for the import again. fields lists the secrets the draft has now.
func (e *Engine) saveDraftSecrets(ctx context.Context, d store.ConnectionDraft, config json.RawMessage, secrets map[string][]byte, source string, metadata json.RawMessage) (fields []string, notice string, err error) {
	// Both sides are read from JSON, where a port is the same number wherever it came from.
	var before, after map[string]any
	_ = json.Unmarshal(d.ConfigJSON, &before)
	if err := json.Unmarshal(config, &after); err != nil {
		return nil, "", err
	}
	fillDefaultPort(d.Type, before)
	fillDefaultPort(d.Type, after)
	moved := e.retargetedSettings(d.Type, before, after)
	fields, removed, ok, err := e.store.ImportDraftSecrets(ctx, store.DraftImport{
		DraftID:  d.ID,
		Expected: d.ConfigJSON,
		Config:   config,
		Type:     d.Type,
		Secrets:  secrets,
		Source:   source,
		Metadata: metadata,
		Replace:  len(moved) > 0,
	})
	if writeFailure(err) != nil {
		return nil, "", err
	}
	if !ok {
		if _, err := e.store.GetConnectionDraft(ctx, d.ID); err != nil {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("%w: connection draft %s changed while the secret was imported, so GRAI did not save the secret; check the draft and import it again", ErrDraftAwaitingApproval, d.ID)
	}
	if len(removed) > 0 {
		notice = fmt.Sprintf("GRAI removed %s from this draft: the connection string changed %s, which can change where the connection goes, and the removed secrets were imported for the earlier settings. If the connection still needs them, ask the person to import them again.", strings.Join(removed, ", "), shortList(moved))
	}
	return fields, notice, nil
}

// defaultPorts are the ports the connectors use for a connection that names none.
var defaultPorts = map[string]any{"postgres": 5432.0, "mysql": 3306.0, "redis": 6379.0, "mongodb": 27017.0, "sqlserver": 1433.0}

// fillDefaultPort names the port of a connection to a host that names none, for a
// comparison: every connection string that GRAI reads fills in the port.
func fillDefaultPort(connType string, cfg map[string]any) {
	conn, _ := cfg["connection"].(map[string]any)
	if port, ok := defaultPorts[connType]; ok && conn["host"] != nil && conn["port"] == nil {
		conn["port"] = port
	}
}

// retargetedSettings lists the settings outside scope that differ between two
// configurations of a connector.
func (e *Engine) retargetedSettings(connType string, before, after map[string]any) []string {
	var schema map[string]any
	if resp, err := e.GetConnectorSchema(connType); err == nil {
		schema = resp.Schema
	}
	return settingsOutsideScope(schema, before, after)
}

// shortList names at most five settings.
func shortList(settings []string) string {
	if len(settings) > 5 {
		return strings.Join(settings[:5], ", ") + fmt.Sprintf(", %d more", len(settings)-5)
	}
	return strings.Join(settings, ", ")
}
