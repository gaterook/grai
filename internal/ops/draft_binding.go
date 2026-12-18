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
//   - When the model changes a setting that can decide where the connection goes or as
//     whom it signs in, the secrets the person imported into the draft are removed (see
//     settingsOutsideScope). A test or an import writes only over the settings it
//     started from, so it never pairs secrets with settings they were not meant for.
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
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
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
	var schema map[string]any
	if resp, err := e.GetConnectorSchema(d.Type); err == nil {
		schema = resp.Schema
	}
	moved := settingsOutsideScope(schema, before, after)
	if len(moved) == 0 {
		return "", nil
	}
	n, err := e.store.DeleteDraftSecrets(ctx, d.ID)
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	d.SecretFieldsJSON = json.RawMessage(`[]`)
	shown := moved
	if len(shown) > 5 {
		shown = append(append([]string{}, moved[:5]...), fmt.Sprintf("%d more", len(moved)-5))
	}
	return fmt.Sprintf("GRAI removed the %d secret(s) the person imported into this draft: %s can change where the connection goes, and the secrets were imported for the earlier settings. Ask the person to import them again.", n, strings.Join(shown, ", ")), nil
}

// recordDraftSecrets records a secret import over the settings it started from. If the
// draft's settings changed while the secret was imported, the secrets belong to settings
// the draft no longer has: GRAI removes them and asks for the import again.
func (e *Engine) recordDraftSecrets(ctx context.Context, d store.ConnectionDraft, startConfig, config, secretFields json.RawMessage) error {
	ok, err := e.store.UpdateImportedConnectionDraft(ctx, d.ID, startConfig, config, d.Type, secretFields)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	if _, err := e.store.DeleteDraftSecrets(ctx, d.ID); err != nil {
		return err
	}
	return fmt.Errorf("%w: connection draft %s changed while the secret was imported, so GRAI kept none of its secrets; check the draft and import them again", ErrDraftAwaitingApproval, d.ID)
}
