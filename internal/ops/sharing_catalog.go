package ops

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
)

func (e *Engine) SharingEndpoints(ctx context.Context) ([]teams.Endpoint, error) {
	endpoints, _, err := e.sharingCatalog(ctx)
	return endpoints, err
}

// GRAI's single endpoint can contain production and non-production
// connections. Split it by environment before the user selects tools.
func (e *Engine) sharingCatalog(ctx context.Context) ([]teams.Endpoint, map[string]string, error) {
	ep, err := e.store.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil || !store.VerifyEndpoint(e.vault, ep) || !e.store.IntegrityStatus().OK {
		return nil, nil, ErrAccessDenied
	}
	if !ep.Enabled {
		return []teams.Endpoint{}, nil, nil
	}
	conns, err := e.store.ListConnections(ctx)
	if err != nil {
		return nil, nil, err
	}
	byID := map[string]store.Connection{}
	for _, c := range conns {
		if c.Enabled && store.VerifyConnection(e.vault, c) {
			byID[c.ID] = c
		}
	}
	pairs, err := e.store.ListToolPairs(ctx, ep.ID)
	if err != nil {
		return nil, nil, err
	}
	bindings := map[string]string{}
	grouped := map[string][]teams.Tool{}
	for _, p := range pairs {
		c, ok := byID[p.ConnectionID]
		if !ok || teams.Rank(p.Mode) == 0 || !store.VerifyToolPair(e.vault, p) {
			continue
		}
		td := e.resolveToolDefForPair(c, p)
		if len(td.InputSchema) == 0 {
			continue
		}
		if c.Type == "mcp-server" {
			snap, ok := reviewedTool(p)
			if !ok || !snap.UI.ModelVisible() {
				continue
			}
		} else if !sameDefinition(td, p.DefinitionHash) {
			continue
		}
		if ep.ReadOnly && policy.ClampReadOnly(td, gpp.Mode(p.Mode)) == gpp.ModeOff {
			continue
		}
		env := string(gpp.ParseEnv(c.Env))
		mode := p.Mode
		if mode == "BYPASS" && (env == "prod" || td.RequiresHumanApproval()) {
			mode = "APPROVAL"
		}
		schema, _, err := e.masker.TreeJSON(td.InputSchema, nil, mask.SecretsOnly)
		if err != nil {
			continue
		}
		t := teams.Tool{Connection: c.Name, Type: c.Type, Tool: p.ToolName, Mode: mode,
			ReadOnlyAllowed: td.ReadOnlyModeAllowed(), Description: e.masker.Text(td.Description, nil, mask.SecretsOnly).Text,
			InputSchema: schema, Mutating: td.Nature != gpp.NatureRead}
		grouped[env] = append(grouped[env], t)
		bindings[pairKey(c.Name, p.ToolName)] = binding(c, p)
	}
	out := []teams.Endpoint{}
	for _, env := range []string{"dev", "stage", "prod"} {
		if tools := grouped[env]; len(tools) > 0 {
			out = append(out, teams.Endpoint{Slug: "grai-" + env, Env: env, Tools: tools})
		}
	}
	return out, bindings, nil
}

// rewordedTools maps the hash of a definition that GRAI 0.7.7 and older kept with a
// connection to the hash of the definition that replaced it. Only texts changed between the
// two: what the tool does, takes and returns is the same. GRAI keeps a hash when a
// connection is added and never renews it, so without this the tool would leave every share.
// Both ends are pinned: any later change of the tool takes it out of the shares again.
var rewordedTools = map[string]string{
	// ssh_logs_read and ssh_logs_search promised grep, head and tail commands on the server.
	"0b596e7930d92280759bb11473d1404c0aa70a46153a44f16073b2b8bd8e207a": "71e47fd18a0dd5aa839724b0db3d803eb47f5a7ef54b70d92fbdb371623f18ba",
	"2e467c8e580773a8a72497caea2ae2bea6e77121146aec6c9bb9cba038c8a153": "9ad955de29894f154043c010323ec91564b4a17a0a3fdbee0e2d14eaf9be2bcd",
}

// sameDefinition reports whether td is the definition whose hash GRAI kept when the person
// added the connection, or the one that replaced only its texts.
func sameDefinition(td gpp.ToolDefinition, kept string) bool {
	hash, err := gpp.DefinitionHash(td)
	return err == nil && (hash == kept || hash == rewordedTools[kept])
}

func binding(c store.Connection, p store.ToolPair) string {
	// A change of target must not silently move a grant to another database
	// or upstream server. A local mode change still takes effect immediately.
	return c.ID + "\x00" + p.ID + "\x00" + p.DefinitionHash + "\x00" + canonical.SHA256Bytes(c.ConfigJSON)
}

func (e *Engine) prepareOffer(ctx context.Context, account *teams.Account, a *teams.Action) (teams.Share, pinnedShare, error) {
	var x teams.Share
	pin := pinnedShare{Bindings: map[string]string{}}
	if len(a.Tools) == 0 || len(a.Tools) > 256 {
		return x, pin, ErrInvalidInput
	}
	endpoints, bindings, err := e.sharingCatalog(ctx)
	if err != nil {
		return x, pin, err
	}
	allowed := map[string]teams.Tool{}
	for _, ep := range endpoints {
		if ep.Slug == a.Endpoint {
			x.Env = ep.Env
			for _, t := range ep.Tools {
				allowed[pairKey(t.Connection, t.Tool)] = t
			}
		}
	}
	for i, pick := range a.Tools {
		key := pairKey(pick.Connection, pick.Tool)
		t, ok := allowed[key]
		t.Ceiling = pick.Ceiling
		if !ok || !t.ValidCeiling(x.Env) {
			return x, pin, ErrAccessDenied
		}
		a.Tools[i] = t
		pin.Bindings[key] = bindings[key]
		delete(allowed, key)
	}
	x.Company, x.Host, x.Device, x.Title, x.Recipient = a.Company, account.Email, account.Device, a.Title, strings.ToLower(strings.TrimSpace(a.Recipient))
	x.Endpoint, x.Tools, x.ExpiresAt = a.Endpoint, a.Tools, a.ExpiresAt.Truncate(time.Second).UTC()
	return x, pin, nil
}

type sharedCall struct {
	Connection string
	Tool       string
	Arguments  json.RawMessage
	ReadOnly   bool
}

func (e *Engine) CallSharedTool(ctx context.Context, endpoint, connection, tool string, arguments json.RawMessage, readOnly bool, clientName string) (json.RawMessage, error) {
	return e.callSharedTool(ctx, endpoint, connection, tool, arguments, readOnly, clientName, false)
}

func (e *Engine) callSharedTool(ctx context.Context, endpoint, connection, tool string, arguments json.RawMessage, readOnly bool, clientName string, approved bool) (json.RawMessage, error) {
	args, err := checkToolArguments(arguments)
	if err != nil {
		return nil, err
	}
	session := e.sharing.current.Load()
	if session == nil {
		return nil, teams.ErrSession
	}
	tools, err := e.SharedTools(ctx)
	if err != nil {
		return nil, err
	}
	_, ep, err := e.clientGrant(ctx, clientName, store.DefaultEndpointSlug, clientSeenEvery)
	if err != nil || session != e.sharing.current.Load() || !e.store.IntegrityStatus().OK {
		return nil, ErrAccessDenied
	}
	readOnly = readOnly || ep.ReadOnly
	for _, t := range tools {
		if t.Endpoint != endpoint || t.Connection != connection || t.Tool != tool {
			continue
		}
		if readOnly && (t.Mutating || t.Mode != "FORWARD") {
			return nil, ErrAccessDenied
		}
		switch t.Mode {
		case "APPROVAL":
			if !approved {
				return e.askForward(ctx, t, args, readOnly, clientName)
			}
		case "FORWARD":
			if approved {
				return nil, ErrAccessDenied
			}
		default:
			return nil, ErrAccessDenied
		}
		raw, err := json.Marshal(sharedCall{connection, tool, args, readOnly})
		if err != nil {
			return nil, err
		}
		result, err := session.Account.Call(ctx, endpoint, session.Pins[endpoint].Peer, raw)
		if err != nil {
			return nil, err
		}
		if session != e.sharing.current.Load() {
			return nil, teams.ErrUnavailable
		}
		var decoded gpp.ToolResult
		if json.Unmarshal(result, &decoded) != nil || decoded.Content == nil {
			return nil, teams.ErrUnavailable
		}
		safe := publicSharedResult(decoded)
		return json.Marshal(e.masker.Result(safe, nil, mask.SecretsOnly).Result)
	}
	return nil, teams.ErrUnavailable
}
