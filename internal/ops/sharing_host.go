package ops

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
)

const hostApprovalRule = "sharing.host."

// A signed-in daemon keeps an outbound signaling wait open. Only a pinned
// device can start a temporary data channel. The same limit covers setup,
// execution and waits for a person.
func (e *Engine) listenSharing(account *teams.Account) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &e.sharing
	r.cancel = cancel
	r.workers.Go(func() {
		slots := make(chan struct{}, 8)
		seen := map[string]time.Time{}
		delay := time.Second
		for ctx.Err() == nil {
			// Never dequeue a call while all workers are in use.
			select {
			case <-ctx.Done():
				return
			case slots <- struct{}{}:
			}
			envelope, err := account.Poll(ctx)
			<-slots
			if errors.Is(err, teams.ErrSession) {
				r.edit.Lock()
				if s := r.current.Load(); s != nil && s.Account == account {
					_ = e.clearSharing()
				}
				r.edit.Unlock()
				return
			}
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				delay = min(delay*2, 30*time.Second)
				continue
			}
			delay = time.Second
			if envelope.ID == "" {
				continue
			}
			session := r.current.Load()
			if session == nil || session.Account != account {
				return
			}
			pin, ok := session.Pins[envelope.Share]
			if !ok || pin.Peer == "" || pin.Paused || len(pin.Bindings) == 0 {
				continue
			}
			direction := "call"
			if envelope.Signal {
				direction = "offer"
			}
			msg, err := account.Open(pin.Peer, direction, envelope)
			if err != nil {
				continue
			}
			now := time.Now()
			for id, expiry := range seen {
				if now.After(expiry) {
					delete(seen, id)
				}
			}
			if _, dup := seen[msg.ID]; dup || len(seen) >= 4096 {
				continue
			}
			seen[msg.ID] = now.Add(90 * time.Second)
			select {
			case <-ctx.Done():
				return
			case slots <- struct{}{}:
			}
			r.active.Add(1)
			r.workers.Go(func() {
				defer r.active.Add(-1)
				defer func() { <-slots }()
				run, stop := context.WithTimeout(ctx, 115*time.Second)
				defer stop()
				if envelope.Signal {
					account.ServePeer(run, pin.Peer, msg, e.serveSharedCall)
					return
				}
				result := e.serveSharedCall(run, msg)
				_ = account.Reply(ctx, pin.Peer, msg, result)
			})
		}
	})
}

type sharedHost struct {
	id        string
	callID    string
	binding   string
	ceiling   gpp.Mode
	recipient string
}

func (e *Engine) hostPermission(ctx context.Context, id, callID, connection, tool string) (*sharedHost, error) {
	session := e.sharing.current.Load()
	if session == nil || !e.store.IntegrityStatus().OK {
		return nil, teams.ErrUnavailable
	}
	x, err := session.Account.CheckCall(ctx, callID, id)
	live, found := e.sharing.hostCalls.Load([2]string{id, callID})
	if err != nil || !found || live.(context.Context).Err() != nil || !session.permits(x, true) || session != e.sharing.current.Load() {
		return nil, teams.ErrUnavailable
	}
	for _, t := range x.Tools {
		if t.Connection != connection || t.Tool != tool || !t.ValidCeiling(x.Env) {
			continue
		}
		c, err := e.resolveConnection(ctx, connection)
		if err != nil || c.Name != connection || !c.Enabled || !store.VerifyConnection(e.vault, c) || c.Type != t.Type || string(gpp.ParseEnv(c.Env)) != x.Env {
			return nil, teams.ErrUnavailable
		}
		p, err := e.store.GetToolPair(ctx, store.DefaultEndpointID, c.ID, tool)
		key := session.Pins[id].Bindings[pairKey(connection, tool)]
		if err != nil || !store.VerifyToolPair(e.vault, p) || teams.Rank(p.Mode) == 0 || key != binding(c, p) {
			return nil, teams.ErrUnavailable
		}
		if c.Type != "mcp-server" {
			hash, err := gpp.DefinitionHash(e.lookupToolDef(c.Type, tool))
			if err != nil || hash != p.DefinitionHash {
				return nil, teams.ErrUnavailable
			}
		}
		return &sharedHost{id, callID, key, gpp.Mode(t.Ceiling), x.Recipient}, nil
	}
	return nil, teams.ErrUnavailable
}

func (e *Engine) recheckShare(ctx context.Context, h *sharedHost, c store.Connection, p store.ToolPair, previous func() error) func() error {
	if h == nil {
		return previous
	}
	return func() error {
		current, err := e.hostPermission(ctx, h.id, h.callID, c.Name, p.ToolName)
		if err != nil || *current != *h || h.binding != binding(c, p) {
			return teams.ErrUnavailable
		}
		if previous != nil {
			return previous()
		}
		return nil
	}
}

func sharedFailure(text string) json.RawMessage {
	data, _ := json.Marshal(gpp.ToolResult{IsError: true, Content: []gpp.Content{gpp.TextContent(text)}})
	return data
}

func (e *Engine) serveSharedCall(ctx context.Context, msg teams.Message) json.RawMessage {
	denied := sharedFailure("The host declined this call or access has changed.")
	leave, ok := e.enterCall()
	if !ok {
		return sharedFailure("GRAI on the host is restarting to update itself. The call did not run. Try again in a minute.")
	}
	defer leave()
	key := [2]string{msg.Share, msg.ID}
	if _, exists := e.sharing.hostCalls.LoadOrStore(key, ctx); exists {
		return denied
	}
	defer e.sharing.hostCalls.Delete(key)
	var call sharedCall
	if json.Unmarshal(msg.Payload, &call) != nil {
		return denied
	}
	h, err := e.hostPermission(ctx, msg.Share, msg.ID, call.Connection, call.Tool)
	if err != nil {
		return denied
	}
	req := ToolCallRequest{ClientName: "Share " + h.id + " " + h.recipient, Connection: call.Connection, ToolName: call.Tool, Arguments: call.Arguments, ReadOnlyCall: call.ReadOnly}
	response, err := e.callTool(ctx, req, h)
	if err != nil {
		return denied
	}
	var result gpp.ToolResult
	switch {
	case response.Status == "ok" && response.Result != nil:
		result = *response.Result
	case response.Status == "pending" && response.Approval != nil:
		ap := *response.Approval
		for !ap.Status.IsTerminal() && ctx.Err() == nil {
			ap, err = e.WaitApproval(ctx, ap.ID, 10)
			if err != nil {
				return sharedFailure("The host could not confirm the outcome. Check host activity before retrying.")
			}
		}
		if !ap.Status.IsTerminal() || ap.OutcomeUnknown {
			return sharedFailure("The host could not confirm the outcome. Check host activity before retrying.")
		}
		if ap.Status != store.ApprovalStatusCompleted || !store.VerifyApproval(e.vault, ap) || ap.RuleID != h.rule() || json.Unmarshal(ap.ResultJSON, &result) != nil {
			return denied
		}
	default:
		return denied
	}
	// Only the model-facing result leaves the host. Never send the action
	// preview, approval handle, review URL, worker metadata or underlying error.
	raw, err := json.Marshal(publicSharedResult(result))
	if err != nil || len(raw) > 5<<20 {
		return sharedFailure("The result exceeds the sharing limit.")
	}
	return raw
}

// Recheck the grant before dispatching a host approval, including after
// daemon restarts. The rule is part of the authenticated approval row.
func (e *Engine) approvedHost(ctx context.Context, ap store.Approval) (*sharedHost, error) {
	id, shared := strings.CutPrefix(ap.RuleID, hostApprovalRule)
	if !shared {
		return nil, nil
	}
	share, call, ok := strings.Cut(id, ".")
	if !ok {
		return nil, teams.ErrUnavailable
	}
	return e.hostPermission(ctx, share, call, ap.ConnectionName, ap.ToolName)
}

func publicSharedResult(result gpp.ToolResult) gpp.ToolResult {
	for i := range result.Content {
		result.Content[i].Meta = nil
	}
	return gpp.ToolResult{Content: result.Content, StructuredContent: result.StructuredContent, IsError: result.IsError, Truncated: result.Truncated}
}

func (h *sharedHost) rule() string { return hostApprovalRule + h.id + "." + h.callID }
