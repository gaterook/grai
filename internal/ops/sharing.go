package ops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/teams"
	"github.com/gaterook/grai/internal/vault"
)

// The remote directory can narrow a grant but cannot add tools, change the
// peer or retarget an existing grant to a newly created local connection.
type pinnedShare struct {
	Digest   string
	Peer     string
	Bindings map[string]string
	Paused   bool
}

type sharingSession struct {
	Account *teams.Account
	Pins    map[string]pinnedShare
	Modes   map[string]string
}

type sharingRuntime struct {
	hostCalls sync.Map // [share, call] -> live host context, never restored
	edit      sync.Mutex
	current   atomic.Pointer[sharingSession]
	cancel    context.CancelFunc
	workers   sync.WaitGroup
	closed    bool
	// active counts the shared calls and data channels in progress. codeSent is
	// when a person last asked for a sign-in code they have not used yet.
	active   atomic.Int64
	codeSent atomic.Pointer[time.Time]
}

const sharingKey = "sharing.session.v1"

func shareOwner() vault.SecretOwner {
	return vault.SecretOwner{Kind: vault.SecretOwnerSharing, ID: "company"}
}

func (e *Engine) saveSharing(ctx context.Context, session *sharingSession) error {
	var data string
	if session != nil {
		raw, err := json.Marshal(session)
		if err != nil {
			return err
		}
		defer vault.ZeroBytes(raw)
		ciphertext, err := e.vault.EncryptSecretFor(shareOwner(), "session", 1, raw)
		if err != nil {
			return err
		}
		data = base64.StdEncoding.EncodeToString(ciphertext)
	}
	if err := e.store.SetMeta(ctx, sharingKey, data); err != nil {
		return err
	}
	e.sharing.current.Store(session)
	return nil
}

func (e *Engine) restoreSharing() {
	encoded, err := e.store.GetMeta(context.Background(), sharingKey)
	if err != nil || encoded == "" {
		return
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return
	}
	raw, err := e.vault.DecryptSecretFor(shareOwner(), "session", 1, blob)
	if err != nil {
		return
	}
	defer vault.ZeroBytes(raw)
	var session sharingSession
	if json.Unmarshal(raw, &session) != nil || session.Account == nil || session.Pins == nil || session.Modes == nil {
		return
	}
	e.sharing.current.Store(&session)
	e.listenSharing(session.Account)
}

func (r *sharingRuntime) stop() {
	r.edit.Lock()
	r.closed = true
	r.current.Store(nil)
	if r.cancel != nil {
		r.cancel()
	}
	r.edit.Unlock()
	r.workers.Wait()
}

func (e *Engine) SharingActive() bool { return e.sharing.current.Load() != nil }

func (e *Engine) SharingCode(ctx context.Context, in teams.SignIn) error {
	if e.SharingActive() {
		return ErrAccessDenied
	}
	if err := teams.SendCode(ctx, in); err != nil {
		return err
	}
	now := time.Now()
	e.sharing.codeSent.Store(&now)
	return nil
}

func (e *Engine) SharingLogin(ctx context.Context, in teams.SignIn) error {
	r := &e.sharing
	r.edit.Lock()
	defer r.edit.Unlock()
	if r.closed || e.SharingActive() {
		return ErrAccessDenied
	}
	a, err := teams.Login(ctx, in)
	if err != nil {
		return err
	}
	if err = e.saveSharing(ctx, &sharingSession{a, map[string]pinnedShare{}, map[string]string{}}); err != nil {
		_ = a.Logout(ctx)
		return err
	}
	r.codeSent.Store(nil)
	e.listenSharing(a)
	e.emitToolsChanged()
	return nil
}

func (e *Engine) SharingLogout(ctx context.Context) error {
	r := &e.sharing
	r.edit.Lock()
	defer r.edit.Unlock()
	session := r.current.Load()
	if session == nil {
		return nil
	}
	err := session.Account.Logout(ctx)
	if err != nil && !errors.Is(err, teams.ErrSession) {
		return err
	}
	return e.clearSharing()
}

// SharingForget disconnects an unreachable server locally. It cannot remove
// remote membership records or invalidate the remote token while offline.
func (e *Engine) SharingForget(ctx context.Context) error {
	e.sharing.edit.Lock()
	defer e.sharing.edit.Unlock()
	if e.sharing.closed {
		return ErrAccessDenied
	}
	return e.clearSharing()
}

func (e *Engine) clearSharing() error {
	if e.sharing.cancel != nil {
		e.sharing.cancel()
	}
	e.sharing.current.Store(nil)
	e.emitToolsChanged()
	return e.saveSharing(context.Background(), nil)
}

func (e *Engine) SharingStatus(ctx context.Context) (teams.Status, error) {
	session := e.sharing.current.Load()
	if session == nil {
		return teams.Status{}, nil
	}
	status, err := session.Account.Status(ctx)
	if errors.Is(err, teams.ErrSession) {
		e.sharing.edit.Lock()
		defer e.sharing.edit.Unlock()
		if e.sharing.current.Load() == session {
			return teams.Status{}, e.clearSharing()
		}
	}
	for i := range status.Shares {
		x := &status.Shares[i]
		x.Review = ""
		if session.permits(*x, x.Device == status.Device) {
			x.Route = session.Account.LastRoute(x.ID)
		}
		if x.State == "offered" && x.Recipient == status.Email && (x.Peer == "" || x.Peer == status.Device) {
			x.Review = digestShare(*x)
		}
	}
	return status, err
}

func digestShare(s teams.Share) string {
	s.Peer, s.State, s.Online, s.Review, s.Route = "", "", false, "", ""
	raw, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	return canonical.SHA256Bytes(raw)
}

func findShare(status teams.Status, id string) (teams.Share, error) {
	for _, x := range status.Shares {
		if x.ID == id && x.ExpiresAt.After(time.Now()) && x.State != "revoked" {
			return x, nil
		}
	}
	return teams.Share{}, teams.ErrUnavailable
}

func (session *sharingSession) permits(x teams.Share, hosting bool) bool {
	pin, ok := session.Pins[x.ID]
	if !ok || pin.Paused || pin.Digest == "" || pin.Digest != digestShare(x) || x.State != "active" || !x.ExpiresAt.After(time.Now()) {
		return false
	}
	if hosting {
		return x.Host == session.Account.Email && x.Device == session.Account.Device && pin.Peer != "" && x.Peer == pin.Peer
	}
	return x.Recipient == session.Account.Email && x.Peer == session.Account.Device && x.Device == pin.Peer
}

// A published device is scoped to one group and email. A changed or expired
// key requires the host to review a new offer, never an automatic substitution.
func publishedDevice(state teams.Status, offer teams.Share, peer string) bool {
	for _, group := range state.Companies {
		if group.ID != offer.Company || (group.Role != "admin" && group.Role != "host") {
			continue
		}
		for _, member := range group.Members {
			if !member.Pending && member.Email == offer.Recipient && member.Device == peer {
				return true
			}
		}
	}
	return false
}

// Only enable local approvals for the exact offer the recipient reviewed.
// A legacy request without an explicit opt-in still starts with all tools off.
func (next *sharingSession) receiveOffer(a teams.Action, x teams.Share) (pinnedShare, error) {
	var pin pinnedShare
	if _, exists := next.Pins[x.ID]; exists || x.State != "offered" || x.Recipient != next.Account.Email ||
		x.Device == "" || x.Device != a.Device || len(x.Tools) == 0 {
		return pin, teams.ErrUnavailable
	}
	if (a.Kind == "accept" && x.Peer != next.Account.Device) || (a.Kind == "request" && x.Peer != "") {
		return pin, teams.ErrUnavailable
	}
	pin = pinnedShare{Digest: digestShare(x), Peer: x.Device}
	if a.Kind == "accept" || a.LocalApproval {
		if a.Review == "" || a.Review != pin.Digest {
			return pin, teams.ErrUnavailable
		}
		next.Modes = maps.Clone(next.Modes)
		for _, t := range x.Tools {
			next.Modes[modeKey(x.ID, t.Connection, t.Tool)] = "APPROVAL"
		}
	}
	return pin, nil
}

// SharingAction is called exclusively by the signed-in loopback UI. The
// browser selects pairs and ceilings. Definitions come from verified rows.
func (e *Engine) SharingAction(ctx context.Context, a teams.Action) error {
	r := &e.sharing
	r.edit.Lock()
	defer r.edit.Unlock()
	session := r.current.Load()
	if session == nil {
		return teams.ErrSession
	}
	next := *session
	next.Pins = maps.Clone(session.Pins)
	var pin pinnedShare
	var offer teams.Share
	var err error
	switch a.Kind {
	case "create-company", "join":
		if a.Device != "" && a.Device != session.Account.Device {
			return teams.ErrUnavailable
		}
	case "offer":
		offer, pin, err = e.prepareOffer(ctx, session.Account, &a)
		if err != nil {
			return err
		}
		if a.Peer != "" {
			state, err := session.Account.Status(ctx)
			if err != nil {
				return err
			}
			if !publishedDevice(state, offer, a.Peer) {
				return teams.ErrUnavailable
			}
			pin.Peer = a.Peer
		}
	case "accept", "request", "approve", "resume":
		state, err := session.Account.Status(ctx)
		if err != nil {
			return err
		}
		x, err := findShare(state, a.Share)
		if err != nil {
			return err
		}
		if a.Kind == "accept" || a.Kind == "request" {
			pin, err = next.receiveOffer(a, x)
			if err != nil {
				return err
			}
		} else {
			pin = next.Pins[a.Share]
			if x.Device != session.Account.Device || x.Peer == "" || pin.Digest != digestShare(x) {
				return teams.ErrUnavailable
			}
			if a.Kind == "approve" {
				if pin.Peer != "" || x.Peer != a.Peer || x.State != "requested" {
					return teams.ErrUnavailable
				}
				pin.Peer = x.Peer
			} else if x.State != "paused" || x.Peer != pin.Peer {
				return teams.ErrUnavailable
			}
			pin.Paused = false
		}
	}
	a.Review, a.LocalApproval = "", false
	id, err := session.Account.Change(ctx, a)
	if err != nil {
		return err
	}
	if a.Kind != "offer" && a.Share != "" && id != a.Share {
		return teams.ErrUnavailable
	}
	switch a.Kind {
	case "offer":
		if _, exists := next.Pins[id]; exists {
			return teams.ErrUnavailable
		}
		offer.ID = id
		pin.Digest = digestShare(offer)
		next.Pins[id] = pin
	case "accept", "request", "approve", "resume":
		next.Pins[id] = pin
	case "pause":
		pin = next.Pins[id]
		pin.Paused = true
		next.Pins[id] = pin
	case "revoke", "decline-share":
		delete(next.Pins, id)
		next.Modes = maps.Clone(session.Modes)
		maps.DeleteFunc(next.Modes, func(k, v string) bool { return strings.HasPrefix(k, id+"\x00") })
	default:
		return nil
	}
	if err = e.saveSharing(context.WithoutCancel(ctx), &next); err != nil {
		if a.Kind == "revoke" || a.Kind == "decline-share" || a.Kind == "pause" {
			r.current.Store(&next)
		}
		return err
	}
	e.emitToolsChanged()
	return nil
}

func pairKey(connection, tool string) string     { return connection + "\x00" + tool }
func modeKey(id, connection, tool string) string { return id + "\x00" + pairKey(connection, tool) }

func (e *Engine) SetSharedMode(ctx context.Context, id, connection, tool, mode string) error {
	if mode != "OFF" && mode != "FORWARD" && mode != "APPROVAL" {
		return ErrInvalidInput
	}
	r := &e.sharing
	r.edit.Lock()
	defer r.edit.Unlock()
	session := r.current.Load()
	if session == nil {
		return teams.ErrSession
	}
	tools, err := e.SharedTools(ctx)
	if err != nil {
		return err
	}
	for _, t := range tools {
		if t.Endpoint != id || t.Connection != connection || t.Tool != tool {
			continue
		}
		next := *session
		next.Modes = maps.Clone(session.Modes)
		next.Modes[modeKey(id, connection, tool)] = mode
		if err = e.saveSharing(ctx, &next); err != nil {
			return err
		}
		e.emitToolsChanged()
		return nil
	}
	return teams.ErrUnavailable
}

func (e *Engine) SharedTools(ctx context.Context) ([]teams.ReceivedTool, error) {
	session := e.sharing.current.Load()
	if session == nil {
		return nil, teams.ErrSession
	}
	state, err := session.Account.Status(ctx)
	if err != nil {
		return nil, err
	}
	if e.sharing.current.Load() != session {
		return nil, teams.ErrUnavailable
	}
	out := []teams.ReceivedTool{}
	for _, x := range state.Shares {
		if !session.permits(x, false) {
			continue
		}
		for _, t := range x.Tools {
			mode := session.Modes[modeKey(x.ID, t.Connection, t.Tool)]
			if mode == "" {
				mode = "OFF"
			}
			out = append(out, teams.ReceivedTool{Title: x.Title, Env: x.Env, Host: x.Host, Endpoint: x.ID, Connection: t.Connection, Tool: t.Tool, Description: t.Description, InputSchema: t.InputSchema, Mutating: t.Mutating, Mode: mode})
		}
	}
	return out, nil
}
