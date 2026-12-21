package ops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/inspect"
	"github.com/gaterook/grai/internal/store"
)

// An app's client grant is a label plus an off switch. The label attributes requests and
// activity to an app, and the person can turn a well-behaved app off. It is not access
// control: any program on this computer can connect under any name, an admitted one too.

// DefaultClientLabel is the label of an app that gave no name.
const DefaultClientLabel = "mcp-client"

// maxClientLabelRunes bounds a label.
const maxClientLabelRunes = 64

// reservedClientLabels are the labels GRAI's own channels use (the CLI, the person's page,
// the decisions they make). An MCP session never carries one of them, so no app can read
// or decline the CLI's requests, turn its grant off, or look like GRAI on a card.
var reservedClientLabels = map[string]bool{
	"cli":           true,
	"cli-user":      true,
	"cli-direct":    true,
	"local-user":    true,
	"loopback-user": true,
	"loopback":      true,
	"app":           true,
	"grai":          true,
}

// NormalizeClientLabel returns the label GRAI keeps for a name an app gave itself:
// compatibility forms folded (NFKC), control, format (bidi, zero-width), separator and
// other invisible characters dropped, each run of white space one space, trimmed, and at
// most 64 characters. An empty name is DefaultClientLabel. Labels are compared after this,
// without regard to case.
func NormalizeClientLabel(name string) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range norm.NFKC.String(name) {
		switch {
		case r == '\u2028' || r == '\u2029':
			continue
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case inspect.IsInvisible(r):
			continue
		}
		if n == maxClientLabelRunes {
			break
		}
		if space {
			if n+1 == maxClientLabelRunes {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	if b.Len() == 0 {
		return DefaultClientLabel
	}
	return b.String()
}

// IsReservedClientLabel reports whether label, normalized, is one GRAI's own channels use.
func IsReservedClientLabel(label string) bool {
	return reservedClientLabels[strings.ToLower(NormalizeClientLabel(label))]
}

// MCPClientLabel is the label of an MCP session for the name its app gave: normalized,
// and with "mcp-" before a label GRAI's own channels use.
func MCPClientLabel(name string) string {
	label := NormalizeClientLabel(name)
	if IsReservedClientLabel(label) {
		return "mcp-" + label
	}
	return label
}

// sameLabel reports whether two stored or given names are the same label.
func sameLabel(a, b string) bool {
	return strings.EqualFold(NormalizeClientLabel(a), NormalizeClientLabel(b))
}

// maxCardClientUnits is the longest client text the approval card shows (UTF-16 units).
const maxCardClientUnits = 128

// cardClientLabel is how an approval card shows an app's label. A label that mixes
// letters of other scripts that look like Latin ones with Latin letters, or reads as
// Latin with such letters alone, shows each of them as its code, as the card shows hidden
// characters: "сodex" with a Cyrillic "с" reads "‹U+0441›odex".
func cardClientLabel(label string) string {
	latin, lookAlike, other := false, false, false
	for _, r := range label {
		switch {
		case !unicode.IsLetter(r):
		case r < utf8.RuneSelf:
			latin = true
		case inspect.IsLookAlike(r):
			lookAlike = true
		default:
			other = true
		}
	}
	if !lookAlike || (!latin && other) {
		return label
	}
	var b strings.Builder
	units := 0
	for _, r := range label {
		part := string(r)
		if r >= utf8.RuneSelf && unicode.IsLetter(r) && inspect.IsLookAlike(r) {
			part = fmt.Sprintf("‹U+%04X›", r)
		}
		n := len(utf16.Encode([]rune(part)))
		if units+n > maxCardClientUnits-1 {
			b.WriteString("…")
			break
		}
		b.WriteString(part)
		units += n
	}
	return b.String()
}

// ErrClientRevoked marks the refusal of an app whose GRAI access was turned off.
var ErrClientRevoked = errors.New("ops: client access revoked")

// ErrNotOwnClient is the refusal of an app that asks to turn off another app's access.
var ErrNotOwnClient = fmt.Errorf("%w: an app can turn off only its own access", ErrAccessDenied)

// revokedClient is the refusal of an app whose access was turned off on an endpoint.
type revokedClient struct{ label, endpoint string }

func (r revokedClient) Error() string {
	return fmt.Sprintf("%v: client %q access to endpoint %q was revoked", ErrAccessDenied, r.label, r.endpoint)
}

// Is makes the refusal both ErrAccessDenied and ErrClientRevoked.
func (r revokedClient) Is(target error) bool {
	return target == ErrAccessDenied || target == ErrClientRevoked
}

// clientSeenEvery is how often CheckClientGrant records that an app was seen.
const clientSeenEvery = time.Minute

// CheckClientGrant checks, for each request of an app's session, that clientName may use
// endpointSlug: the endpoint is intact and enabled, and no grant of the label there is
// revoked. A new label gets a grant, as EnsureClientGrant gives it; the grant's last-seen
// time is recorded at most once a minute.
func (e *Engine) CheckClientGrant(ctx context.Context, clientName, endpointSlug string) error {
	_, _, err := e.clientGrant(ctx, clientName, endpointSlug, clientSeenEvery)
	return err
}

// clientGrant is EnsureClientGrant, recording the last-seen time when it is older than
// seenEvery (always for zero).
func (e *Engine) clientGrant(ctx context.Context, clientName, endpointSlug string, seenEvery time.Duration) (store.ClientGrant, store.Endpoint, error) {
	if strings.TrimSpace(endpointSlug) == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	label := NormalizeClientLabel(clientName)
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return store.ClientGrant{}, store.Endpoint{}, err
	}
	if !store.VerifyEndpoint(e.vault, ep) {
		return store.ClientGrant{}, store.Endpoint{}, fmt.Errorf("%w: endpoint %s failed integrity check", ErrAccessDenied, ep.Slug)
	}
	if !ep.Enabled {
		return store.ClientGrant{}, store.Endpoint{}, fmt.Errorf("%w: endpoint %s is disabled", ErrAccessDenied, ep.Slug)
	}

	grants, err := e.store.ListClientGrants(ctx, ep.ID)
	if err != nil {
		return store.ClientGrant{}, store.Endpoint{}, err
	}
	// Any revoked grant of the label turns it off on the endpoint, whatever other grants
	// of the label say: a second grant, from two first contacts at once, must not undo a
	// revocation.
	var own *store.ClientGrant
	for i := range grants {
		g := &grants[i]
		if !sameLabel(g.ClientName, label) {
			continue
		}
		if !store.VerifyClientGrant(e.vault, *g) {
			return store.ClientGrant{}, store.Endpoint{}, fmt.Errorf("%w: access record %w", ErrAccessDenied, store.ErrRowChanged)
		}
		if g.Status != "active" || g.RevokedAt != nil {
			return store.ClientGrant{}, store.Endpoint{}, revokedClient{label: label, endpoint: ep.Slug}
		}
		if own == nil {
			own = g // the newest
		}
	}
	if own != nil {
		if seenEvery <= 0 || e.store.Now().Sub(time.UnixMilli(own.LastSeenAt)) >= seenEvery {
			_ = e.store.TouchClientGrant(ctx, own.ID)
		}
		return *own, ep, nil
	}

	id, err := randomPrefixedID("cg_")
	if err != nil {
		return store.ClientGrant{}, store.Endpoint{}, err
	}
	g := store.ClientGrant{
		ID:         id,
		ClientName: label,
		EndpointID: ep.ID,
		Status:     "active",
	}
	if err := e.store.CreateClientGrant(ctx, &g); err != nil {
		return store.ClientGrant{}, store.Endpoint{}, err
	}
	return g, ep, nil
}

// RevokeOwnClientGrant turns off GRAI access for the app labelled clientName on
// endpointSlug, as the app itself asks: every active grant of the label there is revoked
// and audited. target, when given, must name the label or one of its grants there by id;
// any other target, another app's name or grant, or a grant on another endpoint, is
// refused with ErrNotOwnClient. It returns how many grants it revoked.
func (e *Engine) RevokeOwnClientGrant(ctx context.Context, clientName, endpointSlug, target, actor, reason string) (int, error) {
	if strings.TrimSpace(endpointSlug) == "" {
		endpointSlug = store.DefaultEndpointSlug
	}
	label := NormalizeClientLabel(clientName)
	ep, err := e.store.GetEndpointBySlug(ctx, endpointSlug)
	if err != nil {
		return 0, err
	}
	if !store.VerifyEndpoint(e.vault, ep) {
		return 0, store.ErrRowChanged
	}
	grants, err := e.store.ListClientGrants(ctx, ep.ID)
	if err != nil {
		return 0, err
	}
	if t := strings.TrimSpace(target); t != "" && !sameLabel(t, label) {
		own := false
		for _, g := range grants {
			own = own || g.ID == t && sameLabel(g.ClientName, label)
		}
		if !own {
			return 0, ErrNotOwnClient
		}
	}
	n := 0
	for _, g := range grants {
		if g.Status != "active" || !sameLabel(g.ClientName, label) {
			continue
		}
		if err := e.revokeClientGrant(ctx, g, actor, reason); err != nil {
			return n, err
		}
		n++
	}
	if n == 0 {
		return 0, ErrNotFound
	}
	return n, nil
}

// ConsoleSnapshotForEndpoint marks the grants this app can revoke. RevokeOwnClientGrant
// repeats the check at the time of the action, independent of the widget.
func (e *Engine) ConsoleSnapshotForEndpoint(ctx context.Context, clientName, slug string) (ConsoleSnapshot, error) {
	snap, err := e.ConsoleSnapshotForClient(ctx, clientName)
	if err != nil {
		return ConsoleSnapshot{}, err
	}
	if strings.TrimSpace(slug) == "" {
		slug = store.DefaultEndpointSlug
	}
	for i := range snap.Clients {
		g := &snap.Clients[i]
		g.Own = g.Endpoint == slug && sameLabel(g.Name, clientName)
	}
	return snap, nil
}

// RestoreClientGrant restores one verified grant by ID from the signed-in console.
// The store records the person's action in the same transaction.
func (e *Engine) RestoreClientGrant(ctx context.Context, id string) error {
	return e.store.RestoreClientGrant(ctx, id)
}

// revokeClientGrant revokes one grant and audits it.
func (e *Engine) revokeClientGrant(ctx context.Context, grant store.ClientGrant, actor, reason string) error {
	if !store.VerifyClientGrant(e.vault, grant) {
		return store.ErrRowChanged
	}
	if err := e.store.RevokeClientGrant(ctx, grant.ID); err != nil {
		return err
	}
	if actor == "" {
		actor = "local-user"
	}
	_ = e.store.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:       "revoke-client-grant",
		Subject:    grant.ClientName + " (" + grant.ID + ")",
		ChangeFrom: "active",
		ChangeTo:   "revoked",
		Reason:     reason,
		ByActor:    actor,
	})
	_, _ = e.store.UpdateAuditHeadAnchor(ctx)
	return nil
}
