package ops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/vault"
)

// ErrTicketInvalid reports a form ticket that GRAI does not know, that expired, or that
// was used already.
var ErrTicketInvalid = errors.New("ops: form ticket invalid, expired, or already used")

const (
	// FormTicketKindConnection is the kind of the connection form's tickets, the only
	// tickets that carry secrets.
	FormTicketKindConnection = "connection-form"

	defaultFormTicketTTL = 10 * time.Minute
	maxFormTicketTTL     = 30 * time.Minute
	// maxFormTicketsPerClient bounds the live tickets of one client: a new ticket past
	// it ends that client's oldest. maxFormTickets bounds all of them: a new ticket past
	// it ends the oldest of any client.
	maxFormTicketsPerClient = 32
	maxFormTickets          = 512
	maxFormTicketClientLen  = 256
)

// formTickets holds the one-time tickets of the connection form (store M1). A ticket lets
// a form submit its encrypted secrets once, before it expires. Tickets live only in this
// process's memory, never in grai.db: a program that can read grai.db cannot use a live
// ticket, and one that can write it cannot plant one. The daemon hosts the web server, the
// MCP sessions and the CLI channel, so every form reaches this registry; a restart ends
// every ticket, as it ends the page's sessions.
type formTickets struct {
	mu   sync.Mutex
	byID map[string]*formTicket
	seq  uint64
	// now is the registry's clock. Tests set it before any ticket; nil is the store's
	// clock.
	now func() time.Time
}

// formTicket is what GRAI keeps of a ticket: no target, field or secret.
type formTicket struct {
	client         string
	carriesSecrets bool
	expires        time.Time
	seq            uint64
}

func (e *Engine) ticketNow() time.Time {
	if e.tickets.now != nil {
		return e.tickets.now()
	}
	return e.store.Now()
}

// CreateFormTicket mints a one-time ticket of kind (FormTicketKindConnection when empty)
// for clientID, valid for ttl (10 minutes unless 0 < ttl <= 30 minutes). Only a
// connection-form ticket carries secrets, through DecryptWidgetSecrets. targetID and field
// say what the form is for; the ticket does not keep them, and nothing checks them.
func (e *Engine) CreateFormTicket(ctx context.Context, clientID, kind, targetID, field string, ttl time.Duration) (FormTicketInfo, error) {
	if ttl <= 0 || ttl > maxFormTicketTTL {
		ttl = defaultFormTicketTTL
	}
	if kind == "" {
		kind = FormTicketKindConnection
	}
	id, err := randomPrefixedID("ft_")
	if err != nil {
		return FormTicketInfo{}, err
	}
	now := e.ticketNow()
	exp := now.Add(ttl)
	e.tickets.add(id, &formTicket{
		client:         limit.UTF8Prefix(clientID, maxFormTicketClientLen),
		carriesSecrets: kind == FormTicketKindConnection,
		expires:        exp,
	}, now)
	return FormTicketInfo{
		Ticket:             id,
		ExpiresAt:          exp.UTC().Format(time.RFC3339),
		EphemeralPublicKey: e.vault.WidgetPublicKeyJWK(),
	}, nil
}

// FormTicketLive reports whether GRAI knows ticketID as a ticket that is unused and has
// not expired. It tells nothing else about the ticket.
func (e *Engine) FormTicketLive(ticketID string) bool {
	return e.tickets.live(ticketID, e.ticketNow())
}

// useFormTicket ends ticketID if it is live and carries secrets. A live ticket of another
// kind is refused and stays live.
func (e *Engine) useFormTicket(ticketID string) error {
	return e.tickets.use(ticketID, e.ticketNow())
}

func (r *formTickets) add(id string, t *formTicket, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = make(map[string]*formTicket)
	}
	r.purgeLocked(now)
	for r.countLocked(t.client) >= maxFormTicketsPerClient {
		r.endOldestLocked(func(x *formTicket) bool { return x.client == t.client })
	}
	for len(r.byID) >= maxFormTickets {
		r.endOldestLocked(nil)
	}
	r.seq++
	t.seq = r.seq
	r.byID[id] = t
}

func (r *formTickets) use(id string, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byID[id]
	if !ok {
		return ErrTicketInvalid
	}
	if !now.Before(t.expires) {
		delete(r.byID, id)
		return ErrTicketInvalid
	}
	if !t.carriesSecrets {
		return fmt.Errorf("%w: this ticket cannot carry secrets", ErrAccessDenied)
	}
	delete(r.byID, id)
	return nil
}

func (r *formTickets) live(id string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byID[id]
	return ok && now.Before(t.expires)
}

// purge ends every expired ticket.
func (r *formTickets) purge(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.purgeLocked(now)
}

func (r *formTickets) purgeLocked(now time.Time) {
	for id, t := range r.byID {
		if !now.Before(t.expires) {
			delete(r.byID, id)
		}
	}
}

func (r *formTickets) countLocked(client string) int {
	n := 0
	for _, t := range r.byID {
		if t.client == client {
			n++
		}
	}
	return n
}

// endOldestLocked ends the oldest ticket that match accepts (any ticket for nil).
func (r *formTickets) endOldestLocked(match func(*formTicket) bool) {
	oldest := ""
	var seq uint64
	for id, t := range r.byID {
		if match != nil && !match(t) {
			continue
		}
		if oldest == "" || t.seq < seq {
			oldest, seq = id, t.seq
		}
	}
	if oldest == "" {
		// Nothing matches, so nothing ends: the callers' counts are then within bounds.
		return
	}
	delete(r.byID, oldest)
}

// DecryptWidgetSecrets uses up ticketID, which must be a live connection-form ticket, and
// decrypts each WebCrypto WidgetEnvelope. Callers MUST zero every byte slice in the
// returned map as soon as secrets are stored.
func (e *Engine) DecryptWidgetSecrets(ctx context.Context, ticketID string, envelopes map[string]vault.WidgetEnvelope) (map[string][]byte, error) {
	if strings.TrimSpace(ticketID) == "" {
		return nil, fmt.Errorf("%w: ticket is required", ErrInvalidInput)
	}
	if err := e.useFormTicket(ticketID); err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(envelopes))
	for field, env := range envelopes {
		var (
			pt  []byte
			err error
		)
		if len(env.EPK) > 0 || env.Alg != "" {
			pt, err = e.vault.DecryptWidgetFieldEnvelope(ticketID, field, env)
		} else {
			pt, err = e.vault.DecryptWidgetEnvelope(ticketID, env)
		}
		if err != nil {
			for _, b := range out {
				vault.ZeroBytes(b)
			}
			return nil, fmt.Errorf("ops: decrypt secret %q: %w", field, err)
		}
		out[field] = pt
	}
	return out, nil
}
