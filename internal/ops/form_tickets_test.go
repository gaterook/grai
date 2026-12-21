package ops

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/vault"
)

// ticketClock is a settable clock for the ticket registry.
type ticketClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *ticketClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *ticketClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func withTicketClock(eng *Engine, start time.Time) *ticketClock {
	c := &ticketClock{t: start}
	eng.tickets.now = c.now
	return c
}

func liveTicketCount(eng *Engine) int {
	eng.tickets.mu.Lock()
	defer eng.tickets.mu.Unlock()
	return len(eng.tickets.byID)
}

func sealForTicket(t *testing.T, ft FormTicketInfo, field, secret string) vault.WidgetEnvelope {
	t.Helper()
	env, err := vault.EncryptWidgetEnvelopeJWK(ft.EphemeralPublicKey, ft.Ticket, field, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func countFormTicketRows(t *testing.T, eng *Engine, where string, args ...any) int {
	t.Helper()
	var n int
	if err := eng.Store().DB().QueryRow(`SELECT COUNT(*) FROM form_tickets`+where, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Store M1: GRAI never writes a form ticket to grai.db and never takes one from it. A
// row planted there carries no secret, and the tickets GRAI makes and uses leave the table
// as it was.
func TestFormTicketsNeverTouchGraiDB(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	const planted = "ft_planted00000000000000"
	if _, err := eng.Store().DB().ExecContext(ctx, `INSERT INTO form_tickets(id, client_id, kind, target_id, field, consumed, created_at, expires_at)
		VALUES(?, 'loopback', 'connection-form', 'postgres', '', 0, 0, 9999999999999)`, planted); err != nil {
		t.Fatal(err)
	}
	ft, err := eng.CreateFormTicket(ctx, "loopback", FormTicketKindConnection, "postgres", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if n := countFormTicketRows(t, eng, ""); n != 1 {
		t.Fatalf("grai.db holds %d form tickets, want only the planted one", n)
	}
	env := sealForTicket(t, FormTicketInfo{Ticket: planted, EphemeralPublicKey: ft.EphemeralPublicKey}, "/credentials/password", "planted")
	if _, err := eng.DecryptWidgetSecrets(ctx, planted, map[string]vault.WidgetEnvelope{"/credentials/password": env}); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("SECURITY FAILURE: a ticket planted in grai.db was accepted: %v", err)
	}
	if eng.FormTicketLive(planted) {
		t.Fatal("a row in grai.db must not be a live ticket")
	}
	got, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, map[string]vault.WidgetEnvelope{"/credentials/password": sealForTicket(t, ft, "/credentials/password", "s3cret")})
	if err != nil || string(got["/credentials/password"]) != "s3cret" {
		t.Fatalf("the ticket GRAI made: %q, %v", got["/credentials/password"], err)
	}
	if countFormTicketRows(t, eng, "") != 1 || countFormTicketRows(t, eng, ` WHERE id = ? AND consumed = 0`, planted) != 1 {
		t.Fatal("using tickets changed grai.db's form_tickets")
	}
}

// A connection-form ticket carries secrets once. A replay, also a concurrent one, gets
// ErrTicketInvalid.
func TestFormTicketIsUsedOnce(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	ft, err := eng.CreateFormTicket(ctx, "codex", "", "postgres", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !eng.FormTicketLive(ft.Ticket) {
		t.Fatal("a new ticket must be live")
	}
	envs := map[string]vault.WidgetEnvelope{"/credentials/password": sealForTicket(t, ft, "/credentials/password", "once")}
	if _, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, envs); err != nil {
		t.Fatalf("an empty kind is a connection-form ticket: %v", err)
	}
	if eng.FormTicketLive(ft.Ticket) {
		t.Fatal("a used ticket must not stay live")
	}
	if _, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, envs); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("SECURITY FAILURE: a used ticket was accepted again: %v", err)
	}
	if _, err := eng.DecryptWidgetSecrets(ctx, "  ", envs); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an empty ticket: %v", err)
	}
	if _, err := eng.DecryptWidgetSecrets(ctx, "ft_unknown", envs); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("an unknown ticket: %v", err)
	}

	race, err := eng.CreateFormTicket(ctx, "codex", FormTicketKindConnection, "postgres", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := eng.DecryptWidgetSecrets(ctx, race.Ticket, nil); err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrTicketInvalid) {
				t.Errorf("a losing use: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: %d concurrent uses of one ticket succeeded", wins.Load())
	}
}

// Only a connection-form ticket carries secrets. A ticket of another kind is refused
// without being used, so it stays live for what it was made for.
func TestOnlyConnectionFormTicketsCarrySecretsInTheEngine(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	for _, kind := range []string{"signin", "approval", "console", "Connection-Form"} {
		ft, err := eng.CreateFormTicket(ctx, "loopback", kind, "/console", "", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, nil); !errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrTicketInvalid) {
			t.Fatalf("SECURITY FAILURE: a %s ticket: %v", kind, err)
		}
		if !eng.FormTicketLive(ft.Ticket) {
			t.Fatalf("a refused %s ticket must stay live", kind)
		}
	}
}

// A ticket lives for its TTL, at most 30 minutes, and 10 minutes when the TTL asked for
// is not in (0, 30m]. Expired tickets carry nothing and the maintenance pass ends them.
func TestFormTicketsExpire(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	start := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clock := withTicketClock(eng, start)
	for _, tc := range []struct {
		ask, want time.Duration
	}{
		{5 * time.Minute, 5 * time.Minute},
		{30 * time.Minute, 30 * time.Minute},
		{30*time.Minute + time.Second, 10 * time.Minute},
		{24 * time.Hour, 10 * time.Minute},
		{0, 10 * time.Minute},
		{-time.Minute, 10 * time.Minute},
	} {
		clock.set(start)
		ft, err := eng.CreateFormTicket(ctx, "codex", FormTicketKindConnection, "postgres", "", tc.ask)
		if err != nil {
			t.Fatal(err)
		}
		if want := start.Add(tc.want).Format(time.RFC3339); ft.ExpiresAt != want {
			t.Fatalf("ttl %v: expires %s, want %s", tc.ask, ft.ExpiresAt, want)
		}
		clock.set(start.Add(tc.want - time.Nanosecond))
		if !eng.FormTicketLive(ft.Ticket) {
			t.Fatalf("ttl %v: the ticket must live until its expiry", tc.ask)
		}
		clock.set(start.Add(tc.want))
		if eng.FormTicketLive(ft.Ticket) {
			t.Fatalf("ttl %v: the ticket must end at its expiry", tc.ask)
		}
		if _, err := eng.DecryptWidgetSecrets(ctx, ft.Ticket, nil); !errors.Is(err, ErrTicketInvalid) {
			t.Fatalf("SECURITY FAILURE: ttl %v: an expired ticket: %v", tc.ask, err)
		}
	}

	clock.set(start)
	for i := range 3 {
		if _, err := eng.CreateFormTicket(ctx, fmt.Sprintf("app-%d", i), FormTicketKindConnection, "postgres", "", time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	keep, err := eng.CreateFormTicket(ctx, "loopback", FormTicketKindConnection, "postgres", "", 20*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clock.set(start.Add(time.Minute))
	if _, err := eng.ExpirePendingApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if n := liveTicketCount(eng); n != 1 || !eng.FormTicketLive(keep.Ticket) {
		t.Fatalf("the maintenance pass left %d tickets, want only the live one", n)
	}
}

// One client holds at most maxFormTicketsPerClient tickets and GRAI at most
// maxFormTickets: past a bound the oldest ticket ends, the client's own first.
func TestFormTicketsAreBounded(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	mint := func(client string) string {
		t.Helper()
		ft, err := eng.CreateFormTicket(ctx, client, FormTicketKindConnection, "postgres", "", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ft.Ticket
	}
	other := mint("loopback")
	var mine []string
	for range maxFormTicketsPerClient {
		mine = append(mine, mint("flood"))
	}
	for _, id := range append(mine, other) {
		if !eng.FormTicketLive(id) {
			t.Fatal("tickets within the bound must stay live")
		}
	}
	newest := mint("flood")
	if eng.FormTicketLive(mine[0]) || !eng.FormTicketLive(mine[1]) || !eng.FormTicketLive(newest) || !eng.FormTicketLive(other) {
		t.Fatal("past its bound a client's oldest ticket must end, and only that one")
	}
	if n := liveTicketCount(eng); n != maxFormTicketsPerClient+1 {
		t.Fatalf("%d tickets live, want %d", n, maxFormTicketsPerClient+1)
	}

	fresh := newTestEngine(t)
	eng = fresh
	first := mint("c-0")
	second := mint("c-0")
	for i := 0; liveTicketCount(eng) < maxFormTickets; i++ {
		mint(fmt.Sprintf("c-%d", 1+i/maxFormTicketsPerClient))
	}
	if !eng.FormTicketLive(first) {
		t.Fatal("tickets within the bound must stay live")
	}
	last := mint("late")
	if n := liveTicketCount(eng); n != maxFormTickets || eng.FormTicketLive(first) || !eng.FormTicketLive(second) || !eng.FormTicketLive(last) {
		t.Fatalf("past GRAI's bound the oldest ticket must end: %d live", n)
	}
}
