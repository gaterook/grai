package hub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

func TestInvitationMailRequiresCommittedPendingMembership(t *testing.T) {
	c := newCompany(t)
	var delivered int
	c.onInvite = func(ctx context.Context, to string, msg Invitation) error {
		delivered++
		if to != c.other.Email || msg != (Invitation{Group: "Test company", Inviter: c.admin.Email, Role: "host"}) {
			t.Fatalf("wrong recipient or invitation: %q %+v", to, msg)
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 30*time.Second {
			t.Fatal("missing mail timeout")
		}
		// The only connection must already be free and the row committed.
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var role string
		if err := c.db.QueryRowContext(ctx, "SELECT role FROM members WHERE company=? AND email=? AND joined=0", c.id, to).Scan(&role); err != nil || role != msg.Role {
			t.Fatalf("missing pending invitation at delivery: %v", err)
		}
		return nil
	}
	invite := teams.Action{Kind: "invite", Company: c.id, Name: "spoofed", Email: " Other@EXAMPLE.com ", Role: "host"}
	resend := teams.Action{Kind: "resend-invitation", Company: c.id, Email: c.other.Email, Role: "admin", Name: "spoofed"}
	c.act(t, c.admin, resend, 403)
	c.act(t, c.host, invite, 403)
	c.act(t, c.admin, teams.Action{Kind: "invite", Company: c.id, Email: "other@example.com\r\nBCC: x@example.com", Role: "host"}, 403)
	c.act(t, c.admin, invite, 200)
	c.act(t, c.admin, invite, 403)
	c.act(t, c.admin, resend, 429)
	c.nowTime = c.nowTime.Add(time.Minute)
	c.act(t, c.host, resend, 403)
	c.act(t, c.other, resend, 403)
	if delivered != 1 {
		t.Fatalf("got %d deliveries for a single valid invitation", delivered)
	}
	c.act(t, c.admin, resend, 200)
	if pending := c.statusOf(t, c.other).Invitations; len(pending) != 1 || pending[0].Role != "host" {
		t.Fatal("resend changed membership")
	}
	c.act(t, c.other, teams.Action{Kind: "join", Company: c.id}, 200)
	c.act(t, c.admin, resend, 403)
	if delivered != 2 {
		t.Fatalf("got %d deliveries after resend", delivered)
	}
}

func TestFailedInvitationMailCanBeRetried(t *testing.T) {
	c := newCompany(t)
	c.onInvite = func(context.Context, string, Invitation) error {
		return errors.New("private mail relay error")
	}
	invite := teams.Action{Kind: "invite", Company: c.id, Email: c.other.Email, Role: "client"}
	body := c.request(t, "/v1/action", c.admin.Token, invite, 503)
	if bytes.Contains(body, []byte("private")) || !bytes.Contains(body, []byte(teams.ErrInvitationMail.Error())) || !bytes.Contains(body, []byte(`"invitationPending":true`)) {
		t.Fatal("expected a safe partial success response")
	}
	if got := c.statusOf(t, c.other); len(got.Invitations) != 1 || len(got.Companies) != 0 {
		t.Fatal("failed delivery must preserve the invitation without granting access")
	}
	// Restarting also simulates a group created before email notifications.
	var messages int
	c.onInvite = func(context.Context, string, Invitation) error { messages++; return nil }
	server, err := New(c.db, c.mailer)
	if err != nil {
		t.Fatal(err)
	}
	c.Server = server
	if messages != 0 {
		t.Fatal("startup sent unsolicited email")
	}
	invite.Kind = "resend-invitation"
	c.act(t, c.admin, invite, 200)
	c.act(t, c.admin, teams.Action{Kind: "remove", Company: c.id, Email: c.other.Email}, 200)
	c.act(t, c.admin, invite, 403)
	if messages != 1 {
		t.Fatalf("expected exactly one explicit resend, got %d", messages)
	}
}

func TestInvitationMailBudgets(t *testing.T) {
	var limits invitationLimits
	now := time.Now()
	var sent atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if limits.allow("admin", "recipient", true, now) {
				sent.Add(1)
			}
		})
	}
	wg.Wait()
	if sent.Load() != 1 {
		t.Fatal("concurrent resends exceeded the cooldown")
	}
	for i := 1; i < 5; i++ {
		if !limits.allow("admin", "recipient", true, now.Add(time.Duration(i)*time.Minute)) {
			t.Fatal("resend unavailable after cooldown")
		}
	}
	if limits.allow("another", "recipient", false, now.Add(6*time.Minute)) || !limits.allow("another", "recipient", true, now.Add(time.Hour)) {
		t.Fatal("incorrect hourly mailbox budget")
	}
	now = now.Add(2 * time.Hour)
	for i := range 5 {
		sender := fmt.Sprint(i)
		for j := range 20 {
			if !limits.allow(sender, fmt.Sprint(i*20+j), false, now) {
				t.Fatal("unexpected throttle")
			}
		}
		if limits.allow(sender, "extra", false, now) {
			t.Fatal("sender budget exceeded")
		}
	}
	if limits.allow("new sender", "extra", false, now) {
		t.Fatal("global budget exceeded")
	}
}
