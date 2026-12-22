package hub

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

// Invitation traffic must not consume the sign-in code budget. Bound the
// number of distinct mailboxes retained by capping all attempts per minute.
type invitationLimits struct {
	mu         sync.Mutex
	minute     int64
	senders    map[string]int
	recipients map[string]invitationWindow
}

type invitationWindow struct {
	first, last time.Time
	count       int
}

func (l *invitationLimits) allow(sender, recipient string, resend bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if minute := now.Unix() / 60; l.senders == nil || l.minute != minute {
		l.minute = minute
		l.senders = make(map[string]int)
		if l.recipients == nil {
			l.recipients = make(map[string]invitationWindow)
		}
		for email, window := range l.recipients {
			if now.Sub(window.first) >= time.Hour && now.Sub(window.last) >= time.Minute {
				delete(l.recipients, email)
			}
		}
	}
	w := l.recipients[recipient]
	if l.senders[sender] >= 20 || l.senders[""] >= 100 || (resend && now.Sub(w.last) < time.Minute) {
		return false
	}
	if now.Sub(w.first) >= time.Hour {
		w = invitationWindow{first: now}
	}
	if w.count >= 5 {
		return false
	}
	l.senders[sender]++
	l.senders[""]++
	w.last = now
	w.count++
	l.recipients[recipient] = w
	return true
}

// Read the actual pending role and group under the same transaction that
// verified the administrator. A resend cannot create or modify membership.
func (s *Server) notifyInvitation(ctx context.Context, tx *sql.Tx, inviter string, a teams.Action) error {
	invitation := Invitation{Inviter: inviter}
	err := tx.QueryRow(`SELECT c.name,m.role FROM companies c JOIN members m ON m.company=c.id
		WHERE c.id=? AND m.email=? AND m.joined=0`, a.Company, a.Email).Scan(&invitation.Group, &invitation.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return refused
	}
	if err != nil {
		return err
	}
	// Commit before SMTP. The single database connection stays available
	// during delivery and a failed notification can be retried in place.
	if err := tx.Commit(); err != nil {
		return err
	}
	if !s.invites.allow(inviter, a.Email, a.Kind == "resend-invitation", s.now()) {
		return teams.ErrInvitationLimited
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.mailer.SendInvitation(ctx, a.Email, invitation); err != nil {
		return teams.ErrInvitationMail
	}
	return nil
}
