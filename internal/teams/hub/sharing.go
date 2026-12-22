package hub

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/gaterook/grai/internal/teams"
)

func (s *Server) initSharing() error {
	s.relay.init()
	_, err := s.db.Exec(`
 CREATE TABLE IF NOT EXISTS companies(id TEXT PRIMARY KEY, name TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS members(company TEXT, email TEXT, role TEXT NOT NULL, joined INTEGER NOT NULL, PRIMARY KEY(company,email));
 CREATE INDEX IF NOT EXISTS member_by_email ON members(email);
 CREATE TABLE IF NOT EXISTS member_devices(company TEXT, email TEXT, device TEXT NOT NULL, PRIMARY KEY(company,email));
 CREATE TRIGGER IF NOT EXISTS forget_member_device AFTER DELETE ON members BEGIN
   DELETE FROM member_devices WHERE company=OLD.company AND email=OLD.email;
 END;
 CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY, company TEXT, host TEXT, device TEXT, recipient TEXT, peer TEXT, state TEXT, expires INTEGER, offer BLOB);
 CREATE INDEX IF NOT EXISTS shares_by_company ON shares(company);
 CREATE INDEX IF NOT EXISTS shares_by_device ON shares(device);
 CREATE INDEX IF NOT EXISTS shares_by_peer ON shares(peer);`)
	return err
}

func (s *Server) endDevice(device string) {
	_, _ = s.db.Exec("UPDATE shares SET state='revoked' WHERE device=? OR peer=?", device, device)
}

func newID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func (s *Server) serveSharing(w http.ResponseWriter, r *http.Request, email, device string) {
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/status":
		status, err := s.status(r.Context(), email, device)
		if err != nil {
			fail(w, 500, "Could not load your groups.")
			return
		}
		reply(w, status)
	case "POST /v1/action":
		var a teams.Action
		if !readJSON(w, r, &a, 2<<20) {
			return
		}
		id, err := s.change(r.Context(), email, device, a)
		if err == teams.ErrInvitationMail || err == teams.ErrInvitationLimited {
			status := http.StatusServiceUnavailable
			if err == teams.ErrInvitationLimited {
				status = http.StatusTooManyRequests
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error(), "invitationPending": true})
			return
		}
		if errors.Is(err, refused) {
			fail(w, 403, err.Error())
			return
		}
		if err != nil {
			fail(w, 500, "The group change could not be saved.")
			return
		}
		reply(w, map[string]string{"id": id})
	case "POST /v1/check":
		var msg struct{ ID, Share string }
		if !readJSON(w, r, &msg, 1024) {
			return
		}
		if !s.checkCall(w, device, msg.ID, msg.Share) {
			fail(w, 403, "The call is no longer active.")
		}
	case "POST /v1/poll":
		if readJSON(w, r, &struct{}{}, 512) {
			s.poll(w, r, device)
		}
	case "POST /v1/call", "POST /v1/reply":
		var msg teams.Envelope
		if !readJSON(w, r, &msg, 8<<20) {
			return
		}
		s.forward(w, r, device, msg)
	default:
		fail(w, 404, "Unknown operation.")
	}
}

type scanner interface{ Scan(...any) error }

const columns = "s.id,s.company,s.host,s.device,s.recipient,s.peer,s.state,s.expires,s.offer"

func readShare(row scanner) (x teams.Share, err error) {
	var expires int64
	var data []byte
	if err = row.Scan(&x.ID, &x.Company, &x.Host, &x.Device, &x.Recipient, &x.Peer, &x.State, &expires, &data); err != nil {
		return
	}
	var a teams.Action
	if err = json.Unmarshal(data, &a); err != nil {
		return
	}
	x.Title, x.Endpoint, x.Env, x.Tools, x.ExpiresAt = a.Title, a.Endpoint, strings.TrimPrefix(a.Endpoint, "grai-"), a.Tools, time.Unix(expires, 0).UTC()
	if x.State != "revoked" && !x.ExpiresAt.After(time.Now()) {
		x.State = "expired"
	}
	return
}

func (s *Server) status(ctx context.Context, email, device string) (teams.Status, error) {
	out := teams.Status{Email: email, Device: device, Companies: []teams.Company{}, Invitations: []teams.Company{}, Shares: []teams.Share{}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// Only joined hosts and admins can address a device directly. Publishing
	// a key in one group does not publish it in another or after a new login.
	rows, err := tx.Query(`SELECT c.id,c.name,m.role,m.joined,o.email,o.role,o.joined,COALESCE(s.device,'') FROM companies c
 JOIN members m ON m.company=c.id AND m.email=?
 JOIN members o ON o.company=c.id AND (o.email=m.email OR (m.joined=1 AND (o.joined=1 OR m.role='admin')))
 LEFT JOIN member_devices d ON d.company=c.id AND d.email=o.email AND m.joined=1 AND m.role IN ('admin','host') AND o.joined=1
 LEFT JOIN hub_sessions s ON s.device=d.device AND s.email=d.email AND s.token_hash IS NOT NULL AND s.expires>?
 ORDER BY c.name,c.id,o.email`, email, s.now().Unix())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c teams.Company
		var m teams.Member
		var joined, other bool
		if err := rows.Scan(&c.ID, &c.Name, &c.Role, &joined, &m.Email, &m.Role, &other, &m.Device); err != nil {
			return out, err
		}
		if !joined {
			out.Invitations = append(out.Invitations, c)
			continue
		}
		n := len(out.Companies)
		if n == 0 || out.Companies[n-1].ID != c.ID {
			out.Companies = append(out.Companies, c)
			n++
		}
		m.Pending = !other
		out.Companies[n-1].Members = append(out.Companies[n-1].Members, m)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.Query("SELECT "+columns+` FROM shares s JOIN members m ON m.company=s.company AND m.email=? AND m.joined=1
 WHERE s.device=? OR s.peer=? OR (s.recipient=? AND s.peer='' AND s.state='offered') OR m.role='admin'
 ORDER BY s.rowid DESC`, email, device, device, email)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		x, err := readShare(rows)
		if err != nil {
			return out, err
		}
		// An administrator reviewing other members' grants only needs the
		// participants, dates and state to revoke them.
		participant := x.Device == device || x.Peer == device || (x.State == "offered" && x.Recipient == email && x.Peer == "")
		if !participant || x.State == "revoked" || x.State == "expired" {
			x.Tools = nil
		}
		x.Online = s.relay.online(x.Device)
		out.Shares = append(out.Shares, x)
	}
	return out, rows.Err()
}

var refused = errors.New("The action is unavailable. Check your role, the current share state and the selected people and tools.")

func label(v string) bool {
	return strings.TrimSpace(v) != "" && len(v) <= 128 && strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

func memberRole(tx *sql.Tx, company, email string) string {
	var role string
	_ = tx.QueryRow("SELECT role FROM members WHERE company=? AND email=? AND joined=1", company, email).Scan(&role)
	return role
}

func (s *Server) validSession(tx *sql.Tx, email, device string) bool {
	var session int
	return tx.QueryRow("SELECT 1 FROM hub_sessions WHERE email=? AND device=? AND token_hash IS NOT NULL AND expires>?", email, device, s.now().Unix()).Scan(&session) == nil
}

// All membership and grant transitions serialize with each other. Revocation
// is terminal, including when a former member is invited to the group again.
func (s *Server) change(ctx context.Context, email, device string, a teams.Action) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if !s.validSession(tx, email, device) {
		return "", refused
	}
	a.Email = strings.ToLower(strings.TrimSpace(a.Email))
	a.Recipient = strings.ToLower(strings.TrimSpace(a.Recipient))
	role := memberRole(tx, a.Company, email)
	validRole := a.Role == "admin" || a.Role == "host" || a.Role == "client"
	id := a.Company
	run := func(query string, args ...any) error {
		result, err := tx.Exec(query, args...)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return refused
		}
		return nil
	}
	switch a.Kind {
	case "create-company":
		if !label(a.Name) {
			return "", refused
		}
		id = newID()
		if err = run("INSERT INTO companies VALUES (?,?)", id, strings.TrimSpace(a.Name)); err == nil {
			err = run("INSERT INTO members VALUES (?,?,'admin',1)", id, email)
		}
	case "invite", "resend-invitation":
		if role != "admin" || !ValidEmail(a.Email) {
			return "", refused
		}
		if a.Kind == "invite" {
			if !validRole {
				return "", refused
			}
			if err := run("INSERT OR IGNORE INTO members VALUES (?,?,?,0)", id, a.Email, a.Role); err != nil {
				return "", err
			}
		}
		return id, s.notifyInvitation(ctx, tx, email, a)
	case "join":
		err = run("UPDATE members SET joined=1 WHERE company=? AND email=? AND joined=0", id, email)
	case "decline":
		err = run("DELETE FROM members WHERE company=? AND email=? AND joined=0", id, email)
	case "remove", "leave", "role":
		if a.Kind == "leave" {
			a.Email = email
			if role == "" {
				return "", refused
			}
		} else if role != "admin" {
			return "", refused
		}
		if memberRole(tx, id, a.Email) == "admin" {
			var remaining int
			if tx.QueryRow("SELECT COUNT(*) FROM members WHERE company=? AND role='admin' AND email<>? AND joined=1", id, a.Email).Scan(&remaining) != nil || remaining < 1 {
				return "", refused
			}
		}
		if a.Kind == "role" {
			if !validRole {
				return "", refused
			}
			err = run("UPDATE members SET role=? WHERE company=? AND email=? AND joined=1", a.Role, id, a.Email)
			if err == nil && a.Role == "client" {
				_, err = tx.Exec("UPDATE shares SET state='revoked' WHERE company=? AND host=?", id, a.Email)
			}
		} else {
			err = run("DELETE FROM members WHERE company=? AND email=?", id, a.Email)
			if err == nil {
				_, err = tx.Exec("UPDATE shares SET state='revoked' WHERE company=? AND (host=? OR recipient=?)", id, a.Email, a.Email)
			}
		}
	case "offer":
		if role != "host" && role != "admin" || email == a.Recipient || memberRole(tx, id, a.Recipient) == "" || !validOffer(a) {
			return "", refused
		}
		if a.Peer != "" {
			var published string
			if tx.QueryRow("SELECT device FROM member_devices WHERE company=? AND email=?", id, a.Recipient).Scan(&published) != nil ||
				published != a.Peer || !s.validSession(tx, a.Recipient, a.Peer) {
				return "", refused
			}
		}
		id = newID()
		data, e := json.Marshal(teams.Action{Title: a.Title, Endpoint: a.Endpoint, Tools: a.Tools})
		if e != nil {
			return "", e
		}
		// Bound the live catalog kept for each participant. Closed offers do
		// not contribute tool definitions to discovery.
		for _, member := range []string{email, a.Recipient} {
			var size int64
			if tx.QueryRow("SELECT COALESCE(SUM(length(offer)),0) FROM shares WHERE (host=? OR recipient=?) AND state<>'revoked' AND expires>?", member, member, s.now().Unix()).Scan(&size) != nil || size+int64(len(data)) > 10<<20 {
				return "", refused
			}
		}
		err = run("INSERT INTO shares VALUES (?,?,?,?,?,?,'offered',?,?)", id, a.Company, email, device, a.Recipient, a.Peer, a.ExpiresAt.Unix(), data)
	default:
		x, e := readShare(tx.QueryRow("SELECT "+columns+" FROM shares s WHERE s.id=?", a.Share))
		if e != nil || x.State == "revoked" || x.State == "expired" || !x.ExpiresAt.After(s.now()) {
			return "", refused
		}
		id = x.ID
		role = memberRole(tx, x.Company, email)
		host := x.Device == device && email == x.Host && (role == "host" || role == "admin")
		recipient := x.Recipient == email && (x.Peer == "" || x.Peer == device) && role != ""
		switch {
		case a.Kind == "accept" && recipient && x.State == "offered" && x.Peer == device && a.Device == x.Device:
			if !s.validSession(tx, x.Host, x.Device) {
				return "", refused
			}
			x.State = "active"
		case a.Kind == "request" && recipient && x.State == "offered" && x.Peer == "":
			x.Peer, x.State = device, "requested"
		case a.Kind == "approve" && host && x.State == "requested":
			x.State = "active"
		case a.Kind == "pause" && host && x.State == "active":
			x.State = "paused"
		case a.Kind == "resume" && host && x.State == "paused":
			x.State = "active"
		case a.Kind == "revoke" && (host || role == "admin" || recipient), a.Kind == "decline-share" && recipient:
			x.State = "revoked"
		default:
			return "", refused
		}
		err = run("UPDATE shares SET peer=?,state=? WHERE id=?", x.Peer, x.State, id)
	}
	if err != nil {
		return "", err
	}
	// A legacy join carries no device and still needs the separate request
	// and approval exchange. Never infer consent from a session alone.
	if (a.Kind == "create-company" || a.Kind == "join") && a.Device != "" {
		if a.Device != device {
			return "", refused
		}
		if err := run("INSERT INTO member_devices VALUES (?,?,?)", id, email, device); err != nil {
			return "", err
		}
	}
	return id, tx.Commit()
}

func validOffer(a teams.Action) bool {
	env := strings.TrimPrefix(a.Endpoint, "grai-")
	life := time.Until(a.ExpiresAt)
	if (env != "dev" && env != "stage" && env != "prod") || a.Endpoint != "grai-"+env || !label(a.Title) || life < time.Minute-5*time.Second || life > 90*24*time.Hour || len(a.Tools) == 0 || len(a.Tools) > 256 {
		return false
	}
	seen := map[[2]string]bool{}
	for _, t := range a.Tools {
		k := [2]string{t.Connection, t.Tool}
		if !label(t.Connection) || !label(t.Tool) || !t.ValidCeiling(env) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
