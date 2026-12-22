package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	codeLifetime    = 10 * time.Minute
	sessionLifetime = 30 * 24 * time.Hour
	maxAttempts     = 5
)

var devicePattern = regexp.MustCompile("^[0-9a-f]{64}$")

type challenge struct {
	sent     time.Time
	code     string
	attempts int
	window   time.Time
	count    int
}

type authState struct {
	mu            sync.Mutex
	pending       map[string]*challenge
	minute        int64
	sends, logins map[string]int
}

func (s *Server) initAuth() error {
	s.auth.pending = make(map[string]*challenge)
	// A device key identifies just one session, including across restarts.
	// Its tombstone prevents a second login from inheriting any old grants.
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS hub_sessions(
			device TEXT PRIMARY KEY,
			email TEXT,
			token_hash BLOB UNIQUE,
			expires INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS hub_session_expiry ON hub_sessions(expires) WHERE token_hash IS NOT NULL;
	`)
	return err
}

// ValidEmail accepts a single plain mailbox, never a display name or headers.
func ValidEmail(email string) bool {
	if len(email) > 254 || strings.ContainsAny(email, "\r\n\x00") {
		return false
	}
	a, err := mail.ParseAddress(email)
	return err == nil && email == a.Address
}

// Bound both deliveries and guesses. Use the actual peer rather than an
// arbitrary forwarded address. Global limits also bound map growth.
func (a *authState) allow(peer string, send bool, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if minute := now.Unix() / 60; minute != a.minute || a.sends == nil {
		a.minute = minute
		a.sends, a.logins = make(map[string]int), make(map[string]int)
		for email, c := range a.pending {
			if !now.Before(c.window.Add(time.Hour)) && !now.Before(c.sent.Add(codeLifetime)) {
				delete(a.pending, email)
			}
		}
	}
	counts, perPeer, total := a.logins, 100, 1000
	if send {
		counts, perPeer, total = a.sends, 20, 100
	}
	if counts[peer] >= perPeer || counts[""] >= total {
		return false
	}
	counts[peer]++
	counts[""]++
	return true
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = "unknown"
	}
	send := r.URL.Path == "/v1/code"
	if !s.auth.allow(peer, send, s.now()) {
		fail(w, http.StatusTooManyRequests, "Too many sign-in requests. Try again in a minute.")
		return
	}
	var req struct {
		Email  string `json:"email"`
		Code   string `json:"code"`
		Device string `json:"device"`
	}
	if !readJSON(w, r, &req, 4096) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !ValidEmail(email) {
		fail(w, http.StatusBadRequest, "Enter a valid email address.")
		return
	}
	if send {
		s.sendCode(w, r, email)
		return
	}
	if !devicePattern.MatchString(req.Device) {
		fail(w, http.StatusBadRequest, "Invalid device key.")
		return
	}
	if !s.auth.consume(email, req.Code, s.now()) {
		fail(w, http.StatusUnauthorized, "The sign-in code is invalid or expired.")
		return
	}
	var random [32]byte
	rand.Read(random[:])
	token := base64.RawURLEncoding.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(token))
	res, err := s.db.ExecContext(r.Context(),
		"INSERT INTO hub_sessions(device,email,token_hash,expires) VALUES(?,?,?,?) ON CONFLICT(device) DO NOTHING",
		req.Device, email, digest[:], s.now().Add(sessionLifetime).Unix())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Could not start a session.")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		fail(w, http.StatusConflict, "Sign in again with a fresh device key.")
		return
	}
	reply(w, map[string]string{"token": token, "email": email, "device": req.Device})
}

func (s *Server) sendCode(w http.ResponseWriter, r *http.Request, email string) {
	now := s.now()
	a := &s.auth
	a.mu.Lock()
	c := &challenge{sent: now, window: now, count: 1}
	if prev := a.pending[email]; prev != nil {
		if now.Sub(prev.sent) < time.Minute {
			a.mu.Unlock()
			fail(w, http.StatusTooManyRequests, "Wait a minute before requesting another code.")
			return
		}
		if now.Sub(prev.window) < time.Hour {
			if prev.count >= 5 {
				a.mu.Unlock()
				fail(w, http.StatusTooManyRequests, "Too many codes for this email address. Try again later.")
				return
			}
			c.window, c.count = prev.window, prev.count+1
		}
	}
	a.pending[email] = c
	a.mu.Unlock()

	// Do not hold a lock during email delivery. A failed or superseded
	// delivery must never authorize a session.
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	var code string
	if err == nil {
		code = fmt.Sprintf("%08d", n)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		err = s.mailer.SendCode(ctx, email, code)
		cancel()
	}
	a.mu.Lock()
	if err == nil && a.pending[email] == c {
		c.code = code
	}
	a.mu.Unlock()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Could not deliver a sign-in code. Try again in a minute.")
		return
	}
	reply(w, map[string]bool{"ok": true})
}

func (a *authState) consume(email, code string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.pending[email]
	if c == nil || c.code == "" || c.attempts >= maxAttempts || !now.Before(c.sent.Add(codeLifetime)) {
		return false
	}
	c.attempts++
	if subtle.ConstantTimeCompare([]byte(c.code), []byte(code)) != 1 {
		return false
	}
	c.code = "" // retain the resend cooldown after a successful login
	return true
}

func (s *Server) authenticate(r *http.Request) (email, device string, err error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return "", "", sql.ErrNoRows
	}
	scheme, token, _ := strings.Cut(auth[0], " ")
	if !strings.EqualFold(scheme, "Bearer") || len(token) != 43 {
		return "", "", sql.ErrNoRows
	}
	digest := sha256.Sum256([]byte(token))
	err = s.db.QueryRowContext(r.Context(),
		"SELECT email,device FROM hub_sessions WHERE token_hash=? AND expires>?", digest[:], s.now().Unix()).Scan(&email, &device)
	return email, device, err
}

func (s *Server) deviceActive(device string) bool {
	var active bool
	err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM hub_sessions WHERE device=? AND token_hash IS NOT NULL AND expires>?)",
		device, s.now().Unix()).Scan(&active)
	return err == nil && active
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, device string) {
	_, err := s.db.ExecContext(r.Context(), "UPDATE hub_sessions SET email=NULL,token_hash=NULL WHERE device=?", device)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Could not end the session.")
		return
	}
	s.endDevice(device)
	reply(w, map[string]bool{"ok": true})
}

// ExpireSessions releases device-owned resources. Authentication and grant
// checks enforce the expiry timestamp even between sweeps.
func (s *Server) ExpireSessions(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.expire(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) expire(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx,
		"UPDATE hub_sessions SET email=NULL,token_hash=NULL WHERE token_hash IS NOT NULL AND expires<=? RETURNING device",
		s.now().Unix())
	if err != nil {
		return
	}
	var expired []string
	for rows.Next() {
		var device string
		if rows.Scan(&device) == nil {
			expired = append(expired, device)
		}
	}
	rows.Close() // endDevice uses the same single-connection database
	for _, device := range expired {
		s.endDevice(device)
	}
}
