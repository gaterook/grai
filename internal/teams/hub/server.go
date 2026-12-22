// Package hub serves the online company directory and relay.
package hub

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Invitation contains only details needed to recognize a pending group invitation.
type Invitation struct {
	Group, Inviter, Role string
}

// Mailer keeps sign-in challenges separate from group notifications.
type Mailer interface {
	SendCode(ctx context.Context, email, code string) error
	SendInvitation(ctx context.Context, email string, invitation Invitation) error
}

type Server struct {
	db         *sql.DB
	relay      relay
	mailer     Mailer
	invites    invitationLimits
	now        func() time.Time
	auth       authState
	turnSecret []byte
}

// New uses a caller-owned SQLite database. Sign-in codes stay in memory.
func New(db *sql.DB, mailer Mailer) (*Server, error) {
	return NewWithTURN(db, mailer, "")
}

// NewWithTURN enables the GateRook relay when the operator provides its
// coturn shared secret. With no secret, devices can still use direct ICE.
func NewWithTURN(db *sql.DB, mailer Mailer, secret string) (*Server, error) {
	if db == nil || mailer == nil {
		return nil, errors.New("company sharing requires a database and an email sender")
	}
	if secret != "" && (len(secret) < 32 || strings.ContainsAny(secret, " \t\r\n")) {
		return nil, errors.New("the TURN secret must be at least 32 bytes without whitespace")
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Server{db: db, mailer: mailer, now: time.Now, turnSecret: []byte(secret)}
	if err := s.initAuth(); err != nil {
		return nil, err
	}
	if err := s.initSharing(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The local GRAI daemon is the client. A page must not be able to
	// trigger email delivery with a cross-origin form or a simple fetch.
	if len(r.Header.Values("Origin")) != 0 {
		fail(w, http.StatusForbidden, "Use the company sharing page in GRAI.")
		return
	}
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, http.StatusMethodNotAllowed, "Use GET.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		var ok bool
		if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM hub_sessions)").Scan(&ok); err != nil {
			fail(w, http.StatusServiceUnavailable, "Account service unavailable.")
			return
		}
		reply(w, map[string]string{"service": "grai-teams", "status": "ok"})
		return
	case "/v1/code", "/v1/login", "/v1/logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			fail(w, http.StatusMethodNotAllowed, "Use POST.")
			return
		}
		if r.URL.Path != "/v1/logout" {
			s.signIn(w, r)
			return
		}
	}
	email, device, err := s.authenticate(r)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusUnauthorized, "Sign in to your company account again.")
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Account service unavailable.")
		return
	}
	if r.URL.Path == "/v1/logout" {
		s.logout(w, r, device)
		return
	}
	if r.URL.Path == "/v1/ice" && r.Method == http.MethodPost {
		s.serveICE(w, r, device)
		return
	}
	s.serveSharing(w, r, email, device)
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "Invalid request.")
		return false
	}
	return true
}

func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
