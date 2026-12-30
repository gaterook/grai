package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"log"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/store"
)

// GateRookConsoleChannel is a one-request private transport. The peer must
// be identified on the socket that will receive the single-use link.
const GateRookConsoleChannel = "gaterook-console-v1"

// GateRookConsoleKeys advertises that a development build may send a key, so
// that the person confirms it only once.
const GateRookConsoleKeys = GateRookConsoleVersion > 0

type gateRookPeer struct {
	pid, parent int
	devPath     string // Nonempty for a development build requiring user consent.
}

type gateRookPairing struct {
	mu   sync.Mutex
	next time.Time
	// trust is held while a development build gets its link and while
	// ForgetGateRook runs, so that no link slips past it.
	trust sync.Mutex
}

type consoleReply struct {
	Instance string `json:"instance,omitempty"`
	URL      string `json:"url,omitempty"`
	Error    string `json:"error,omitempty"`
}

// ServeGateRookConsole sends a link only to the original verified connection.
// Neither the destination nor a browser command is supplied by the caller.
func (s *Server) ServeGateRookConsole(ctx context.Context, conn net.Conn, instance string, line []byte) {
	defer clear(line)
	reply := s.gateRookConsole(ctx, instance, line, func() gateRookPeer {
		return inspectGateRook(conn)
	}, func(ctx context.Context, path string, remember bool) string {
		// Dismiss a pending development prompt on disconnect. Only one
		// request is allowed, so any further input also cancels it.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			var b [1]byte
			_, _ = conn.Read(b[:])
			cancel()
		}()
		return promptGateRook(ctx, path, remember)
	})
	raw, err := json.Marshal(reply)
	if err == nil && conn.SetWriteDeadline(time.Now().Add(2*time.Second)) == nil {
		_, _ = conn.Write(append(raw, '\n'))
	}
}

func (s *Server) gateRookConsole(ctx context.Context, instance string, line []byte,
	inspect func() gateRookPeer, prompt func(context.Context, string, bool) string) consoleReply {
	denied := consoleReply{Error: "DENIED"}
	var req struct {
		Channel  string  `json:"channel"`
		Instance string  `json:"instance"`
		Pairing  string  `json:"pairing"`
		Key      *string `json:"key"`
	}
	if ctx.Err() != nil || len(line) > 512 || json.Unmarshal(line, &req, json.RejectUnknownMembers(true)) != nil ||
		req.Channel != GateRookConsoleChannel || instance == "" || instance != req.Instance {
		return denied
	}
	// Only the hash of the key is compared, stored or passed on.
	keySHA256 := ""
	if req.Key != nil {
		if !hexSecret.MatchString(*req.Key) {
			return denied
		}
		sum := sha256.Sum256([]byte(*req.Key))
		keySHA256 = hex.EncodeToString(sum[:])
	}
	peer := inspect()
	if peer.pid <= 1 || peer.parent <= 1 {
		return denied
	}
	remember := false
	if peer.devPath == "" {
		if req.Pairing != "" || req.Key != nil {
			return denied
		}
	} else if req.Pairing == "" && req.Key != nil {
		// Answer without the lock and the delay of a pairing: a build with an
		// unknown key must not hold up the one the person is confirming.
		known, err := s.engine.Store().GateRookBuildKey(ctx, peer.devPath)
		if err != nil || subtle.ConstantTimeCompare([]byte(known), []byte(keySHA256)) != 1 {
			return consoleReply{Error: "PAIRING"}
		}
	} else {
		// In an integrity hold GRAI can't remember a build, so the dialog must
		// not promise it.
		remember = req.Key != nil && s.engine.Store().IntegrityHold() == nil
		if len(req.Pairing) != 6 {
			return denied
		}
		for _, digit := range req.Pairing {
			if digit < '0' || digit > '9' {
				return denied
			}
		}
		p := &s.gateRookPairing
		if !p.mu.TryLock() {
			return denied
		}
		defer p.mu.Unlock()
		if time.Now().Before(p.next) {
			return denied
		}
		p.next = time.Now().Add(10 * time.Second)
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
		entered := prompt(ctx, peer.devPath, remember)
		if entered == "" || ctx.Err() != nil {
			return consoleReply{Error: "CANCELLED"}
		}
		if subtle.ConstantTimeCompare([]byte(entered), []byte(req.Pairing)) != 1 {
			return denied
		}
	}
	// In particular, an ad hoc process or its parent could have gone
	// away or changed while the person was reading the dialog.
	if inspect() != peer || ctx.Err() != nil {
		return denied
	}
	if peer.devPath != "" {
		s.gateRookPairing.trust.Lock()
		defer s.gateRookPairing.trust.Unlock()
	}
	if req.Pairing == "" && req.Key != nil {
		// No link without its audit row, or for a build forgotten meanwhile.
		if err := s.engine.Store().SignInGateRookBuild(ctx, peer.devPath, keySHA256); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				log.Printf("GRAI refused a GateRook build because it could not record the sign-in: %v", err)
			}
			return denied
		}
	}
	if remember {
		// The person confirmed this sign-in, so it goes on without the record.
		if err := s.engine.Store().RememberGateRookBuild(ctx, peer.devPath, keySHA256); err != nil && !errors.Is(err, store.ErrRecordNotSaved) {
			log.Printf("GRAI could not remember the GateRook build and will ask again: %v", err)
		}
	}
	link, err := s.newSignInURL("/console", peer.devPath != "")
	if err != nil || ctx.Err() != nil {
		return denied
	}
	return consoleReply{Instance: instance, URL: link}
}

// ForgetGateRook takes back what GRAI gave to development builds of GateRook: the
// remembered builds, their unused links and their sessions. It reports whether
// there was any. The access ends even when the store returns an error.
func (s *Server) ForgetGateRook(ctx context.Context) (bool, error) {
	s.gateRookPairing.trust.Lock()
	defer s.gateRookPairing.trust.Unlock()
	forgot, err := s.engine.Store().ForgetGateRookBuilds(ctx)
	return s.endDevelopmentAccess() || forgot, err
}

// endDevelopmentAccess holds both locks, like bindSessionToLink: a link that is
// being used ends here or finds its session refused there.
func (s *Server) endDevelopmentAccess() bool {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	ended := false
	for id, link := range s.signInLinks {
		if link.development {
			ended = ended || !link.used
			delete(s.signInLinks, id)
		}
	}
	for id, sess := range s.sessions {
		if sess.development {
			ended = true
			delete(s.sessions, id)
		}
	}
	return ended
}

// bindSessionToLink marks the new session of a development build's link. When
// ForgetGateRook removed the link after it was used, the session ends.
func (s *Server) bindSessionToLink(session, ticket string) bool {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	link, ok := s.signInLinks[ticket]
	if !ok {
		delete(s.sessions, session)
		return false
	}
	if sess := s.sessions[session]; sess != nil {
		sess.development = link.development
	}
	return true
}

// hexSecret is 256 random bits, as in a desktop ticket or the key of a build.
var hexSecret = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The desktop sends the one-time ticket only as a header so it never enters
// URL history or browser diagnostics. Both entry routes consume the same link.
func (s *Server) handleDesktopSignIn(w http.ResponseWriter, r *http.Request) {
	ids := r.Header.Values("X-GRAI-Desktop-Ticket")
	if r.Method != http.MethodGet || r.RequestURI != "/desktop-signin" || len(ids) != 1 || !hexSecret.MatchString(ids[0]) {
		http.NotFound(w, r)
		return
	}
	r.SetPathValue("ticketId", ids[0])
	s.handleTicketEntry(w, r)
}
