package web

import (
	"context"
	"crypto/subtle"
	"encoding/json/v2"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// GateRookConsoleChannel is a one-request private transport. The peer must
// be identified on the socket that will receive the single-use link.
const GateRookConsoleChannel = "gaterook-console-v1"

type gateRookPeer struct {
	pid, parent int
	devPath     string // Nonempty for a development build requiring user consent.
}

type gateRookPairing struct {
	mu   sync.Mutex
	next time.Time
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
	}, func(ctx context.Context, path string) string {
		// Dismiss a pending development prompt on disconnect. Only one
		// request is allowed, so any further input also cancels it.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			var b [1]byte
			_, _ = conn.Read(b[:])
			cancel()
		}()
		return promptGateRook(ctx, path)
	})
	raw, err := json.Marshal(reply)
	if err == nil && conn.SetWriteDeadline(time.Now().Add(2*time.Second)) == nil {
		_, _ = conn.Write(append(raw, '\n'))
	}
}

func (s *Server) gateRookConsole(ctx context.Context, instance string, line []byte,
	inspect func() gateRookPeer, prompt func(context.Context, string) string) consoleReply {
	denied := consoleReply{Error: "DENIED"}
	var req struct {
		Channel  string `json:"channel"`
		Instance string `json:"instance"`
		Pairing  string `json:"pairing"`
	}
	if ctx.Err() != nil || len(line) > 512 || json.Unmarshal(line, &req, json.RejectUnknownMembers(true)) != nil ||
		req.Channel != GateRookConsoleChannel || instance == "" || instance != req.Instance {
		return denied
	}
	peer := inspect()
	if peer.pid <= 1 || peer.parent <= 1 {
		return denied
	}
	if peer.devPath != "" {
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
		entered := prompt(ctx, peer.devPath)
		if entered == "" || ctx.Err() != nil {
			return consoleReply{Error: "CANCELLED"}
		}
		if subtle.ConstantTimeCompare([]byte(entered), []byte(req.Pairing)) != 1 {
			return denied
		}
	} else if req.Pairing != "" {
		return denied
	}
	// In particular, an ad hoc process or its parent could have gone
	// away or changed while the person was reading the dialog.
	if inspect() != peer || ctx.Err() != nil {
		return denied
	}
	link, err := s.oneTimeSignInURL(ctx, "/console")
	if err != nil || ctx.Err() != nil {
		return denied
	}
	return consoleReply{Instance: instance, URL: link}
}

var desktopTicket = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The desktop sends the one-time ticket only as a header so it never enters
// URL history or browser diagnostics. Both entry routes consume the same link.
func (s *Server) handleDesktopSignIn(w http.ResponseWriter, r *http.Request) {
	ids := r.Header.Values("X-GRAI-Desktop-Ticket")
	if r.Method != http.MethodGet || r.RequestURI != "/desktop-signin" || len(ids) != 1 || !desktopTicket.MatchString(ids[0]) {
		http.NotFound(w, r)
		return
	}
	r.SetPathValue("ticketId", ids[0])
	s.handleTicketEntry(w, r)
}
