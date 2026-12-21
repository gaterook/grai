package hub

import (
	"net/http"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

// Both WebRTC signaling and older encrypted calls need a live host and an
// active grant on both legs. Only the two devices can open the envelopes.
type relay struct {
	mu      sync.Mutex
	waiting map[string]*listener
	pending map[string]*exchange
}
type listener struct {
	inbox chan teams.Envelope
	peer  bool
}
type exchange struct {
	share    string
	result   chan teams.Envelope
	signal   bool
	answered bool
}

func (l *relay) init() {
	l.waiting = map[string]*listener{}
	l.pending = map[string]*exchange{}
}
func (l *relay) online(device string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waiting[device] != nil
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request, device string) {
	l := &s.relay
	l.mu.Lock()
	if l.waiting[device] != nil {
		l.mu.Unlock()
		fail(w, 409, "This computer is already listening.")
		return
	}
	ch := &listener{inbox: make(chan teams.Envelope, 1), peer: r.Header.Get("X-GRAI-WebRTC") == "1"}
	l.waiting[device] = ch
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if l.waiting[device] == ch {
			delete(l.waiting, device)
		}
		l.mu.Unlock()
	}()
	select {
	case <-r.Context().Done():
	case <-time.After(20 * time.Second):
		reply(w, teams.Envelope{})
	case msg := <-ch.inbox:
		reply(w, msg)
	}
}

func (s *Server) active(id string) (host, peer string, ok bool) {
	host, peer, _, ok = s.activeUntil(id)
	return
}

// Authorize the grant and both sessions in one snapshot. ICE credentials
// must expire by the first of these three deadlines.
func (s *Server) activeUntil(id string) (host, peer string, expires int64, ok bool) {
	err := s.db.QueryRow(`SELECT s.device,s.peer,min(s.expires,hs.expires,ps.expires) FROM shares s
  JOIN members h ON h.company=s.company AND h.email=s.host AND h.role IN ('admin','host') AND h.joined=1
  JOIN members p ON p.company=s.company AND p.email=s.recipient AND p.joined=1
  JOIN hub_sessions hs ON hs.device=s.device AND hs.email=s.host AND hs.token_hash IS NOT NULL
  JOIN hub_sessions ps ON ps.device=s.peer AND ps.email=s.recipient AND ps.token_hash IS NOT NULL
  WHERE s.id=? AND s.state='active'`, id).Scan(&host, &peer, &expires)
	return host, peer, expires, err == nil && expires > s.now().Unix()
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, device string, msg teams.Envelope) {
	host, peer, ok := s.active(msg.Share)
	answer := r.URL.Path == "/v1/reply"
	if !ok || answer && device != host || !answer && device != peer || len(msg.ID) != 32 || len(msg.Data) < 40 || msg.Signal && len(msg.Data) > 64<<10 {
		fail(w, 403, "The shared endpoint is unavailable.")
		return
	}
	l := &s.relay
	l.mu.Lock()
	x := l.pending[msg.ID]
	if answer {
		if x == nil || x.share != msg.Share || x.signal != msg.Signal || x.answered {
			l.mu.Unlock()
			fail(w, 404, "The call has ended.")
			return
		}
		x.answered = true
		if !x.signal {
			delete(l.pending, msg.ID)
		}
		l.mu.Unlock()
		x.result <- msg
		reply(w, struct{}{})
		return
	}
	ch := l.waiting[host]
	if ch == nil || x != nil || len(l.pending) >= 256 {
		l.mu.Unlock()
		fail(w, 503, "The host is offline or busy. Nothing ran.")
		return
	}
	if msg.Signal && !ch.peer {
		l.mu.Unlock()
		fail(w, 409, "The host uses an earlier version of sharing.")
		return
	}
	delete(l.waiting, host)
	x = &exchange{share: msg.Share, result: make(chan teams.Envelope, 1), signal: msg.Signal}
	l.pending[msg.ID] = x
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if l.pending[msg.ID] == x {
			delete(l.pending, msg.ID)
		}
		l.mu.Unlock()
	}()
	ch.inbox <- msg
	deadline := time.After(125 * time.Second)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	streaming := false
	for {
		select {
		case <-ticker.C:
			if _, _, active := s.active(msg.Share); !active {
				if !streaming {
					fail(w, 403, "The share is no longer active.")
				}
				return
			}
		case <-r.Context().Done():
			return
		case <-deadline:
			if !streaming {
				fail(w, 504, "The call timed out. Check its status with the host before retrying.")
			}
			return
		case answer := <-x.result:
			if !x.signal {
				reply(w, answer)
				return
			}
			// The response delivers just the sealed WebRTC answer. Keep
			// its request open as the caller's lease for /check, including
			// while a host approval is pending. No tool data passes here.
			w.Header().Set("X-Accel-Buffering", "no")
			reply(w, answer)
			if http.NewResponseController(w).Flush() != nil {
				return
			}
			streaming = true
		}
	}
}

// A queued approval is valid only while its originating call is still
// waiting and the original devices are both authorized.
func (s *Server) checkCall(w http.ResponseWriter, device, id, share string) bool {
	host, _, active := s.active(share)
	if !active || host != device {
		return false
	}
	x, err := readShare(s.db.QueryRow("SELECT "+columns+" FROM shares s WHERE s.id=?", share))
	if err != nil || x.State != "active" {
		return false
	}
	s.relay.mu.Lock()
	pending := s.relay.pending[id]
	s.relay.mu.Unlock()
	if pending == nil || pending.share != share {
		return false
	}
	reply(w, x)
	return true
}
