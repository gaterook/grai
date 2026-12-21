package hub

import (
	"net/http"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

// The relay has no persistent message queue. A call needs a live host and
// an active grant on both legs. Only the two devices can open the payload.
type relay struct {
	mu      sync.Mutex
	waiting map[string]chan teams.Envelope
	pending map[string]*exchange
}
type exchange struct {
	share  string
	result chan teams.Envelope
}

func (l *relay) init() {
	l.waiting = map[string]chan teams.Envelope{}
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
	ch := make(chan teams.Envelope, 1)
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
	case msg := <-ch:
		reply(w, msg)
	}
}

func (s *Server) active(id string) (host, peer string, ok bool) {
	if err := s.db.QueryRow(`SELECT s.device,s.peer FROM shares s
  JOIN members h ON h.company=s.company AND h.email=s.host AND h.role IN ('admin','host') AND h.joined=1
  JOIN members p ON p.company=s.company AND p.email=s.recipient AND p.joined=1
  WHERE s.id=? AND s.state='active' AND s.expires>?`, id, s.now().Unix()).Scan(&host, &peer); err != nil {
		return "", "", false
	}
	return host, peer, s.deviceActive(host) && s.deviceActive(peer)
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, device string, msg teams.Envelope) {
	host, peer, ok := s.active(msg.Share)
	answer := r.URL.Path == "/v1/reply"
	if !ok || answer && device != host || !answer && device != peer || len(msg.ID) != 32 || len(msg.Data) < 40 {
		fail(w, 403, "The shared endpoint is unavailable.")
		return
	}
	l := &s.relay
	l.mu.Lock()
	x := l.pending[msg.ID]
	if answer {
		if x == nil || x.share != msg.Share {
			l.mu.Unlock()
			fail(w, 404, "The call has ended.")
			return
		}
		delete(l.pending, msg.ID)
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
	delete(l.waiting, host)
	x = &exchange{msg.Share, make(chan teams.Envelope, 1)}
	l.pending[msg.ID] = x
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if l.pending[msg.ID] == x {
			delete(l.pending, msg.ID)
		}
		l.mu.Unlock()
	}()
	ch <- msg
	deadline := time.After(125 * time.Second)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if _, _, active := s.active(msg.Share); !active {
				fail(w, 403, "The share is no longer active.")
				return
			}
		case <-r.Context().Done():
			return
		case <-deadline:
			fail(w, 504, "The call timed out. Check its status with the host before retrying.")
			return
		case answer := <-x.result:
			reply(w, answer)
			return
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
