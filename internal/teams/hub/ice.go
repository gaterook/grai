package hub

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/gaterook/grai/internal/teams"
)

func (s *Server) serveICE(w http.ResponseWriter, r *http.Request, device string) {
	var req struct {
		Share string `json:"share"`
	}
	if !readJSON(w, r, &req, 512) {
		return
	}
	host, peer, expires, ok := s.activeUntil(req.Share)
	if !ok || device != host && device != peer {
		fail(w, http.StatusForbidden, "This connection is unavailable.")
		return
	}
	config := teams.ICEConfig{Servers: []teams.ICEServer{}}
	if len(s.turnSecret) != 0 {
		// Both devices share one coturn allocation quota. Repeated calls in a
		// five-minute window reuse the login, valid for at most ten minutes.
		window := s.now().Truncate(5 * time.Minute).Add(10 * time.Minute)
		username := strconv.FormatInt(min(expires, window.Unix()), 10) + ":" + req.Share
		// coturn's use-auth-secret protocol requires base64(HMAC-SHA1).
		mac := hmac.New(sha1.New, s.turnSecret)
		mac.Write([]byte(username))
		config.Servers = []teams.ICEServer{
			{URLs: []string{"stun:turn.gaterook.com:3478"}},
			{URLs: []string{"turn:turn.gaterook.com:3478?transport=udp", "turn:turn.gaterook.com:3478?transport=tcp"},
				Username: username, Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil))},
		}
	}
	reply(w, config)
}
