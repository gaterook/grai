package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"

	"github.com/gaterook/grai/internal/platform"
)

// The peer check (G-11). Browsers send GRAI's session cookie to every server on
// 127.0.0.1, and on Linux a sign-in link passes through a process list that other
// users of the computer can read. So GRAI's page asks the system which user owns the
// other end of each connection, and serves only the user who runs GRAI, and root,
// whose relays (such as WSL's) forward the person's own browser.
//
// The check fails open (OD-5): when the system cannot tell who made a connection, the
// connection is let in and GRAI's status and doctor say so. Programs of the same user
// pass it (critique M7).

// peerRefusal is the whole answer to a connection that another user made.
const peerRefusal = "GRAI's page serves only the user who runs GRAI."

// peerNotNeededReason says why Windows has no peer check.
const peerNotNeededReason = "other users of a Windows computer, unless they are administrators, cannot read " +
	"this user's command lines or browser profile, so they have no sign-in link or cookie to present"

const (
	// peerLookupAttempts bounds the lookups for one connection when the lookup fails.
	// A busy socket list can fail one read; a connection is let in unchecked only when
	// every attempt fails.
	peerLookupAttempts = 3
	// peerSelfTestAttempts bounds the self-test runs when the page starts.
	peerSelfTestAttempts = 3
)

// Modes of PeerCheckState.
const (
	// PeerCheckNotStarted: GRAI's page has not started in this run. The check tests
	// itself when the page starts.
	PeerCheckNotStarted = "not started"
	// PeerCheckActive: the page refuses connections that other users make.
	PeerCheckActive = "active"
	// PeerCheckOff: when the page started, the check could not work here (its
	// self-test failed, or the system cannot look connections up), so for this run the
	// page serves a connection without asking who made it. Reason says why.
	PeerCheckOff = "off"
	// PeerCheckNotNeeded: Windows, where GRAI does not look connections up. Reason says
	// why it is not needed there.
	PeerCheckNotNeeded = "not needed"
)

// PeerCheckState says whether GRAI's page refuses connections that other users of this
// computer make (G-11), for GRAI's status and doctor.
type PeerCheckState struct {
	// Mode is one of PeerCheckNotStarted, PeerCheckActive, PeerCheckOff and
	// PeerCheckNotNeeded.
	Mode string `json:"mode"`
	// Reason says why the check is off, or why it is not needed.
	Reason string `json:"reason,omitempty"`
	// Degraded is true once a lookup failed while the check was active. GRAI let each
	// such connection in unchecked: LookupFailures counts them, and LastLookupError is
	// the latest error.
	Degraded        bool   `json:"degraded,omitempty"`
	LookupFailures  int    `json:"lookupFailures,omitempty"`
	LastLookupError string `json:"lastLookupError,omitempty"`
	// Refused counts the connections refused because another user made them.
	Refused int `json:"refused,omitempty"`
}

// peerHooks are the parts of the peer check that come from the system. Tests replace
// them, so that no test depends on another user's sockets.
type peerHooks struct {
	goos string
	// uid is the user who runs GRAI: the effective user ID, which the system records
	// as the owner of the sockets GRAI makes and which the self-test checks.
	uid      int
	lookup   func(server, client *net.TCPAddr) (uid uint32, found bool, err error)
	selfTest func(server *net.TCPAddr) error
}

func systemPeerHooks() peerHooks {
	return peerHooks{
		goos:     runtime.GOOS,
		uid:      os.Geteuid(),
		lookup:   platform.LoopbackPeerUID,
		selfTest: platform.LoopbackPeerSelfTest,
	}
}

// peerVerdict is the decision for one connection.
type peerVerdict int

const (
	peerAllow peerVerdict = iota
	peerRefuse
	// peerAllowUnchecked: the lookup failed. The connection is let in, and the check
	// is marked degraded (OD-5).
	peerAllowUnchecked
)

// judgePeer decides a connection from the lookup of its client socket. The user who
// runs GRAI is let in, and so is root: root owns the sockets of system relays, such as
// WSL's, that forward the person's own browser. Any other user is refused. A socket
// that is not found is let in: the connection was forwarded, or its client has closed
// and cannot read the answer.
func judgePeer(self, uid uint32, found bool, err error) peerVerdict {
	switch {
	case err != nil:
		return peerAllowUnchecked
	case !found:
		return peerAllow
	case uid == self, uid == 0:
		return peerAllow
	}
	return peerRefuse
}

// peerGuard is the peer check of one run of GRAI's page, from the start of its
// listener to its close.
type peerGuard struct {
	mode   string
	reason string
	uid    uint32
	lookup func(server, client *net.TCPAddr) (uint32, bool, error)

	mu        sync.Mutex
	failures  int
	lastError string
	refused   int
}

// startPeerGuard sets up the peer check for a listener that has just started at addr,
// before the page serves anything: the self-test's connection waits in the listener's
// queue. When the self-test fails, the check is off for this run, with the reason kept.
func startPeerGuard(h peerHooks, addr *net.TCPAddr) *peerGuard {
	if h.goos == "windows" {
		return &peerGuard{mode: PeerCheckNotNeeded, reason: peerNotNeededReason}
	}
	if h.uid < 0 {
		return &peerGuard{mode: PeerCheckOff, reason: "this system has no user IDs"}
	}
	var err error
	for attempt := 0; attempt < peerSelfTestAttempts; attempt++ {
		if err = h.selfTest(addr); err == nil || errors.Is(err, platform.ErrLoopbackPeerUnsupported) {
			break
		}
	}
	switch {
	case errors.Is(err, platform.ErrLoopbackPeerUnsupported):
		return &peerGuard{mode: PeerCheckOff, reason: "GRAI cannot look up who made a loopback connection on " + h.goos}
	case err != nil:
		return &peerGuard{mode: PeerCheckOff, reason: err.Error()}
	}
	return &peerGuard{mode: PeerCheckActive, uid: uint32(h.uid), lookup: h.lookup}
}

// allows looks up who made a connection and decides it. It counts refusals and failed
// lookups for PeerCheckState.
func (g *peerGuard) allows(conn net.Conn) bool {
	if g.mode != PeerCheckActive {
		return true
	}
	var (
		uid   uint32
		found bool
		err   = errors.New("web: the connection is not a TCP connection")
	)
	server, serverOK := conn.LocalAddr().(*net.TCPAddr)
	client, clientOK := conn.RemoteAddr().(*net.TCPAddr)
	if serverOK && clientOK {
		for attempt := 0; attempt < peerLookupAttempts; attempt++ {
			if uid, found, err = g.lookup(server, client); err == nil {
				break
			}
		}
	}
	switch judgePeer(g.uid, uid, found, err) {
	case peerRefuse:
		g.mu.Lock()
		g.refused++
		g.mu.Unlock()
		return false
	case peerAllowUnchecked:
		g.mu.Lock()
		g.failures++
		g.lastError = err.Error()
		g.mu.Unlock()
	}
	return true
}

func (g *peerGuard) state() PeerCheckState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return PeerCheckState{
		Mode:            g.mode,
		Reason:          g.reason,
		Degraded:        g.failures > 0,
		LookupFailures:  g.failures,
		LastLookupError: g.lastError,
		Refused:         g.refused,
	}
}

type peerConnKey struct{}

// peerConn is one connection to the page. Its verdict is decided at its first request
// and holds for every request on it.
type peerConn struct {
	guard *peerGuard
	conn  net.Conn
	once  sync.Once
	allow bool
}

// connContext keeps each connection that the page accepts in its context, for the
// check at its first request (http.Server.ConnContext).
func (g *peerGuard) connContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, peerConnKey{}, &peerConn{guard: g, conn: c})
}

// peerAllowed decides the connection that a request came on, once per connection. The
// server that EnsureStarted builds puts every connection it accepts in the context of
// each request on it. A request without one did not come through a listener at all:
// only tests call the routes directly, and such a request has no socket to look up.
func peerAllowed(r *http.Request) bool {
	pc, ok := r.Context().Value(peerConnKey{}).(*peerConn)
	if !ok {
		return true
	}
	pc.once.Do(func() { pc.allow = pc.guard.allows(pc.conn) })
	return pc.allow
}

// refusePeer answers a connection that another user made, and closes it: its next
// requests would be refused too.
func refusePeer(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	http.Error(w, peerRefusal, http.StatusForbidden)
}

// peerSystem returns the system parts of the peer check. Call it with s.mu held.
func (s *Server) peerSystem() peerHooks {
	if s.peerHooks.goos == "" {
		return systemPeerHooks()
	}
	return s.peerHooks
}

// PeerCheckState says whether GRAI's page refuses connections that other users of this
// computer make, for GRAI's status and doctor (G-11, OD-5).
func (s *Server) PeerCheckState() PeerCheckState {
	s.mu.Lock()
	g, goos := s.peer, s.peerSystem().goos
	s.mu.Unlock()
	switch {
	case g != nil:
		return g.state()
	case goos == "windows":
		return PeerCheckState{Mode: PeerCheckNotNeeded, Reason: peerNotNeededReason}
	}
	return PeerCheckState{Mode: PeerCheckNotStarted}
}
