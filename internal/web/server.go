// Package web implements GRAI's on-demand loopback HTTP server bound exclusively
// to 127.0.0.1:0 (ephemeral port), serving single-file CSP-strict screens from
// ui.RenderLoopbackPage and CSRF + session-cookie protected JSON APIs.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/ui"
)

const (
	// sessionCookiePrefix starts the name of GRAI's session cookies. The name of the
	// cookie in use carries the page's port (sessionCookieName).
	sessionCookiePrefix = "grai_session"
	csrfHeaderName      = "X-GRAI-CSRF"
	maxJSONBodyBytes    = 1 << 20 // 1 MiB

	sessionIdleTimeout = 12 * time.Hour
	sessionMaxAge      = 7 * 24 * time.Hour
	maxSessions        = 32
	signInTicketTTL    = 2 * time.Minute

	// maxSignInLinks bounds the sign-in links the server remembers, live or spent.
	maxSignInLinks = 256
	// spentSignInLinkMemory is how long a link is remembered after it expired, so that
	// opening it again is answered as a used link rather than an unknown one.
	spentSignInLinkMemory = 30 * time.Minute
)

// webSession is one browser that GRAI signed in. Every session has its own CSRF token.
type webSession struct {
	csrf     string
	created  time.Time
	lastSeen time.Time
	// development: a development build of GateRook got it (ForgetGateRook).
	development bool
}

// signInLink is a one-time sign-in link. It lives only in this server's memory, never
// in grai.db: a program that can write the database cannot add a link that signs a
// browser in, and one that can read it cannot race the person's browser to a real
// link (store M1).
type signInLink struct {
	target  string
	created time.Time
	expires time.Time
	used    bool
	// development: a development build of GateRook got it (ForgetGateRook).
	development bool
}

type signInLinkState int

const (
	signInLinkUnknown signInLinkState = iota
	signInLinkSpent                   // used or expired
	signInLinkFresh                   // unused and unexpired: now used
)

// Server is a lazily started 127.0.0.1 ephemeral-port HTTP server backed by ops.Engine.
//
// GRAI signs in a browser with a single-use link. Only the system opener,
// the Linux headless fallback and an authorized GateRook desktop receive
// these links. MCP receives only plain page addresses. Before
// anything else, a connection that another user of this computer made is refused
// (peer.go).
type Server struct {
	engine          *ops.Engine
	downloads       *packageDownloads
	clientSetup     sync.Mutex
	gateRookPairing gateRookPairing

	sessMu   sync.Mutex
	sessions map[string]*webSession

	linkMu      sync.Mutex
	signInLinks map[string]*signInLink

	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	baseURL string
	port    int
	// The daemon can show only one key picker across all signed-in pages.
	pickSSHKey   func(context.Context) (string, error)
	cancelPicker context.CancelFunc
	// peerHooks are the system parts of the peer check (tests replace them), and peer
	// is the check of the page's current run (G-11).
	peerHooks peerHooks
	peer      *peerGuard

	openMu      sync.Mutex
	openBrowser func(string) error
	lastOpened  map[string]time.Time
	openTimes   map[bool][]time.Time // keyed by "is an approval page"
	gate        func() (leave func(), ok bool)
	// openFailed records when OpenInBrowser last could not open a page, by openKey.
	openFailed         map[string]time.Time
	lastTerminalSignIn time.Time
}

// New creates an unstarted loopback web Server. Call EnsureStarted() when a URL is requested.
func New(engine *ops.Engine) (*Server, error) {
	if engine == nil {
		return nil, errors.New("web: ops.Engine is required")
	}
	return &Server{engine: engine, peerHooks: systemPeerHooks(), pickSSHKey: platform.PickSSHKey}, nil
}

// EnsureStarted binds 127.0.0.1:0 if not already listening and returns http://127.0.0.1:<port>.
func (s *Server) EnsureStarted() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseURL != "" && s.ln != nil {
		return s.baseURL, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("web: listen 127.0.0.1:0: %w", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	// The peer check tests itself before the page serves anything (G-11).
	peer := startPeerGuard(s.peerSystem(), tcpAddr)
	s.ln = ln
	s.port = tcpAddr.Port
	s.peer = peer
	s.baseURL = fmt.Sprintf("http://127.0.0.1:%d", s.port)
	s.downloads = newPackageDownloads(s.engine)
	s.srv = &http.Server{
		Handler: s.routes(),
		// Every connection goes into the context of its requests, so that routes()
		// decides once per connection who made it.
		ConnContext:       peer.connContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	// Capture the receiver under the lock before Close can clear s.srv.
	go s.srv.Serve(ln)
	return s.baseURL, nil
}

// Port returns the bound loopback TCP port, or 0 if the server has not been started yet.
func (s *Server) Port() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// Close shuts down the HTTP server gracefully if started.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	srv := s.srv
	if s.cancelPicker != nil {
		s.cancelPicker()
	}
	if s.downloads != nil {
		s.downloads.cancel()
		s.downloads = nil
	}
	s.srv = nil
	s.ln = nil
	s.baseURL = ""
	s.port = 0
	s.peer = nil
	s.mu.Unlock()
	// Links for this address die with it.
	s.linkMu.Lock()
	s.signInLinks = nil
	s.linkMu.Unlock()
	if srv == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
	}
	return srv.Shutdown(ctx)
}

// ticketURL lazily starts the loopback server and returns http://127.0.0.1:<port>/t/<ticketID>.
func (s *Server) ticketURL(ticketID string) (string, error) {
	base, err := s.EnsureStarted()
	if err != nil {
		return "", err
	}
	return base + "/t/" + url.PathEscape(ticketID), nil
}

// ConsoleURL lazily starts the server and returns the console's address. It carries no
// credentials: it opens only in a browser that GRAI has signed in.
func (s *Server) ConsoleURL() (string, error) {
	base, err := s.EnsureStarted()
	if err != nil {
		return "", err
	}
	return base + "/console", nil
}

// SharingURL is the address of the endpoint sharing page without credentials.
func (s *Server) SharingURL() (string, error) {
	base, err := s.EnsureStarted()
	if err != nil {
		return "", err
	}
	return base + "/sharing", nil
}

// ConnectURL lazily starts the server and returns the connection form's address, without credentials.
func (s *Server) ConnectURL() (string, error) {
	base, err := s.EnsureStarted()
	if err != nil {
		return "", err
	}
	return base + "/connect", nil
}

// ApprovalsURL lazily starts the server and returns the approvals queue's address, without credentials.
func (s *Server) ApprovalsURL() (string, error) {
	base, err := s.EnsureStarted()
	if err != nil {
		return "", err
	}
	return base + "/approvals", nil
}

// oneTimeSignInURL returns a link that signs one browser in to GRAI and then shows
// target, a path on this server. The link works once and for two minutes. It is for
// the person's browser, the Linux headless fallback or the isolated GateRook console.
// The link exists only in this server's memory.
func (s *Server) oneTimeSignInURL(_ context.Context, target string) (string, error) {
	return s.newSignInURL(target, false)
}

func (s *Server) newSignInURL(target string, development bool) (string, error) {
	if !isLocalPath(target) {
		return "", fmt.Errorf("%w: sign-in target must be a path on GRAI's page, got %q", ops.ErrInvalidInput, target)
	}
	if _, err := s.EnsureStarted(); err != nil {
		return "", err
	}
	id, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	s.addSignInLink(id, target, time.Now(), development)
	return s.ticketURL(id)
}

// addSignInLink remembers a new sign-in link. It first forgets links that expired
// long ago and, when the server still remembers too many, the oldest ones.
func (s *Server) addSignInLink(id, target string, now time.Time, development bool) {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	if s.signInLinks == nil {
		s.signInLinks = make(map[string]*signInLink)
	}
	for key, link := range s.signInLinks {
		if now.Sub(link.expires) > spentSignInLinkMemory {
			delete(s.signInLinks, key)
		}
	}
	for len(s.signInLinks) >= maxSignInLinks {
		oldest := ""
		for key, link := range s.signInLinks {
			if oldest == "" || link.created.Before(s.signInLinks[oldest].created) {
				oldest = key
			}
		}
		delete(s.signInLinks, oldest)
	}
	s.signInLinks[id] = &signInLink{target: target, created: now, expires: now.Add(signInTicketTTL), development: development}
}

// useSignInLink uses a sign-in link: a fresh link becomes used and gives its target
// once. A used or expired link gives its target with signInLinkSpent.
func (s *Server) useSignInLink(id string, now time.Time) (string, signInLinkState) {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	link, ok := s.signInLinks[id]
	if !ok {
		return "", signInLinkUnknown
	}
	if link.used || !now.Before(link.expires) {
		return link.target, signInLinkSpent
	}
	link.used = true
	return link.target, signInLinkFresh
}

// isLocalPath accepts "/path?query" on this server and nothing that could leave it.
func isLocalPath(target string) bool {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.ContainsAny(target, "\\\r\n") {
		return false
	}
	u, err := url.Parse(target)
	return err == nil && u.Scheme == "" && u.Host == "" && strings.HasPrefix(u.Path, "/")
}

// Pages that OpenInBrowser can show in the person's browser.
const (
	ScreenApproval   = "approval"
	ScreenApprovals  = "approvals"
	ScreenUI         = "ui" // Alias for the console overview.
	ScreenConsole    = "console"
	ScreenSharing    = "sharing"
	ScreenConnect    = "connect"
	ScreenConnection = "connection"
	// ScreenDeleteConnection opens a confirmation. Only the signed-in page can delete.
	ScreenDeleteConnection = "delete-connection"
)

const (
	reopenInterval = 2 * time.Second // the same page is not opened twice within this time
	opensPerMinute = 10              // per bucket: approval pages, and every other page

	// terminalLinkWindow is how long after GRAI could not open a page in a browser it
	// gives a sign-in link to that page for a terminal.
	terminalLinkWindow = time.Minute
)

// terminalLinkOS is the system GRAI runs on, which decides whether a sign-in link may
// be printed in a terminal (tests change it).
var terminalLinkOS = runtime.GOOS

// ErrBrowserOpen identifies launcher failures whose details must stay out of MCP.
var ErrBrowserOpen = errors.New("web: could not open a browser")

// OpenResult says which page OpenInBrowser showed. AlreadyOpen is true when GRAI had
// opened the same page a moment before and did not open another tab.
type OpenResult struct {
	Screen      string
	AlreadyOpen bool
}

// SetBrowserOpener replaces the function that opens a URL in the person's browser (tests).
func (s *Server) SetBrowserOpener(open func(string) error) {
	s.openMu.Lock()
	s.openBrowser = open
	s.openMu.Unlock()
}

// OpenInBrowser opens one of GRAI's pages in the person's default browser and returns
// the page that was opened. The signed-in address goes from the daemon straight to the
// browser and is never returned, so an MCP client (the model) can ask for the page
// without learning anything it could use to act as the person.
func (s *Server) OpenInBrowser(ctx context.Context, screen, id, connType string) (OpenResult, error) {
	screen, id, connType = normalizeOpen(screen, id, connType)

	// One lock for the whole open: two calls for the same page never open two tabs.
	s.openMu.Lock()
	defer s.openMu.Unlock()
	now := time.Now()
	key := openKey(screen, id, connType)
	if last, ok := s.lastOpened[key]; ok && now.Sub(last) < reopenInterval {
		return OpenResult{Screen: screen, AlreadyOpen: true}, nil
	}
	// Approval pages have their own budget, so opening other pages in a loop cannot
	// stop the person from opening a request they need to approve.
	bucket := screen == ScreenApproval
	if s.openTimes == nil {
		s.openTimes = make(map[bool][]time.Time)
	}
	recent := s.openTimes[bucket][:0]
	for _, t := range s.openTimes[bucket] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	s.openTimes[bucket] = recent
	if len(recent) >= opensPerMinute {
		return OpenResult{}, fmt.Errorf("web: GRAI opened too many pages in the last minute; try again shortly or run `grai open %s` in a terminal", screen)
	}
	target, err := s.browserTarget(ctx, screen, id, connType)
	if err != nil {
		return OpenResult{}, err
	}
	open := s.openBrowser
	if open == nil {
		open = defaultBrowserOpener
	}
	if err := open(target); err != nil {
		if s.openFailed == nil {
			s.openFailed = make(map[string]time.Time)
		}
		for k, t := range s.openFailed {
			if now.Sub(t) > terminalLinkWindow {
				delete(s.openFailed, k)
			}
		}
		s.openFailed[key] = now
		return OpenResult{}, fmt.Errorf("%w (%v); run `grai open %s` in a terminal", ErrBrowserOpen, err, screen)
	}
	if s.lastOpened == nil {
		s.lastOpened = make(map[string]time.Time)
	}
	for k, t := range s.lastOpened {
		if now.Sub(t) >= reopenInterval {
			delete(s.lastOpened, k)
		}
	}
	s.lastOpened[key] = now
	s.openTimes[bucket] = append(s.openTimes[bucket], now)
	return OpenResult{Screen: screen}, nil
}

// TerminalSignIn is a one-time sign-in link for the person to open by hand, with the
// command that makes GRAI's page reachable from the computer where the browser runs.
type TerminalSignIn struct {
	URL  string
	Port int
	// SSHForward forwards GRAI's port, with the same number on both ends: the page
	// answers only requests that name its own port.
	SSHForward string
}

// Message is the text `grai open` prints for the person.
func (t TerminalSignIn) Message() string {
	return "GRAI could not open a browser on this computer.\n" +
		"Open this link in a browser within two minutes. It signs one browser in to GRAI and works once:\n" +
		"  " + t.URL + "\n" +
		"If the browser runs on another computer, forward GRAI's port from there first, with the same number on both ends:\n" +
		"  " + t.SSHForward + " <this computer>\n"
}

// SignInLinkForTerminal gives a one-time sign-in link to a page for `grai open` to
// print, for a person whose browser GRAI cannot reach: a computer without a desktop,
// or one the person reaches over SSH (M6). It gives one only on Linux, WSL included,
// and only once for each time in the last minute that OpenInBrowser could not open
// that page. On macOS and Windows a desktop browser is always there, and a sign-in
// link never appears in a terminal, where scrollback and logs would keep it.
func (s *Server) SignInLinkForTerminal(ctx context.Context, screen, id, connType string) (TerminalSignIn, error) {
	if terminalLinkOS != "linux" {
		return TerminalSignIn{}, fmt.Errorf("web: GRAI prints no sign-in link on %s; it signs in only the browser it opens", terminalLinkOS)
	}
	screen, id, connType = normalizeOpen(screen, id, connType)
	key := openKey(screen, id, connType)
	s.openMu.Lock()
	failed, ok := s.openFailed[key]
	delete(s.openFailed, key)
	s.openMu.Unlock()
	if !ok || time.Since(failed) > terminalLinkWindow {
		return TerminalSignIn{}, errors.New("web: GRAI gives a sign-in link for a terminal only after it could not open that page in a browser")
	}
	path, err := s.ScreenPath(ctx, screen, id, connType)
	if err != nil {
		return TerminalSignIn{}, err
	}
	link, err := s.oneTimeSignInURL(ctx, path)
	if err != nil {
		return TerminalSignIn{}, err
	}
	port := s.Port()
	s.openMu.Lock()
	s.lastTerminalSignIn = time.Now()
	s.openMu.Unlock()
	return TerminalSignIn{URL: link, Port: port, SSHForward: fmt.Sprintf("ssh -L %d:127.0.0.1:%d", port, port)}, nil
}

// LastTerminalSignIn returns when SignInLinkForTerminal last gave a link, for GRAI's
// status, or the zero time.
func (s *Server) LastTerminalSignIn() time.Time {
	s.openMu.Lock()
	defer s.openMu.Unlock()
	return s.lastTerminalSignIn
}

// normalizeOpen cleans the arguments of a request to open a page.
func normalizeOpen(screen, id, connType string) (string, string, string) {
	screen = strings.ToLower(strings.TrimSpace(screen))
	if screen == "" || screen == ScreenUI {
		screen = ScreenConsole
	}
	return screen, strings.TrimSpace(id), strings.TrimSpace(connType)
}

// openKey names a page for deduplication; it ignores the arguments a page does not use.
func openKey(screen, id, connType string) string {
	switch screen {
	case ScreenApproval, ScreenConnection, ScreenDeleteConnection:
		return screen + "\x00" + id
	case ScreenConnect:
		return screen + "\x00" + strings.ToLower(connType)
	default:
		return screen
	}
}

// browserTarget returns a one-time sign-in link to the page: it goes from the daemon
// straight to the person's browser.
func (s *Server) browserTarget(ctx context.Context, screen, id, connType string) (string, error) {
	path, err := s.ScreenPath(ctx, screen, id, connType)
	if err != nil {
		return "", err
	}
	return s.oneTimeSignInURL(ctx, path)
}

// ScreenPath returns the path of one of GRAI's pages on this server.
func (s *Server) ScreenPath(ctx context.Context, screen, id, connType string) (string, error) {
	switch screen {
	case ScreenApproval:
		if id == "" {
			return "", fmt.Errorf("%w: an approval handle is required", ops.ErrInvalidInput)
		}
		ap, err := s.engine.GetApproval(ctx, id)
		if err != nil {
			return "", err
		}
		return "/approvals?id=" + url.QueryEscape(ap.ID), nil
	case ScreenApprovals:
		return "/approvals", nil
	case ScreenConsole, "", ScreenUI:
		return "/console", nil
	case ScreenSharing:
		return "/sharing", nil
	case ScreenConnect:
		if connType == "" {
			return "/connect", nil
		}
		if _, err := s.engine.GetConnectorSchema(connType); err != nil {
			return "", err
		}
		return "/connect?type=" + url.QueryEscape(connType), nil
	case ScreenConnection, ScreenDeleteConnection:
		if id == "" {
			return "", fmt.Errorf("%w: a connection name or ID is required", ops.ErrInvalidInput)
		}
		detail, err := s.engine.GetConnectionDetail(ctx, id)
		if err != nil {
			return "", err
		}
		path := "/connections/" + url.PathEscape(detail.ID)
		if screen == ScreenDeleteConnection {
			path += "?delete=1"
		}
		return path, nil
	default:
		return "", fmt.Errorf("%w: unknown GRAI page %q (use ui, console, sharing, approval, approvals, connect or connection)", ops.ErrInvalidInput, screen)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Static non-secret vendor integration icons (strictly validated bare filenames from embedded FS)
	mux.HandleFunc("GET /assets/integrations/{name}", s.handleIntegrationAsset)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = io.WriteString(w, ui.LogoMarkSVG())
	})
	mux.HandleFunc("GET /assets/fonts/{name}", func(w http.ResponseWriter, r *http.Request) {
		font, err := ui.AssetsFS.ReadFile("assets/fonts/" + r.PathValue("name"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "font/woff2")
		_, _ = w.Write(font)
	})

	// Entry page routes
	mux.HandleFunc("GET /t/{ticketId}", s.handleTicketEntry)
	mux.HandleFunc("GET /desktop-signin", s.handleDesktopSignIn)
	mux.HandleFunc("GET /console", s.handleConsolePage)
	s.registerSharing(mux)
	mux.HandleFunc("GET /connect", s.handleConnectPage)
	mux.HandleFunc("GET /connections/{id}", s.handleConnectionEditPage)
	mux.HandleFunc("GET /approvals", s.handleApprovalsPage)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		s.handleConsolePage(w, r)
	})

	// Authenticated JSON API routes
	mux.HandleFunc("GET /api/status", s.apiGuard(s.apiStatus))
	mux.HandleFunc("GET /api/endpoint", s.apiGuard(s.apiEndpoint))
	mux.HandleFunc("POST /api/endpoint", s.apiGuard(s.apiEndpoint))
	mux.HandleFunc("GET /api/catalog", s.apiGuard(s.apiCatalog))
	mux.HandleFunc("GET /api/schema/{type}", s.apiGuard(s.apiSchema))
	mux.HandleFunc("GET /api/connector-types/{type}/form", s.apiGuard(s.apiConnectorFormSchema))
	mux.HandleFunc("GET /api/connector-types/{type}/package", s.apiGuard(s.downloads.handle))
	mux.HandleFunc("POST /api/connector-types/{type}/package", s.apiGuard(s.downloads.handle))
	mux.HandleFunc("POST /api/form-tickets", s.apiGuard(s.apiCreateFormTicket))

	mux.HandleFunc("GET /api/connection-logs", s.apiGuard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"items": s.engine.ConnectionLogs(ops.MaxConnectionLogs)})
	}))
	mux.HandleFunc("GET /api/connections", s.apiGuard(s.apiListConnections))
	mux.HandleFunc("POST /api/connections", s.apiGuard(s.apiSaveDirectConnection))
	mux.HandleFunc("POST /api/connections/health", s.apiGuard(s.apiCheckAllConnectionsHealth))
	mux.HandleFunc("POST /api/connections/test", s.apiGuard(s.apiTestDirectConnection))
	mux.HandleFunc("POST /api/connections/suggest", s.apiGuard(s.apiSuggestConnection))
	mux.HandleFunc("POST /api/connections/databases", s.apiGuard(s.apiDiscoverDatabases))
	mux.HandleFunc("POST /api/connections/projects", s.apiGuard(s.apiDiscoverProjects))
	mux.HandleFunc("POST /api/connections/browse-files", s.apiGuard(s.apiBrowseRemoteFiles))
	mux.HandleFunc("POST /api/connections/pick-ssh-key", s.apiGuard(s.apiPickSSHKey))
	mux.HandleFunc("GET /api/connections/{id}", s.apiGuard(s.apiGetConnectionDetail))
	mux.HandleFunc("PUT /api/connections/{id}", s.apiGuard(s.apiUpdateConnection))
	mux.HandleFunc("DELETE /api/connections/{id}", s.apiGuard(s.apiDeleteConnection))
	mux.HandleFunc("POST /api/connections/{id}/update", s.apiGuard(s.apiUpdateConnection))
	mux.HandleFunc("POST /api/connections/{id}/test-edit", s.apiGuard(s.apiTestConnectionEdit))
	mux.HandleFunc("POST /api/connections/{id}/secrets", s.apiGuard(s.apiReplaceConnectionSecret))
	mux.HandleFunc("POST /api/connections/{id}/tools/mode", s.apiGuard(s.apiSetConnectionToolMode))
	mux.HandleFunc("POST /api/connections/{id}/delete", s.apiGuard(s.apiDeleteConnection))
	mux.HandleFunc("POST /api/connections/{id}/health", s.apiGuard(s.apiCheckConnectionHealth))
	mux.HandleFunc("POST /api/connections/{id}/test", s.apiGuard(s.apiTestConnectionByID))
	mux.HandleFunc("POST /api/connections/{id}/disable", s.apiGuard(s.apiSetConnectionEnabled(false)))
	mux.HandleFunc("POST /api/connections/{id}/enable", s.apiGuard(s.apiSetConnectionEnabled(true)))

	mux.HandleFunc("GET /api/approvals", s.apiGuard(s.apiListApprovals))
	mux.HandleFunc("GET /api/approvals/{id}", s.apiGuard(s.apiGetApproval))
	mux.HandleFunc("POST /api/approvals/{id}/decide", s.apiGuard(s.apiDecideApproval))

	mux.HandleFunc("GET /api/insights", s.apiGuard(s.apiInsights))
	mux.HandleFunc("GET /api/activity", s.apiGuard(s.apiActivityPage))
	mux.HandleFunc("GET /api/activity/{id}", s.apiGuard(s.apiActivityDetail))
	mux.HandleFunc("GET /api/audit", s.apiGuard(s.apiActivity))
	mux.HandleFunc("GET /api/audit/verify", s.apiGuard(s.apiVerifyAudit))
	mux.HandleFunc("GET /api/audit/{id}", s.apiGuard(s.apiActivityDetail))

	mux.HandleFunc("POST /api/updates/automatic", s.apiGuard(s.apiAutomaticUpdates))

	mux.HandleFunc("GET /api/integrity", s.apiGuard(s.apiIntegrity))
	mux.HandleFunc("POST /api/integrity/accept", s.apiGuard(s.apiAcceptIntegrity))

	mux.HandleFunc("GET /api/clients", s.apiGuard(s.apiListClients))
	mux.HandleFunc("POST /api/clients/connect", s.apiGuard(s.apiConnectClient))
	mux.HandleFunc("POST /api/clients/{id}/revoke", s.apiGuard(s.apiRevokeClient))
	mux.HandleFunc("POST /api/clients/{id}/restore", s.apiGuard(s.apiRestoreClient))

	mux.HandleFunc("POST /api/drafts/test", s.apiGuard(s.apiTestDirectConnection))
	mux.HandleFunc("POST /api/drafts/save", s.apiGuard(s.apiSaveDirectConnection))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Who made the connection comes first: a connection that another user of this
		// computer made gets the refusal and nothing else, whatever it asks for and
		// whatever its Host header says (G-11 peer check).
		if !peerAllowed(r) {
			refusePeer(w)
			return
		}
		// GRAI listens on 127.0.0.1 only. A request for another name came from a page on
		// another site through DNS rebinding, and one for another port through a relay,
		// such as a development server that forwards requests to GRAI. This is hygiene:
		// a relay that rewrites the Host header gets past it, and what stops a program
		// holding the session cookie is that the cookie alone opens nothing.
		if !s.hostAllowed(r.Host) {
			http.Error(w, "Misdirected request.", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// ── Page Handlers ───────────────────────────────────────────────────────────────────────────────

func (s *Server) handleTicketEntry(w http.ResponseWriter, r *http.Request) {
	// Only a sign-in link opens anything here, and sign-in links live only in this
	// server's memory: grai.db is never asked, so no row in it signs a browser in
	// (store M1). GRAI's pages carry no data, and a connection-form ticket is used only
	// through the API.
	ticket := strings.TrimSpace(r.PathValue("ticketId"))
	target, state := s.useSignInLink(ticket, time.Now())
	switch state {
	case signInLinkUnknown:
		http.Error(w, "Invalid or unknown ticket.", http.StatusNotFound)
		return
	case signInLinkSpent:
		// A signed-in browser that opens a used or expired link again goes to the link's
		// page, with no token and no page: its page has the token in the storage of
		// GRAI's origin already. Anything else that sends the cookie, which the browser
		// sends to every server on 127.0.0.1, gets no token either.
		if _, ok := s.sessionFromRequest(r); ok && isLocalPath(target) {
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		http.Error(w, "This one-time link has expired or was already used.", http.StatusGone)
		return
	}

	// A sign-in link works once. Every sign-in starts a new session with its own token
	// and ends the session that this browser's cookie named, so copies of the old cookie
	// stop working (rotation).
	s.endRequestSession(r)
	id, csrf, err := s.newSession()
	if err != nil || !s.bindSessionToLink(id, ticket) {
		http.Error(w, "Could not sign in.", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, id)
	s.expireOtherSessionCookies(w, r)
	if !isLocalPath(target) {
		target = "/console"
	}
	renderSignInPage(w, csrf, target)
}

// GRAI's pages are static shells (M2). Their HTML holds no data from GRAI: no request,
// digest, console state, connection, form ticket or key. The browser sends the session
// cookie to every server on 127.0.0.1, so a program could fetch a page with the cookie
// alone. The screens load their data through /api, which also needs the session's CSRF
// token from the storage of GRAI's origin. A page repeats only what its own address
// says (which request or connection to show, which form to open), and looks nothing up.

func (s *Server) handleConsolePage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	s.renderScreen(w, "console", ui.LoopbackPage{})
}

func (s *Server) handleApprovalsPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	// /approvals?id=ap_... shows that request first.
	focus, _ := pageParam(r.URL.Query().Get("id"), maxPageIDLen)
	s.renderScreen(w, "approval-card", ui.LoopbackPage{QueueMode: true, ConsoleURL: "/console", Focus: focus})
}

func (s *Server) handleConnectPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	if editID := strings.TrimSpace(r.URL.Query().Get("edit")); editID != "" {
		http.Redirect(w, r, "/connections/"+url.PathEscape(editID), http.StatusFound)
		return
	}
	// The form asks the API for the catalog, the names in use and its form ticket.
	connType, _ := pageParam(r.URL.Query().Get("type"), maxPageTypeLen)
	s.renderScreen(w, "connection-form", ui.LoopbackPage{PreselectType: connType})
}

func (s *Server) handleConnectionEditPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	// The page reads the connection through the API, which also says when there is none.
	id, _ := pageParam(r.PathValue("id"), maxPageIDLen)
	s.renderScreen(w, "connection-edit", ui.LoopbackPage{ConnectionID: id})
}

const (
	maxPageIDLen   = 128
	maxPageTypeLen = 64
)

// pageParam returns a value from a page's own address for the page to load through the
// API, when it is short and made only of the characters of GRAI's handles, IDs,
// connection names and connector types.
func pageParam(raw string, maxLen int) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > maxLen {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == ':') {
			return "", false
		}
	}
	return v, true
}

func (s *Server) renderScreen(w http.ResponseWriter, name string, page ui.LoopbackPage) {
	html, err := ui.RenderLoopbackPage(name, page)
	if err != nil {
		http.Error(w, "Internal error rendering page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, html)
}

// ── Auth & CSRF Guards ──────────────────────────────────────────────────────────────────────────

// authenticatePage admits a browser that GRAI signed in, or answers that it must sign
// in first. Pages carry no data and no CSRF token: the sign-in page stored the token in
// GRAI's origin, and the screens load their data through the API with it.
func (s *Server) authenticatePage(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := s.sessionFromRequest(r); !ok {
		s.signInRequired(w)
		return false
	}
	leave, ok := s.enter()
	if !ok {
		http.Error(w, restartingText, http.StatusServiceUnavailable)
		return false
	}
	leave()
	return true
}

const restartingText = "GRAI is restarting to update itself. Open it again in a few seconds."

// SetGate tells the daemon about each request of a signed-in browser. An
// automatic update waits until nobody uses the page, and refuses requests that
// arrive after it began. Set it before the page starts.
func (s *Server) SetGate(gate func() (leave func(), ok bool)) { s.gate = gate }

func (s *Server) enter() (leave func(), ok bool) {
	if s.gate == nil {
		return func() {}, true
	}
	return s.gate()
}

// Busy says what a restart would interrupt besides requests, or "".
func (s *Server) Busy() string {
	s.linkMu.Lock()
	now := time.Now()
	for _, link := range s.signInLinks {
		if !link.used && now.Before(link.expires) {
			s.linkMu.Unlock()
			return "a browser is signing in"
		}
	}
	s.linkMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelPicker != nil {
		return "a file dialog is open"
	}
	if s.downloads != nil && s.downloads.busy() {
		return "a connector is being downloaded"
	}
	return ""
}

// signInScript stores the session's CSRF token in the storage of GRAI's origin, which
// is bound to GRAI's port, and then shows the page. Its hash is the page's only script source.
const signInScript = `(function () {
  var data = JSON.parse(document.getElementById('grai-signin').textContent);
  try { window.localStorage.setItem('grai.csrf', data.csrf); } catch (e) {
    try { window.sessionStorage.setItem('grai.csrf', data.csrf); } catch (e2) {}
  }
  window.location.replace(data.target);
})();`

var signInScriptHash = func() string {
	sum := sha256.Sum256([]byte(signInScript))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

// renderSignInPage answers a one-time sign-in link. Only the browser that opened the
// link receives the session's CSRF token.
func renderSignInPage(w http.ResponseWriter, csrf, target string) {
	data, err := json.Marshal(map[string]string{"csrf": csrf, "target": target})
	if err != nil {
		http.Error(w, "Could not sign in.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src '"+signInScriptHash+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Signing in to GRAI</title></head><body>`+
		`<p>Signing in to GRAI…</p><noscript><p>GRAI needs JavaScript to sign in.</p></noscript>`+
		`<script id="grai-signin" type="application/json">`+string(data)+`</script>`+
		`<script>`+signInScript+`</script></body></html>`)
}

func (s *Server) signInRequired(w http.ResponseWriter) {
	http.Error(w, "Sign in to GRAI first. GRAI signs your browser in when it opens a page for you: press "+
		"Approve in GRAI or Open in GRAI on GRAI's card in your AI app, or run `grai open` in a terminal.", http.StatusUnauthorized)
}

// newSession starts a session for one browser and returns its cookie value and CSRF token.
func (s *Server) newSession() (string, string, error) {
	id, err := randomHexToken(32)
	if err != nil {
		return "", "", err
	}
	csrf, err := randomHexToken(32)
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[string]*webSession)
	}
	for key, sess := range s.sessions {
		if sessionExpired(sess, now) {
			delete(s.sessions, key)
		}
	}
	for len(s.sessions) >= maxSessions {
		oldest := ""
		for key, sess := range s.sessions {
			if oldest == "" || sess.lastSeen.Before(s.sessions[oldest].lastSeen) {
				oldest = key
			}
		}
		delete(s.sessions, oldest)
	}
	s.sessions[id] = &webSession{csrf: csrf, created: now, lastSeen: now}
	return id, csrf, nil
}

// sessionCookieName is the name of this server's session cookie: grai_session_<port>.
// Browsers send the cookies of 127.0.0.1 to every port, so the name does not keep them
// from other servers; it keeps two GRAI daemons on one computer from overwriting each
// other's cookie.
func (s *Server) sessionCookieName() string {
	return sessionCookiePrefix + "_" + strconv.Itoa(s.Port())
}

// sessionFromRequest returns the CSRF token of the request's session.
func (s *Server) sessionFromRequest(r *http.Request) (string, bool) {
	c, err := r.Cookie(s.sessionCookieName())
	if err != nil || c.Value == "" {
		return "", false
	}
	now := time.Now()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	sess, ok := s.sessions[c.Value]
	if !ok {
		return "", false
	}
	if sessionExpired(sess, now) {
		delete(s.sessions, c.Value)
		return "", false
	}
	sess.lastSeen = now
	return sess.csrf, true
}

func sessionExpired(sess *webSession, now time.Time) bool {
	return now.Sub(sess.lastSeen) > sessionIdleTimeout || now.Sub(sess.created) > sessionMaxAge
}

func (s *Server) setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// endRequestSession ends the session that the request's cookie names, if any.
func (s *Server) endRequestSession(r *http.Request) {
	c, err := r.Cookie(s.sessionCookieName())
	if err != nil || c.Value == "" {
		return
	}
	s.sessMu.Lock()
	delete(s.sessions, c.Value)
	s.sessMu.Unlock()
}

// expireOtherSessionCookies expires every GRAI session cookie the browser sent besides
// this server's own: the grai_session of older versions and the cookies of the ports
// earlier GRAI runs used. They would stay until the browser restarts, and a browser
// keeps a limited number of cookies for 127.0.0.1.
func (s *Server) expireOtherSessionCookies(w http.ResponseWriter, r *http.Request) {
	seen := map[string]bool{s.sessionCookieName(): true}
	for _, c := range r.Cookies() {
		if !strings.HasPrefix(c.Name, sessionCookiePrefix) || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		http.SetCookie(w, &http.Cookie{
			Name:     c.Name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
}

// hostAllowed accepts the Host header of a request made to GRAI's own address: the
// name 127.0.0.1 or localhost, in any ASCII case and without a trailing dot, and GRAI's
// port written exactly. GRAI listens on 127.0.0.1 only, so no IPv6 address is accepted.
func (s *Server) hostAllowed(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || hostport != host+":"+port { // no [bracketed] host
		return false
	}
	if !asciiEqualFold(host, "127.0.0.1") && !asciiEqualFold(host, "localhost") {
		return false
	}
	p := s.Port()
	return p != 0 && port == strconv.Itoa(p)
}

// asciiEqualFold reports whether a and b are equal when the case of ASCII letters is
// ignored. Unlike strings.EqualFold it folds no other letter: "ſ" is not "s".
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// apiGuard admits a request that carries a session cookie and that session's CSRF token.
// The browser sends the cookie to every server on 127.0.0.1, whatever the port, so the
// cookie alone proves nothing: the token lives only in the storage of GRAI's own origin,
// where the sign-in page put it, and is never part of a page.
func (s *Server) apiGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		csrf, ok := s.sessionFromRequest(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "Missing or invalid GRAI session cookie.")
			return
		}
		hdr := strings.TrimSpace(r.Header.Get(csrfHeaderName))
		if !secureEqual(hdr, csrf) {
			writeJSONError(w, http.StatusForbidden, "Missing or invalid X-GRAI-CSRF token. Sign in again: run `grai open` in a terminal.")
			return
		}
		leave, ok := s.enter()
		if !ok {
			writeJSONError(w, http.StatusServiceUnavailable, restartingText)
			return
		}
		defer leave()
		next(w, r)
	}
}

// ── JSON API Handlers ───────────────────────────────────────────────────────────────────────────

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.engine.Status(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	activity, clients, err := s.engine.Store().BrowserCounts(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Could not read navigation counts.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ops.StatusReport
		ActivityCount int `json:"activityCount"`
		ClientCount   int `json:"clientCount"`
	}{st, activity, clients})
}

func (s *Server) apiAutomaticUpdates(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On *bool `json:"on"`
	}
	if err := decodeJSONBody(r, &body); err != nil || body.On == nil {
		writeJSONError(w, http.StatusBadRequest, "Choose on or off.")
		return
	}
	setting, err := s.engine.SetAutomaticUpdates(r.Context(), *body.On, "loopback-user")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "GRAI could not save this setting.")
		return
	}
	writeJSON(w, http.StatusOK, setting)
}

func (s *Server) apiCatalog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	types, cards := s.engine.ListConnectorTypes(q)
	writeJSON(w, http.StatusOK, map[string]any{
		"types": types,
		"cards": cards,
	})
}

func (s *Server) apiSchema(w http.ResponseWriter, r *http.Request) {
	resp, err := s.engine.GetConnectorSchema(r.PathValue("type"))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) apiConnectorFormSchema(w http.ResponseWriter, r *http.Request) {
	connType := r.PathValue("type")
	resp, err := s.engine.GetConnectorSchema(connType)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	ft, err := s.engine.CreateFormTicket(r.Context(), "loopback", "connection-form", resp.Type, "", 15*time.Minute)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"type":               resp.Type,
		"name":               resp.Name,
		"schema":             resp.Schema,
		"secretFields":       resp.SecretFields,
		"ticket":             ft.Ticket,
		"ephemeralPublicKey": ft.EphemeralPublicKey,
	})
}

func (s *Server) apiCreateFormTicket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type string `json:"type"`
		Kind string `json:"kind"`
	}
	_ = decodeJSONBody(r, &body)
	if body.Kind != "" && body.Kind != "connection-form" {
		writeJSONError(w, http.StatusBadRequest, "The page can ask only for a connection-form ticket.")
		return
	}
	ft, err := s.engine.CreateFormTicket(r.Context(), "loopback", "connection-form", body.Type, "", 15*time.Minute)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ft)
}

func (s *Server) apiListConnections(w http.ResponseWriter, r *http.Request) {
	items, err := s.engine.ListConnections(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleIntegrationAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	mime, data, ok := ui.IntegrationAsset(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) apiCheckAllConnectionsHealth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Automatic bool `json:"automatic"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	check := s.engine.CheckAllConnectionsHealth
	if req.Automatic {
		check = s.engine.CheckActiveConnectionsHealth
	}
	healthMap := check(r.Context())
	conns, err := s.engine.ListConnections(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"health":      healthMap,
		"connections": conns,
	})
}

func (s *Server) apiCheckConnectionHealth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h, err := s.engine.CheckConnectionHealth(r.Context(), id)
	if err != nil {
		if errors.Is(err, ops.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	out := map[string]any{"health": h}
	if det, derr := s.engine.DescribeConnection(r.Context(), id); derr == nil {
		out["connection"] = det.ConnectionSummary
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiTestConnectionByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := s.engine.TestConnection(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(res)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{}
	}
	if det, derr := s.engine.DescribeConnection(r.Context(), id); derr == nil && det.Health != nil {
		out["health"] = det.Health
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiSetConnectionEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := s.engine.SetConnectionEnabledByID(r.Context(), r.PathValue("id"), enabled)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": conn.ID, "name": conn.Name, "enabled": conn.Enabled})
	}
}

func (s *Server) apiGetConnectionDetail(w http.ResponseWriter, r *http.Request) {
	det, err := s.engine.GetConnectionDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) apiUpdateConnection(w http.ResponseWriter, r *http.Request) {
	var req ops.UpdateConnectionRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	det, err := s.engine.UpdateConnectionFromUI(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) apiTestConnectionEdit(w http.ResponseWriter, r *http.Request) {
	var req ops.TestConnectionEditRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.TestConnectionEdit(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiReplaceConnectionSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Field    string `json:"field"`
		Value    string `json:"value"`
		Source   string `json:"source"`
		Path     string `json:"path"`
		Selector string `json:"selector"`
		Key      string `json:"key"`
		Ref      string `json:"ref"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var (
		meta ops.SecretMetaView
		err  error
	)
	srcLower := strings.ToLower(strings.TrimSpace(body.Source))
	if srcLower == "file" || srcLower == "env" || srcLower == "store" {
		meta, err = s.engine.ReplaceConnectionSecretFromSource(r.Context(), r.PathValue("id"), body.Field, ops.EditSecretSource{
			Source:   srcLower,
			Value:    body.Value,
			Path:     body.Path,
			Selector: body.Selector,
			Key:      body.Key,
			Ref:      body.Ref,
		})
	} else {
		meta, err = s.engine.ReplaceConnectionSecret(r.Context(), r.PathValue("id"), body.Field, []byte(body.Value), body.Source)
	}
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) apiSetConnectionToolMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tool string `json:"tool"`
		Mode string `json:"mode"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	toolName := strings.TrimSpace(body.Tool)
	if toolName == "*" {
		tools, err := s.engine.SetAllConnectionToolModes(r.Context(), id, body.Mode)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tools": tools})
		return
	}
	tpView, err := s.engine.SetConnectionToolMode(r.Context(), id, toolName, body.Mode)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	out := map[string]any{"tool": tpView}
	if det, derr := s.engine.GetConnectionDetail(r.Context(), id); derr == nil {
		out["tools"] = det.Tools
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiDeleteConnection(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.DeleteConnection(r.Context(), r.PathValue("id"), "loopback-user"); err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) apiSuggestConnection(w http.ResponseWriter, r *http.Request) {
	var req ops.HelperRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.SuggestConnection(r.Context(), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiDiscoverDatabases(w http.ResponseWriter, r *http.Request) {
	var req ops.HelperRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.DiscoverDatabases(r.Context(), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiDiscoverProjects(w http.ResponseWriter, r *http.Request) {
	var req ops.HelperRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.DiscoverProjects(r.Context(), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiBrowseRemoteFiles(w http.ResponseWriter, r *http.Request) {
	var req ops.HelperRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.BrowseRemoteFiles(r.Context(), req)
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeOpsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ops.ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ops.ErrAccessDenied):
		writeJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, store.ErrConflict):
		writeJSONError(w, http.StatusConflict, err.Error())
	default:
		writeJSONError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) apiTestDirectConnection(w http.ResponseWriter, r *http.Request) {
	var sub ops.DirectConnectionSubmission
	if err := decodeJSONBody(r, &sub); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sub.Ticket == "" {
		sub.Ticket = strings.TrimSpace(r.Header.Get("X-GRAI-Ticket"))
	}
	sub.ClientName = "loopback"
	res, nextTicket, err := s.engine.TestDirectSubmission(r.Context(), sub, true)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Flatten TestResult with nextTicket & ephemeralPublicKey for ui/screens/connection-form.js.
	raw, _ := json.Marshal(res)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{}
	}
	if nextTicket.Ticket != "" {
		out["nextTicket"] = nextTicket.Ticket
		out["ephemeralPublicKey"] = nextTicket.EphemeralPublicKey
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiSaveDirectConnection(w http.ResponseWriter, r *http.Request) {
	var sub ops.DirectConnectionSubmission
	if err := decodeJSONBody(r, &sub); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sub.Ticket == "" {
		sub.Ticket = strings.TrimSpace(r.Header.Get("X-GRAI-Ticket"))
	}
	sub.ClientName = "loopback"
	sub.DirectHuman = true
	res, err := s.engine.SaveDirectSubmission(r.Context(), sub, true)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiListApprovals(w http.ResponseWriter, r *http.Request) {
	status := store.ApprovalStatus(strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("status"))))
	rows, err := s.engine.ListApprovals(r.Context(), status, 100)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cards := make([]ops.ApprovalCardView, 0, len(rows))
	for _, a := range rows {
		cards = append(cards, s.engine.BuildApprovalCardForPerson(r.Context(), a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": cards})
}

func (s *Server) apiGetApproval(w http.ResponseWriter, r *http.Request) {
	ap, err := s.engine.GetApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.engine.BuildApprovalCardInFull(r.Context(), ap))
}

func (s *Server) apiDecideApproval(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Decision string `json:"decision"`
		Action   string `json:"action"`
		Digest   string `json:"digest"`
		Comment  string `json:"comment"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	decision := body.Decision
	if decision == "" {
		decision = body.Action
	}
	// The recipient can be waiting on a second person at the host. Leave
	// the normal server timeout intact for every other approval.
	if s.engine.SharingActive() && decision == "approve" {
		pending, err := s.engine.GetApproval(r.Context(), r.PathValue("id"))
		if err == nil && pending.Kind == store.ApprovalKindChangeRequest && pending.ToolKey == "shared_tool_call" {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
		}
	}
	ap, err := s.engine.DecideApproval(r.Context(), ops.DecideApprovalRequest{
		IDOrHandle:   r.PathValue("id"),
		Decision:     decision,
		DigestPrefix: body.Digest,
		Comment:      body.Comment,
		Via:          "app",
		Actor:        "loopback-user",
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.engine.BuildApprovalCardInFull(r.Context(), ap))
}

func (s *Server) apiActivity(w http.ResponseWriter, r *http.Request) {
	rep, err := s.engine.ListActivity(r.Context(), 100, true)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) apiActivityDetail(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if parts := strings.SplitN(rawID, ":", 2); len(parts) == 2 {
		if kind == "" {
			kind = strings.TrimSpace(parts[0])
		}
		rawID = strings.TrimSpace(parts[1])
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "Invalid activity id.")
		return
	}
	det, err := s.engine.GetActivityDetail(r.Context(), kind, id)
	if err != nil {
		if errors.Is(err, ops.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "Activity record not found.")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) apiVerifyAudit(w http.ResponseWriter, r *http.Request) {
	chain, err := s.engine.VerifyAuditChain(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, chain)
}

func (s *Server) apiListClients(w http.ResponseWriter, r *http.Request) {
	items, err := s.engine.ListClients(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) apiRestoreClient(w http.ResponseWriter, r *http.Request) {
	err := s.engine.RestoreClientGrant(r.Context(), r.PathValue("id"))
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case errors.Is(err, store.ErrRecordNotSaved):
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "warning": err.Error()})
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "Client grant not found.")
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrRowChanged):
		writeJSONError(w, http.StatusConflict, "The grant changed. Refresh the console and review it again.")
	default:
		writeJSONError(w, http.StatusInternalServerError, "Could not restore the client grant.")
	}
}

func (s *Server) apiRevokeClient(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.RevokeClientGrant(r.Context(), r.PathValue("id"), "loopback-user", "revoked via loopback console"); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ── Helpers ─────────────────────────────────────────────────────────────────────────────────────

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxJSONBodyBytes {
		return errors.New("request body exceeds 1 MiB limit")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "detail": msg})
}

func secureEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
