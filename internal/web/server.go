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
	sessionCookieName = "grai_session"
	csrfHeaderName    = "X-GRAI-CSRF"
	maxJSONBodyBytes  = 1 << 20 // 1 MiB

	sessionIdleTimeout = 12 * time.Hour
	sessionMaxAge      = 7 * 24 * time.Hour
	maxSessions        = 32
	signInTicketTTL    = 2 * time.Minute
	signInTicketKind   = "signin"
)

// webSession is one browser that GRAI signed in. Every session has its own CSRF token.
type webSession struct {
	csrf     string
	created  time.Time
	lastSeen time.Time
}

// Server is a lazily started 127.0.0.1 ephemeral-port HTTP server backed by ops.Engine.
//
// A browser gets a session only through a one-time sign-in link that GRAI itself opens
// in the person's browser (OpenInBrowser, or `grai open` on the command line). Links
// that GRAI returns anywhere else, including over MCP, carry no credentials.
type Server struct {
	engine    *ops.Engine
	downloads *packageDownloads

	sessMu   sync.Mutex
	sessions map[string]*webSession

	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	baseURL string
	port    int

	openMu      sync.Mutex
	openBrowser func(string) error
	lastOpened  map[string]time.Time
	openTimes   map[bool][]time.Time // keyed by "is an approval page"
}

// New creates an unstarted loopback web Server. Call EnsureStarted() when a URL is requested.
func New(engine *ops.Engine) (*Server, error) {
	if engine == nil {
		return nil, errors.New("web: ops.Engine is required")
	}
	return &Server{engine: engine}, nil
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
	s.ln = ln
	s.port = tcpAddr.Port
	s.baseURL = fmt.Sprintf("http://127.0.0.1:%d", s.port)
	s.downloads = newPackageDownloads(s.engine)
	s.srv = &http.Server{
		Handler:           s.routes(),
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
	if s.downloads != nil {
		s.downloads.cancel()
		s.downloads = nil
	}
	s.srv = nil
	s.ln = nil
	s.baseURL = ""
	s.port = 0
	s.mu.Unlock()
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

// OneTimeSignInURL returns a link that signs one browser in to GRAI and then shows
// target, a path on this server. The link works once and for two minutes. It is for
// the person's browser and the local command line only: never return it over MCP.
func (s *Server) OneTimeSignInURL(ctx context.Context, target string) (string, error) {
	if !isLocalPath(target) {
		return "", fmt.Errorf("%w: sign-in target must be a path on GRAI's page, got %q", ops.ErrInvalidInput, target)
	}
	ft, err := s.engine.CreateFormTicket(ctx, "loopback", signInTicketKind, target, "", signInTicketTTL)
	if err != nil {
		return "", err
	}
	return s.ticketURL(ft.Ticket)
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
	ScreenConsole    = "console"
	ScreenConnect    = "connect"
	ScreenConnection = "connection"
)

const (
	reopenInterval = 2 * time.Second // the same page is not opened twice within this time
	opensPerMinute = 10              // per bucket: approval pages, and every other page
)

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
	screen = strings.ToLower(strings.TrimSpace(screen))
	if screen == "" {
		screen = ScreenConsole
	}
	id = strings.TrimSpace(id)
	connType = strings.TrimSpace(connType)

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
		open = platform.OpenBrowser
	}
	if err := open(target); err != nil {
		return OpenResult{}, fmt.Errorf("web: could not open a browser (%v); run `grai open %s` in a terminal", err, screen)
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

// openKey names a page for deduplication; it ignores the arguments a page does not use.
func openKey(screen, id, connType string) string {
	switch screen {
	case ScreenApproval, ScreenConnection:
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
	return s.OneTimeSignInURL(ctx, path)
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
	case ScreenConsole, "":
		return "/console", nil
	case ScreenConnect:
		if connType == "" {
			return "/connect", nil
		}
		if _, err := s.engine.GetConnectorSchema(connType); err != nil {
			return "", err
		}
		return "/connect?type=" + url.QueryEscape(connType), nil
	case ScreenConnection:
		if id == "" {
			return "", fmt.Errorf("%w: a connection name or ID is required", ops.ErrInvalidInput)
		}
		detail, err := s.engine.GetConnectionDetail(ctx, id)
		if err != nil {
			return "", err
		}
		return "/connections/" + url.PathEscape(detail.ID), nil
	default:
		return "", fmt.Errorf("%w: unknown GRAI page %q (use approval, approvals, console, connect or connection)", ops.ErrInvalidInput, screen)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Static non-secret vendor integration icons (strictly validated bare filenames from embedded FS)
	mux.HandleFunc("GET /assets/integrations/{name}", s.handleIntegrationAsset)

	// Entry page routes
	mux.HandleFunc("GET /t/{ticketId}", s.handleTicketEntry)
	mux.HandleFunc("GET /console", s.handleConsolePage)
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
	mux.HandleFunc("GET /api/catalog", s.apiGuard(s.apiCatalog))
	mux.HandleFunc("GET /api/schema/{type}", s.apiGuard(s.apiSchema))
	mux.HandleFunc("GET /api/connector-types/{type}/form", s.apiGuard(s.apiConnectorFormSchema))
	mux.HandleFunc("GET /api/connector-types/{type}/package", s.apiGuard(s.downloads.handle))
	mux.HandleFunc("POST /api/connector-types/{type}/package", s.apiGuard(s.downloads.handle))
	mux.HandleFunc("POST /api/form-tickets", s.apiGuard(s.apiCreateFormTicket))

	mux.HandleFunc("GET /api/connections", s.apiGuard(s.apiListConnections))
	mux.HandleFunc("POST /api/connections", s.apiGuard(s.apiSaveDirectConnection))
	mux.HandleFunc("POST /api/connections/health", s.apiGuard(s.apiCheckAllConnectionsHealth))
	mux.HandleFunc("POST /api/connections/test", s.apiGuard(s.apiTestDirectConnection))
	mux.HandleFunc("POST /api/connections/suggest", s.apiGuard(s.apiSuggestConnection))
	mux.HandleFunc("POST /api/connections/databases", s.apiGuard(s.apiDiscoverDatabases))
	mux.HandleFunc("POST /api/connections/projects", s.apiGuard(s.apiDiscoverProjects))
	mux.HandleFunc("POST /api/connections/browse-files", s.apiGuard(s.apiBrowseRemoteFiles))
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
	mux.HandleFunc("POST /api/connections/{id}/disable", s.apiGuard(s.apiDisableConnection))
	mux.HandleFunc("POST /api/connections/{id}/enable", s.apiGuard(s.apiEnableConnection))

	mux.HandleFunc("GET /api/approvals", s.apiGuard(s.apiListApprovals))
	mux.HandleFunc("GET /api/approvals/{id}", s.apiGuard(s.apiGetApproval))
	mux.HandleFunc("POST /api/approvals/{id}/decide", s.apiGuard(s.apiDecideApproval))

	mux.HandleFunc("GET /api/activity", s.apiGuard(s.apiActivity))
	mux.HandleFunc("GET /api/activity/{id}", s.apiGuard(s.apiActivityDetail))
	mux.HandleFunc("GET /api/audit", s.apiGuard(s.apiActivity))
	mux.HandleFunc("GET /api/audit/verify", s.apiGuard(s.apiVerifyAudit))
	mux.HandleFunc("GET /api/audit/{id}", s.apiGuard(s.apiActivityDetail))

	mux.HandleFunc("GET /api/clients", s.apiGuard(s.apiListClients))
	mux.HandleFunc("POST /api/clients/{id}/revoke", s.apiGuard(s.apiRevokeClient))

	mux.HandleFunc("POST /api/drafts/test", s.apiGuard(s.apiTestDirectConnection))
	mux.HandleFunc("POST /api/drafts/save", s.apiGuard(s.apiSaveDirectConnection))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GRAI listens on 127.0.0.1 only; any other Host means a page on another site
		// reached it through DNS rebinding.
		if !isLoopbackHost(r.Host) {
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
	ticketID := strings.TrimSpace(r.PathValue("ticketId"))
	ticket, err := s.engine.Store().GetFormTicket(r.Context(), ticketID)
	if err != nil {
		http.Error(w, "Invalid or unknown ticket.", http.StatusNotFound)
		return
	}
	if ticket.Consumed || s.engine.Store().Now().UnixMilli() >= ticket.ExpiresAt {
		// A browser that opens its sign-in link a second time is already signed in: give it
		// its session's token again, in case its storage lost it, and show the page.
		if csrf, ok := s.sessionFromRequest(r); ok && ticket.Kind == signInTicketKind && isLocalPath(ticket.TargetID) {
			renderSignInPage(w, csrf, ticket.TargetID)
			return
		}
		http.Error(w, "This one-time link has expired or was already used.", http.StatusGone)
		return
	}

	if ticket.Kind == signInTicketKind {
		// A sign-in link works once: it gives this browser a session, then shows the page.
		if _, err := s.engine.Store().ConsumeFormTicket(r.Context(), ticket.ID); err != nil {
			http.Error(w, "This one-time link has expired or was already used.", http.StatusGone)
			return
		}
		csrf, ok := s.sessionFromRequest(r)
		if !ok {
			id, token, err := s.newSession()
			if err != nil {
				http.Error(w, "Could not sign in.", http.StatusInternalServerError)
				return
			}
			s.setSessionCookie(w, id)
			csrf = token
		}
		target := ticket.TargetID
		if !isLocalPath(target) {
			target = "/console"
		}
		renderSignInPage(w, csrf, target)
		return
	}

	// Any other ticket only opens its page in a browser that GRAI already signed in.
	if !s.authenticatePage(w, r) {
		return
	}

	switch ticket.Kind {
	case "approval":
		ap, err := s.engine.GetApproval(r.Context(), ticket.TargetID)
		if err != nil {
			http.Error(w, "Approval request not found.", http.StatusNotFound)
			return
		}
		card := s.engine.BuildApprovalCardInFull(r.Context(), ap)
		pendingCards := s.pendingApprovalCards(r.Context())
		s.renderScreen(w, "approval-card", map[string]any{
			"mode":         "loopback",
			"ticket":       ticket.ID,
			"initialData":  card,
			"pendingQueue": pendingCards,
			"consoleUrl":   "/console",
		})

	case "console":
		snap, err := s.engine.ConsoleSnapshot(r.Context())
		if err != nil {
			http.Error(w, "Could not load console state.", http.StatusInternalServerError)
			return
		}
		s.renderScreen(w, "console", map[string]any{
			"mode":        "loopback",
			"ticket":      ticket.ID,
			"initialData": snap,
		})

	default:
		// connection-form (keep ticket unconsumed so WebCrypto submit consumes it atomically).
		types, cards := s.engine.ListConnectorTypes("")
		initial := map[string]any{
			"ticket":             ticket.ID,
			"ephemeralPublicKey": s.engine.Vault().WidgetPublicKeyJWK(),
			"connectors":         types,
			"cards":              cards,
		}
		if ticket.TargetID != "" {
			initial["preselectType"] = ticket.TargetID
		}
		s.renderScreen(w, "connection-form", map[string]any{
			"mode":               "loopback",
			"ticket":             ticket.ID,
			"ephemeralPublicKey": s.engine.Vault().WidgetPublicKeyJWK(),
			"initialData":        initial,
		})
	}
}

func (s *Server) handleConsolePage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	snap, err := s.engine.ConsoleSnapshot(r.Context())
	if err != nil {
		http.Error(w, "Could not load console state.", http.StatusInternalServerError)
		return
	}
	s.renderScreen(w, "console", map[string]any{
		"mode":        "loopback",
		"initialData": snap,
	})
}

func (s *Server) handleApprovalsPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	pendingCards := s.pendingApprovalCards(r.Context())
	bootstrap := map[string]any{
		"mode":         "loopback",
		"queueMode":    true,
		"pendingQueue": pendingCards,
		"consoleUrl":   "/console",
	}
	if len(pendingCards) > 0 {
		if ap, err := s.engine.GetApproval(r.Context(), pendingCards[0].Handle); err == nil {
			bootstrap["initialData"] = s.engine.BuildApprovalCardInFull(r.Context(), ap)
		}
	}
	// /approvals?id=ap_... shows that request first.
	if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
		if ap, err := s.engine.GetApproval(r.Context(), id); err == nil {
			bootstrap["initialData"] = s.engine.BuildApprovalCardInFull(r.Context(), ap)
		}
	}
	s.renderScreen(w, "approval-card", bootstrap)
}

func (s *Server) pendingApprovalCards(ctx context.Context) []ops.ApprovalCardView {
	rows, err := s.engine.ListApprovals(ctx, store.ApprovalStatusPending, 100)
	if err != nil {
		return []ops.ApprovalCardView{}
	}
	cards := make([]ops.ApprovalCardView, 0, len(rows))
	for _, row := range rows {
		cards = append(cards, s.engine.BuildApprovalCardForPerson(ctx, row))
	}
	return cards
}

func (s *Server) handleConnectPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	if editID := strings.TrimSpace(r.URL.Query().Get("edit")); editID != "" {
		http.Redirect(w, r, "/connections/"+url.PathEscape(editID), http.StatusFound)
		return
	}
	ft, err := s.engine.CreateFormTicket(r.Context(), "loopback", "connection-form", r.URL.Query().Get("type"), "", 15*time.Minute)
	if err != nil {
		http.Error(w, "Could not create form ticket.", http.StatusInternalServerError)
		return
	}
	types, cards := s.engine.ListConnectorTypes("")
	existingNames := []string{}
	if conns, cerr := s.engine.ListConnections(r.Context()); cerr == nil {
		for _, c := range conns {
			if c.Name != "" {
				existingNames = append(existingNames, c.Name)
			}
		}
	}
	initial := map[string]any{
		"ticket":             ft.Ticket,
		"ephemeralPublicKey": ft.EphemeralPublicKey,
		"connectors":         types,
		"cards":              cards,
		"existingNames":      existingNames,
	}
	if pt := strings.TrimSpace(r.URL.Query().Get("type")); pt != "" {
		initial["preselectType"] = pt
	}
	s.renderScreen(w, "connection-form", map[string]any{
		"mode":               "loopback",
		"ticket":             ft.Ticket,
		"ephemeralPublicKey": ft.EphemeralPublicKey,
		"initialData":        initial,
	})
}

func (s *Server) handleConnectionEditPage(w http.ResponseWriter, r *http.Request) {
	if !s.authenticatePage(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	detail, err := s.engine.GetConnectionDetail(r.Context(), id)
	if err != nil {
		if errors.Is(err, ops.ErrNotFound) {
			s.renderScreenStatus(w, http.StatusNotFound, "connection-edit", map[string]any{
				"mode": "loopback",
				"initialData": map[string]any{
					"notFound":    true,
					"requestedId": id,
				},
			})
			return
		}
		http.Error(w, "Could not load connection details.", http.StatusInternalServerError)
		return
	}
	s.renderScreen(w, "connection-edit", map[string]any{
		"mode":        "loopback",
		"initialData": detail,
	})
}

func (s *Server) renderScreen(w http.ResponseWriter, name string, bootstrap map[string]any) {
	s.renderScreenStatus(w, http.StatusOK, name, bootstrap)
}

func (s *Server) renderScreenStatus(w http.ResponseWriter, status int, name string, bootstrap map[string]any) {
	raw, err := json.Marshal(bootstrap)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	page, err := ui.RenderLoopbackPage(name, string(raw))
	if err != nil {
		http.Error(w, "Internal error rendering page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, page)
}

// ── Auth & CSRF Guards ──────────────────────────────────────────────────────────────────────────

// authenticatePage admits a browser that GRAI signed in, or answers that it must sign
// in first. Pages carry no CSRF token: the sign-in page stored it in GRAI's origin.
func (s *Server) authenticatePage(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := s.sessionFromRequest(r); !ok {
		s.signInRequired(w)
		return false
	}
	return true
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

// sessionFromRequest returns the CSRF token of the request's session.
func (s *Server) sessionFromRequest(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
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
		Name:     sessionCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// isLoopbackHost accepts the Host header of a request made to GRAI's own address.
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.ToLower(host)
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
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
	writeJSON(w, http.StatusOK, st)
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

func (s *Server) apiDisableConnection(w http.ResponseWriter, r *http.Request) {
	conn, err := s.engine.DisableConnection(r.Context(), r.PathValue("id"), "loopback-user", "disabled via loopback console")
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": conn.ID, "name": conn.Name, "enabled": conn.Enabled})
}

func (s *Server) apiEnableConnection(w http.ResponseWriter, r *http.Request) {
	conn, err := s.engine.EnableConnection(r.Context(), r.PathValue("id"), "loopback-user", "enabled via loopback console")
	if err != nil {
		writeOpsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": conn.ID, "name": conn.Name, "enabled": conn.Enabled})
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
