package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

// pageParameters are all that a page of GRAI's may say about itself: what its own address
// says, never data from GRAI.
var pageParameters = map[string]bool{
	"mode": true, "queueMode": true, "consoleUrl": true, "focus": true, "connectionId": true, "preselectType": true,
}

// shellFixture is a signed-in browser of a GRAI that holds a connection and a pending
// request whose action and digest only the API may show.
type shellFixture struct {
	eng     *ops.Engine
	srv     *Server
	home    string
	baseURL string
	client  *http.Client
	csrf    string
	connID  string
	ap      store.Approval
}

const (
	shellConnName = "shell-orders-db"
	shellDatabase = "shelldb_7f3a"
	shellAction   = "DELETE FROM orders WHERE note = 'SHELL-ACTION-MARKER'"
)

func newShellFixture(t *testing.T) *shellFixture {
	t.Helper()
	ctx := context.Background()
	home := t.TempDir()
	eng, err := ops.Open(ops.Config{HomeDir: home, DisableSandbox: true})
	if err != nil {
		t.Fatalf("ops.Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(ctx) })
	srv, err := New(eng)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(ctx) })
	baseURL, err := srv.EnsureStarted()
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/console")

	draft, err := eng.CreateDraft(ctx, ops.CreateDraftRequest{Name: shellConnName, Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "127.0.0.1", "port": 5432, "database": shellDatabase}}})
	if err != nil {
		t.Fatal(err)
	}
	committed, err := eng.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draft.ID, DirectHuman: true, Actor: "test"})
	if err != nil || committed.Status != "committed" {
		t.Fatalf("commit: %+v %v", committed, err)
	}
	grant, ep, err := eng.EnsureClientGrant(ctx, "codex", "default")
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := eng.Approvals().RequestOrReuse(ctx, approval.NewRequest{
		Kind: store.ApprovalKindToolCall, EndpointID: ep.ID, EndpointSlug: ep.Slug, ClientID: grant.ID, ClientLabel: grant.ClientName,
		Connection: shellConnName, Env: gpp.EnvDev, CallID: "call-shell", ToolName: "sql_execute", ToolKey: "sql_execute",
		Arguments: json.RawMessage(`{"sql":"` + shellAction + `"}`),
		Preview:   gpp.ActionPreview{Kind: "TEXT", Language: "sql", Summary: "delete orders", Text: shellAction},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ticket.Approval.Digest == "" {
		t.Fatal("the request has no digest")
	}
	return &shellFixture{eng: eng, srv: srv, home: home, baseURL: baseURL, client: client, csrf: csrf, connID: committed.Connection.ID, ap: ticket.Approval}
}

func (f *shellFixture) formTickets(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.eng.Store().DB().QueryRow(`SELECT COUNT(*) FROM form_tickets`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// pageParametersOf returns what a page says about itself, from its bootstrap tag.
func pageParametersOf(t *testing.T, page, body string) map[string]any {
	t.Helper()
	const open = `<script id="grai-bootstrap" type="application/json">`
	i := strings.Index(body, open)
	j := strings.Index(body[max(i, 0):], "</script>")
	if i < 0 || j < 0 || strings.Count(body, open) != 1 {
		t.Fatalf("%s: no single bootstrap tag", page)
	}
	var params map[string]any
	if err := json.Unmarshal([]byte(body[i+len(open):i+j]), &params); err != nil {
		t.Fatalf("%s: page parameters: %v", page, err)
	}
	return params
}

// M2: the browser sends GRAI's session cookie to every server on 127.0.0.1, so a program
// can fetch GRAI's pages with the cookie alone, but never with the session's CSRF token.
// A page fetched with the cookie alone carries no action text, digest, console state,
// connection, form ticket or key, and opening it creates no ticket. The same data comes
// through the API, and only with the token.
func TestPagesAreStaticShells(t *testing.T) {
	f := newShellFixture(t)
	digest := strings.TrimPrefix(f.ap.Digest, "sha256:")
	// The page's script is the same for everybody; data from GRAI would show as one of
	// these anywhere in the page.
	mustNotShow := map[string]string{
		"the action text":           "SHELL-ACTION-MARKER",
		"the digest":                digest[:12],
		"the connection's name":     shellConnName,
		"the connection's database": shellDatabase,
		"the session's CSRF token":  f.csrf,
		"GRAI's home":               f.home,
	}
	formTicketID := regexp.MustCompile(`ft_[0-9a-f]{8,}`)
	ticketsBefore := f.formTickets(t)

	pages := []string{
		"/", "/console", "/approvals", "/approvals?id=" + f.ap.ID,
		"/connections/" + f.connID, "/connections/" + shellConnName, "/connections/cn_missing",
		"/connect", "/connect?type=postgres", "/connect?edit=" + f.connID,
	}
	for _, page := range pages {
		resp := getAPI(t, f.client, f.baseURL+page, "")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<script type="module">`) {
			t.Fatalf("%s: status %d, want GRAI's page", page, resp.StatusCode)
		}
		params := pageParametersOf(t, page, body)
		for key, value := range params {
			if !pageParameters[key] {
				t.Fatalf("%s carries %q: a page says only what its address says", page, key)
			}
			switch value.(type) {
			case string, bool:
			default:
				t.Fatalf("%s: page parameter %q is %T, not a string or a flag", page, key, value)
			}
		}
		// The handle and the connection's ID may appear only as page parameters that repeat
		// the address: remove them before looking for data.
		scrubbed := body
		for _, key := range []string{"focus", "connectionId"} {
			if v, ok := params[key].(string); ok {
				scrubbed = strings.Replace(scrubbed, `"`+key+`":"`+v+`"`, "", 1)
			}
		}
		for what, marker := range mustNotShow {
			if strings.Contains(scrubbed, marker) {
				t.Fatalf("%s shows %s to the cookie alone", page, what)
			}
		}
		if strings.Contains(scrubbed, f.ap.ID) || strings.Contains(scrubbed, f.connID) {
			t.Fatalf("%s names the request or the connection outside its page parameters", page)
		}
		if id := formTicketID.FindString(body); id != "" {
			t.Fatalf("%s carries the form ticket %s", page, id)
		}
	}
	if after := f.formTickets(t); after != ticketsBefore {
		t.Fatalf("opening GRAI's pages created %d form tickets", after-ticketsBefore)
	}

	// The same data comes through the API with the token, and not without it.
	for path, want := range map[string]string{
		"/api/approvals?status=PENDING": "SHELL-ACTION-MARKER",
		"/api/approvals/" + f.ap.ID:     digest,
		"/api/connections":              shellConnName,
		"/api/connections/" + f.connID:  shellConnName,
		"/api/status":                   `"homeDir"`,
	} {
		if resp := getAPI(t, f.client, f.baseURL+path, ""); resp.StatusCode != http.StatusForbidden || strings.Contains(readBody(t, resp), want) {
			t.Fatalf("%s must refuse the cookie alone: status %d", path, resp.StatusCode)
		}
		if resp := getAPI(t, f.client, f.baseURL+path, f.csrf); resp.StatusCode != http.StatusOK || !strings.Contains(readBody(t, resp), want) {
			t.Fatalf("%s with the token: status %d, want %q", path, resp.StatusCode, want)
		}
	}

	// The form gets its ticket and the vault's key through the API, with the token only.
	post := func(csrf string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, f.baseURL+"/api/form-tickets", bytes.NewReader([]byte(`{"type":"postgres"}`)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set(csrfHeaderName, csrf)
		}
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, readBody(t, resp)
	}
	if code, body := post(""); code != http.StatusForbidden || strings.Contains(body, "ft_") {
		t.Fatalf("a form ticket without the token: status %d", code)
	}
	if code, body := post(f.csrf); code != http.StatusOK || !strings.Contains(body, `"ticket":"ft_`) || !strings.Contains(body, "ephemeralPublicKey") {
		t.Fatalf("a form ticket with the token: status %d: %.200s", code, body)
	}
	resp := getAPI(t, f.client, f.baseURL+"/api/connector-types/postgres/form", f.csrf)
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ticket":"ft_`) {
		t.Fatalf("the connector's form with the token: status %d", resp.StatusCode)
	}
}

// A page repeats only what its own address says, and only when it is one of GRAI's
// handles, IDs, names or connector types: nothing else from the address reaches the page.
func TestPageParametersRepeatOnlyTheAddress(t *testing.T) {
	f := newShellFixture(t)
	long := strings.Repeat("a", maxPageIDLen)
	cases := []struct {
		page, key, want string
	}{
		{"/approvals", "focus", ""},
		{"/approvals?id=" + f.ap.ID, "focus", f.ap.ID},
		{"/approvals?id=ap_ok-1.2:3", "focus", "ap_ok-1.2:3"},
		{"/approvals?id=%20ap_spaced%20", "focus", "ap_spaced"},
		{"/approvals?id=" + long, "focus", long},
		{"/approvals?id=" + long + "a", "focus", ""},
		{"/approvals?id=" + url.QueryEscape(`</script><script>alert(1)</script>`), "focus", ""},
		{"/approvals?id=" + url.QueryEscape(`ap_1"x`), "focus", ""},
		{"/approvals?id=" + url.QueryEscape("ap_\u00e9"), "focus", ""},
		{"/approvals?id=" + url.QueryEscape("ap_1/../x"), "focus", ""},
		{"/connections/" + f.connID, "connectionId", f.connID},
		{"/connections/" + shellConnName, "connectionId", shellConnName},
		{"/connections/" + url.PathEscape(`cn_1"x`), "connectionId", ""},
		{"/connections/" + url.PathEscape("cn_<b>"), "connectionId", ""},
		{"/connections/" + long + "a", "connectionId", ""},
		{"/connect", "preselectType", ""},
		{"/connect?type=postgres", "preselectType", "postgres"},
		{"/connect?type=" + strings.Repeat("p", maxPageTypeLen), "preselectType", strings.Repeat("p", maxPageTypeLen)},
		{"/connect?type=" + strings.Repeat("p", maxPageTypeLen+1), "preselectType", ""},
		{"/connect?type=" + url.QueryEscape("postgres'><img src=x>"), "preselectType", ""},
	}
	for _, c := range cases {
		resp := getAPI(t, f.client, f.baseURL+c.page, "")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", c.page, resp.StatusCode)
		}
		params := pageParametersOf(t, c.page, body)
		got, present := params[c.key]
		if c.want == "" && present || c.want != "" && got != c.want {
			t.Fatalf("%s: %s = %v (present %v), want %q", c.page, c.key, got, present, c.want)
		}
		if strings.Contains(body, "alert(1)") || strings.Contains(body, "<img src=x>") || strings.Contains(body, "<b>") {
			t.Fatalf("%s: the address reached the page", c.page)
		}
	}
	// The approval page always opens the queue and links the console; the others never do.
	if p := pageParametersOf(t, "/approvals", readBody(t, getAPI(t, f.client, f.baseURL+"/approvals", ""))); p["queueMode"] != true || p["consoleUrl"] != "/console" {
		t.Fatalf("/approvals: %v", p)
	}
	if p := pageParametersOf(t, "/console", readBody(t, getAPI(t, f.client, f.baseURL+"/console", ""))); len(p) != 1 || p["mode"] != "loopback" {
		t.Fatalf("/console: %v", p)
	}
}

// Only a one-time sign-in link opens anything at /t/. A ticket of any other kind, from
// the API or from an AI client, opens no page, signs nobody in and shows nothing, also
// in a browser that GRAI signed in.
func TestOnlySignInLinksOpenAtT(t *testing.T) {
	f := newShellFixture(t)
	ctx := context.Background()
	for _, kind := range []string{"connection-form", "approval", "console", "edit"} {
		ft, err := f.eng.CreateFormTicket(ctx, "codex", kind, f.ap.ID, "", 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		link, err := f.srv.ticketURL(ft.Ticket)
		if err != nil {
			t.Fatal(err)
		}
		if code, cookies := getNoSession(t, link); code != http.StatusNotFound || cookies != 0 {
			t.Fatalf("a %s ticket without a session: status %d, %d cookies", kind, code, cookies)
		}
		resp := getAPI(t, f.client, link, "")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusNotFound || len(resp.Cookies()) != 0 || strings.Contains(body, "grai-bootstrap") ||
			strings.Contains(body, "SHELL-ACTION-MARKER") || strings.Contains(body, ft.Ticket) || strings.Contains(body, f.csrf) {
			t.Fatalf("a %s ticket in a signed-in browser: status %d: %.200s", kind, resp.StatusCode, body)
		}
		// The ticket stays unused for the API that it was made for.
		if row, err := f.eng.Store().GetFormTicket(ctx, ft.Ticket); err != nil || row.Consumed {
			t.Fatalf("opening a %s ticket at /t/ used it: %+v %v", kind, row, err)
		}
	}
}
