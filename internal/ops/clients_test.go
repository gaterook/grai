package ops

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/store"
)

// G-12: a label keeps no control, bidi, zero-width or other invisible characters, folds
// compatibility forms, and is at most 64 characters.
func TestNormalizeClientLabel(t *testing.T) {
	long := strings.Repeat("a", 100)
	for _, tc := range []struct{ in, want string }{
		{"codex", "codex"},
		{"Claude Desktop", "Claude Desktop"},
		{"claude\u202Edesktop", "claudedesktop"},
		{"a\u200Bb", "ab"},
		{"a\u2066b\u2069", "ab"},
		{"x\ny", "x y"},
		{"x\t \u00A0\u3000y", "x y"},
		{"x\u2028y\u2029", "xy"},
		{"  padded  ", "padded"},
		{"\uFEFFcodex\u00AD", "codex"},
		{"a\u3164b\u2800c", "abc"},
		{"ｃｏｄｅｘ", "codex"},
		{"ﬁle", "file"},
		{long, long[:64]},
		{strings.Repeat("a", 63) + " b", strings.Repeat("a", 63)},
		{strings.Repeat("😀", 70), strings.Repeat("😀", 64)},
		{"", "mcp-client"},
		{"\u0007", "mcp-client"},
		{" \u200B\t", "mcp-client"},
	} {
		if got := NormalizeClientLabel(tc.in); got != tc.want {
			t.Errorf("NormalizeClientLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Critique M9: an MCP session never carries a label GRAI's own channels use.
func TestMCPClientLabelRenamesReservedLabels(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"cli", "mcp-cli"},
		{"CLI", "mcp-CLI"},
		{" cli ", "mcp-cli"},
		{"c\u200Bli", "mcp-cli"},
		{"ｃｌｉ", "mcp-cli"},
		{"cli-user", "mcp-cli-user"},
		{"cli-direct", "mcp-cli-direct"},
		{"local-user", "mcp-local-user"},
		{"loopback-user", "mcp-loopback-user"},
		{"loopback", "mcp-loopback"},
		{"app", "mcp-app"},
		{"App", "mcp-App"},
		{"grai", "mcp-grai"},
		{"codex", "codex"},
		{"client", "client"},
		{"mcp-cli", "mcp-cli"},
		{"", "mcp-client"},
	} {
		got := MCPClientLabel(tc.in)
		if got != tc.want || IsReservedClientLabel(got) {
			t.Errorf("MCPClientLabel(%q) = %q, want %q (reserved %v)", tc.in, got, tc.want, IsReservedClientLabel(got))
		}
	}
	if !IsReservedClientLabel("cli") || !IsReservedClientLabel("Loopback-User") || IsReservedClientLabel("codex") {
		t.Fatal("unexpected reserved labels")
	}
}

// The card shows letters of other scripts that look like Latin ones as codes, when the
// label mixes them with Latin letters or reads as Latin with them alone.
func TestCardClientLabelFlagsLookAlikeLetters(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"codex", "codex"},
		{"\u0441odex", "‹U+0441›odex"},
		{"cl\u0430ude-desktop", "cl‹U+0430›ude-desktop"},
		{"\u0441\u043e\u0441\u043e", "‹U+0441›‹U+043E›‹U+0441›‹U+043E›"},
		{"Кодекс", "Кодекс"},
		{"東京", "東京"},
		{"café", "café"},
	} {
		if got := cardClientLabel(tc.in); got != tc.want {
			t.Errorf("cardClientLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	flagged := cardClientLabel("c" + strings.Repeat("\u0430", 63))
	if n := len(utf16.Encode([]rune(flagged))); n > maxCardClientUnits || !strings.HasSuffix(flagged, "…") || !strings.HasPrefix(flagged, "c‹U+0430›") {
		t.Fatalf("a long flagged label must fit the card (%d units): %q", n, flagged)
	}
}

func grantByID(t *testing.T, eng *Engine, id string) store.ClientGrant {
	t.Helper()
	g, err := eng.Store().GetClientGrant(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// A stored label is compared normalized, so a label stored with invisible characters is
// still the app's own; and any revoked grant of a label turns it off on the endpoint,
// whatever a second grant of the label says.
func TestClientGrantsCompareNormalizedLabels(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	st := eng.Store()
	ep, err := st.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	old := store.ClientGrant{ID: "cg_old", ClientName: "co\u200Bdex", EndpointID: ep.ID, Status: "active", CreatedAt: 1000}
	if err := st.CreateClientGrant(ctx, &old); err != nil {
		t.Fatal(err)
	}
	g, _, err := eng.EnsureClientGrant(ctx, "Codex", "")
	if err != nil || g.ID != "cg_old" {
		t.Fatalf("expected the stored grant of the label, got %+v, %v", g, err)
	}
	newer := store.ClientGrant{ID: "cg_new", ClientName: "codex", EndpointID: ep.ID, Status: "active"}
	if err := st.CreateClientGrant(ctx, &newer); err != nil {
		t.Fatal(err)
	}
	// The person turns off the older grant: the label is off, the newer grant too.
	if err := eng.RevokeClientGrant(ctx, "cg_old", "loopback-user", "test"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"codex", "CODEX", "co\u2060dex"} {
		_, _, err := eng.EnsureClientGrant(ctx, name, "")
		if !errors.Is(err, ErrClientRevoked) || !errors.Is(err, ErrAccessDenied) || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("%q: expected a revoked refusal, got %v", name, err)
		}
		if err := eng.CheckClientGrant(ctx, name, ""); !errors.Is(err, ErrClientRevoked) {
			t.Fatalf("%q: expected CheckClientGrant to refuse, got %v", name, err)
		}
	}
	if grantByID(t, eng, "cg_new").Status != "active" {
		t.Fatal("revoking by ID must revoke only that grant")
	}
	// Another app on the endpoint is not affected.
	if err := eng.CheckClientGrant(ctx, "cursor", ""); err != nil {
		t.Fatal(err)
	}
}

// CheckClientGrant records that an app was seen at most once a minute.
func TestCheckClientGrantRecordsSeenAtMostOnceAMinute(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	st := eng.Store()
	ep, err := st.GetEndpointBySlug(ctx, store.DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	now := st.Now().UnixMilli()
	recent := store.ClientGrant{ID: "cg_recent", ClientName: "recent", EndpointID: ep.ID, Status: "active", LastSeenAt: now - 30_000}
	stale := store.ClientGrant{ID: "cg_stale", ClientName: "stale", EndpointID: ep.ID, Status: "active", LastSeenAt: now - 120_000}
	for _, g := range []*store.ClientGrant{&recent, &stale} {
		if err := st.CreateClientGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := eng.CheckClientGrant(ctx, "recent", ""); err != nil {
		t.Fatal(err)
	}
	if err := eng.CheckClientGrant(ctx, "stale", ""); err != nil {
		t.Fatal(err)
	}
	if got := grantByID(t, eng, "cg_recent").LastSeenAt; got != recent.LastSeenAt {
		t.Fatalf("a grant seen 30 s ago was recorded again: %d", got)
	}
	if got := grantByID(t, eng, "cg_stale").LastSeenAt; got <= now-60_000 {
		t.Fatalf("a grant seen 2 min ago was not recorded: %d", got)
	}
	// EnsureClientGrant records it every time.
	if _, _, err := eng.EnsureClientGrant(ctx, "recent", ""); err != nil {
		t.Fatal(err)
	}
	if got := grantByID(t, eng, "cg_recent").LastSeenAt; got <= now-30_000 {
		t.Fatalf("EnsureClientGrant did not record the grant: %d", got)
	}
	// A new label gets a grant under its normalized name.
	if err := eng.CheckClientGrant(ctx, "new\u200B app", ""); err != nil {
		t.Fatal(err)
	}
	clients, err := eng.ListClients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range clients {
		found = found || c.Name == "new app"
	}
	if !found {
		t.Fatalf("expected a grant named %q, got %+v", "new app", clients)
	}
}

// Over MCP an app turns off only its own access, on its own endpoint; the person (the CLI,
// GRAI's page) turns off any app's.
func TestRevokeOwnClientGrant(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	st := eng.Store()
	other := store.Endpoint{ID: "ep_other", Slug: "other", Name: "Other", Env: "dev", Enabled: true}
	if err := st.CreateEndpoint(ctx, &other); err != nil {
		t.Fatal(err)
	}
	codex, _, err := eng.EnsureClientGrant(ctx, "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	codexOther, _, err := eng.EnsureClientGrant(ctx, "codex", "other")
	if err != nil {
		t.Fatal(err)
	}
	cursor, _, err := eng.EnsureClientGrant(ctx, "cursor", "")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := eng.ConsoleSnapshotForEndpoint(ctx, "Codex\u200B", "")
	if err != nil || len(snap.Clients) != 3 {
		t.Fatalf("client snapshot: %v, %v", snap.Clients, err)
	}
	for _, grant := range snap.Clients {
		if grant.Own != (grant.ID == codex.ID) {
			t.Fatalf("incorrect widget access: %+v", grant)
		}
	}
	for _, target := range []string{"cursor", "Cursor", cursor.ID, codexOther.ID, "cg_missing"} {
		if _, err := eng.RevokeOwnClientGrant(ctx, "codex", "", target, "mcp:codex", "x"); !errors.Is(err, ErrNotOwnClient) || !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("target %q: expected ErrNotOwnClient, got %v", target, err)
		}
	}
	for _, id := range []string{codex.ID, codexOther.ID, cursor.ID} {
		if grantByID(t, eng, id).Status != "active" {
			t.Fatalf("a refused revocation changed grant %s", id)
		}
	}

	n, err := eng.RevokeOwnClientGrant(ctx, "codex", "", codex.ID, "mcp:codex", "done here")
	if err != nil || n != 1 {
		t.Fatalf("expected the app's own grant revoked, got %d, %v", n, err)
	}
	if grantByID(t, eng, codex.ID).Status != "revoked" || grantByID(t, eng, codexOther.ID).Status != "active" || grantByID(t, eng, cursor.ID).Status != "active" {
		t.Fatal("self revocation must turn off only the app's label on its own endpoint")
	}
	if err := eng.CheckClientGrant(ctx, "codex", "other"); err != nil {
		t.Fatalf("the label on the other endpoint is still on: %v", err)
	}
	rows, err := st.ListSetupChanges(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, r := range rows {
		audited = audited || r.What == "revoke-client-grant" && r.ByActor == "mcp:codex" && strings.Contains(r.Subject, codex.ID)
	}
	if !audited {
		t.Fatalf("no audit row for the self revocation: %+v", rows)
	}

	// The person turns a label off by name on every endpoint.
	if err := eng.RevokeClientGrant(ctx, "CURSOR\u200B", "cli-user", "x"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RevokeClientGrant(ctx, "codex", "cli-user", "x"); err != nil {
		t.Fatal(err)
	}
	if grantByID(t, eng, cursor.ID).Status != "revoked" || grantByID(t, eng, codexOther.ID).Status != "revoked" {
		t.Fatal("revoking by name must turn the label off on every endpoint")
	}
	if err := eng.RevokeClientGrant(ctx, "codex", "cli-user", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound with no active grant left, got %v", err)
	}
}

// A request's label is the grant's normalized label, and an approval card shows a label
// with look-alike letters flagged.
func TestApprovalsCarryTheNormalizedLabel(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "label-db", Type: "postgres", Env: "dev",
		Config: map[string]any{"connection": map[string]any{"host": "10.0.0.5", "port": 5432, "database": "app"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, ClientName: "\u0441ode\u200Bx"})
	if err != nil || res.Approval == nil {
		t.Fatalf("expected a pending approval, got %+v, %v", res, err)
	}
	if res.Approval.ClientLabel != "\u0441odex" {
		t.Fatalf("approval label = %q", res.Approval.ClientLabel)
	}
	if card := eng.BuildApprovalCardInFull(ctx, *res.Approval); card.Client != "‹U+0441›odex" {
		t.Fatalf("card client = %q", card.Client)
	}
	if _, err := eng.GetApprovalForClient(ctx, res.Approval.ID, "\u0441odex\u2060"); err != nil {
		t.Fatalf("the app's own approval: %v", err)
	}
	if _, err := eng.GetApprovalForClient(ctx, res.Approval.ID, "codex"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a Latin look-alike label must not read it, got %v", err)
	}
}

// A policy change carries the grant's normalized label, and a revoked app cannot ask for one.
func TestPolicyChangeCarriesTheNormalizedLabel(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	newPolicyTestConnection(t, eng, "label-pg", "dev")
	req := RequestPolicyChangeRequest{ClientName: "co\u200Bdex", Connection: "label-pg", ToolName: "sql_execute", TargetMode: "bypass", TempBypassMinutes: 60}
	_, ap, err := eng.RequestPolicyChange(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if ap.ClientLabel != "codex" {
		t.Fatalf("approval label = %q", ap.ClientLabel)
	}
	if err := eng.RevokeClientGrant(ctx, "codex", "cli-user", "x"); err != nil {
		t.Fatal(err)
	}
	req.TempBypassMinutes = 30
	if _, _, err := eng.RequestPolicyChange(ctx, req); !errors.Is(err, ErrClientRevoked) {
		t.Fatalf("expected a revoked app to be refused, got %v", err)
	}
}
