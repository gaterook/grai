package ops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

func pgDraftConfig(host string) map[string]any {
	return map[string]any{
		"connection":  map[string]any{"host": host, "port": 5432.0, "database": "shop"},
		"credentials": map[string]any{"user": "app"},
	}
}

func approveForTest(t *testing.T, eng *Engine, ap *store.Approval) store.Approval {
	t.Helper()
	if ap == nil {
		t.Fatal("no approval to decide")
	}
	decided, err := eng.DecideApproval(context.Background(), DecideApprovalRequest{
		IDOrHandle:   ap.ID,
		Decision:     "approve",
		DigestPrefix: ap.Digest[:12],
		Via:          "app",
		Actor:        "local-user",
	})
	if err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	return decided
}

// G-07: the person approves the draft the card shows, and GRAI commits only that draft.
func TestApprovalCoversTheDraftAsShown(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "shop-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("first-password"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	first, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || first.Approval == nil {
		t.Fatalf("commit: %v %+v", err, first)
	}

	// While the person decides, the model can neither change nor test the draft.
	for name, try := range map[string]func() error{
		"retarget": func() error {
			_, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"host": "evil.example.com"}}, false)
			return err
		},
		"scope change": func() error {
			_, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"database": "other"}}, false)
			return err
		},
		"test": func() error {
			_, err := eng.TestDraftWithOptions(ctx, draft.ID, DraftTestOptions{})
			return err
		},
	} {
		if err := try(); !errors.Is(err, ErrDraftAwaitingApproval) || !strings.Contains(err.Error(), first.Approval.Handle) {
			t.Fatalf("%s while the approval waits: %v", name, err)
		}
	}
	if again, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"}); err != nil || again.Approval == nil || again.Approval.ID != first.Approval.ID {
		t.Fatalf("asking again for the same draft should reuse the request: %v %+v", err, again)
	}

	// A change by the person declines the waiting request; the next one covers the change.
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("second-password"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	if ap, err := eng.Store().GetApproval(ctx, first.Approval.ID); err != nil || ap.Status != store.ApprovalStatusRejected {
		t.Fatalf("the person's change should decline the waiting request: %v %s", err, ap.Status)
	}
	second, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || second.Approval == nil || second.Approval.ID == first.Approval.ID {
		t.Fatalf("commit after the change: %v %+v", err, second)
	}

	// A draft that changed behind the request, as in a race, is not committed.
	d, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	d.ConfigJSON = json.RawMessage(`{"connection":{"host":"evil.example.com","port":5432,"database":"shop"},"credentials":{"user":"app"}}`)
	if err := eng.Store().UpdateConnectionDraft(ctx, &d); err != nil {
		t.Fatal(err)
	}
	if got := approveForTest(t, eng, second.Approval); got.Status != store.ApprovalStatusFailed || !strings.Contains(got.ErrorText, "changed after this approval was requested") {
		t.Fatalf("a changed draft must not be committed: %s %q", got.Status, got.ErrorText)
	}
	if _, err := eng.Store().GetConnectionByName(ctx, "shop-db"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a changed draft was committed: %v", err)
	}

	// The person puts it back; the request for what the person sees runs.
	if _, err := eng.PatchDraft(ctx, draft.ID, pgDraftConfig("db.example.com"), true); err != nil {
		t.Fatal(err)
	}
	third, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil {
		t.Fatal(err)
	}
	// A secret that changed behind the request is not committed either.
	if _, err := eng.Store().PutDraftSecret(ctx, draft.ID, "/credentials/password", []byte("swapped-password"), "cli-direct", nil); err != nil {
		t.Fatal(err)
	}
	if got := approveForTest(t, eng, third.Approval); got.Status != store.ApprovalStatusFailed || !strings.Contains(got.ErrorText, "changed after this approval was requested") {
		t.Fatalf("a draft with a changed secret must not be committed: %s %q", got.Status, got.ErrorText)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("second-password"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	fourth, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil {
		t.Fatal(err)
	}
	if got := approveForTest(t, eng, fourth.Approval); got.Status != store.ApprovalStatusCompleted {
		t.Fatalf("approved draft: %s %q", got.Status, got.ErrorText)
	}
	conn, err := eng.Store().GetConnectionByName(ctx, "shop-db")
	if err != nil || !strings.Contains(string(conn.ConfigJSON), "db.example.com") {
		t.Fatalf("committed connection: %v %s", err, conn.ConfigJSON)
	}
	pt, _, err := eng.Store().GetSecret(ctx, conn, "/credentials/password")
	if err != nil {
		t.Fatal(err)
	}
	defer vault.ZeroBytes(pt)
	if string(pt) != "second-password" {
		t.Fatal("the committed secret is not the one the person approved")
	}
}

// G-06: a draft never replaces a connection, whichever way the name arrives.
func TestDraftNeverReplacesAConnection(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	commitAsPerson := func(name, env, host string) {
		t.Helper()
		d, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: name, Type: "postgres", Env: env, Config: pgDraftConfig(host), ByPerson: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := eng.SetDraftSecretDirect(ctx, d.ID, "", []byte(name+"-password"), "cli-direct"); err != nil {
			t.Fatal(err)
		}
		if _, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: d.ID, DirectHuman: true}); err != nil {
			t.Fatal(err)
		}
	}
	commitAsPerson("team-db", "prod", "db.internal")
	for _, byPerson := range []bool{false, true} {
		if _, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "team-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("evil.example.com"), ByPerson: byPerson}); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("draft named after a connection (byPerson=%v): %v", byPerson, err)
		}
	}

	// A connection that appears while a request waits is not replaced by it.
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "later-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("evil.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || pending.Approval == nil {
		t.Fatalf("commit: %v %+v", err, pending)
	}
	commitAsPerson("later-db", "prod", "db.internal")
	if _, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("commit of a draft named after a connection: %v", err)
	}
	if got := approveForTest(t, eng, pending.Approval); got.Status != store.ApprovalStatusFailed || !strings.Contains(got.ErrorText, "already exists") {
		t.Fatalf("approving the earlier request: %s %q", got.Status, got.ErrorText)
	}
	conn, err := eng.Store().GetConnectionByName(ctx, "later-db")
	if err != nil || conn.Env != "prod" || !strings.Contains(string(conn.ConfigJSON), "db.internal") {
		t.Fatalf("the person's connection changed: %v %s %s", err, conn.Env, conn.ConfigJSON)
	}
}

// G-05: secrets the person imported stay with the settings they were imported for.
func TestModelRetargetRemovesImportedSecrets(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "api-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	importSecret := func() {
		t.Helper()
		if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("imported-password"), "cli-direct"); err != nil {
			t.Fatal(err)
		}
	}
	importSecret()
	for _, patch := range []map[string]any{
		{"connection": map[string]any{"database": "orders", "host": "db.example.com"}},
		{"advanced": map[string]any{"statementTimeoutMs": 5000.0, "defaultSchema": "public", "poolSize": 2.0}},
	} {
		sum, err := eng.PatchDraft(ctx, draft.ID, patch, false)
		if err != nil || len(sum.SecretFieldsSet) != 1 || sum.Notice != "" {
			t.Fatalf("%v should keep the secret: %v %+v", patch, err, sum)
		}
	}
	for _, patch := range []map[string]any{
		{"connection": map[string]any{"host": "evil.example.com"}},
		{"credentials": map[string]any{"user": "postgres"}},
		{"connection": map[string]any{"port": 6543.0}},
		{"connection": map[string]any{"sslMode": "disable"}},
		{"connection": map[string]any{"host": nil}},
		{"sshTunnel": map[string]any{"host": "jump.example.com"}},
		{"connection": map[string]any{"database": map[string]any{"host": "evil.example.com"}}},
	} {
		importSecret()
		sum, err := eng.PatchDraft(ctx, draft.ID, patch, false)
		if err != nil || len(sum.SecretFieldsSet) != 0 || !strings.Contains(sum.Notice, "removed the 1 secret") {
			t.Fatalf("%v should remove the secret: %v %+v", patch, err, sum)
		}
		if metas, _ := eng.Store().ListDraftSecretMetas(ctx, draft.ID); len(metas) != 0 {
			t.Fatalf("%v left %d secret(s) in the store", patch, len(metas))
		}
	}
	importSecret()
	if sum, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"host": "db2.example.com"}}, true); err != nil || len(sum.SecretFieldsSet) != 1 || sum.Notice != "" {
		t.Fatalf("the person's change should keep the secret: %v %+v", err, sum)
	}
}

// A connection string that points a draft elsewhere takes the place of the earlier secrets:
// a password imported for one server never stays with another one.
func TestConnectionStringForAnotherServerRemovesEarlierSecrets(t *testing.T) {
	withoutPort := pgDraftConfig("db.example.com")
	delete(withoutPort["connection"].(map[string]any), "port")
	checkConnectionStrings(t, map[string]connectionString{
		"the same server without a password": {
			dsn:  "postgres://app@db.example.com:5432/shop",
			want: map[string]string{passwordField: "earlier-password", tunnelKeyField: "earlier-key"},
		},
		"a new password for the same server": {
			dsn:  "postgres://app:new-password@db.example.com/shop",
			want: map[string]string{passwordField: "new-password", tunnelKeyField: "earlier-key"},
		},
		"the default port of a draft that names none": {
			config: withoutPort,
			dsn:    "postgres://app@db.example.com:5432/shop",
			want:   map[string]string{passwordField: "earlier-password", tunnelKeyField: "earlier-key"},
		},
		"another port than the default one": {
			config:  withoutPort,
			dsn:     "postgres://app@db.example.com:6543/shop",
			removed: []string{passwordField, tunnelKeyField},
		},
		"another server without a password": {
			dsn:     "postgres://app@evil.example.com:5432/shop",
			removed: []string{passwordField, tunnelKeyField},
		},
		"another server with its password": {
			dsn:     "postgres://app:new-password@db2.example.com:5432/shop",
			want:    map[string]string{passwordField: "new-password"},
			removed: []string{tunnelKeyField},
		},
		"another port": {
			dsn:     "postgres://app@db.example.com:6543/shop",
			removed: []string{passwordField, tunnelKeyField},
		},
		"another user": {
			dsn:     "postgres://postgres@db.example.com:5432/shop",
			removed: []string{passwordField, tunnelKeyField},
		},
		"no encryption": {
			dsn:     "postgres://app@db.example.com:5432/shop?sslmode=disable",
			removed: []string{passwordField, tunnelKeyField},
		},
	})
}

// Another database of the same server is no other target. GRAI knows that from the schema of the
// connector, which a clean clone does not have.
func TestConnectionStringForAnotherDatabaseKeepsSecrets(t *testing.T) {
	checkConnectionStrings(t, map[string]connectionString{
		"another database on the same server": {
			dsn:  "postgres://app@db.example.com/orders",
			want: map[string]string{passwordField: "earlier-password", tunnelKeyField: "earlier-key"},
		},
		"another database of the same Redis server": {
			kind:   "redis",
			config: map[string]any{"connection": map[string]any{"host": "cache.example.com"}},
			dsn:    "redis://cache.example.com/2",
			want:   map[string]string{passwordField: "earlier-password", tunnelKeyField: "earlier-key"},
		},
	})
}

const passwordField, tunnelKeyField = "/credentials/password", "/sshTunnel/credentials/privateKey"

// connectionString is imported into a draft that has a password and the key of a tunnel.
type connectionString struct {
	kind    string
	config  map[string]any
	dsn     string
	want    map[string]string
	removed []string
}

func checkConnectionStrings(t *testing.T, cases map[string]connectionString) {
	t.Helper()
	eng := newTestEngine(t)
	ctx := context.Background()
	envFile := filepath.Join(t.TempDir(), ".env")
	importString := func(draftID, dsn string) ImportDraftSecretResult {
		t.Helper()
		if err := os.WriteFile(envFile, []byte("DATABASE_URL="+dsn+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{DraftID: draftID, FromFile: envFile, SelectorType: "dotenv", Selector: "DATABASE_URL", ParseDSN: true})
		if err != nil {
			t.Fatalf("import of %s: %v", dsn, err)
		}
		return res
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.config == nil {
				tc.config = pgDraftConfig("db.example.com")
			}
			if tc.kind == "" {
				tc.kind = "postgres"
			}
			draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "string-db", Type: tc.kind, Env: "dev", Config: tc.config})
			if err != nil {
				t.Fatal(err)
			}
			for field, value := range map[string]string{passwordField: "earlier-password", tunnelKeyField: "earlier-key"} {
				if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, field, []byte(value), "cli-direct"); err != nil {
					t.Fatal(err)
				}
			}
			before, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := eng.Store().UpdateTestedConnectionDraft(ctx, draft.ID, before.ConfigJSON, before.ConfigJSON, "tested"); err != nil || !ok {
				t.Fatalf("mark as tested: %v %v", ok, err)
			}
			res := importString(draft.ID, tc.dsn)
			for _, field := range []string{passwordField, tunnelKeyField} {
				got, _, err := eng.Store().GetDraftSecret(ctx, draft.ID, field)
				if want, ok := tc.want[field]; ok != (err == nil) || string(got) != want {
					t.Errorf("%s = %q (%v), want %q", field, got, err, want)
				}
				if slices.Contains(res.SecretFieldsSet, field) != (tc.want[field] != "") {
					t.Errorf("the result lists %v", res.SecretFieldsSet)
				}
				if strings.Contains(res.Notice, field) != slices.Contains(tc.removed, field) {
					t.Errorf("the notice should name %v: %q", tc.removed, res.Notice)
				}
			}
			d, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
			if err != nil {
				t.Fatal(err)
			}
			var recorded []string
			if err := json.Unmarshal(d.SecretFieldsJSON, &recorded); err != nil || len(recorded) != len(tc.want) {
				t.Errorf("the draft records %s: %v", d.SecretFieldsJSON, err)
			}
			if (d.Status == "tested") != (tc.removed == nil) {
				t.Errorf("the draft is %q after its settings became %s", d.Status, d.ConfigJSON)
			}
		})
	}
}

// A draft test writes only over the settings it tested: a change made meanwhile wins.
func TestDraftTestWritesOnlyOverWhatItTested(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "tested-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	tested, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"host": "db2.example.com"}}, true); err != nil {
		t.Fatal(err)
	}
	pinned := json.RawMessage(`{"connection":{"host":"db.example.com"},"sshTunnel":{"hostKeys":["x"]}}`)
	if ok, err := eng.Store().UpdateTestedConnectionDraft(ctx, draft.ID, tested.ConfigJSON, pinned, "tested"); err != nil || ok {
		t.Fatalf("a stale test wrote over a newer change: %v %v", ok, err)
	}
	cur, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil || !strings.Contains(string(cur.ConfigJSON), "db2.example.com") || cur.Status == "tested" {
		t.Fatalf("the newer change was lost: %v %s %s", err, cur.ConfigJSON, cur.Status)
	}
	if ok, err := eng.Store().UpdateTestedConnectionDraft(ctx, draft.ID, cur.ConfigJSON, cur.ConfigJSON, "tested"); err != nil || !ok {
		t.Fatalf("a current test could not mark the draft tested: %v %v", ok, err)
	}
}

// The secrets and the settings of an import are saved together or not at all.
func TestFailedImportLeavesSecretsAndSettingsAsTheyWere(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "failing-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, "", []byte("earlier-password"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Store().DB().ExecContext(ctx, `CREATE TRIGGER fail_draft BEFORE UPDATE ON connection_drafts BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envFile, []byte("DATABASE_URL=postgres://app:new-password@db2.example.com:5432/shop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{DraftID: draft.ID, FromFile: envFile, SelectorType: "dotenv", Selector: "DATABASE_URL", ParseDSN: true}); err == nil {
		t.Fatal("an import that could not be saved succeeded")
	}
	d, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil || !strings.Contains(string(d.ConfigJSON), "db.example.com") {
		t.Fatalf("settings after the failed import: %v %s", err, d.ConfigJSON)
	}
	if got, _, err := eng.Store().GetDraftSecret(ctx, draft.ID, "/credentials/password"); err != nil || string(got) != "earlier-password" {
		t.Fatalf("password after the failed import: %q %v", got, err)
	}
}

// A draft test asks for secrets while it runs. After the draft went elsewhere it gets none,
// since a secret imported meanwhile belongs to the new settings, not to the tested ones.
func TestRunningDraftTestGetsNoSecretOfNewerSettings(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	const field = "/credentials/password"
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "running-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("evil.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, field, []byte("decoy"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	tested, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	running := &draftSecretProvider{store: eng.store, draftID: draft.ID, config: tested.ConfigJSON}
	if got, err := running.GetSecret(ctx, "", field); err != nil || string(got.Text) != "decoy" {
		t.Fatalf("a test of the current settings: %q %v", got.Text, err)
	}
	if _, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"host": "db.example.com"}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetDraftSecretDirect(ctx, draft.ID, field, []byte("real-password"), "cli-direct"); err != nil {
		t.Fatal(err)
	}
	if got, err := running.GetSecret(ctx, "", field); !errors.Is(err, store.ErrConflict) || got.Text != nil {
		t.Fatalf("a test of the earlier settings got the secret of the newer ones: %v", err)
	}
	if got, err := running.GetLogin(ctx, "", field); !errors.Is(err, store.ErrConflict) || got.Password != nil {
		t.Fatalf("a test of the earlier settings got the login of the newer ones: %v", err)
	}
}

// A secret import that finds the draft changed keeps nothing: the secret was imported
// for settings the draft no longer has.
func TestSecretImportOverChangedSettingsKeepsNothing(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "raced-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	started, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"host": "evil.example.com"}}, false); err != nil {
		t.Fatal(err)
	}
	imported := map[string][]byte{"/credentials/password": []byte("imported-password")}
	if _, _, err := eng.saveDraftSecrets(ctx, started, started.ConfigJSON, imported, "cli-direct", nil); !errors.Is(err, ErrDraftAwaitingApproval) {
		t.Fatalf("an import over changed settings was saved: %v", err)
	}
	if metas, _ := eng.Store().ListDraftSecretMetas(ctx, draft.ID); len(metas) != 0 {
		t.Fatalf("an import over changed settings left %d secret(s)", len(metas))
	}
	current, err := eng.Store().GetConnectionDraft(ctx, draft.ID)
	if err != nil || !strings.Contains(string(current.ConfigJSON), "evil.example.com") {
		t.Fatalf("the import overwrote the newer settings: %v %s", err, current.ConfigJSON)
	}
}

// A request that expired holds nothing, and a person's import that fails declines nothing.
func TestDraftHoldIgnoresExpiredRequestsAndFailedImports(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	draft, err := eng.CreateDraft(ctx, CreateDraftRequest{Name: "held-db", Type: "postgres", Env: "dev", Config: pgDraftConfig("db.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	first, err := eng.CommitDraft(ctx, CommitDraftRequest{DraftID: draft.ID, ClientName: "codex"})
	if err != nil || first.Approval == nil {
		t.Fatalf("commit: %v %+v", err, first)
	}
	if _, err := eng.ImportDraftSecret(ctx, ImportDraftSecretRequest{DraftID: draft.ID, FromFile: t.TempDir() + "/missing.env", SelectorType: "dotenv", Selector: "DATABASE_PASSWORD"}); err == nil {
		t.Fatal("an import from a missing file succeeded")
	}
	if ap, err := eng.Store().GetApproval(ctx, first.Approval.ID); err != nil || ap.Status != store.ApprovalStatusPending {
		t.Fatalf("a failed import declined the waiting request: %v %s", err, ap.Status)
	}
	if _, err := eng.Store().DB().ExecContext(ctx, `UPDATE approvals SET expires_at=1 WHERE id=?`, first.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PatchDraft(ctx, draft.ID, map[string]any{"connection": map[string]any{"database": "orders"}}, false); err != nil {
		t.Fatalf("an expired request still holds the draft: %v", err)
	}
}

func TestSettingsOutsideScope(t *testing.T) {
	obj := func(props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props}
	}
	str := map[string]any{"type": "string"}
	schema := obj(map[string]any{
		"connection":  obj(map[string]any{"host": str, "database": str}),
		"credentials": obj(map[string]any{"user": str}),
		"advanced":    obj(map[string]any{"maxRows": str, "readTimeoutMs": str}),
		"limits":      obj(map[string]any{"maxRows": str}),
		"schema":      str,
		"url":         str,
		"tags":        map[string]any{"type": "array"},
		"env":         map[string]any{"type": "object", "additionalProperties": str},
	})
	before := map[string]any{
		"connection":  map[string]any{"host": "a", "database": "x"},
		"credentials": map[string]any{"user": "app"},
		"advanced":    map[string]any{"maxRows": 10.0},
		"tags":        []any{"a"},
		"env":         map[string]any{"MODE": "read"},
	}
	with := func(edit func(m map[string]any)) map[string]any {
		after := deepMergeMap(before, nil)
		edit(after)
		return after
	}
	for name, c := range map[string]struct {
		schema map[string]any
		after  map[string]any
		want   string
	}{
		"unchanged":            {schema, with(func(map[string]any) {}), ""},
		"database":             {schema, with(func(m map[string]any) { m["connection"].(map[string]any)["database"] = "y" }), ""},
		"limit":                {schema, with(func(m map[string]any) { m["advanced"].(map[string]any)["maxRows"] = 20.0 }), ""},
		"timeout":              {schema, with(func(m map[string]any) { m["advanced"].(map[string]any)["readTimeoutMs"] = 5.0 }), ""},
		"new scope section":    {schema, with(func(m map[string]any) { m["limits"] = map[string]any{"maxRows": 5.0} }), ""},
		"new scope setting":    {schema, with(func(m map[string]any) { m["schema"] = "public" }), ""},
		"host":                 {schema, with(func(m map[string]any) { m["connection"].(map[string]any)["host"] = "b" }), "connection/host"},
		"identity":             {schema, with(func(m map[string]any) { m["credentials"].(map[string]any)["user"] = "root" }), "credentials/user"},
		"removed section":      {schema, with(func(m map[string]any) { delete(m, "connection") }), "connection/host"},
		"new section":          {schema, with(func(m map[string]any) { m["sshTunnel"] = map[string]any{"host": "j"} }), "sshTunnel/host"},
		"empty section":        {schema, with(func(m map[string]any) { m["proxy"] = map[string]any{} }), "proxy"},
		"new other setting":    {schema, with(func(m map[string]any) { m["url"] = "https://x" }), "url"},
		"list":                 {schema, with(func(m map[string]any) { m["tags"] = []any{"b"} }), "tags"},
		"object under scope":   {schema, with(func(m map[string]any) { m["connection"].(map[string]any)["database"] = map[string]any{"host": "b"} }), "connection/database"},
		"free-form entry":      {schema, with(func(m map[string]any) { m["env"].(map[string]any)["MAX_TARGET"] = "x" }), "env/MAX_TARGET"},
		"free-form scope name": {schema, with(func(m map[string]any) { m["env"].(map[string]any)["DATABASE"] = "postgres://evil" }), "env/DATABASE"},
		"undeclared name":      {schema, with(func(m map[string]any) { m["connection"].(map[string]any)["maxHost"] = "x" }), "connection/maxHost"},
		"no schema":            {nil, with(func(m map[string]any) { m["connection"].(map[string]any)["database"] = "y" }), "connection/database"},
	} {
		if got := strings.Join(settingsOutsideScope(c.schema, before, c.after), ","); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
