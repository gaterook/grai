package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newDraftForTest(t *testing.T, st *Store, id string, ttl time.Duration) ConnectionDraft {
	t.Helper()
	now := st.Now()
	d := ConnectionDraft{
		ID:         id,
		Name:       "draft-" + id,
		Type:       "postgres",
		Env:        "dev",
		ConfigJSON: json.RawMessage(`{"connection":{"host":"db.example.com"}}`),
		CreatedAt:  now.UnixMilli(),
		ExpiresAt:  now.Add(ttl).UnixMilli(),
	}
	if err := st.CreateConnectionDraft(context.Background(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func requireExpired(t *testing.T, err error, id string, expiresAt int64) {
	t.Helper()
	var expired *DraftExpiredError
	if !errors.As(err, &expired) || expired.ID != id || expired.ExpiresAt != expiresAt {
		t.Fatalf("want draft %s expired at %d, got %v", id, expiresAt, err)
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired draft must count as not found: %v", err)
	}
}

func TestExpiredDraftRefusedOnRead(t *testing.T) {
	st, clk := openTestStore(t)
	ctx := context.Background()
	d := newDraftForTest(t, st, "dr_a", 2*time.Hour)
	if _, err := st.PutDraftSecret(ctx, d.ID, "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}

	clk.add(2*time.Hour - time.Millisecond)
	if _, err := st.GetConnectionDraft(ctx, d.ID); err != nil {
		t.Fatalf("a draft 1 ms before its expiry: %v", err)
	}
	if pt, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); err != nil || string(pt) != "pw" {
		t.Fatalf("secret before expiry: %q %v", pt, err)
	}

	clk.add(time.Millisecond) // exactly expires_at: expired
	_, err := st.GetConnectionDraft(ctx, d.ID)
	requireExpired(t, err, d.ID, d.ExpiresAt)
	// The person sees local time. The MCP response formats the same instant in UTC.
	local := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC).Local().Format("2006-01-02 15:04:05 MST")
	if !strings.Contains(err.Error(), "expired at "+local) || !strings.Contains(err.Error(), "Start again from Add connection") {
		t.Fatalf("error text: %v", err)
	}
	pt, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password")
	requireExpired(t, err, d.ID, d.ExpiresAt)
	if pt != nil {
		t.Fatal("the secret of an expired draft was decrypted")
	}
	_, err = st.PutDraftSecret(ctx, d.ID, "/credentials/token", []byte("t"), "test", nil)
	requireExpired(t, err, d.ID, d.ExpiresAt)

	d.ConfigJSON = json.RawMessage(`{"connection":{"host":"elsewhere.example.com"}}`)
	requireExpired(t, st.UpdateConnectionDraft(ctx, &d), d.ID, d.ExpiresAt)
	if ok, err := st.UpdateTestedConnectionDraft(ctx, d.ID, json.RawMessage(`{"connection":{"host":"db.example.com"}}`), d.ConfigJSON, "tested"); ok || err != nil {
		t.Fatalf("an expired draft was marked tested: %v %v", ok, err)
	}
	if _, _, ok, err := st.ImportDraftSecrets(ctx, DraftImport{DraftID: d.ID, Expected: json.RawMessage(`{"connection":{"host":"db.example.com"}}`), Config: d.ConfigJSON, Type: "postgres", Secrets: map[string][]byte{"/credentials/password": []byte("late")}}); ok || err != nil {
		t.Fatalf("an import was recorded in an expired draft: %v %v", ok, err)
	}
	drafts, err := st.ListConnectionDrafts(ctx)
	if err != nil || len(drafts) != 0 {
		t.Fatalf("expired drafts listed: %v %v", drafts, err)
	}
	if _, err := st.GetConnectionDraft(ctx, "dr_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing draft: %v", err)
	}
}

func TestDraftExpiryIsSetOnlyByExtension(t *testing.T) {
	st, clk := openTestStore(t)
	ctx := context.Background()
	d := newDraftForTest(t, st, "dr_b", 2*time.Hour)

	// A save never moves the expiry.
	saved := d
	saved.ExpiresAt = d.CreatedAt + MaxDraftLifetime.Milliseconds()
	saved.Status = "tested"
	if err := st.UpdateConnectionDraft(ctx, &saved); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetConnectionDraft(ctx, d.ID)
	if err != nil || got.ExpiresAt != d.ExpiresAt || got.Status != "tested" {
		t.Fatalf("after a save: %+v %v", got, err)
	}

	// Extension moves it forward only, and never past the lifetime cap.
	ext, err := st.ExtendConnectionDraft(ctx, got, got.ExpiresAt-time.Hour.Milliseconds())
	if err != nil || ext.ExpiresAt != d.ExpiresAt {
		t.Fatalf("an extension moved the expiry back: %+v %v", ext, err)
	}
	ext, err = st.ExtendConnectionDraft(ctx, got, got.ExpiresAt+time.Hour.Milliseconds())
	if err != nil || ext.ExpiresAt != d.ExpiresAt+time.Hour.Milliseconds() {
		t.Fatalf("extend by an hour: %+v %v", ext, err)
	}
	if again, _ := st.GetConnectionDraft(ctx, d.ID); again.ExpiresAt != ext.ExpiresAt {
		t.Fatalf("the extension was not saved: %d", again.ExpiresAt)
	}
	// The draft as read before the extension is stale now.
	if _, err := st.ExtendConnectionDraft(ctx, got, got.ExpiresAt+2*time.Hour.Milliseconds()); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale extension: %v", err)
	}
	capped, err := st.ExtendConnectionDraft(ctx, ext, d.CreatedAt+48*time.Hour.Milliseconds())
	if err != nil || capped.ExpiresAt != d.CreatedAt+MaxDraftLifetime.Milliseconds() {
		t.Fatalf("an extension past the lifetime: %+v %v", capped, err)
	}
	// Repeated extensions stay at the cap.
	for i := 0; i < 3; i++ {
		clk.add(5 * time.Hour)
		cur, err := st.GetConnectionDraft(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if cur, err = st.ExtendConnectionDraft(ctx, cur, st.Now().Add(10*time.Hour).UnixMilli()); err != nil || cur.ExpiresAt != capped.ExpiresAt {
			t.Fatalf("repeated extension %d: %+v %v", i, cur, err)
		}
	}
	clk.set(time.UnixMilli(capped.ExpiresAt))
	_, err = st.ExtendConnectionDraft(ctx, capped, capped.ExpiresAt+1)
	requireExpired(t, err, d.ID, capped.ExpiresAt)
}

func TestCreateDraftNeedsABoundedExpiry(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	now := st.Now().UnixMilli()
	for name, d := range map[string]ConnectionDraft{
		"no expiry":      {ID: "dr_none", Name: "n", Type: "postgres", Env: "dev", CreatedAt: now},
		"beyond the cap": {ID: "dr_long", Name: "l", Type: "postgres", Env: "dev", CreatedAt: now, ExpiresAt: now + MaxDraftLifetime.Milliseconds() + 1},
	} {
		if err := st.CreateConnectionDraft(ctx, &d); err == nil {
			t.Errorf("%s: created", name)
		}
	}
}

// changeRequestFor stores a signed change request for a draft, as RequestOrReuse does.
func changeRequestFor(t *testing.T, st *Store, id, draftID string, status ApprovalStatus, ttl time.Duration) Approval {
	t.Helper()
	now := st.Now()
	a := Approval{
		ID: id, Handle: "ah_" + id, Kind: ApprovalKindChangeRequest,
		EndpointID: DefaultEndpointID, EndpointSlug: DefaultEndpointSlug,
		ClientID: "cg_1", ClientLabel: "codex", ConnectionID: draftID, ConnectionName: "draft",
		Env: "dev", ToolName: "create_connection", ToolKey: "create_connection",
		Status: ApprovalStatusPending, Digest: strings.Repeat("ab", 32), ActionSHA256: strings.Repeat("cd", 32),
		RuleID: "core.change-request.new-connection", CommentPolicy: "optional",
		CallJSON: json.RawMessage(`{}`), ActionPreviewJSON: json.RawMessage(`{"text":"add"}`),
		CreatedAt: now.UnixMilli(), ExpiresAt: now.Add(ttl).UnixMilli(),
	}
	if err := st.WithTx(context.Background(), func(tx *sql.Tx) error { return st.CreateApprovalTx(context.Background(), tx, &a) }); err != nil {
		t.Fatal(err)
	}
	if status != ApprovalStatusPending {
		rawExec(t, st, `UPDATE approvals SET status = ? WHERE id = ?`, string(status), id)
		a.Status = status
	}
	return a
}

func draftExists(t *testing.T, st *Store, id string) bool {
	t.Helper()
	var n int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM connection_drafts WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestPurgeRemovesExpiredDraftsWithTheirSecrets(t *testing.T) {
	st, clk := openTestStore(t)
	ctx := context.Background()
	old := newDraftForTest(t, st, "dr_old", 2*time.Hour)
	if _, err := st.PutDraftSecret(ctx, old.ID, "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Hour)
	young := newDraftForTest(t, st, "dr_young", 2*time.Hour)

	if purged, err := st.PurgeExpiredConnectionDrafts(ctx); err != nil || len(purged) != 0 {
		t.Fatalf("purged live drafts: %v %v", purged, err)
	}
	clk.add(time.Hour) // dr_old expires exactly now
	purged, err := st.PurgeExpiredConnectionDrafts(ctx)
	if err != nil || len(purged) != 1 || purged[0] != old.ID {
		t.Fatalf("purge: %v %v", purged, err)
	}
	if draftExists(t, st, old.ID) || !draftExists(t, st, young.ID) {
		t.Fatal("the purge removed the wrong drafts")
	}
	var secrets int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM draft_secrets WHERE draft_id = ?`, old.ID).Scan(&secrets); err != nil || secrets != 0 {
		t.Fatalf("secrets of a purged draft remain: %d %v", secrets, err)
	}
	changes, err := st.ListSetupChanges(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if last := changes[len(changes)-1]; len(changes) == 0 || last.What != "drafts-expired" || last.Subject != "draft-dr_old" ||
		!strings.Contains(string(last.DetailsJSON), `"secrets":1`) {
		t.Fatalf("no drafts-expired row: %+v", changes)
	}
	if purged, err := st.PurgeExpiredConnectionDrafts(ctx); err != nil || len(purged) != 0 {
		t.Fatalf("second purge: %v %v", purged, err)
	}
	if after, _ := st.ListSetupChanges(ctx, 0); len(after) != len(changes) {
		t.Fatal("an empty purge wrote an audit row")
	}
}

func TestPurgeKeepsADraftItsVerifiedRequestHolds(t *testing.T) {
	ctx := context.Background()
	type step struct {
		name   string
		setup  func(t *testing.T, st *Store, d ConnectionDraft)
		after  time.Duration // from the draft's creation
		purged bool
	}
	cases := []step{
		{"pending request keeps it", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_p", d.ID, ApprovalStatusPending, 3*time.Hour)
		}, 2 * time.Hour, false},
		{"running request keeps it", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_r", d.ID, ApprovalStatusRunning, 10*time.Minute)
		}, 2 * time.Hour, false},
		{"running request keeps it past the lifetime", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_r", d.ID, ApprovalStatusRunning, 10*time.Minute)
		}, MaxDraftLifetime + time.Hour, false},
		{"pending request ends at the lifetime", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_p", d.ID, ApprovalStatusPending, MaxDraftLifetime+2*time.Hour)
		}, MaxDraftLifetime, true},
		{"expired pending request", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_p", d.ID, ApprovalStatusPending, time.Minute)
		}, 2 * time.Hour, true},
		{"rejected request", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_x", d.ID, ApprovalStatusRejected, 10*time.Minute)
		}, 2 * time.Hour, true},
		{"forged running request", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_f", d.ID, ApprovalStatusRunning, 10*time.Minute)
			rawExec(t, st, `UPDATE approvals SET row_mac = 'forged' WHERE id = 'ap_f'`)
		}, 2 * time.Hour, true},
		{"request of another draft moved onto it", func(t *testing.T, st *Store, d ConnectionDraft) {
			changeRequestFor(t, st, "ap_m", "dr_other", ApprovalStatusRunning, 10*time.Minute)
			rawExec(t, st, `UPDATE approvals SET connection_id = ? WHERE id = 'ap_m'`, d.ID)
		}, 2 * time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, clk := openTestStore(t)
			start := clk.now()
			d := newDraftForTest(t, st, "dr_held", 2*time.Hour)
			if _, err := st.PutDraftSecret(ctx, d.ID, "/credentials/password", []byte("pw"), "test", nil); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, st, d)
			clk.set(start.Add(tc.after))
			purged, err := st.PurgeExpiredConnectionDrafts(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(purged) == 1; got != tc.purged || draftExists(t, st, d.ID) == tc.purged {
				t.Fatalf("purged = %v, want %v", purged, tc.purged)
			}
			if !tc.purged {
				// Kept is not usable: the draft and its secrets stay expired.
				_, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password")
				requireExpired(t, err, d.ID, d.ExpiresAt)
			}
		})
	}
}
