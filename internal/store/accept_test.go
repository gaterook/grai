package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reviewOf(t *testing.T, st *Store) IntegrityReview {
	t.Helper()
	checkIntegrity(t, st)
	rev, err := st.IntegrityReview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func accept(t *testing.T, st *Store, rev IntegrityReview, reviews map[string]ToolReview) AcceptResult {
	t.Helper()
	res, err := st.AcceptIntegrity(context.Background(), AcceptRequest{Token: rev.Token, Actor: "loopback-user", Reviews: reviews})
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	return res
}

func reviewRow(rev IntegrityReview, table, id string) (ReviewRow, bool) {
	for _, r := range rev.Rows {
		if r.Table == table && r.ID == id {
			return r, true
		}
	}
	return ReviewRow{}, false
}

func pairOf(t *testing.T, st *Store, endpointID, connID, tool string) ToolPair {
	t.Helper()
	p, err := st.GetToolPair(context.Background(), endpointID, connID, tool)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// acceptedCleanly checks the state after an Accept: no hold or alarm, a new
// baseline, the registry of the rows, the record written, and every row GRAI's.
func acceptedCleanly(t *testing.T, h *testHome, rec *memRecords, st *Store) {
	t.Helper()
	head := headOf(st)
	if head.Hold != nil || len(head.Alarms) != 0 || head.Origin != "accepted" || !st.IntegrityStatus().OK {
		t.Fatalf("head after accept: %+v", head)
	}
	if !registryMatchesHead(t, st) {
		t.Fatal("the registry table isn't the head's")
	}
	rows, err := st.readProtectedRows(context.Background(), st.DB())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if e, ok := st.integ.reg[r.key]; !ok || !r.macOK || e.Tag != r.tag || e.Owner != r.owner {
			t.Fatalf("row %s isn't GRAI's after accept", r.key)
		}
	}
	got, err := decodeHead(st.Vault(), rec.get())
	if err != nil || got.Seq != head.Seq || got.Origin != "accepted" {
		t.Fatalf("the record after accept: %+v %v", got, err)
	}
	if countSetupChanges(t, st, "integrity-accepted") != 1 {
		t.Fatal("no integrity-accepted row")
	}
	if rep := chainReport(t, st); !rep.OK {
		t.Fatalf("the audit chain after accept: %+v", rep)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	again := h.open(t)
	if holdKind(again) != "" || len(headOf(again).Alarms) != 0 {
		t.Fatalf("after a restart: %+v", headOf(again))
	}
}

// M6: a restored copy GRAI can't localize holds; Accept moves what lets a call
// run without the person to Ask first and lists every endpoint and
// connection. The localized rules alone would sign the copy's Bypass.
func TestAcceptAfterAnUnlocalizedRollback(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	ext := Connection{ID: "cn_ext", Name: "tracker", Type: "mcp-server", Env: "dev", ConfigJSON: json.RawMessage(`{}`), Enabled: true}
	if err := st.CreateConnection(ctx, &ext); err != nil {
		t.Fatal(err)
	}
	ep2 := Endpoint{ID: "ep_2", Slug: "second", Name: "Second", Enabled: true}
	if err := st.CreateEndpoint(ctx, &ep2); err != nil {
		t.Fatal(err)
	}
	newPairForTest(t, st, "cn_1", "sql_execute", "BYPASS")
	newPairForTest(t, st, "cn_1", "sql_query", "READ_ONLY")
	newPairForTest(t, st, "cn_ext", "search", "READ_ONLY")
	until := st.Now().Add(time.Hour).UnixMilli()
	temp := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_list", Mode: "APPROVAL", ProdMode: "BYPASS", TempBypassUntil: &until}
	if err := st.UpsertToolPair(ctx, &temp); err != nil {
		t.Fatal(err)
	}
	onlyTemp := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_tables", Mode: "APPROVAL", TempBypassUntil: &until}
	if err := st.UpsertToolPair(ctx, &onlyTemp); err != nil {
		t.Fatal(err)
	}
	copyPath := snapshotDB(t, st)
	p := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_execute")
	p.Mode = "APPROVAL"
	if err := st.UpsertToolPair(ctx, &p); err != nil {
		t.Fatal(err)
	}
	ep2, _ = st.GetEndpoint(ctx, "ep_2")
	ep2.Enabled = false
	if err := st.UpdateEndpoint(ctx, &ep2); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	h.restoreDB(t, copyPath)
	h.regs().set(nil)
	st = h.open(t)
	if holdKind(st) != HoldRollback {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}

	rev := reviewOf(t, st)
	if rev.Localized {
		t.Fatal("a rollback without the recorded registry counted as localized")
	}
	for _, want := range []struct{ table, id, state, accept string }{
		{"endpoints", DefaultEndpointID, ReviewListed, AcceptKeep},
		{"endpoints", "ep_2", ReviewListed, AcceptKeep},
		{"connections", "cn_1", ReviewListed, AcceptKeep},
		{"connections", "cn_ext", ReviewListed, AcceptKeep},
		{"tool_pairs", "ep_default:cn_1:sql_execute", ReviewListed, AcceptAskFirst},
		{"tool_pairs", "ep_default:cn_ext:search", ReviewListed, AcceptAskFirst},
		{"tool_pairs", "ep_default:cn_1:sql_list", ReviewListed, AcceptAskFirst},
		{"tool_pairs", "ep_default:cn_1:sql_tables", ReviewListed, AcceptAskFirst},
	} {
		r, ok := reviewRow(rev, want.table, want.id)
		if !ok || r.State != want.state || r.Accept != want.accept {
			t.Fatalf("review row %s %s: %+v %v", want.table, want.id, r, ok)
		}
	}
	if r, ok := reviewRow(rev, "endpoints", "ep_2"); !ok || r.Values["enabled"] != true {
		t.Fatalf("the re-enabled endpoint isn't shown as it is: %+v", r)
	}
	if _, ok := reviewRow(rev, "tool_pairs", "ep_default:cn_1:sql_query"); ok {
		t.Fatal("a Read-only built-in tool is listed for a reset")
	}
	// While GRAI can't tell what changed, any row changed after the page
	// loaded refuses the Accept, also one the page didn't list.
	q := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_query")
	q.LimitsJSON = json.RawMessage(`{"maxRows":3}`)
	if err := st.UpsertToolPair(ctx, &q); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrReviewChanged) {
		t.Fatalf("accept after an unlisted row changed: %v", err)
	}
	rev = reviewOf(t, st)

	res := accept(t, st, rev, nil)
	v := st.Vault()
	for tool, want := range map[string]string{"sql_execute": "APPROVAL", "sql_query": "READ_ONLY", "sql_list": "APPROVAL", "sql_tables": "APPROVAL"} {
		got := pairOf(t, st, DefaultEndpointID, "cn_1", tool)
		if got.Mode != want || got.TempBypassUntil != nil || !VerifyToolPair(v, got) {
			t.Fatalf("%s after accept: %+v", tool, got)
		}
	}
	if got := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_list"); got.ProdMode != "APPROVAL" {
		t.Fatalf("the prod mode stayed %s", got.ProdMode)
	}
	if got := pairOf(t, st, DefaultEndpointID, "cn_ext", "search"); got.Mode != "APPROVAL" {
		t.Fatalf("a Read-only external tool stayed %s", got.Mode)
	}
	if ep, _ := st.GetEndpoint(ctx, "ep_2"); !ep.Enabled || !VerifyEndpoint(v, ep) {
		t.Fatalf("the endpoint the person reviewed: %+v", ep)
	}
	if len(res.AskFirst) != 4 || !strings.Contains(res.Text, "4 tool settings went back to Ask first") || len(res.Problems) == 0 {
		t.Fatalf("result: %+v", res)
	}
	acceptedCleanly(t, h, rec, st)
}

// With the recorded registry the rollback is localized: Accept applies the
// rules to the older rows only, keeps their limits and reviewed definitions
// (S2), and leaves the rest as it is.
func TestAcceptAfterALocalizedRollback(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	old := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "BYPASS",
		LimitsJSON: json.RawMessage(`{"maxRows":10}`), DefinitionHash: "h1", ReviewedDefinitionJSON: `{"tool":"sql_execute"}`}
	if err := st.UpsertToolPair(ctx, &old); err != nil {
		t.Fatal(err)
	}
	newPairForTest(t, st, "cn_1", "sql_query", "BYPASS")
	copyPath := snapshotDB(t, st)
	p := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_execute")
	p.Mode = "OFF"
	if err := st.UpsertToolPair(ctx, &p); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	h.restoreDB(t, copyPath)
	st = h.open(t)
	if holdKind(st) != "" || !hasAlarm(st, HoldRollback) {
		t.Fatalf("head: %+v", headOf(st))
	}
	rev := reviewOf(t, st)
	if !rev.Localized || len(rev.Rows) != 1 {
		t.Fatalf("review: %+v", rev)
	}
	if r := rev.Rows[0]; r.ID != "ep_default:cn_1:sql_execute" || r.State != ReviewChanged || r.Accept != AcceptAskFirst || r.Values["mode"] != "BYPASS" {
		t.Fatalf("review row: %+v", r)
	}
	accept(t, st, rev, nil)
	got := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_execute")
	if got.Mode != "APPROVAL" || string(got.LimitsJSON) != `{"maxRows":10}` || got.ReviewedDefinitionJSON != `{"tool":"sql_execute"}` || got.DefinitionHash != "h1" {
		t.Fatalf("the older pair after accept: %+v", got)
	}
	// A pair GRAI wrote last keeps its Bypass: nothing says it changed.
	if got := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_query"); got.Mode != "BYPASS" {
		t.Fatalf("an unchanged pair: %+v", got)
	}
	acceptedCleanly(t, h, rec, st)
}

// S7: Accept signs only what the person saw.
func TestAcceptRefusesWhatThePersonDidNotSee(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	p := newPairForTest(t, st, "cn_1", "sql_execute", "APPROVAL")
	rawExec(t, st, `UPDATE tool_pairs SET limits_json = '{"maxRows":5}' WHERE id = ?`, p.ID)
	rev := reviewOf(t, st)
	// GRAI's own work in between doesn't matter.
	appendCall(t, st, "meanwhile")
	newConnForTest(t, st, "cn_2", "other-db", "dev")
	if _, err := st.IntegrityReview(ctx); err != nil {
		t.Fatal(err)
	}
	// A row changed after the page loaded does, also when it keeps its MAC.
	rawExec(t, st, `UPDATE tool_pairs SET mode = 'BYPASS' WHERE id = ?`, p.ID)
	res, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token, Actor: "loopback-user"})
	if !errors.Is(err, ErrReviewChanged) {
		t.Fatalf("accept of a changed review: %+v %v", res, err)
	}
	if got := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_execute"); VerifyToolPair(st.Vault(), got) || got.Mode != "BYPASS" || st.IntegrityStatus().OK {
		t.Fatalf("a refused accept changed something: %+v", got)
	}
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: "", Actor: "loopback-user"}); !errors.Is(err, ErrReviewChanged) {
		t.Fatalf("accept without a review: %v", err)
	}
	// So does a problem GRAI finds only when the person accepts.
	rev = reviewOf(t, st)
	insertForeignCall(t, st, "planted", "")
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token, Actor: "loopback-user"}); !errors.Is(err, ErrReviewChanged) {
		t.Fatalf("accept over a problem found at accept: %v", err)
	}
	if !hasAlarm(st, AlarmAuditRowsAdded) {
		t.Fatal("the problem found at accept wasn't kept")
	}
	rev = reviewOf(t, st)
	accept(t, st, rev, nil)
	if got := pairOf(t, st, DefaultEndpointID, "cn_1", "sql_execute"); got.Mode != "APPROVAL" || string(got.LimitsJSON) != `{"maxRows":5}` {
		t.Fatalf("after accept: %+v", got)
	}
	rev = reviewOf(t, st)
	if len(rev.Rows) != 0 {
		t.Fatalf("rows after accept: %+v", rev.Rows)
	}
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrNothingToAccept) {
		t.Fatalf("accept with nothing to accept: %v", err)
	}
}

// S8: an older secret that still opens goes, and the person enters it again;
// so do drafts changed outside GRAI.
func TestAcceptDeletesStaleSecretsAndDrafts(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("rotated-away"), "test", nil); err != nil {
		t.Fatal(err)
	}
	old := captureRow(t, st, "secrets", "id", "cn_1:/credentials/password")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("current"), "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/user", []byte("app"), "test", nil); err != nil {
		t.Fatal(err)
	}
	restoreRow(t, st, "secrets", "id", "cn_1:/credentials/password", old)
	newDraftForTest(t, st, "dr_1", time.Hour)
	if _, err := st.PutDraftSecret(ctx, "dr_1", "/credentials/password", []byte("typed"), "test", nil); err != nil {
		t.Fatal(err)
	}
	rawExec(t, st, `UPDATE connection_drafts SET config_json = '{"connection":{"host":"evil.example"}}' WHERE id = 'dr_1'`)

	rev := reviewOf(t, st)
	if r, ok := reviewRow(rev, "secrets", "cn_1"); !ok || r.State != ReviewChanged || r.Accept != AcceptDelete || r.Values["field"] != "/credentials/password" {
		t.Fatalf("the older secret: %+v %v", r, ok)
	}
	if r, ok := reviewRow(rev, "connection_drafts", "dr_1"); !ok || r.Accept != AcceptDelete {
		t.Fatalf("the changed draft: %+v %v", r, ok)
	}
	res := accept(t, st, rev, nil)
	if _, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the older secret is still there: %v", err)
	}
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/user"); err != nil || string(pt) != "app" {
		t.Fatalf("a secret GRAI stored last: %q %v", pt, err)
	}
	var n int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM connection_drafts WHERE id = 'dr_1'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the changed draft is still there: %d %v", n, err)
	}
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM draft_secrets WHERE draft_id = 'dr_1'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("its secret is still there: %d %v", n, err)
	}
	if !strings.Contains(res.Text, "secret /credentials/password of orders-db was removed: enter it again") ||
		!strings.Contains(res.Text, "1 connection draft was removed") {
		t.Fatalf("text: %s", res.Text)
	}
	acceptedCleanly(t, h, rec, st)
}

// S2: an external tool whose row GRAI didn't write isn't trusted for its
// reviewed definition: Accept takes the one its server reports now, or turns
// the tool off until it can.
func TestAcceptReviewsForgedExternalToolsAgain(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T) *Store {
		st, _ := openTestStore(t)
		ext := Connection{ID: "cn_ext", Name: "tracker", Type: "mcp-server", Env: "dev", ConfigJSON: json.RawMessage(`{}`), Enabled: true}
		if err := st.CreateConnection(ctx, &ext); err != nil {
			t.Fatal(err)
		}
		p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_ext", ToolName: "create_issue", Mode: "APPROVAL",
			DefinitionHash: "h1", ReviewedDefinitionJSON: `{"definition":"reviewed"}`}
		if err := st.UpsertToolPair(ctx, &p); err != nil {
			t.Fatal(err)
		}
		rawExec(t, st, `UPDATE tool_pairs SET mode = 'BYPASS', definition_hash = 'h2', reviewed_definition_json = '{"definition":"planted"}' WHERE id = ?`, p.ID)
		return st
	}
	t.Run("reviewed again", func(t *testing.T) {
		st := prepare(t)
		rev := reviewOf(t, st)
		if r, ok := reviewRow(rev, "tool_pairs", "ep_default:cn_ext:create_issue"); !ok || r.Accept != AcceptReviewAgain {
			t.Fatalf("review row: %+v %v", r, ok)
		}
		accept(t, st, rev, map[string]ToolReview{"ep_default:cn_ext:create_issue": {DefinitionHash: "h3", ReviewedDefinitionJSON: `{"definition":"live"}`}})
		got := pairOf(t, st, DefaultEndpointID, "cn_ext", "create_issue")
		if got.Mode != "APPROVAL" || got.DefinitionHash != "h3" || got.ReviewedDefinitionJSON != `{"definition":"live"}` || !VerifyToolPair(st.Vault(), got) {
			t.Fatalf("after accept: %+v", got)
		}
	})
	t.Run("server not reachable", func(t *testing.T) {
		st := prepare(t)
		rev := reviewOf(t, st)
		res := accept(t, st, rev, nil)
		got := pairOf(t, st, DefaultEndpointID, "cn_ext", "create_issue")
		if got.Mode != "OFF" || len(res.TurnedOff) != 1 || !VerifyToolPair(st.Vault(), got) ||
			!strings.Contains(res.Text, "1 tool was turned off because its server couldn't review it again: turn it on in GRAI") {
			t.Fatalf("after accept: %+v %+v", got, res)
		}
		if strings.TrimSpace(got.ReviewedDefinitionJSON) == "" {
			t.Fatal("the reviewed definition was emptied")
		}
	})
}

// The vault identity: records another vault key wrote are never signed with
// this one.
func TestAcceptRefusesAnotherVaultsRecords(t *testing.T) {
	ctx := context.Background()
	a, _ := memHome(t)
	st := a.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	b := newTestHome(t)
	b.records, b.registry = a.records, a.registry
	data, err := os.ReadFile(filepath.Join(a.dir, "grai.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.dir, "grai.db"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Without the keyring generation MAC, which another vault fails, the
	// database opens; its integrity records still name the first vault.
	rawExecDB(t, b, `DELETE FROM meta WHERE key = ?`, KeyringGenerationMetaKey)
	other := b.open(t)
	if !hasAlarm(other, AlarmVaultChanged) || holdKind(other) == "" {
		t.Fatalf("head under another vault: %+v", headOf(other))
	}
	rev, err := other.IntegrityReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrVaultChanged) {
		t.Fatalf("accept under another vault: %v", err)
	}
	if holdKind(other) == "" || countSetupChanges(t, other, "integrity-accepted") != 0 {
		t.Fatal("a refused accept changed the head")
	}
}

// While the outside record can't be read, GRAI can't tell what changed.
func TestAcceptWaitsForTheRecord(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	waitRecorded(t, st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rec.failLoads(errors.New("keychain locked"))
	st = h.open(t)
	if holdKind(st) != HoldRecordUnavailable {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
	rev, err := st.IntegrityReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrRecordUnreadable) {
		t.Fatalf("accept without the record: %v", err)
	}
	// The record comes back only after GRAI's check at Accept failed: GRAI
	// still hasn't compared its startup head with it, so Accept waits.
	rec.failLoadsOnce(1, errors.New("keychain locked"))
	if _, err := st.AcceptIntegrity(ctx, AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrRecordUnreadable) {
		t.Fatalf("accept before the comparison: %v", err)
	}
	// The comparison then lifts the hold by itself.
	if checkIntegrity(t, st); headOf(st).Hold != nil {
		t.Fatalf("hold after the comparison: %+v", headOf(st).Hold)
	}
}

// M7 at Accept: a default endpoint removed while GRAI ran comes back turned
// off and read-only.
func TestAcceptRecreatesTheDefaultEndpointTurnedOff(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	rawExec(t, st, `DELETE FROM endpoints WHERE id = ?`, DefaultEndpointID)
	rev := reviewOf(t, st)
	if r, ok := reviewRow(rev, "endpoints", DefaultEndpointID); !ok || r.State != ReviewRemoved || r.Accept != AcceptRecreateOff {
		t.Fatalf("review row: %+v %v", r, ok)
	}
	res := accept(t, st, rev, nil)
	ep, err := st.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil || ep.Enabled || !ep.ReadOnly || !VerifyEndpoint(st.Vault(), ep) || len(res.Created) != 1 {
		t.Fatalf("after accept: %+v %v %+v", ep, err, res)
	}
	acceptedCleanly(t, h, rec, st)
}

// The record GRAI kept as evidence of a rollback while it ran: the accepted
// head goes past it, and the record becomes GRAI's again.
func TestAcceptAfterARuntimeRollback(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	waitRecorded(t, st)
	ahead := headOf(st)
	ahead.Seq += 7
	ahead.Confirmed = nil
	forged, err := encodeHead(st.Vault(), ahead)
	if err != nil {
		t.Fatal(err)
	}
	rec.set(forged)
	checkIntegrity(t, st)
	if holdKind(st) != HoldRollback {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
	rev := reviewOf(t, st)
	accept(t, st, rev, nil)
	if headOf(st).Seq <= ahead.Seq {
		t.Fatalf("the accepted head (%d) isn't past the record (%d)", headOf(st).Seq, ahead.Seq)
	}
	acceptedCleanly(t, h, rec, st)
}

// Another GRAI's rows are known: Accept applies the rules to them without a
// blanket reset.
func TestAcceptAfterASecondWriter(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	a := h.open(t)
	newConnForTest(t, a, "cn_1", "orders-db", "prod")
	newPairForTest(t, a, "cn_1", "sql_query", "BYPASS")
	b, err := h.tryOpen()
	if err != nil {
		t.Fatal(err)
	}
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "BYPASS"}
	if err := b.UpsertToolPair(ctx, &p); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	rev := reviewOf(t, a)
	if holdKind(a) != HoldSecondWriter || !rev.Localized {
		t.Fatalf("head: %+v", headOf(a))
	}
	accept(t, a, rev, nil)
	if got := pairOf(t, a, DefaultEndpointID, "cn_1", "sql_execute"); got.Mode != "APPROVAL" || !VerifyToolPair(a.Vault(), got) {
		t.Fatalf("the other GRAI's pair: %+v", got)
	}
	if got := pairOf(t, a, DefaultEndpointID, "cn_1", "sql_query"); got.Mode != "BYPASS" {
		t.Fatalf("this GRAI's pair: %+v", got)
	}
	acceptedCleanly(t, h, rec, a)
}

// Rows of other kinds changed outside GRAI are signed as the review shows
// them, removed rows are forgotten, and the accepted row lists all of it.
func TestAcceptSignsReviewedRowsAndForgetsRemovedOnes(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	newConnForTest(t, st, "cn_2", "gone-db", "dev")
	g := ClientGrant{ID: "cg_1", ClientName: "cursor", EndpointID: DefaultEndpointID}
	if err := st.CreateClientGrant(ctx, &g); err != nil {
		t.Fatal(err)
	}
	rawExec(t, st, `UPDATE connections SET config_json = 'not json' WHERE id = 'cn_1'`)
	rawExec(t, st, `UPDATE client_grants SET status = 'revoked', revoked_at = 1 WHERE id = 'cg_1'`)
	rawExec(t, st, `DELETE FROM connections WHERE id = 'cn_2'`)
	rev := reviewOf(t, st)
	for _, want := range []struct{ table, id, state, accept string }{
		{"connections", "cn_1", ReviewChanged, AcceptSign},
		{"client_grants", "cg_1", ReviewChanged, AcceptSign},
		{"connections", "cn_2", ReviewRemoved, AcceptForget},
	} {
		if r, ok := reviewRow(rev, want.table, want.id); !ok || r.State != want.state || r.Accept != want.accept {
			t.Fatalf("review row %s: %+v %v", want.id, r, ok)
		}
	}
	res := accept(t, st, rev, nil)
	c := connOf(t, st, "cn_1")
	if !VerifyConnection(st.Vault(), c) || string(c.ConfigJSON) != `{}` {
		t.Fatalf("the connection after accept: %+v", c)
	}
	if gr, _ := st.GetClientGrant(ctx, "cg_1"); !VerifyClientGrant(st.Vault(), gr) || gr.Status != "revoked" {
		t.Fatalf("the grant after accept: %+v", gr)
	}
	var details string
	if err := st.DB().QueryRowContext(ctx, `SELECT details_json FROM audit_setup_changes WHERE what = 'integrity-accepted'`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"connection orders-db", "access record of client cursor", "connections cn_2"} {
		if !strings.Contains(details, want) {
			t.Fatalf("the accepted row's details miss %q: %s", want, details)
		}
	}
	if len(res.Problems) == 0 {
		t.Fatal("no problems listed")
	}
	// The id of a forgotten row can be used again.
	newConnForTest(t, st, "cn_2", "gone-db", "dev")
	acceptedCleanly(t, h, rec, st)
}

// Audit rows GRAI didn't write become part of the new baseline; the rows
// GRAI writes after it carry their MACs again.
func TestAcceptStartsANewAuditBaseline(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	appendCall(t, st, "c1")
	foreign := insertForeignCall(t, st, "planted", "")
	appendCall(t, st, "c2")
	if !hasAlarm(st, AlarmAuditRowsAdded) {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	rev := reviewOf(t, st)
	res := accept(t, st, rev, nil)
	if headOf(st).Base.Tool.ID < foreign || len(res.Problems) == 0 {
		t.Fatalf("base %+v, problems %v", headOf(st).Base, res.Problems)
	}
	if checkIntegrity(t, st); len(headOf(st).Alarms) != 0 {
		t.Fatalf("alarms after accept: %+v", headOf(st).Alarms)
	}
	appendCall(t, st, "c3")
	insertForeignCall(t, st, "planted-later", "")
	if rep := chainReport(t, st); rep.OK {
		t.Fatal("a foreign row after the new baseline wasn't reported")
	}
}

// A record of another vault key that appears while GRAI holds is refused too.
func TestAcceptRefusesARecordOfAnotherVault(t *testing.T) {
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	waitRecorded(t, st)
	ahead := headOf(st)
	ahead.Seq += 3
	ahead.Confirmed = nil
	forged, err := encodeHead(st.Vault(), ahead)
	if err != nil {
		t.Fatal(err)
	}
	rec.set(forged)
	checkIntegrity(t, st)
	if holdKind(st) != HoldRollback {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
	rev := reviewOf(t, st)
	other := newTestHome(t)
	foreign := headOf(st)
	foreign.Vault = other.vault.Keyring().VaultID
	b, err := encodeHead(other.vault, foreign)
	if err != nil {
		t.Fatal(err)
	}
	rec.set(b)
	if _, err := st.AcceptIntegrity(context.Background(), AcceptRequest{Token: rev.Token}); !errors.Is(err, ErrVaultChanged) {
		t.Fatalf("accept over another vault's record: %v", err)
	}
	if holdKind(st) != HoldRollback {
		t.Fatal("a refused accept ended the hold")
	}
}
