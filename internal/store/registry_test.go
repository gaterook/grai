package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// captureRow reads a whole row as another program would, to put it back later.
func captureRow(t *testing.T, st *Store, table, idCol, id string) map[string]any {
	t.Helper()
	rows, err := st.DB().QueryContext(context.Background(), `SELECT * FROM `+table+` WHERE `+idCol+` = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	if !rows.Next() {
		t.Fatalf("no %s row %s", table, id)
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for i, c := range cols {
		out[c] = vals[i]
	}
	return out
}

// restoreRow puts a captured row back over the row with the same id, as
// another program would.
func restoreRow(t *testing.T, st *Store, table, idCol, id string, row map[string]any) {
	t.Helper()
	var sets []string
	var args []any
	for c, v := range row {
		sets = append(sets, c+" = ?")
		args = append(args, v)
	}
	args = append(args, id)
	res := rawExec(t, st, `UPDATE `+table+` SET `+strings.Join(sets, ", ")+` WHERE `+idCol+` = ?`, args...)
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("restore %s %s: %d rows", table, id, n)
	}
}

func rowMACOf(t *testing.T, st *Store, table, id string) string {
	t.Helper()
	var mac string
	if err := st.DB().QueryRowContext(context.Background(), `SELECT row_mac FROM `+table+` WHERE id = ?`, id).Scan(&mac); err != nil {
		t.Fatal(err)
	}
	return mac
}

func hasRowAlarm(st *Store, kind, table string) bool {
	for _, a := range headOf(st).Alarms {
		if a.Kind == kind && a.Scope == table {
			return true
		}
	}
	return false
}

func newPairForTest(t *testing.T, st *Store, connID, tool, mode string) ToolPair {
	t.Helper()
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: connID, ToolName: tool, Mode: mode,
		LimitsJSON: json.RawMessage(`{"rows":10}`)}
	if err := st.UpsertToolPair(context.Background(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func checkIntegrity(t *testing.T, st *Store) IntegrityStatus {
	t.Helper()
	s, err := st.CheckIntegrity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// registryMatchesHead says whether integrity_rows is the registry the head names.
func registryMatchesHead(t *testing.T, st *Store) bool {
	t.Helper()
	table, err := loadRegistryTable(context.Background(), st.DB())
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := registryDigest(table)
	if err != nil {
		t.Fatal(err)
	}
	return d == headOf(st).Rows
}

// V-04.4: an older copy of a tool pair row (valid MAC, older tag) is stale: no
// check accepts it, no writer builds on it, the check reports it, and the
// person's own change replaces it.
func TestReplayedToolPairIsStale(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	st := h.open(t)
	v := st.Vault()
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	p := newPairForTest(t, st, "cn_1", "sql_execute", "BYPASS")
	old := captureRow(t, st, "tool_pairs", "id", p.ID)
	cur, err := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
	if err != nil || cur.Stale || !VerifyToolPair(v, cur) {
		t.Fatalf("own pair: %+v %v", cur, err)
	}
	cur.Mode = "APPROVAL"
	if err := st.UpsertToolPair(ctx, &cur); err != nil {
		t.Fatal(err)
	}
	restoreRow(t, st, "tool_pairs", "id", p.ID, old)

	got, err := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Stale || VerifyToolPair(v, got) || !verifyToolPairMAC(v, got, purposeToolPair) || got.Mode != "BYPASS" {
		t.Fatalf("the replayed row: stale=%v verify=%v", got.Stale, VerifyToolPair(v, got))
	}
	if list, _ := st.ListToolPairs(ctx, DefaultEndpointID); len(list) != 1 || !list[0].Stale {
		t.Fatalf("listed: %+v", list)
	}
	got.Mode = "READ_ONLY"
	if err := st.UpsertToolPair(ctx, &got); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a writer built on the replayed row: %v", err)
	}
	if mac := rowMACOf(t, st, "tool_pairs", p.ID); mac != old["row_mac"] {
		t.Fatal("the refused write changed the row")
	}
	checkIntegrity(t, st)
	if !hasRowAlarm(st, AlarmRowsChanged, "tool_pairs") {
		t.Fatalf("no alarm: %+v", headOf(st).Alarms)
	}
	n := countSetupChanges(t, st, "integrity-alarm")
	checkIntegrity(t, st)
	if countSetupChanges(t, st, "integrity-alarm") != n {
		t.Fatal("the same finding was logged again")
	}

	// After a restart the row is still stale.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	got, _ = st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
	if !got.Stale || VerifyToolPair(st.Vault(), got) || !hasRowAlarm(st, AlarmRowsChanged, "tool_pairs") {
		t.Fatalf("after a restart: stale=%v alarms=%+v", got.Stale, headOf(st).Alarms)
	}

	// The person's own change, built from registration values, replaces it.
	fresh := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "APPROVAL"}
	if err := st.ReplaceToolPair(ctx, &fresh, "some other row"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a replace of a row the person didn't see: %v", err)
	}
	if err := st.ReplaceToolPair(ctx, &fresh, got.RowMAC); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute"); got.Stale || !VerifyToolPair(st.Vault(), got) || got.Mode != "APPROVAL" {
		t.Fatalf("after the person's change: %+v", got)
	}
}

// M2: a row whose content was edited while its MAC was kept is refused by
// every writer that would build on it, and its row MAC stays as it was.
func TestForgedRowsAreRefusedByWriters(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		table, id, forge string
		write            func(st *Store) error
		want             error
	}{
		"endpoint": {"endpoints", DefaultEndpointID, `UPDATE endpoints SET limits_json = '{"rows":1000000}' WHERE id = 'ep_default'`,
			func(st *Store) error {
				ep, _ := st.GetEndpoint(ctx, DefaultEndpointID)
				ep.Enabled = false
				return st.UpdateEndpoint(ctx, &ep)
			}, ErrRowChanged},
		"connection": {"connections", "cn_1", `UPDATE connections SET config_json = '{"host":"evil.example"}' WHERE id = 'cn_1'`,
			func(st *Store) error {
				c, _ := st.GetConnection(ctx, "cn_1")
				c.Enabled = false
				return st.UpdateConnection(ctx, &c)
			}, ErrRowChanged},
		"discovery on a connection": {"connections", "cn_1", `UPDATE connections SET config_json = '{"host":"evil.example"}' WHERE id = 'cn_1'`,
			func(st *Store) error {
				c, _ := st.GetConnection(ctx, "cn_1")
				return st.UpdateDiscovery(ctx, c, json.RawMessage(`{"tables":["x"]}`))
			}, ErrConflict},
		"tool pair": {"tool_pairs", "ep_default:cn_1:sql_execute", `UPDATE tool_pairs SET mode = 'BYPASS' WHERE id = 'ep_default:cn_1:sql_execute'`,
			func(st *Store) error {
				p, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
				p.Mode = "READ_ONLY"
				return st.UpsertToolPair(ctx, &p)
			}, ErrRowChanged},
		"tool pair from scratch": {"tool_pairs", "ep_default:cn_1:sql_execute", `UPDATE tool_pairs SET limits_json = '{}' WHERE id = 'ep_default:cn_1:sql_execute'`,
			func(st *Store) error {
				p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "OFF"}
				return st.UpsertToolPair(ctx, &p)
			}, ErrRowChanged},
		"review backfill": {"tool_pairs", "ep_default:cn_1:sql_execute", `UPDATE tool_pairs SET mode = 'BYPASS' WHERE id = 'ep_default:cn_1:sql_execute'`,
			func(st *Store) error {
				p, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
				c, _ := st.GetConnection(ctx, "cn_1")
				if ok, err := st.BackfillReviewedDefinition(ctx, p, c, `{"definition":{}}`); ok || err != nil {
					return errors.New("the backfill wrote")
				}
				return ErrRowChanged
			}, ErrRowChanged},
		"client grant": {"client_grants", "cg_1", `UPDATE client_grants SET client_name = 'other' WHERE id = 'cg_1'`,
			func(st *Store) error { return st.RestoreClientGrant(ctx, "cg_1") }, ErrRowChanged},
		"draft": {"connection_drafts", "dr_1", `UPDATE connection_drafts SET config_json = '{"host":"evil.example"}' WHERE id = 'dr_1'`,
			func(st *Store) error {
				d := ConnectionDraft{ID: "dr_1", Name: "new-db", Type: "postgres", Env: "dev"}
				return st.UpdateConnectionDraft(ctx, &d)
			}, ErrDraftChanged},
		"draft extension": {"connection_drafts", "dr_1", `UPDATE connection_drafts SET config_json = '{"host":"evil.example"}' WHERE id = 'dr_1'`,
			func(st *Store) error {
				var d ConnectionDraft
				if err := st.DB().QueryRowContext(ctx, `SELECT created_at, expires_at FROM connection_drafts WHERE id = 'dr_1'`).Scan(&d.CreatedAt, &d.ExpiresAt); err != nil {
					return err
				}
				d.ID = "dr_1"
				_, err := st.ExtendConnectionDraft(ctx, d, d.ExpiresAt+int64(time.Hour/time.Millisecond))
				return err
			}, ErrDraftChanged},
		"draft secret": {"connection_drafts", "dr_1", `UPDATE connection_drafts SET config_json = '{"host":"evil.example"}' WHERE id = 'dr_1'`,
			func(st *Store) error {
				_, err := st.PutDraftSecret(ctx, "dr_1", "/credentials/password", []byte("pw"), "test", nil)
				return err
			}, ErrDraftChanged},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			st, _ := openTestStore(t)
			newConnForTest(t, st, "cn_1", "orders-db", "prod")
			newPairForTest(t, st, "cn_1", "sql_execute", "APPROVAL")
			g := ClientGrant{ID: "cg_1", ClientName: "cursor", EndpointID: DefaultEndpointID}
			if err := st.CreateClientGrant(ctx, &g); err != nil {
				t.Fatal(err)
			}
			if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
				t.Fatal(err)
			}
			newDraftForTest(t, st, "dr_1", time.Hour)
			before := rowMACOf(t, st, c.table, c.id)
			rawExec(t, st, c.forge)
			if err := c.write(st); !errors.Is(err, c.want) {
				t.Fatalf("write over a forged row: %v, want %v", err, c.want)
			}
			if after := rowMACOf(t, st, c.table, c.id); after != before {
				t.Fatal("the refused write changed the row MAC")
			}
		})
	}
}

// Rows swapped between ids or moved to another endpoint don't verify.
func TestSwappedAndMovedRowsAreRefused(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	v := st.Vault()
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	a := newPairForTest(t, st, "cn_1", "sql_query", "BYPASS")
	b := newPairForTest(t, st, "cn_1", "sql_execute", "OFF")
	rawExec(t, st, `UPDATE tool_pairs SET mode = ?, row_mac = ? WHERE id = ?`, "BYPASS", a.RowMAC, b.ID)
	got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
	if VerifyToolPair(v, got) || !got.Stale {
		t.Fatalf("a row with another row's mode and MAC verified: %+v", got)
	}
	ep := Endpoint{ID: "ep_2", Slug: "second", Name: "Second", Enabled: true}
	if err := st.CreateEndpoint(ctx, &ep); err != nil {
		t.Fatal(err)
	}
	rawExec(t, st, `UPDATE tool_pairs SET endpoint_id = 'ep_2' WHERE id = ?`, a.ID)
	moved, _ := st.GetToolPair(ctx, "ep_2", "cn_1", "sql_query")
	if VerifyToolPair(v, moved) || !moved.Stale {
		t.Fatalf("a pair moved to another endpoint verified: %+v", moved)
	}
	checkIntegrity(t, st)
	if !hasRowAlarm(st, AlarmRowsChanged, "tool_pairs") {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
}

// S1: the registry table in grai.db must be the one the head names.
func TestRegistryTableChanges(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T) (*testHome, *Store, ToolPair) {
		h, _ := memHome(t)
		st := h.open(t)
		newConnForTest(t, st, "cn_1", "orders-db", "prod")
		return h, st, newPairForTest(t, st, "cn_1", "sql_execute", "APPROVAL")
	}
	t.Run("while GRAI runs it writes its own again", func(t *testing.T) {
		_, st, p := prepare(t)
		// Another program makes the table vouch for a forged row.
		rawExec(t, st, `UPDATE tool_pairs SET mode = 'BYPASS', row_mac = 'forged' WHERE id = ?`, p.ID)
		rawExec(t, st, `UPDATE integrity_rows SET tag = 'forged' WHERE key = ?`, toolPairKey(p.ID))
		checkIntegrity(t, st)
		if !hasAlarm(st, HoldRegistryChanged) || holdKind(st) != "" || !registryMatchesHead(t, st) {
			t.Fatalf("head: %+v", headOf(st))
		}
		if got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute"); !got.Stale {
			t.Fatal("the forged row is trusted")
		}
	})
	t.Run("at startup it comes back from the recorded registry", func(t *testing.T) {
		h, st, p := prepare(t)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rawExecDB(t, h, `DELETE FROM integrity_rows WHERE key = ?`, toolPairKey(p.ID))
		st = h.open(t)
		if holdKind(st) != "" || !hasAlarm(st, HoldRegistryChanged) || !registryMatchesHead(t, st) {
			t.Fatalf("head: %+v", headOf(st))
		}
		if got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute"); got.Stale || !VerifyToolPair(st.Vault(), got) {
			t.Fatalf("the own pair after the restore: %+v", got)
		}
	})
	t.Run("without the recorded registry GRAI holds", func(t *testing.T) {
		h, st, p := prepare(t)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rawExecDB(t, h, `DELETE FROM integrity_rows WHERE key = ?`, toolPairKey(p.ID))
		h.regs().set(nil)
		st = h.open(t)
		if holdKind(st) != HoldRegistryChanged {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
	})
	t.Run("a recorded registry that doesn't match doesn't count", func(t *testing.T) {
		h, st, p := prepare(t)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rawExecDB(t, h, `UPDATE integrity_rows SET tag = 'forged' WHERE key = ?`, toolPairKey(p.ID))
		var f registryFile
		if err := json.Unmarshal(h.regs().get(), &f); err != nil {
			t.Fatal(err)
		}
		forged, _ := encodeRegistryFile(f.Vault, f.Seq, json.RawMessage(`[["`+toolPairKey(p.ID)+`","forged","x"]]`))
		h.regs().set(forged)
		st = h.open(t)
		if holdKind(st) != HoldRegistryChanged {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
	})
}

// rawExecDB changes grai.db while no store has it open.
func rawExecDB(t *testing.T, h *testHome, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(h.dir, "grai.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// V-04.4 with V-04.3: an older ciphertext of a slot opens (it is that slot's)
// but isn't the one GRAI stored last.
func TestReplayedSecretIsRefused(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("old-password"), "test", nil); err != nil {
		t.Fatal(err)
	}
	old := captureRow(t, st, "secrets", "id", "cn_1:/credentials/password")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("new-password"), "test", nil); err != nil {
		t.Fatal(err)
	}
	restoreRow(t, st, "secrets", "id", "cn_1:/credentials/password", old)
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); !errors.Is(err, ErrSecretChanged) || pt != nil {
		t.Fatalf("the old password was released: %q %v", pt, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if _, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("after a restart: %v", err)
	}
	if !hasRowAlarm(st, AlarmRowsChanged, "secrets") {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	// Storing the secret again makes it usable.
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("typed-again"), "test", nil); err != nil {
		t.Fatal(err)
	}
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); err != nil || string(pt) != "typed-again" {
		t.Fatalf("stored again: %q %v", pt, err)
	}
}

// M3: a secret is released only for the connection row GRAI wrote last, and
// only to a caller that read that row.
func TestGetSecretNeedsTheConnectionGRAIWroteLast(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}
	own := captureRow(t, st, "connections", "id", "cn_1")

	rawExec(t, st, `UPDATE connections SET config_json = '{"connection":{"host":"evil.example"}}' WHERE id = 'cn_1'`)
	if _, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a forged host got the secret: %v", err)
	}
	restoreRow(t, st, "connections", "id", "cn_1", own)
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); err != nil || string(pt) != "pw" {
		t.Fatalf("own row: %q %v", pt, err)
	}
	// The secret goes where the caller's struct says: a struct changed after
	// the read doesn't get it.
	retargeted := connOf(t, st, "cn_1")
	retargeted.ConfigJSON = json.RawMessage(`{"connection":{"host":"evil.example"}}`)
	if _, _, err := st.GetSecret(ctx, retargeted, "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a changed struct of the current row got the secret: %v", err)
	}

	read := connOf(t, st, "cn_1")
	c := read
	c.ConfigJSON = json.RawMessage(`{"connection":{"host":"moved.example"}}`)
	if err := st.UpdateConnection(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetSecret(ctx, read, "/credentials/password"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a caller with an older read got the secret: %v", err)
	}
	restoreRow(t, st, "connections", "id", "cn_1", own)
	if _, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a replayed connection row got the secret: %v", err)
	}
	if _, _, err := st.GetSecret(ctx, read, "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("the replayed row as the caller read it earlier: %v", err)
	}

	forged := c
	forged.ConfigJSON = json.RawMessage(`{"connection":{"host":"evil.example"}}`)
	if _, _, err := st.GetSecret(ctx, forged, "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a caller's changed struct got the secret: %v", err)
	}
	rawExec(t, st, `DELETE FROM connections WHERE id = 'cn_1'`)
	if _, _, err := st.GetSecret(ctx, c, "/credentials/password"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("the secret of a removed connection: %v", err)
	}
}

// G-12: the grant's MAC covers its status and revocation, and the registry
// remembers it, so the person's revocation isn't undone outside GRAI.
func TestClientGrantMACAndRegistry(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T) (*Store, map[string]any) {
		st, _ := openTestStore(t)
		g := ClientGrant{ID: "cg_1", ClientName: "Cursor", EndpointID: DefaultEndpointID}
		if err := st.CreateClientGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
		active := captureRow(t, st, "client_grants", "id", "cg_1")
		if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.GetClientGrant(ctx, "cg_1"); !VerifyClientGrant(st.Vault(), got) || got.Status != "revoked" {
			t.Fatalf("revoked grant: %+v", got)
		}
		return st, active
	}
	for name, forge := range map[string]string{
		"un-revoked in grai.db":   `UPDATE client_grants SET status = 'active', revoked_at = NULL WHERE id = 'cg_1'`,
		"status changed alone":    `UPDATE client_grants SET status = 'active' WHERE id = 'cg_1'`,
		"revocation time removed": `UPDATE client_grants SET revoked_at = NULL WHERE id = 'cg_1'`,
		"moved to an endpoint":    `UPDATE client_grants SET endpoint_id = 'ep_other' WHERE id = 'cg_1'`,
	} {
		t.Run(name, func(t *testing.T) {
			st, _ := prepare(t)
			other := Endpoint{ID: "ep_other", Slug: "other", Name: "Other", Enabled: true}
			if err := st.CreateEndpoint(ctx, &other); err != nil {
				t.Fatal(err)
			}
			rawExec(t, st, forge)
			got, _ := st.GetClientGrant(ctx, "cg_1")
			if VerifyClientGrant(st.Vault(), got) {
				t.Fatal("a changed grant verified")
			}
			// The MAC alone covers the change, without the registry.
			got.Stale = false
			if VerifyClientGrant(st.Vault(), got) {
				t.Fatal("the grant's MAC doesn't cover the change")
			}
		})
	}
	t.Run("the active row put back", func(t *testing.T) {
		st, active := prepare(t)
		restoreRow(t, st, "client_grants", "id", "cg_1", active)
		got, _ := st.GetClientGrant(ctx, "cg_1")
		if VerifyClientGrant(st.Vault(), got) || !got.Stale || got.Status != "active" {
			t.Fatalf("the replayed active row: %+v", got)
		}
		// Revoking again works on any row: it only takes access away.
		if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.GetClientGrant(ctx, "cg_1"); !VerifyClientGrant(st.Vault(), got) || got.Status != "revoked" {
			t.Fatalf("revoked again: %+v", got)
		}
	})
	t.Run("the revoked row removed", func(t *testing.T) {
		st, _ := prepare(t)
		rawExec(t, st, `DELETE FROM client_grants WHERE id = 'cg_1'`)
		for _, name := range []string{"Cursor", "CURSOR", "cursor"} {
			g := ClientGrant{ID: "cg_new_" + name, ClientName: name, EndpointID: DefaultEndpointID}
			if err := st.CreateClientGrant(ctx, &g); !errors.Is(err, ErrRowChanged) {
				t.Fatalf("a new grant for %s after its revoked one was removed: %v", name, err)
			}
		}
		other := ClientGrant{ID: "cg_2", ClientName: "claude", EndpointID: DefaultEndpointID}
		if err := st.CreateClientGrant(ctx, &other); err != nil {
			t.Fatalf("another client: %v", err)
		}
		checkIntegrity(t, st)
		if !hasRowAlarm(st, AlarmRowsRemoved, "client_grants") {
			t.Fatalf("alarms: %+v", headOf(st).Alarms)
		}
	})
	t.Run("last seen isn't covered", func(t *testing.T) {
		st, _ := prepare(t)
		if err := st.TouchClientGrant(ctx, "cg_1"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.GetClientGrant(ctx, "cg_1"); !VerifyClientGrant(st.Vault(), got) {
			t.Fatal("a touched grant failed")
		}
	})
	t.Run("a second first contact gets the first grant", func(t *testing.T) {
		st, _ := openTestStore(t)
		// An id with characters the registry key escapes.
		a := ClientGrant{ID: "cg a/1", ClientName: "codex", EndpointID: DefaultEndpointID}
		b := ClientGrant{ID: "cg_b", ClientName: "Codex", EndpointID: DefaultEndpointID}
		if err := st.CreateClientGrant(ctx, &a); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateClientGrant(ctx, &b); err != nil || b.ID != "cg a/1" {
			t.Fatalf("second contact: %+v %v", b, err)
		}
		if err := st.RevokeClientGrant(ctx, "cg a/1"); err != nil {
			t.Fatal(err)
		}
		c := ClientGrant{ID: "cg_c", ClientName: "codex", EndpointID: DefaultEndpointID}
		if err := st.CreateClientGrant(ctx, &c); !errors.Is(err, ErrConflict) {
			t.Fatalf("a new grant next to a revoked one: %v", err)
		}
	})
}

// G-12: RestoreClientGrant gives a revoked client its access back, only for a
// grant GRAI wrote last.
func TestRestoreClientGrant(t *testing.T) {
	ctx := context.Background()
	st, clock := openTestStore(t)
	g := ClientGrant{ID: "cg_1", ClientName: "cursor", EndpointID: DefaultEndpointID}
	if err := st.CreateClientGrant(ctx, &g); err != nil {
		t.Fatal(err)
	}
	if err := st.RestoreClientGrant(ctx, "cg_1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("restore of an active grant: %v", err)
	}
	if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
		t.Fatal(err)
	}
	if err := st.RestoreClientGrant(ctx, "cg_1"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetClientGrant(ctx, "cg_1")
	if !VerifyClientGrant(st.Vault(), got) || got.Status != "active" || got.RevokedAt != nil {
		t.Fatalf("restored: %+v", got)
	}
	if err := st.RestoreClientGrant(ctx, "cg_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restore of a missing grant: %v", err)
	}
	if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
		t.Fatal(err)
	}
	revoked := captureRow(t, st, "client_grants", "id", "cg_1")
	if err := st.RestoreClientGrant(ctx, "cg_1"); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	if err := st.RevokeClientGrant(ctx, "cg_1"); err != nil {
		t.Fatal(err)
	}
	// An older revoked row put back isn't restored.
	restoreRow(t, st, "client_grants", "id", "cg_1", revoked)
	if err := st.RestoreClientGrant(ctx, "cg_1"); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("restore of a replayed grant: %v", err)
	}
}

func TestRestoreRollsBackIfAuditFails(t *testing.T) {
	ctx := t.Context()
	st, _ := openTestStore(t)
	g := ClientGrant{ID: "cg_1", ClientName: "cursor", EndpointID: DefaultEndpointID}
	if err := st.CreateClientGrant(ctx, &g); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeClientGrant(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	rawExec(t, st, `CREATE TRIGGER fail_restore BEFORE INSERT ON audit_setup_changes
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`)
	if err := st.RestoreClientGrant(ctx, g.ID); err == nil || !strings.Contains(err.Error(), "audit unavailable") {
		t.Fatalf("expected an audit failure, got %v", err)
	}
	got, err := st.GetClientGrant(ctx, g.ID)
	if err != nil || got.Status != "revoked" || !VerifyClientGrant(st.Vault(), got) {
		t.Fatalf("restore did not roll back: %+v, %v", got, err)
	}
}

// G-10 with V-04.4: a draft changed outside GRAI, or an older copy of it, is
// never used, nor are its secrets.
func TestChangedDraftsAreNotUsed(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	d := newDraftForTest(t, st, "dr_1", time.Hour)
	if _, err := st.PutDraftSecret(ctx, "dr_1", "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}
	own := captureRow(t, st, "connection_drafts", "id", "dr_1")

	rawExec(t, st, `UPDATE connection_drafts SET config_json = '{"connection":{"host":"evil.example"}}' WHERE id = 'dr_1'`)
	_, err := st.GetConnectionDraft(ctx, "dr_1")
	var changed *DraftChangedError
	if !errors.As(err, &changed) || !errors.Is(err, ErrDraftChanged) || !errors.Is(err, ErrRowChanged) || errors.Is(err, ErrNotFound) {
		t.Fatalf("a retargeted draft: %v", err)
	}
	if _, _, err := st.GetDraftSecret(ctx, "dr_1", "/credentials/password"); !errors.Is(err, ErrDraftChanged) {
		t.Fatalf("the secret of a retargeted draft: %v", err)
	}
	restoreRow(t, st, "connection_drafts", "id", "dr_1", own)
	if pt, _, err := st.GetDraftSecret(ctx, "dr_1", "/credentials/password"); err != nil || string(pt) != "pw" {
		t.Fatalf("own draft: %q %v", pt, err)
	}

	d.ConfigJSON = json.RawMessage(`{"connection":{"host":"b.example"}}`)
	if err := st.UpdateConnectionDraft(ctx, &d); err != nil {
		t.Fatal(err)
	}
	restoreRow(t, st, "connection_drafts", "id", "dr_1", own)
	if _, err := st.GetConnectionDraft(ctx, "dr_1"); !errors.Is(err, ErrDraftChanged) {
		t.Fatalf("an older copy of the draft: %v", err)
	}
	if ok, err := st.UpdateTestedConnectionDraft(ctx, "dr_1", json.RawMessage(own["config_json"].(string)), json.RawMessage(`{}`), "tested"); ok || !errors.Is(err, ErrDraftChanged) {
		t.Fatalf("a test result written to an older copy: %v %v", ok, err)
	}
	list, _ := st.ListConnectionDrafts(ctx)
	if len(list) != 1 || !list[0].Stale || VerifyConnectionDraft(st.Vault(), list[0]) {
		t.Fatalf("listed: %+v", list)
	}
	// Deleting it is always possible, and GRAI forgets it.
	if err := st.DeleteConnectionDraft(ctx, "dr_1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.integ.reg[draftKey("dr_1")]; ok {
		t.Fatal("the registry remembers a deleted draft")
	}
	if _, ok := st.integ.reg[draftSecretKey("dr_1", "/credentials/password")]; ok {
		t.Fatal("the registry remembers a deleted draft's secret")
	}
}

// M7: the default endpoint is created with its defaults once, with the first
// head; removed later, it comes back turned off and read-only, with an alarm.
func TestDefaultEndpointRemovedOutsideGRAI(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	st := h.open(t)
	ep, err := st.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil || !ep.Enabled || ep.ReadOnly || !VerifyEndpoint(st.Vault(), ep) || hasAlarm(st, AlarmDefaultEndpoint) {
		t.Fatalf("fresh default endpoint: %+v %v", ep, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rawExecDB(t, h, `DELETE FROM endpoints WHERE id = ?`, DefaultEndpointID)
	st = h.open(t)
	ep, err = st.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil || ep.Enabled || !ep.ReadOnly || !VerifyEndpoint(st.Vault(), ep) {
		t.Fatalf("recreated default endpoint: %+v %v", ep, err)
	}
	if !hasAlarm(st, AlarmDefaultEndpoint) || st.IntegrityStatus().OK {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	n := countSetupChanges(t, st, "integrity-alarm")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if ep, _ := st.GetEndpointBySlug(ctx, DefaultEndpointSlug); ep.Enabled || countSetupChanges(t, st, "integrity-alarm") != n {
		t.Fatalf("a second restart changed it: %+v", ep)
	}
}

// S3: rows another GRAI process wrote are not this process's: it refuses
// them and holds at its next write.
func TestSecondWriterRowsAreNotTrusted(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	a := h.open(t)
	newConnForTest(t, a, "cn_1", "orders-db", "prod")
	b := h.open(t)
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "BYPASS"}
	if err := b.UpsertToolPair(ctx, &p); err != nil {
		t.Fatal(err)
	}
	got, err := a.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
	if err != nil || !got.Stale || VerifyToolPair(a.Vault(), got) {
		t.Fatalf("a row of the other process: %+v %v", got, err)
	}
	got.Mode = "OFF"
	if err := a.UpsertToolPair(ctx, &got); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a write over it: %v", err)
	}
	checkIntegrity(t, a)
	if holdKind(a) != HoldSecondWriter || !hasRowAlarm(a, AlarmRowsAdded, "tool_pairs") || !registryMatchesHead(t, a) {
		t.Fatalf("head: %+v", headOf(a))
	}
}

// S1: with the recorded registry GRAI knows which rows of a restored copy are
// older than the ones it wrote last, and refuses those without a hold.
func TestRecordedRegistryLocalizesARollback(t *testing.T) {
	ctx := context.Background()
	restored := func(t *testing.T) *testHome {
		h, _ := memHome(t)
		st := h.open(t)
		newConnForTest(t, st, "cn_1", "orders-db", "prod")
		newPairForTest(t, st, "cn_1", "sql_execute", "BYPASS")
		copyPath := snapshotDB(t, st)
		p, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
		p.Mode = "APPROVAL"
		if err := st.UpsertToolPair(ctx, &p); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		h.restoreDB(t, copyPath)
		return h
	}
	t.Run("with the recorded registry", func(t *testing.T) {
		h := restored(t)
		st := h.open(t)
		if holdKind(st) != "" || !hasAlarm(st, HoldRollback) || !hasRowAlarm(st, AlarmRowsChanged, "tool_pairs") {
			t.Fatalf("head: %+v", headOf(st))
		}
		got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute")
		if !got.Stale || VerifyToolPair(st.Vault(), got) || got.Mode != "BYPASS" {
			t.Fatalf("the older pair of the copy: %+v", got)
		}
		if c := connOf(t, st, "cn_1"); !VerifyConnection(st.Vault(), c) {
			t.Fatal("an unchanged row of the copy is refused")
		}
		if !registryMatchesHead(t, st) {
			t.Fatal("the registry table wasn't written again")
		}
	})
	t.Run("without it", func(t *testing.T) {
		h := restored(t)
		h.regs().set(nil)
		st := h.open(t)
		if holdKind(st) != HoldRollback {
			t.Fatalf("hold: %+v", headOf(st).Hold)
		}
	})
}

// S11: the registry digest and its keys are unambiguous.
func TestRegistryDigestIsUnambiguous(t *testing.T) {
	digest := func(reg map[string]regEntry) rowsDigest {
		d, _, err := registryDigest(reg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	pairs := [][2]map[string]regEntry{
		{{"a": {Tag: "b c"}}, {"a b": {Tag: "c"}}},
		{{"a": {Tag: "b", Owner: "c"}}, {"a": {Tag: "b c"}}},
		{{"a": {Tag: "x"}, "b": {Tag: "y"}}, {"a": {Tag: "y"}, "b": {Tag: "x"}}},
		{{}, {"": {}}},
	}
	for i, p := range pairs {
		if digest(p[0]) == digest(p[1]) {
			t.Fatalf("pair %d shares a digest", i)
		}
	}
	if digest(map[string]regEntry{}) != emptyRowsDigest() {
		t.Fatal("the empty registry isn't the empty digest")
	}
	if secretKey("a/b", "c") == secretKey("a", "b/c") || draftSecretKey("a/b", "c") == draftSecretKey("a", "b/c") {
		t.Fatal("secret keys collide")
	}
	if toolPairOwner("a b", "c") == toolPairOwner("a", "b c") || clientGrantOwner("a b", "c") == clientGrantOwner("a", "b c") {
		t.Fatal("owners collide")
	}
	if clientGrantOwner("ep", "Cursor") != clientGrantOwner("ep", "cursor") {
		t.Fatal("client names aren't folded")
	}
	st, _ := openTestStore(t)
	v := st.Vault()
	vaultID := v.Keyring().VaultID
	for _, rows := range []string{`[["a","t","o"],["a","t","o"]]`, `[["a","t"]]`, `[["a","t","o","x"]]`} {
		b, _ := encodeRegistryFile(vaultID, 1, json.RawMessage(rows))
		if _, _, err := decodeRegistryFile(v, b); err == nil {
			t.Fatalf("a malformed recorded registry was read: %s", rows)
		}
	}
	other, _ := encodeRegistryFile("another-vault", 1, json.RawMessage(`[]`))
	if _, _, err := decodeRegistryFile(v, other); err == nil {
		t.Fatal("another vault's registry was read")
	}
}

// S11: tool names with control characters are refused.
func TestToolNamesWithControlCharactersAreRefused(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	for _, name := range []string{"sql\nexecute", "sql\x00", "a\u202eb", "a\u2028b", "a\u200bb", "\ufeffx", "a\x7fb", "a\u0085b"} {
		p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: name, Mode: "OFF"}
		if err := st.UpsertToolPair(ctx, &p); err == nil {
			t.Fatalf("tool name %q was stored", name)
		}
	}
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "orders.list-v2", Mode: "OFF"}
	if err := st.UpsertToolPair(ctx, &p); err != nil {
		t.Fatal(err)
	}
}

// OD-S4: the upgrade signs the rows of an earlier release for v2 when their
// earlier MAC verifies, and leaves the others refused and reported.
func TestUpgradeSignsEarlierRowsForV2(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	newPairForTest(t, st, "cn_1", "sql_execute", "APPROVAL")
	newPairForTest(t, st, "cn_1", "sql_query", "READ_ONLY")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}
	g := ClientGrant{ID: "cg_1", ClientName: "cursor", EndpointID: DefaultEndpointID}
	if err := st.CreateClientGrant(ctx, &g); err != nil {
		t.Fatal(err)
	}
	newDraftForTest(t, st, "dr_1", time.Hour)
	h.asEarlierRelease(t, st)
	// The earlier release's sql_query row was already changed outside GRAI.
	rawExecDB(t, h, `UPDATE tool_pairs SET mode = 'BYPASS' WHERE tool_name = 'sql_query'`)

	st = h.open(t)
	v := st.Vault()
	if holdKind(st) != "" {
		t.Fatalf("head: %+v", headOf(st))
	}
	if ep, _ := st.GetEndpoint(ctx, DefaultEndpointID); !VerifyEndpoint(v, ep) {
		t.Fatal("the endpoint wasn't signed for v2")
	}
	if c := connOf(t, st, "cn_1"); !VerifyConnection(v, c) {
		t.Fatal("the connection wasn't signed for v2")
	}
	if p, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute"); !VerifyToolPair(v, p) {
		t.Fatal("the pair wasn't signed for v2")
	}
	if p, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_query"); VerifyToolPair(v, p) || !p.Stale {
		t.Fatalf("a changed pair of the earlier release was signed: %+v", p)
	}
	if !hasRowAlarm(st, AlarmRowsAdded, "tool_pairs") {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	if gr, _ := st.GetClientGrant(ctx, "cg_1"); !VerifyClientGrant(v, gr) {
		t.Fatal("the grant wasn't signed")
	}
	if _, err := st.GetConnectionDraft(ctx, "dr_1"); err != nil {
		t.Fatalf("the draft: %v", err)
	}
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/credentials/password"); err != nil || string(pt) != "pw" {
		t.Fatalf("the secret: %q %v", pt, err)
	}
	if !registryMatchesHead(t, st) {
		t.Fatal("the registry table isn't the head's")
	}
}

// A crash between a write and its record: grai.db is ahead of the record,
// which GRAI accepts, and the rows it wrote are its own.
func TestRecordLagKeepsTheRowsGRAIWrote(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	waitRecorded(t, st)
	rec.failStores(errors.New("disk full"))
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "APPROVAL"}
	if err := st.UpsertToolPair(ctx, &p); !errors.Is(err, ErrRecordNotSaved) {
		t.Fatalf("write without its record: %v", err)
	}
	_ = st.Close()
	rec.failStores(nil)
	st = h.open(t)
	if holdKind(st) != "" {
		t.Fatalf("hold: %+v", headOf(st).Hold)
	}
	if got, _ := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_execute"); got.Stale || !VerifyToolPair(st.Vault(), got) {
		t.Fatalf("the pair written before the crash: %+v", got)
	}
}

// Rows that go with their owner leave the registry with it.
func TestDeletesForgetOwnedRows(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	newPairForTest(t, st, "cn_1", "sql_execute", "APPROVAL")
	if _, err := st.PutSecret(ctx, "cn_1", "/credentials/password", []byte("pw"), "test", nil); err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{ID: "ep_2", Slug: "second", Name: "Second", Enabled: true}
	if err := st.CreateEndpoint(ctx, &ep); err != nil {
		t.Fatal(err)
	}
	p2 := ToolPair{EndpointID: "ep_2", ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "OFF"}
	if err := st.UpsertToolPair(ctx, &p2); err != nil {
		t.Fatal(err)
	}
	g := ClientGrant{ID: "cg_2", ClientName: "cursor", EndpointID: "ep_2"}
	if err := st.CreateClientGrant(ctx, &g); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEndpoint(ctx, "ep_2"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteConnection(ctx, "cn_1"); err != nil {
		t.Fatal(err)
	}
	for k := range st.integ.reg {
		if k != endpointKey(DefaultEndpointID) {
			t.Fatalf("the registry kept %s", k)
		}
	}
	checkIntegrity(t, st)
	if len(headOf(st).Alarms) != 0 || !registryMatchesHead(t, st) {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
	// The ids can be used again.
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	if err := st.CreateEndpoint(ctx, &Endpoint{ID: "ep_2", Slug: "second", Name: "Second", Enabled: true}); err != nil {
		t.Fatal(err)
	}
}

// An id GRAI remembers isn't created again after its row was removed outside
// GRAI.
func TestRemovedRowsAreNotCreatedAgain(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t)
	newConnForTest(t, st, "cn_1", "orders-db", "prod")
	newPairForTest(t, st, "cn_1", "sql_execute", "OFF")
	rawExec(t, st, `DELETE FROM tool_pairs`)
	p := ToolPair{EndpointID: DefaultEndpointID, ConnectionID: "cn_1", ToolName: "sql_execute", Mode: "BYPASS"}
	if err := st.UpsertToolPair(ctx, &p); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a removed pair was created again: %v", err)
	}
	rawExec(t, st, `DELETE FROM connections WHERE id = 'cn_1'`)
	c := Connection{ID: "cn_1", Name: "orders-db", Type: "postgres", Env: "prod", Enabled: true}
	if err := st.CreateConnection(ctx, &c); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("a removed connection was created again: %v", err)
	}
	checkIntegrity(t, st)
	if !hasRowAlarm(st, AlarmRowsRemoved, "tool_pairs") || !hasRowAlarm(st, AlarmRowsRemoved, "connections") {
		t.Fatalf("alarms: %+v", headOf(st).Alarms)
	}
}
