package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
)

func TestStoreInitPermissionsWALAndDefaultEndpoint(t *testing.T) {
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	st, err := Open(home, v)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer st.Close()

	// Check 0600 permissions on grai.db.
	fi, err := os.Stat(filepath.Join(home, "grai.db"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("grai.db perm = %04o, want 0600", fi.Mode().Perm())
	}

	// Check WAL journal mode.
	var mode string
	if err := st.DB().QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	// Default unified endpoint auto-created & MAC verified.
	ep, err := st.GetEndpointBySlug(context.Background(), DefaultEndpointSlug)
	if err != nil {
		t.Fatalf("default endpoint missing: %v", err)
	}
	if ep.Env != "" || !ep.Enabled || ep.ReadOnly || !VerifyEndpoint(v, ep) {
		t.Fatalf("unexpected default endpoint: %+v", ep)
	}
}

func TestDefaultEndpointMigrationFromLegacyDevToUnified(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Create DB and simulate a pre-upgrade legacy default endpoint with env='dev' and a valid RowMAC.
	st1, err := Open(home, v)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := st1.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Env = "dev"
	if err := st1.UpdateEndpoint(ctx, &legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := st1.DB().ExecContext(ctx, `DELETE FROM schema_migrations WHERE version >= 2`); err != nil {
		t.Fatal(err)
	}
	_ = st1.Close()

	// Re-opening must atomically migrate env 'dev' -> '' and re-sign row_mac.
	st2, err := Open(home, v)
	if err != nil {
		t.Fatalf("re-open migrated store: %v", err)
	}
	ep, err := st2.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	if ep.Env != "" {
		t.Fatalf("expected migrated default endpoint env='', got %q", ep.Env)
	}
	if !VerifyEndpoint(v, ep) {
		t.Fatalf("migrated default endpoint failed RowMAC verification")
	}
	var v2 int
	if err := st2.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 2`).Scan(&v2); err != nil || v2 != 1 {
		t.Fatalf("expected schema_migrations v2 recorded, got count=%d err=%v", v2, err)
	}

	// Verify tampered legacy endpoint (bad row_mac) is NOT silently re-signed on reopen!
	if _, err := st2.DB().ExecContext(ctx, `UPDATE endpoints SET env='dev', row_mac='tampered-mac' WHERE id=?`, DefaultEndpointID); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()

	st3, err := Open(home, v)
	if err != nil {
		t.Fatalf("re-open tampered store: %v", err)
	}
	defer st3.Close()
	tampered, err := st3.GetEndpointBySlug(ctx, DefaultEndpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	if tampered.Env != "dev" || VerifyEndpoint(v, tampered) {
		t.Fatalf("tampered endpoint must NOT be silently re-signed on migration: %+v", tampered)
	}
}

func TestKeyringRollbackDetection(t *testing.T) {
	home := t.TempDir()
	v1, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Open(home, v1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	v1.Close()

	// Replace vault with a brand-new key (simulating rollback or foreign master.key).
	vOther, err := vault.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer vOther.Close()

	if _, err := Open(home, vOther); !errors.Is(err, ErrKeyringRollback) {
		t.Fatalf("expected ErrKeyringRollback, got %v", err)
	}
}

func TestConnectionsSecretsPairsGrantsTicketsDrafts(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	st, err := openWithClock(home, v, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Connection CRUD + version bump + MAC verification.
	conn := Connection{
		ID:         "cn_1",
		Name:       "orders-db",
		Type:       "postgres",
		Env:        "dev",
		ConfigJSON: json.RawMessage(`{"host":"localhost","port":5432}`),
		Enabled:    true,
	}
	if err := st.CreateConnection(ctx, &conn); err != nil {
		t.Fatal(err)
	}
	gotConn, err := st.GetConnection(ctx, "cn_1")
	if err != nil || !VerifyConnection(v, gotConn) || gotConn.ConfigVersion != 1 {
		t.Fatalf("GetConnection failed: %+v err=%v", gotConn, err)
	}
	gotConn.ConfigJSON = json.RawMessage(`{"host":"db.internal","port":5432}`)
	if err := st.UpdateConnection(ctx, &gotConn); err != nil {
		t.Fatal(err)
	}
	gotConn2, _ := st.GetConnection(ctx, "cn_1")
	if gotConn2.ConfigVersion != 2 || !VerifyConnection(v, gotConn2) {
		t.Fatalf("updated connection invalid: %+v", gotConn2)
	}

	// Secret encryption round-trip + rotation version bump.
	meta1, err := st.PutSecret(ctx, "cn_1", "/password", []byte("pw-v1"), "local", nil)
	if err != nil || meta1.Version != 1 {
		t.Fatalf("PutSecret v1 failed: %+v err=%v", meta1, err)
	}
	pt1, _, err := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/password")
	if err != nil || string(pt1) != "pw-v1" {
		t.Fatalf("GetSecret v1 failed: %q err=%v", pt1, err)
	}
	meta2, err := st.PutSecret(ctx, "cn_1", "/password", []byte("pw-v2"), "local", nil)
	if err != nil || meta2.Version != 2 {
		t.Fatalf("PutSecret v2 failed: %+v err=%v", meta2, err)
	}
	pt2, _, _ := st.GetSecret(ctx, connOf(t, st, "cn_1"), "/password")
	if string(pt2) != "pw-v2" {
		t.Fatalf("GetSecret v2 = %q, want pw-v2", pt2)
	}

	// Tool pair upsert + MAC verify.
	tp := ToolPair{
		EndpointID:     DefaultEndpointID,
		ConnectionID:   "cn_1",
		ToolName:       "sql_query",
		Mode:           "READ_ONLY",
		DefinitionHash: "abc123",
	}
	if err := st.UpsertToolPair(ctx, &tp); err != nil {
		t.Fatal(err)
	}
	gotTP, err := st.GetToolPair(ctx, DefaultEndpointID, "cn_1", "sql_query")
	if err != nil || !VerifyToolPair(v, gotTP) {
		t.Fatalf("GetToolPair failed: %+v err=%v", gotTP, err)
	}

	// Client grant + revoke.
	grant := ClientGrant{ID: "gr_1", ClientName: "claude-desktop", EndpointID: DefaultEndpointID}
	if err := st.CreateClientGrant(ctx, &grant); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeClientGrant(ctx, "gr_1"); err != nil {
		t.Fatal(err)
	}
	gotGrant, _ := st.GetClientGrant(ctx, "gr_1")
	if gotGrant.Status != "revoked" || gotGrant.RevokedAt == nil {
		t.Fatalf("revoke failed: %+v", gotGrant)
	}

	// One-time form ticket consumption.
	tkt := FormTicket{
		ID:        "tkt_1",
		ClientID:  "gr_1",
		Kind:      "secret_import",
		TargetID:  "cn_1",
		Field:     "/password",
		ExpiresAt: now.Add(5 * time.Minute).UnixMilli(),
	}
	if err := st.CreateFormTicket(ctx, &tkt); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeFormTicket(ctx, "tkt_1"); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}
	if _, err := st.ConsumeFormTicket(ctx, "tkt_1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("second consume should fail with ErrTicketInvalid, got %v", err)
	}

	// Connection drafts.
	draft := ConnectionDraft{
		ID:               "dr_1",
		Name:             "staging-pg",
		Type:             "postgres",
		Env:              "stage",
		ConfigJSON:       json.RawMessage(`{"host":"stage.internal"}`),
		SecretFieldsJSON: json.RawMessage(`["/password"]`),
		ExpiresAt:        now.Add(15 * time.Minute).UnixMilli(),
	}
	if err := st.CreateConnectionDraft(ctx, &draft); err != nil {
		t.Fatal(err)
	}
	gotDraft, err := st.GetConnectionDraft(ctx, "dr_1")
	if err != nil || gotDraft.Name != "staging-pg" {
		t.Fatalf("GetConnectionDraft failed: %+v err=%v", gotDraft, err)
	}
}

func TestAuditAppendOnlyTriggersAndChainVerification(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	st, err := Open(home, v)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.AppendToolCall(ctx, &audit.ToolCallRow{
		CallID:         "tc_1",
		Phase:          "received",
		EndpointSlug:   "default",
		ToolName:       "sql_query",
		ConnectionName: "orders",
		Env:            "dev",
		Decision:       "allowed",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendSetupChange(ctx, &audit.SetupChangeRow{
		What:    "connection",
		Subject: "orders",
		ByActor: "local",
	}); err != nil {
		t.Fatal(err)
	}

	rep, err := st.VerifyAuditChain(ctx)
	if err != nil || !rep.OK || !rep.AnchorValid {
		t.Fatalf("VerifyAuditChain failed: rep=%+v err=%v", rep, err)
	}

	// Append-only triggers MUST block UPDATE and DELETE!
	if _, err := st.DB().Exec(`UPDATE audit_tool_calls SET decision='denied' WHERE id=1`); err == nil {
		t.Fatal("UPDATE on audit_tool_calls should have been rejected by trigger")
	}
	if _, err := st.DB().Exec(`DELETE FROM audit_setup_changes WHERE id=1`); err == nil {
		t.Fatal("DELETE on audit_setup_changes should have been rejected by trigger")
	}
}

type memKeyProtector struct {
	name string
	keys map[string][]byte
}

func (m *memKeyProtector) Name() string                { return m.name }
func (m *memKeyProtector) Available() (bool, string)   { return true, "in-memory test keystore" }
func (m *memKeyProtector) Delete(_, acct string) error { delete(m.keys, acct); return nil }
func (m *memKeyProtector) Store(_, acct string, key []byte) error {
	cp := make([]byte, len(key))
	copy(cp, key)
	m.keys[acct] = cp
	return nil
}
func (m *memKeyProtector) Load(_, acct string) ([]byte, error) {
	k, ok := m.keys[acct]
	if !ok {
		return nil, vault.ErrKeystoreNotFound
	}
	cp := make([]byte, len(k))
	copy(cp, k)
	return cp, nil
}

func (m *memKeyProtector) AddItem(account, label string, data []byte) error {
	if _, ok := m.keys[account]; ok {
		return vault.ErrDuplicateItem
	}
	return m.Store("", account, data)
}
func (m *memKeyProtector) UpdateItem(account string, data []byte) error {
	if _, ok := m.keys[account]; !ok {
		return vault.ErrKeystoreNotFound
	}
	return m.Store("", account, data)
}
func (m *memKeyProtector) LoadItem(account string) ([]byte, error) { return m.Load("", account) }
func (m *memKeyProtector) DeleteItem(account string) error         { return m.Delete("", account) }

func TestStoreOpensSeamlessKeyProtectionMigration(t *testing.T) {
	t.Setenv(vault.KeystoreEnvVar, "")
	ctx := context.Background()
	home := t.TempDir()

	// 1. Initialize vault + store in file mode and persist an encrypted secret.
	fakeOS := &memKeyProtector{name: vault.ProtectionMacOSKeychain, keys: map[string][]byte{}}
	v1, err := vault.OpenWithOptions(home, vault.OpenOptions{DisableOSKeystore: true, Protector: fakeOS})
	if err != nil {
		t.Fatal(err)
	}
	st1, err := Open(home, v1)
	if err != nil {
		v1.Close()
		t.Fatal(err)
	}
	conn := &Connection{
		ID:         "c_mig",
		Name:       "orders-db",
		Type:       "postgresql",
		Env:        "dev",
		Enabled:    true,
		ConfigJSON: json.RawMessage(`{"host":"localhost"}`),
		CreatedAt:  time.Now().UnixMilli(),
		UpdatedAt:  time.Now().UnixMilli(),
	}
	if err := st1.CreateConnection(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := st1.PutSecret(ctx, conn.ID, "/credentials/password", []byte("s3cr3t-before-migration"), "manual", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	st1.Close()
	original, err := v1.IntegrityRecord().Load()
	v1.Close()
	if err != nil {
		t.Fatal(err)
	}

	// 2. Reopen with an OS keystore available: vault migrates master.key -> OS keystore,
	//    and store.Open must accept the existing keyring_generation_mac and decrypt secrets.
	v2, err := vault.OpenWithOptions(home, vault.OpenOptions{Protector: fakeOS})
	if err != nil {
		t.Fatalf("OpenWithOptions migration: %v", err)
	}
	defer v2.Close()
	if v2.Protection() != vault.ProtectionMacOSKeychain {
		t.Fatalf("expected migrated protection %q, got %q", vault.ProtectionMacOSKeychain, v2.Protection())
	}

	record := v2.IntegrityRecord()
	if got, err := record.Load(); err != nil || record.Name() != fakeOS.Name() || string(got) != string(original) {
		t.Fatalf("record was not moved intact to the OS store: %v", err)
	}
	for _, name := range []string{"master.key", "integrity-record.json"} {
		if _, err := os.Stat(filepath.Join(home, "vault", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left %s behind: %v", name, err)
		}
	}

	st2, err := Open(home, v2)
	if err != nil {
		t.Fatalf("store.Open after vault migration failed: %v", err)
	}
	defer st2.Close()

	got, _, err := st2.GetSecret(ctx, *conn, "/credentials/password")
	if err != nil {
		t.Fatalf("GetSecret after migration: %v", err)
	}
	if string(got) != "s3cr3t-before-migration" {
		t.Fatalf("decrypted secret = %q, want %q", got, "s3cr3t-before-migration")
	}
}

func TestDeletedOSRecordPausesStore(t *testing.T) {
	t.Setenv(vault.KeystoreEnvVar, "")
	home := t.TempDir()
	fake := &memKeyProtector{name: vault.ProtectionLinuxSecretService, keys: map[string][]byte{}}
	v, err := vault.OpenWithOptions(home, vault.OpenOptions{Protector: fake})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	st, err := Open(home, v)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for key := range fake.keys {
		if key != v.Keyring().KeyAccount {
			delete(fake.keys, key)
		}
	}
	st, err = Open(home, v)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if holdKind(st) != HoldRecordUnavailable || !st.IntegrityStatus().Record.Paused {
		t.Fatalf("missing OS record: %+v", st.IntegrityStatus())
	}
	if len(fake.keys) != 1 {
		t.Fatal("store silently recreated the deleted OS record")
	}
}
