package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/vault"
)

func newConnForTest(t *testing.T, st *Store, id, name, env string) Connection {
	t.Helper()
	c := Connection{ID: id, Name: name, Type: "postgres", Env: env,
		ConfigJSON: json.RawMessage(`{"connection":{"host":"` + name + `.example.com"}}`), Enabled: true}
	if err := st.CreateConnection(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// V-04 part 3: a secret row copied into another slot never opens there, whatever its id
// column says.
func TestSecretDoesNotOpenInAnotherSlot(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(t *testing.T, st *Store, prodRow string){
		"another connection": func(t *testing.T, st *Store, prodRow string) {
			rawExec(t, st, `DELETE FROM secrets WHERE connection_id = 'cn_dev' AND field = '/auth/token'`)
			rawExec(t, st, `UPDATE secrets SET connection_id = 'cn_dev', field = '/auth/token' WHERE id = ?`, prodRow)
		},
		"another field of the connection": func(t *testing.T, st *Store, _ string) {
			if _, err := st.PutSecret(ctx, "cn_dev", "/credentials/password", []byte("dev-password"), "test", nil); err != nil {
				t.Fatal(err)
			}
			rawExec(t, st, `UPDATE secrets SET
				ciphertext = (SELECT ciphertext FROM secrets WHERE connection_id = 'cn_dev' AND field = '/credentials/password'),
				version = (SELECT version FROM secrets WHERE connection_id = 'cn_dev' AND field = '/credentials/password')
				WHERE connection_id = 'cn_dev' AND field = '/auth/token'`)
		},
		"another version of its own slot": func(t *testing.T, st *Store, _ string) {
			rawExec(t, st, `UPDATE secrets SET version = version + 1 WHERE connection_id = 'cn_dev' AND field = '/auth/token'`)
		},
		"a draft's secret": func(t *testing.T, st *Store, _ string) {
			d := newDraftForTest(t, st, "dr_x", time.Hour)
			if _, err := st.PutDraftSecret(ctx, d.ID, "/auth/token", []byte("draft-secret"), "test", nil); err != nil {
				t.Fatal(err)
			}
			rawExec(t, st, `UPDATE secrets SET ciphertext = (SELECT ciphertext FROM draft_secrets WHERE draft_id = 'dr_x'),
				version = (SELECT version FROM draft_secrets WHERE draft_id = 'dr_x') WHERE connection_id = 'cn_dev' AND field = '/auth/token'`)
		},
	}
	for name, move := range cases {
		t.Run(name, func(t *testing.T) {
			st, _ := openTestStore(t)
			newConnForTest(t, st, "cn_prod", "prod-db", "prod")
			newConnForTest(t, st, "cn_dev", "dev-db", "dev")
			prod, err := st.PutSecret(ctx, "cn_prod", "/credentials/password", []byte("prod-password"), "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.PutSecret(ctx, "cn_dev", "/auth/token", []byte("dev-token"), "test", nil); err != nil {
				t.Fatal(err)
			}
			if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_dev"), "/auth/token"); err != nil || string(pt) != "dev-token" {
				t.Fatalf("before: %q %v", pt, err)
			}
			move(t, st, prod.ID)
			// The registry knows the row isn't the one GRAI stored last.
			pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_dev"), "/auth/token")
			if !errors.Is(err, ErrSecretChanged) || pt != nil {
				t.Fatalf("a moved secret opened: %q %v", pt, err)
			}
			// Behind the registry, the ciphertext doesn't open in another slot.
			vouchForSecret(t, st, "secrets", "cn_dev", "/auth/token")
			pt, _, err = st.GetSecret(ctx, connOf(t, st, "cn_dev"), "/auth/token")
			if !errors.Is(err, ErrSecretMisplaced) || pt != nil {
				t.Fatalf("a moved secret opened: %q %v", pt, err)
			}
			if !strings.Contains(err.Error(), "/auth/token of cn_dev") {
				t.Fatalf("the refusal doesn't name the slot: %v", err)
			}
		})
	}
}

func TestDraftSecretDoesNotOpenInAnotherSlot(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	newConnForTest(t, st, "cn_prod", "prod-db", "prod")
	if _, err := st.PutSecret(ctx, "cn_prod", "/credentials/password", []byte("prod-password"), "test", nil); err != nil {
		t.Fatal(err)
	}
	d := newDraftForTest(t, st, "dr_y", time.Hour)
	if _, err := st.PutDraftSecret(ctx, d.ID, "/credentials/password", []byte("draft-password"), "test", nil); err != nil {
		t.Fatal(err)
	}
	other := newDraftForTest(t, st, "dr_z", time.Hour)
	if _, err := st.PutDraftSecret(ctx, other.ID, "/credentials/password", []byte("other-password"), "test", nil); err != nil {
		t.Fatal(err)
	}
	// A connection's secret copied into a draft, then another draft's: the
	// registry refuses both, and behind it neither opens.
	rawExec(t, st, `UPDATE draft_secrets SET ciphertext = (SELECT ciphertext FROM secrets WHERE connection_id = 'cn_prod') WHERE draft_id = 'dr_y'`)
	if _, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("a connection's secret opened in a draft: %v", err)
	}
	vouchForSecret(t, st, "draft_secrets", "dr_y", "/credentials/password")
	if _, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); !errors.Is(err, ErrSecretMisplaced) {
		t.Fatalf("a connection's secret opened in a draft: %v", err)
	}
	rawExec(t, st, `UPDATE draft_secrets SET ciphertext = (SELECT ciphertext FROM draft_secrets WHERE draft_id = 'dr_z') WHERE draft_id = 'dr_y'`)
	if _, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("another draft's secret opened: %v", err)
	}
	vouchForSecret(t, st, "draft_secrets", "dr_y", "/credentials/password")
	if _, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); !errors.Is(err, ErrSecretMisplaced) {
		t.Fatalf("another draft's secret opened: %v", err)
	}
	if pt, _, err := st.GetDraftSecret(ctx, other.ID, "/credentials/password"); err != nil || string(pt) != "other-password" {
		t.Fatalf("own draft secret: %q %v", pt, err)
	}
}

// legacySecretFixture turns the database into one of an earlier release: ciphertexts
// bound to their row id only, and no marker.
func legacySecretFixture(t *testing.T, st *Store, table, id string, version int, plaintext string) {
	t.Helper()
	ct, err := st.Vault().EncryptLegacySecret(id, version, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	rawExec(t, st, `UPDATE `+table+` SET ciphertext = ? WHERE id = ?`, ct, id)
}

func TestReencryptionBindsOnlyMatchingRows(t *testing.T) {
	ctx := context.Background()
	h := newTestHome(t)
	st := h.open(t)
	newConnForTest(t, st, "cn_a", "a-db", "dev")
	newConnForTest(t, st, "cn_b", "b-db", "dev")
	if _, err := st.PutSecret(ctx, "cn_a", "/credentials/password", []byte("x"), "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutSecret(ctx, "cn_b", "/auth/token", []byte("x"), "test", nil); err != nil {
		t.Fatal(err)
	}
	d := newDraftForTest(t, st, "dr_a", time.Hour)
	if _, err := st.PutDraftSecret(ctx, d.ID, "/credentials/password", []byte("x"), "test", nil); err != nil {
		t.Fatal(err)
	}
	// cn_a's row is its own. cn_b's row was planted by an earlier writer: its id names
	// another slot, and its legacy ciphertext opens under that id, so a release before
	// the binding sent it as cn_b's token.
	legacySecretFixture(t, st, "secrets", "cn_a:/credentials/password", 1, "a-password")
	rawExec(t, st, `UPDATE secrets SET id = 'cn_c:/credentials/password' WHERE connection_id = 'cn_b'`)
	legacySecretFixture(t, st, "secrets", "cn_c:/credentials/password", 1, "c-password")
	legacySecretFixture(t, st, "draft_secrets", "draft:dr_a:/credentials/password", 1, "draft-password")
	h.asEarlierRelease(t, st)

	st = h.open(t)
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_a"), "/credentials/password"); err != nil || string(pt) != "a-password" {
		t.Fatalf("own legacy row: %q %v", pt, err)
	}
	if pt, _, err := st.GetDraftSecret(ctx, d.ID, "/credentials/password"); err != nil || string(pt) != "draft-password" {
		t.Fatalf("own legacy draft row: %q %v", pt, err)
	}
	// The upgrade registers only secrets that open for their slot.
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_b"), "/auth/token"); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("a copied legacy row opened: %q %v", pt, err)
	}
	vouchForSecret(t, st, "secrets", "cn_b", "/auth/token")
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_b"), "/auth/token"); !errors.Is(err, ErrSecretMisplaced) {
		t.Fatalf("a copied legacy row opened: %q %v", pt, err)
	}
	if marker, err := st.GetMeta(ctx, secretsAADMetaKey); err != nil || marker != secretsAADv2 {
		t.Fatalf("marker: %q %v", marker, err)
	}
	row, ok := lastSetupChange(t, st, "secrets-reencrypted")
	if !ok {
		t.Fatal("no secrets-reencrypted row")
	}
	if !strings.Contains(row.Reason, "2 stored secret(s) bound") || !strings.Contains(string(row.DetailsJSON), `"owner":"cn_b"`) {
		t.Fatalf("the row doesn't list what happened: %s %s", row.Reason, row.DetailsJSON)
	}

	// Once GRAI protects the database, the binding never runs again, also when
	// the marker is gone: an old ciphertext put back later stays unusable.
	rawExec(t, st, `DELETE FROM meta WHERE key = ?`, secretsAADMetaKey)
	legacySecretFixture(t, st, "secrets", "cn_a:/credentials/password", 1, "old-password")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if n := countSetupChanges(t, st, "secrets-reencrypted"); n != 1 {
		t.Fatalf("an open of a protected database ran the binding again: %d rows", n)
	}
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_a"), "/credentials/password"); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("an old ciphertext put back was bound again: %q %v", pt, err)
	}
	vouchForSecret(t, st, "secrets", "cn_a", "/credentials/password")
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_a"), "/credentials/password"); !errors.Is(err, ErrSecretMisplaced) {
		t.Fatalf("an old ciphertext put back was bound again: %q %v", pt, err)
	}

	// An earlier release's database again: the binding runs, and the row of
	// another slot's name is listed again.
	legacySecretFixture(t, st, "secrets", "cn_a:/credentials/password", 1, "a-password")
	h.asEarlierRelease(t, st)
	st = h.open(t)
	if pt, _, err := st.GetSecret(ctx, connOf(t, st, "cn_a"), "/credentials/password"); err != nil || string(pt) != "a-password" {
		t.Fatalf("after a second run: %q %v", pt, err)
	}
	again, _ := lastSetupChange(t, st, "secrets-reencrypted")
	if n := countSetupChanges(t, st, "secrets-reencrypted"); n != 2 || !strings.HasPrefix(again.Reason, "1 stored secret(s) bound") || !strings.Contains(again.Reason, "; 1 left unusable") {
		t.Fatalf("second run: %d %+v", n, again)
	}
}

func TestSecretsOfAClosedVault(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	newConnForTest(t, st, "cn_a", "a-db", "dev")
	if _, err := st.PutSecret(ctx, "cn_a", "/credentials/password", []byte("x"), "test", nil); err != nil {
		t.Fatal(err)
	}
	st.Vault().Close()
	if _, _, err := st.GetSecret(ctx, connOf(t, st, "cn_a"), "/credentials/password"); !errors.Is(err, vault.ErrClosed) || errors.Is(err, ErrSecretMisplaced) {
		t.Fatalf("a closed vault: %v", err)
	}
}
