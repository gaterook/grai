package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/vault"
)

// ErrSecretMisplaced reports a stored secret whose ciphertext does not open for the
// connection or draft and the field that hold it: the row was copied or changed outside
// GRAI. GRAI never uses such a secret; the person enters it again.
var ErrSecretMisplaced = errors.New("store: the stored secret doesn't belong to its connection and field: it was changed outside GRAI")

// secretOpenError turns a failed decryption into ErrSecretMisplaced naming the slot.
// Other errors, such as a closed vault, pass unchanged.
func secretOpenError(err error, field, owner string) error {
	if errors.Is(err, vault.ErrDecryptFailed) {
		return fmt.Errorf("%w (%s of %s)", ErrSecretMisplaced, field, owner)
	}
	return err
}

// secretsAADMetaKey marks a database whose secrets are bound to their owner and field.
const (
	secretsAADMetaKey = "secrets.aad"
	secretsAADv2      = "v2"
)

// legacySecretTable describes a secrets table of releases that bound a ciphertext to its
// row id only, and the row id those releases wrote.
type legacySecretTable struct {
	table, ownerColumn string
	owner              func(id string) vault.SecretOwner
	legacyID           func(ownerID, field string) string
	ownerText          func(ownerID string) string
}

var legacySecretTables = []legacySecretTable{
	{
		table: "secrets", ownerColumn: "connection_id", owner: vault.ConnectionSecret,
		legacyID:  func(ownerID, field string) string { return ownerID + ":" + field },
		ownerText: func(ownerID string) string { return "connection " + ownerID },
	},
	{
		table: "draft_secrets", ownerColumn: "draft_id", owner: vault.DraftSecret,
		legacyID:  func(ownerID, field string) string { return "draft:" + ownerID + ":" + field },
		ownerText: func(ownerID string) string { return "draft " + ownerID },
	},
}

// reencryptLegacySecretsTx binds the secrets of a database from an earlier release to their
// owner and field, once: GRAI runs it in the transaction that first protects such a
// database (integrity_upgrade.go), never on a database it already protects, so an old
// ciphertext put back later is never re-bound. A row that already opens for its slot
// stays. A row whose id is the one GRAI wrote for its slot and whose ciphertext opens
// under that id is re-encrypted for the slot, keeping its version and updated_at (so
// pending draft approvals keep their digest). Any other row stays as it is, so it never
// opens, and is listed: it was stored under another slot's name, which only happens when
// a row was copied outside GRAI. The marker and a setup change row listing what happened
// are written in the same transaction.
func (s *Store) reencryptLegacySecretsTx(ctx context.Context, tx *sql.Tx) error {
	marker, err := readMetaBytes(ctx, tx, secretsAADMetaKey)
	if err != nil {
		return err
	}
	if string(marker) == secretsAADv2 {
		return nil
	}
	{
		type problem struct {
			Table string `json:"table"`
			Owner string `json:"owner"`
			Field string `json:"field"`
			Text  string `json:"text"`
		}
		var problems []problem
		moved := 0
		for _, t := range legacySecretTables {
			type row struct {
				id, ownerID, field string
				version            int
				ct                 []byte
			}
			rows, err := tx.QueryContext(ctx,
				`SELECT id, `+t.ownerColumn+`, field, version, ciphertext FROM `+t.table+` ORDER BY id`)
			if err != nil {
				return err
			}
			var all []row
			for rows.Next() {
				var r row
				if err := rows.Scan(&r.id, &r.ownerID, &r.field, &r.version, &r.ct); err != nil {
					rows.Close()
					return err
				}
				all = append(all, r)
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, r := range all {
				// A row already bound to its slot stays as it is.
				if pt, err := s.vault.DecryptSecretFor(t.owner(r.ownerID), r.field, r.version, r.ct); err == nil {
					vault.ZeroBytes(pt)
					continue
				} else if errors.Is(err, vault.ErrClosed) {
					return err
				}
				if r.id != t.legacyID(r.ownerID, r.field) {
					problems = append(problems, problem{t.table, r.ownerID, r.field, fmt.Sprintf(
						"The stored secret %s of %s was stored under another name; GRAI won't use it. Enter it again.", r.field, t.ownerText(r.ownerID))})
					continue
				}
				pt, err := s.vault.DecryptLegacySecret(r.id, r.version, r.ct)
				if errors.Is(err, vault.ErrClosed) {
					return err
				}
				if err != nil {
					problems = append(problems, problem{t.table, r.ownerID, r.field, fmt.Sprintf(
						"The stored secret %s of %s doesn't open; GRAI won't use it. Enter it again.", r.field, t.ownerText(r.ownerID))})
					continue
				}
				ct, err := s.vault.EncryptSecretFor(t.owner(r.ownerID), r.field, r.version, pt)
				vault.ZeroBytes(pt)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE `+t.table+` SET ciphertext=? WHERE id=?`, ct, r.id); err != nil {
					return err
				}
				moved++
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO meta(key, value, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			secretsAADMetaKey, secretsAADv2, s.now().UnixMilli()); err != nil {
			return err
		}
		if moved == 0 && len(problems) == 0 {
			return nil
		}
		details, err := json.Marshal(map[string]any{"reencrypted": moved, "problems": problems})
		if err != nil {
			return err
		}
		reason := fmt.Sprintf("%d stored secret(s) bound to their connection and field", moved)
		if len(problems) > 0 {
			reason += fmt.Sprintf("; %d left unusable: %s", len(problems), problems[0].Text)
		}
		return s.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			What:        "secrets-reencrypted",
			Subject:     "secrets",
			ChangeTo:    secretsAADv2,
			Reason:      reason,
			ByActor:     "grai",
			DetailsJSON: details,
		})
	}
}
