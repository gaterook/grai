# Vault format 2

## Upgrading and recovering a home

Update all installed GRAI copies. Keep the original GRAI home path and OS
user account. Start the updated GRAI with the original keystore unlocked.
The first writable open under the engine lock upgrades the keyring. A
read-only open leaves it alone. The database upgrade preserves existing
connections and encrypted secrets that still verify.

On macOS with Developer ID and on Linux with Secret Service, GRAI copies
the key and integrity record into `com.gaterook.grai.vault.v2`. It verifies
both writes and saves the new keyring before deleting the matching old
key. A matching plaintext `vault/master.key` is overwritten and removed.
GRAI removes `vault/integrity-record.json` only when it matches the OS copy.
The registry stays in the home. The OS key belongs to the resolved home
path. Copying that directory to another path does not transfer the key.

On Windows with DPAPI and in file mode the integrity record stays in the
home. Restoring both the record and database together can go unnoticed.
Programs with access to the master key, including some same-user programs
on these systems and on Linux, can also write valid records.

If a move is interrupted, leave the files and OS entries in place, unlock
the original keystore and restart the updated GRAI at the original path.
The retry checks the old key against the new one and finishes cleanup.
The temporary `vault/keyring.pending` holds metadata only and also permits
recovery of an interrupted first launch. Complete an interrupted upgrade
before purging the old home. A failed write may leave an unused record in the keystore.
GRAI never reuses a record whose creation it could not verify.

If the home was moved, return it to its original location. For missing or
mismatched keys, restore the original vault, database and corresponding OS
entries from a trusted backup. A missing or unreadable external record
pauses recording and requires restoration of the matching item. Changing
`GRAI_KEYSTORE` or accepting a database cannot repair a vault identity
mismatch. If recovery is impossible, preserve the damaged home and set up
a separate home with new credentials.

## Pre-release checks for the release owner

Use disposable user profiles, temporary GRAI homes and synthetic secrets.
Exercise a Developer ID macOS build and an unlocked Linux Secret Service
session. Repeat the record checks with both providers.

- Upgrade a legacy OS-backed vault in place. Check that the old service
  lost its key, the new service has two items, a saved secret opens and
  the older release refuses the new format before changing the home.
- Replace the app with an updated copy. Read and change a saved connection.
  Confirm that no password or authorization prompt appears.
- With an instrumented build, simulate a duplicate record at creation.
  Check that GRAI refuses the move and leaves the existing item alone.
- Lock the keystore during startup and during an update. Confirm there
  is no prompt or fallback key and that a failed record write is reported.
  Unlock and retry. Interrupt the move before and after keyring publication.
- Check whether a separate program can remove or replace the test record
  without a prompt. Verify that GRAI holds when it cannot authenticate the
  record. Check that a copied home cannot read or purge the original key.
