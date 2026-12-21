package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/vault"
)

// The registry is the list of protected rows GRAI wrote last: for each row a
// key, a tag that changes with every write (the row MAC, or a hash of a stored
// secret's ciphertext) and an owner, used when a row goes with the row that
// owns it. GRAI keeps the trusted copy in memory, the table integrity_rows in
// grai.db and the recorded registry file next to its outside record; the
// integrity head holds its count and digest. A row whose tag differs from its
// entry is stale (an older copy put back), a row without an entry wasn't
// written by GRAI, and an entry without its row was removed outside GRAI.

// ErrRowChanged reports a protected row that was changed, replaced or removed
// outside GRAI: GRAI neither uses it nor builds a new row on it.
var ErrRowChanged = errors.New("store: changed outside GRAI")

// ErrSecretChanged reports a stored secret that isn't the one GRAI stored last
// for its slot (an older ciphertext put back, for example the password the
// person replaced): GRAI won't use it.
var ErrSecretChanged = errors.New("store: the stored secret was changed outside GRAI")

func rowChanged(kind, name string) error {
	if name == "" {
		return fmt.Errorf("%w: %s", ErrRowChanged, kind)
	}
	return fmt.Errorf("%w: %s %s", ErrRowChanged, kind, name)
}

type regEntry struct {
	Tag   string
	Owner string
}

const (
	keyEndpoint    = "endpoint/"
	keyConnection  = "connection/"
	keyToolPair    = "tool_pair/"
	keyClientGrant = "client_grant/"
	keySecret      = "secret/"
	keyDraft       = "draft/"
	keyDraftSecret = "draft_secret/"
)

// Key and owner parts are escaped, so that no two rows share a key or an owner
// (S11): an escaped part has no "/" and no space.
func keyPart(s string) string { return url.PathEscape(s) }

func endpointKey(id string) string    { return keyEndpoint + keyPart(id) }
func connectionKey(id string) string  { return keyConnection + keyPart(id) }
func toolPairKey(id string) string    { return keyToolPair + keyPart(id) }
func clientGrantKey(id string) string { return keyClientGrant + keyPart(id) }
func secretKey(connID, field string) string {
	return keySecret + keyPart(connID) + "/" + keyPart(field)
}
func draftKey(id string) string { return keyDraft + keyPart(id) }
func draftSecretKey(draftID, field string) string {
	return keyDraftSecret + keyPart(draftID) + "/" + keyPart(field)
}

func toolPairOwner(endpointID, connectionID string) string {
	return keyPart(endpointID) + " " + keyPart(connectionID)
}

func clientGrantOwner(endpointID, clientName string) string {
	return keyPart(endpointID) + " " + keyPart(foldClientName(clientName))
}

// secretOwner is the owner of a stored secret: its connection or draft.
func secretOwner(id string) string { return keyPart(id) }

// foldClientName folds case the way client names are matched (EqualFold).
func foldClientName(name string) string { return strings.ToLower(strings.ToUpper(name)) }

// secretTag pins one ciphertext of a slot: an older ciphertext of the same slot
// opens, but its tag differs.
func secretTag(version int, ciphertext []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "v%d\n", version)
	h.Write(ciphertext)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// regView answers registry lookups.
type regView interface {
	entry(key string) (regEntry, bool)
}

// trustedView is the committed registry. It is used only while the caller
// holds integrity.stateMu (store.view) or the writer lock.
type trustedView struct{ in *integrity }

func (t trustedView) entry(key string) (regEntry, bool) {
	e, ok := t.in.reg[key]
	return e, ok
}

// entry looks a key up in the transaction's staged view: its own changes over
// the committed registry, which can't change while the transaction holds the
// writer lock.
func (st *integStage) entry(key string) (regEntry, bool) {
	if e, ok := st.reg[key]; ok {
		if e == nil {
			return regEntry{}, false
		}
		return *e, true
	}
	e, ok := st.in.reg[key]
	return e, ok
}

func stale(v regView, key, tag, owner string) bool {
	e, ok := v.entry(key)
	return !ok || e.Tag != tag || e.Owner != owner
}

// put stages a protected row GRAI wrote. Registry changes make the
// transaction security-relevant: its head reaches the outside record (with
// the recorded registry) before WithTx returns.
func (st *integStage) put(key, tag, owner string) {
	if st.reg == nil {
		st.reg = map[string]*regEntry{}
	}
	st.reg[key] = &regEntry{Tag: tag, Owner: owner}
	st.regChanged, st.changed, st.sync = true, true, true
}

// del stages a protected row GRAI removed.
func (st *integStage) del(key string) {
	if st.reg == nil {
		st.reg = map[string]*regEntry{}
	}
	st.reg[key] = nil
	st.regChanged, st.changed, st.sync = true, true, true
}

// delWhere stages the removal of every entry that match selects, for rows that
// go with the row owning them (SQLite cascades), including entries whose rows
// were already removed outside GRAI.
func (st *integStage) delWhere(match func(key string, e regEntry) bool) {
	var keys []string
	for k := range st.in.reg {
		if e, ok := st.entry(k); ok && match(k, e) {
			keys = append(keys, k)
		}
	}
	for k, e := range st.reg {
		if e != nil && match(k, *e) {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		st.del(k)
	}
}

// delConnectionRows stages the removal of a connection with its tool pairs and
// stored secrets.
func (st *integStage) delConnectionRows(connID string) {
	st.del(connectionKey(connID))
	conn := keyPart(connID)
	st.delWhere(func(k string, e regEntry) bool {
		return (strings.HasPrefix(k, keyToolPair) && strings.HasSuffix(e.Owner, " "+conn)) ||
			(strings.HasPrefix(k, keySecret) && e.Owner == conn)
	})
}

// delEndpointRows stages the removal of an endpoint with its tool pairs and
// client grants.
func (st *integStage) delEndpointRows(endpointID string) {
	st.del(endpointKey(endpointID))
	ep := keyPart(endpointID)
	st.delWhere(func(k string, e regEntry) bool {
		return (strings.HasPrefix(k, keyToolPair) || strings.HasPrefix(k, keyClientGrant)) &&
			strings.HasPrefix(e.Owner, ep+" ")
	})
}

// delDraftRows stages the removal of a draft's secrets, and of the draft
// itself when withDraft is set.
func (st *integStage) delDraftRows(draftID string, withDraft bool) {
	if withDraft {
		st.del(draftKey(draftID))
	}
	draft := keyPart(draftID)
	st.delWhere(func(k string, e regEntry) bool {
		return strings.HasPrefix(k, keyDraftSecret) && e.Owner == draft
	})
}

// replaceRegistry stages reg as the whole registry; the table is written
// anew.
func (st *integStage) replaceRegistry(reg map[string]regEntry) {
	for k := range st.merged() {
		if _, ok := reg[k]; !ok {
			st.del(k)
		}
	}
	for k, e := range reg {
		st.put(k, e.Tag, e.Owner)
	}
	st.regRewrite = true
}

// merged returns the registry with the staged changes applied.
func (st *integStage) merged() map[string]regEntry {
	out := make(map[string]regEntry, len(st.in.reg)+len(st.reg))
	for k, e := range st.in.reg {
		out[k] = e
	}
	for k, e := range st.reg {
		if e == nil {
			delete(out, k)
		} else {
			out[k] = *e
		}
	}
	return out
}

// registryDigest is the count and SHA-256 of the canonical JSON list of
// [key, tag, owner] tuples sorted by key (S11: no two registries share a
// serialization). It also returns that list.
func registryDigest(reg map[string]regEntry) (rowsDigest, []byte, error) {
	keys := make([]string, 0, len(reg))
	for k := range reg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tuples := make([]any, 0, len(keys))
	for _, k := range keys {
		e := reg[k]
		tuples = append(tuples, []string{k, e.Tag, e.Owner})
	}
	b, err := canonical.Marshal(tuples)
	if err != nil {
		return rowsDigest{}, nil, err
	}
	sum := sha256.Sum256(b)
	return rowsDigest{N: len(keys), SHA: hex.EncodeToString(sum[:])}, b, nil
}

func loadRegistryTable(ctx context.Context, q queryer) (map[string]regEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, tag, owner FROM integrity_rows`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reg := map[string]regEntry{}
	for rows.Next() {
		var k string
		var e regEntry
		if err := rows.Scan(&k, &e.Tag, &e.Owner); err != nil {
			return nil, err
		}
		reg[k] = e
	}
	return reg, rows.Err()
}

// writeRegistryChanges applies staged changes to integrity_rows.
func writeRegistryChanges(ctx context.Context, tx *sql.Tx, changes map[string]*regEntry) error {
	for k, e := range changes {
		if e == nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM integrity_rows WHERE key = ?`, k); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO integrity_rows(key, tag, owner) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET tag = excluded.tag, owner = excluded.owner`,
			k, e.Tag, e.Owner); err != nil {
			return err
		}
	}
	return nil
}

// rewriteRegistryTable replaces integrity_rows with reg.
func rewriteRegistryTable(ctx context.Context, tx *sql.Tx, reg map[string]regEntry) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM integrity_rows`); err != nil {
		return err
	}
	for k, e := range reg {
		if _, err := tx.ExecContext(ctx, `INSERT INTO integrity_rows(key, tag, owner) VALUES (?, ?, ?)`, k, e.Tag, e.Owner); err != nil {
			return err
		}
	}
	return nil
}

// The recorded registry file holds the tuple list of a head; the head's rows
// digest, which the MAC'd outside record carries, authenticates it.
type registryFile struct {
	V     int             `json:"v"`
	Vault string          `json:"vault"`
	Seq   int64           `json:"seq"`
	Rows  json.RawMessage `json:"rows"`
}

func encodeRegistryFile(vaultID string, seq int64, tuples []byte) ([]byte, error) {
	return canonical.Marshal(map[string]any{
		"v":     integrityHeadVersion,
		"vault": vaultID,
		"seq":   seq,
		"rows":  json.RawMessage(tuples),
	})
}

// decodeRegistryFile parses a recorded registry and returns it with its digest.
func decodeRegistryFile(v *vault.Vault, b []byte) (map[string]regEntry, rowsDigest, error) {
	var f registryFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, rowsDigest{}, err
	}
	if f.V != integrityHeadVersion || f.Vault != v.Keyring().VaultID {
		return nil, rowsDigest{}, errors.New("the recorded registry belongs to another vault or format")
	}
	var tuples [][]string
	if err := json.Unmarshal(f.Rows, &tuples); err != nil {
		return nil, rowsDigest{}, err
	}
	reg := make(map[string]regEntry, len(tuples))
	for _, t := range tuples {
		if len(t) != 3 {
			return nil, rowsDigest{}, errors.New("the recorded registry has a malformed entry")
		}
		reg[t[0]] = regEntry{Tag: t[1], Owner: t[2]}
	}
	d, _, err := registryDigest(reg)
	if err != nil {
		return nil, rowsDigest{}, err
	}
	if d.N != len(tuples) {
		return nil, rowsDigest{}, errors.New("the recorded registry repeats a key")
	}
	return reg, d, nil
}

// hasControlChars reports characters that make names ambiguous in texts and
// lists: control and format characters, line and paragraph separators.
func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return true
		}
	}
	return false
}

// ── Checking the protected rows against the registry ────────────────────────────────────────────

// protectedRow is a row of a protected table as the registry check sees it.
type protectedRow struct {
	table, key, tag, owner, name string
	// macOK: the row's MAC verifies (stored secrets have no MAC; their tag is
	// the hash of the ciphertext).
	macOK bool
	// id is the row's id (for a secret its owner); row is the row read
	// (Endpoint, Connection, ToolPair, ClientGrant, ConnectionDraft or
	// storedSecret), for the review and Accept.
	id  string
	row any
}

// storedSecret is a row of secrets or draft_secrets as the review sees it.
type storedSecret struct {
	Owner, OwnerName, Field string
	Version                 int
}

// protectedTables names the protected tables, their key prefixes and how the
// alarms count their rows.
var protectedTables = []struct{ table, prefix, one, many string }{
	{"endpoints", keyEndpoint, "endpoint", "endpoints"},
	{"connections", keyConnection, "connection", "connections"},
	{"tool_pairs", keyToolPair, "tool setting", "tool settings"},
	{"client_grants", keyClientGrant, "client access record", "client access records"},
	{"connection_drafts", keyDraft, "connection draft", "connection drafts"},
	{"secrets", keySecret, "stored secret", "stored secrets"},
	{"draft_secrets", keyDraftSecret, "draft secret", "draft secrets"},
}

func tableOfKey(key string) (table, id string) {
	for _, t := range protectedTables {
		if strings.HasPrefix(key, t.prefix) {
			id, err := url.PathUnescape(strings.ReplaceAll(strings.TrimPrefix(key, t.prefix), "/", "%2F"))
			if err != nil {
				id = strings.TrimPrefix(key, t.prefix)
			}
			return t.table, id
		}
	}
	return "", key
}

func eachRow(ctx context.Context, q queryer, query string, fn func(*sql.Rows) error) error {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// readProtectedRows reads every protected row with its key, tag, owner and
// whether its MAC verifies.
func (s *Store) readProtectedRows(ctx context.Context, q queryer) ([]protectedRow, error) {
	var out []protectedRow
	connNames := map[string]string{}
	draftNames := map[string]string{}
	nameOf := func(names map[string]string, id string) string {
		if n, ok := names[id]; ok {
			return n
		}
		return id
	}
	err := eachRow(ctx, q, `SELECT `+endpointCols+` FROM endpoints`, func(r *sql.Rows) error {
		e, err := scanEndpoint(r)
		if err != nil {
			return err
		}
		out = append(out, protectedRow{table: "endpoints", key: endpointKey(e.ID), tag: e.RowMAC, name: e.Slug,
			macOK: verifyEndpointMAC(s.vault, e, purposeEndpoint), id: e.ID, row: e})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT `+connectionCols+` FROM connections`, func(r *sql.Rows) error {
		c, err := scanConnection(r)
		if err != nil {
			return err
		}
		connNames[c.ID] = c.Name
		out = append(out, protectedRow{table: "connections", key: connectionKey(c.ID), tag: c.RowMAC, name: c.Name,
			macOK: verifyConnectionMAC(s.vault, c, purposeConnection), id: c.ID, row: c})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT `+toolPairCols+` FROM tool_pairs`, func(r *sql.Rows) error {
		p, err := scanToolPair(r)
		if err != nil {
			return err
		}
		out = append(out, protectedRow{table: "tool_pairs", key: toolPairKey(p.ID), tag: p.RowMAC, owner: toolPairOwner(p.EndpointID, p.ConnectionID),
			name: p.ToolName + " on " + nameOf(connNames, p.ConnectionID), macOK: verifyToolPairMAC(s.vault, p, purposeToolPair), id: p.ID, row: p})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT `+clientGrantCols+` FROM client_grants`, func(r *sql.Rows) error {
		g, err := scanClientGrant(r)
		if err != nil {
			return err
		}
		out = append(out, protectedRow{table: "client_grants", key: clientGrantKey(g.ID), tag: g.RowMAC, owner: clientGrantOwner(g.EndpointID, g.ClientName),
			name: g.ClientName, macOK: VerifyClientGrant(s.vault, g), id: g.ID, row: g})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachRow(ctx, q, `SELECT `+draftCols+` FROM connection_drafts`, func(r *sql.Rows) error {
		d, err := scanDraft(r)
		if err != nil {
			return err
		}
		draftNames[d.ID] = d.Name
		out = append(out, protectedRow{table: "connection_drafts", key: draftKey(d.ID), tag: d.RowMAC, name: d.Name,
			macOK: VerifyConnectionDraft(s.vault, d), id: d.ID, row: d})
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, t := range []struct {
		table, owner string
		key          func(owner, field string) string
		names        map[string]string
		of           string
	}{
		{"secrets", "connection_id", secretKey, connNames, ""},
		{"draft_secrets", "draft_id", draftSecretKey, draftNames, "draft "},
	} {
		err = eachRow(ctx, q, `SELECT `+t.owner+`, field, version, ciphertext FROM `+t.table, func(r *sql.Rows) error {
			var owner, field string
			var version int
			var ct []byte
			if err := r.Scan(&owner, &field, &version, &ct); err != nil {
				return err
			}
			ownerName := nameOf(t.names, owner)
			out = append(out, protectedRow{table: t.table, key: t.key(owner, field), tag: secretTag(version, ct), owner: secretOwner(owner),
				name: field + " of " + t.of + ownerName, macOK: true, id: owner,
				row: storedSecret{Owner: owner, OwnerName: ownerName, Field: field, Version: version}})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// rowFinding is what the registry check found in one table.
type rowFinding struct {
	kind, table string
	keys, names []string
}

// classifyRows compares the rows with the registry: a row without an entry
// wasn't written by GRAI, a row whose tag or owner differs or whose MAC fails
// was changed, and an entry without its row was removed.
func classifyRows(rows []protectedRow, reg map[string]regEntry) []rowFinding {
	found := make(map[string]bool, len(rows))
	byKind := map[[2]string]*rowFinding{}
	add := func(kind, table, key, name string) {
		f := byKind[[2]string{kind, table}]
		if f == nil {
			f = &rowFinding{kind: kind, table: table}
			byKind[[2]string{kind, table}] = f
		}
		f.keys = append(f.keys, key)
		f.names = append(f.names, name)
	}
	for _, r := range rows {
		found[r.key] = true
		e, ok := reg[r.key]
		switch {
		case !ok:
			add(AlarmRowsAdded, r.table, r.key, r.name)
		case e.Tag != r.tag || e.Owner != r.owner || !r.macOK:
			add(AlarmRowsChanged, r.table, r.key, r.name)
		}
	}
	for k := range reg {
		if !found[k] {
			table, id := tableOfKey(k)
			add(AlarmRowsRemoved, table, k, id)
		}
	}
	out := make([]rowFinding, 0, len(byKind))
	for _, f := range byKind {
		sort.Sort(byKey{f})
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].table < out[j].table
	})
	return out
}

type byKey struct{ f *rowFinding }

func (b byKey) Len() int           { return len(b.f.keys) }
func (b byKey) Less(i, j int) bool { return b.f.keys[i] < b.f.keys[j] }
func (b byKey) Swap(i, j int) {
	b.f.keys[i], b.f.keys[j] = b.f.keys[j], b.f.keys[i]
	b.f.names[i], b.f.names[j] = b.f.names[j], b.f.names[i]
}

// rowAlarmText describes a finding for the person.
func rowAlarmText(f rowFinding) string {
	one, many := f.table, f.table
	for _, t := range protectedTables {
		if t.table == f.table {
			one, many = t.one, t.many
		}
	}
	n := len(f.names)
	what := fmt.Sprintf("%d %s", n, many)
	verb, them := "were", "them"
	if n == 1 {
		what, verb, them = "1 "+one, "was", "it"
	}
	list := strings.Join(f.names, ", ")
	if n > 5 {
		list = strings.Join(f.names[:5], ", ") + fmt.Sprintf(" and %d more", n-5)
	}
	switch f.kind {
	case AlarmRowsChanged:
		return fmt.Sprintf("%s in grai.db %s changed outside GRAI (%s); GRAI won't use %s until you save %s again in GRAI or accept.", what, verb, list, them, them)
	case AlarmRowsAdded:
		return fmt.Sprintf("%s in grai.db %s not written by GRAI (%s); GRAI won't use %s unless you accept.", what, verb, list, them)
	default:
		return fmt.Sprintf("%s that GRAI wrote %s removed from grai.db outside GRAI (%s).", what, verb, list)
	}
}

// checkProtectedRows compares the protected rows with the registry the stage
// sees and keeps what it finds as alarms, one per kind and table. An alarm
// stays until the person accepts; it is replaced when what GRAI finds in its
// table changes.
func (s *Store) checkProtectedRows(ctx context.Context, q queryer, st *integStage, nowMs int64) error {
	rows, err := s.readProtectedRows(ctx, q)
	if err != nil {
		return err
	}
	for _, f := range classifyRows(rows, st.merged()) {
		st.replaceAlarm(f.kind, f.table, strings.Join(f.keys, "\n"), rowAlarmText(f), nowMs)
	}
	return nil
}

// recreateDefaultEndpoint creates the default endpoint again, turned off and
// read-only, when it is missing from a database GRAI already protects (M7):
// it was removed outside GRAI, and the defaults it had at the first start
// must not come back unseen. The person reviews it and turns it on in GRAI.
func (s *Store) recreateDefaultEndpoint(ctx context.Context) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		nowMs := s.now().UnixMilli()
		ep := Endpoint{
			ID:         DefaultEndpointID,
			Slug:       DefaultEndpointSlug,
			Name:       "Default",
			ReadOnly:   true,
			Enabled:    false,
			LimitsJSON: json.RawMessage(`{}`),
			CreatedAt:  nowMs,
			UpdatedAt:  nowMs,
		}
		if err := SignEndpoint(s.vault, &ep); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO endpoints(id, slug, name, env, read_only, enabled, limits_json, created_at, updated_at, row_mac)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
			ep.ID, ep.Slug, ep.Name, ep.Env, boolInt(ep.ReadOnly), boolInt(ep.Enabled), string(ep.LimitsJSON),
			ep.CreatedAt, ep.UpdatedAt, ep.RowMAC)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Its id is taken by a row under another slug, changed outside GRAI;
			// the row check reports that row and GRAI refuses it.
			st.addAlarm(AlarmDefaultEndpoint, "renamed",
				"The default endpoint is missing: its row was changed outside GRAI. Review it in GRAI.", nowMs)
			return nil
		}
		st.put(endpointKey(ep.ID), ep.RowMAC, "")
		st.addAlarm(AlarmDefaultEndpoint, fmt.Sprintf("removed %d", nowMs),
			"The default endpoint was removed outside GRAI. GRAI created it again turned off and read-only; review it in GRAI and turn it on.", nowMs)
		return nil
	})
}
