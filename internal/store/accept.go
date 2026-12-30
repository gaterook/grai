package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/vault"
)

// Review and Accept (design 3.5 with the critics' M6, S2, S7 and S8): the
// person reviews what GRAI found in the page, and Accept makes the records
// GRAI's again. Callers offer both to the person in the page only.

var (
	// ErrReviewChanged: what GRAI finds changed since the person loaded the
	// review (S7). Nothing was accepted.
	ErrReviewChanged = errors.New("store: new problems appeared; review them again")
	// ErrVaultChanged: GRAI's records were written with another vault key.
	// Accept never signs them with this one.
	ErrVaultChanged = errors.New("store: GRAI's records were written with another vault key")
	// ErrRecordUnreadable: GRAI can't read its outside record yet, so it
	// can't tell what changed; the hold ends by itself once it can.
	ErrRecordUnreadable = errors.New("store: GRAI can't read its outside record yet; accept once it can")
	// ErrNothingToAccept: there is no hold, no alarm and no changed row.
	ErrNothingToAccept = errors.New("store: there is nothing to accept")
)

// Review row states.
const (
	// ReviewChanged: GRAI wrote the row, and it was changed outside GRAI, or
	// an older copy of it is back.
	ReviewChanged = "changed"
	// ReviewAdded: GRAI didn't write the row.
	ReviewAdded = "added"
	// ReviewRemoved: GRAI wrote the row, and it is gone.
	ReviewRemoved = "removed"
	// ReviewListed: in a hold where GRAI can't tell which rows changed, every
	// endpoint and connection, and each tool setting Accept moves to Ask
	// first (M6).
	ReviewListed = "listed"
)

// What Accept does with a review row.
const (
	// AcceptSign: the row is signed as the review shows it.
	AcceptSign = "sign"
	// AcceptAskFirst: the tool setting goes to Ask first (Off stays Off),
	// without a temporary bypass; its limits stay (S2).
	AcceptAskFirst = "ask_first"
	// AcceptReviewAgain: as AcceptAskFirst, for an external tool whose
	// reviewed definition GRAI can't trust: it is reviewed again against its
	// server, or turned off until it can be (S2).
	AcceptReviewAgain = "review_again"
	// AcceptDelete: the row goes; a secret is asked for again (S8), a draft
	// is made again.
	AcceptDelete = "delete"
	// AcceptForget: GRAI forgets the removed row.
	AcceptForget = "forget"
	// AcceptRecreateOff: the default endpoint comes back turned off and
	// read-only (M7).
	AcceptRecreateOff = "recreate_off"
	// AcceptKeep: kept as it is.
	AcceptKeep = "keep"
)

// ReviewRow is a protected row the person reviews before Accept.
type ReviewRow struct {
	Table  string         `json:"table"`
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	State  string         `json:"state"`
	Accept string         `json:"accept"`
	Values map[string]any `json:"values,omitempty"`
	key    string
	// tag is the row MAC (or a secret's tag) Accept writes over; content
	// also covers what the row says, for the token.
	tag, content string
	row          any
}

// IntegrityReview is what the page shows before Accept.
type IntegrityReview struct {
	Status IntegrityStatus `json:"status"`
	// Localized: GRAI knows which rows changed. In holds where it can't tell
	// (M6), Accept also moves every Bypass, temporary bypass and Read-only
	// external tool to Ask first, and Rows lists every endpoint and
	// connection.
	Localized bool        `json:"localized"`
	Rows      []ReviewRow `json:"rows"`
	// Token covers the hold, the alarms and each row with its tag (and, in a
	// hold where GRAI can't tell what changed, every protected row). Accept
	// needs the token of the review the person saw.
	Token string `json:"token"`
}

// AcceptRequest is the person's Accept.
type AcceptRequest struct {
	Token string
	// Actor is who accepted, for the setup change row.
	Actor string
	// Reviews are external tools reviewed again against their server, by
	// tool pair id, for the rows marked AcceptReviewAgain (S2).
	Reviews map[string]ToolReview
}

// ToolReview is an external tool's definition as its server reports it now.
type ToolReview struct {
	DefinitionHash         string
	ReviewedDefinitionJSON string
}

// AcceptResult says what Accept did.
type AcceptResult struct {
	Problems  []string `json:"problems"`
	Signed    []string `json:"signed,omitempty"`
	AskFirst  []string `json:"askFirst,omitempty"`
	TurnedOff []string `json:"turnedOff,omitempty"`
	Deleted   []string `json:"deleted,omitempty"`
	Forgotten []string `json:"forgotten,omitempty"`
	Created   []string `json:"created,omitempty"`
	// Text is the summary for the person.
	Text string `json:"text"`
	// secrets and drafts deleted, for Text.
	secrets []string
	drafts  int
}

// unlocalizedHold says whether GRAI can't tell which rows changed in a hold
// (M6). Another GRAI's writes are known: the registry in memory is GRAI's.
func unlocalizedHold(h *IntegrityHold) bool {
	if h == nil {
		return false
	}
	switch h.Kind {
	case HoldRollback, HoldReplaced, HoldHeadMissing, HoldRecordMissing, HoldRecordInvalid, HoldRegistryChanged:
		return true
	}
	return false
}

// askFirstAtLeast is the stricter of m and Ask first: Off stays Off, any
// other mode (an unknown one too) becomes Ask first.
func askFirstAtLeast(m string) string {
	if m == string(gpp.ModeOff) {
		return m
	}
	return string(gpp.ModeApproval)
}

// holdReset moves a mode that lets a call run without the person to Ask
// first (M6): Bypass, Read-only of an external tool (its calls count as
// reads), and modes GRAI doesn't know.
func holdReset(m string, external bool) string {
	switch gpp.Mode(m) {
	case gpp.ModeOff, gpp.ModeApproval:
		return m
	case gpp.ModeReadOnly:
		if !external {
			return m
		}
	}
	return string(gpp.ModeApproval)
}

func pairNeedsHoldReset(p ToolPair, external bool) bool {
	return p.TempBypassUntil != nil || holdReset(p.Mode, external) != p.Mode ||
		(p.ProdMode != "" && holdReset(p.ProdMode, external) != p.ProdMode)
}

func jsonValue(raw json.RawMessage) any {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	return v
}

// validObject is raw when it is a JSON object, else {}: Accept doesn't sign
// what GRAI can't read.
func validObject(raw json.RawMessage) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

// IntegrityReview returns what GRAI found for the person to review. Callers
// run CheckIntegrity first, so that the alarms are up to date.
func (s *Store) IntegrityReview(ctx context.Context) (IntegrityReview, error) {
	var rev IntegrityReview
	err := s.view(ctx, func(q queryer, _ regView) error {
		var err error
		rev, err = s.buildReview(ctx, q, s.integ.head, s.integ.reg)
		return err
	})
	if err != nil {
		return IntegrityReview{}, err
	}
	rev.Status = s.IntegrityStatus()
	return rev, nil
}

// buildReview compares the rows with the registry reg under head h.
func (s *Store) buildReview(ctx context.Context, q queryer, h integrityHead, reg map[string]regEntry) (IntegrityReview, error) {
	rows, err := s.readProtectedRows(ctx, q)
	if err != nil {
		return IntegrityReview{}, err
	}
	rev := IntegrityReview{Localized: !unlocalizedHold(h.Hold), Rows: []ReviewRow{}}
	slugs := map[string]string{}
	conns := map[string]Connection{}
	for _, r := range rows {
		switch row := r.row.(type) {
		case Endpoint:
			slugs[row.ID] = row.Slug
		case Connection:
			conns[row.ID] = row
		}
	}
	seen := make(map[string]bool, len(rows))
	all := make([][2]string, 0, len(rows))
	for _, r := range rows {
		seen[r.key] = true
		content := contentTag(r)
		all = append(all, [2]string{r.key, content})
		e, ok := reg[r.key]
		state := ""
		switch {
		case !ok:
			state = ReviewAdded
		case e.Tag != r.tag || e.Owner != r.owner || !r.macOK:
			state = ReviewChanged
		}
		action := ""
		switch r.table {
		case "endpoints", "connections":
			if state != "" {
				action = AcceptSign
			} else if !rev.Localized {
				state, action = ReviewListed, AcceptKeep
			}
		case "client_grants":
			if state != "" {
				action = AcceptSign
			}
		case "tool_pairs":
			p := r.row.(ToolPair)
			switch {
			case state != "" && !r.macOK && p.ReviewedDefinitionJSON != "":
				action = AcceptReviewAgain
			case state != "":
				action = AcceptAskFirst
			case !rev.Localized && pairNeedsHoldReset(p, conns[p.ConnectionID].Type == "mcp-server"):
				state, action = ReviewListed, AcceptAskFirst
			}
		default:
			if state != "" {
				action = AcceptDelete
			}
		}
		if state == "" {
			continue
		}
		rev.Rows = append(rev.Rows, ReviewRow{Table: r.table, ID: r.id, Name: r.name, State: state, Accept: action,
			Values: reviewValues(r.row, slugs, conns), key: r.key, tag: r.tag, content: content, row: r.row})
	}
	for k := range reg {
		if seen[k] {
			continue
		}
		table, id := tableOfKey(k)
		action := AcceptForget
		if k == endpointKey(DefaultEndpointID) {
			action = AcceptRecreateOff
		}
		rev.Rows = append(rev.Rows, ReviewRow{Table: table, ID: id, Name: id, State: ReviewRemoved, Accept: action, key: k})
	}
	order := map[string]int{}
	for i, t := range protectedTables {
		order[t.table] = i
	}
	sort.Slice(rev.Rows, func(i, j int) bool {
		a, b := rev.Rows[i], rev.Rows[j]
		if a.Table != b.Table {
			return order[a.Table] < order[b.Table]
		}
		return a.key < b.key
	})
	rev.Token, err = reviewToken(h, rev, all)
	return rev, err
}

func reviewValues(row any, slugs map[string]string, conns map[string]Connection) map[string]any {
	connName := func(id string) string {
		if c, ok := conns[id]; ok {
			return c.Name
		}
		return id
	}
	slug := func(id string) string {
		if s, ok := slugs[id]; ok {
			return s
		}
		return id
	}
	switch r := row.(type) {
	case Endpoint:
		return map[string]any{"slug": r.Slug, "name": r.Name, "env": r.Env, "enabled": r.Enabled, "readOnly": r.ReadOnly, "limits": jsonValue(r.LimitsJSON)}
	case Connection:
		return map[string]any{"name": r.Name, "type": r.Type, "env": r.Env, "enabled": r.Enabled, "config": jsonValue(r.ConfigJSON)}
	case ToolPair:
		v := map[string]any{"endpoint": slug(r.EndpointID), "connection": connName(r.ConnectionID), "tool": r.ToolName,
			"mode": r.Mode, "prodMode": r.ProdMode, "limits": jsonValue(r.LimitsJSON)}
		if r.TempBypassUntil != nil {
			v["tempBypassUntil"] = *r.TempBypassUntil
		}
		return v
	case ClientGrant:
		return map[string]any{"client": r.ClientName, "endpoint": slug(r.EndpointID), "status": r.Status}
	case ConnectionDraft:
		return map[string]any{"name": r.Name, "type": r.Type, "env": r.Env, "expiresAt": r.ExpiresAt}
	case storedSecret:
		return map[string]any{"owner": r.OwnerName, "field": r.Field, "version": r.Version}
	}
	return nil
}

// contentTag covers what a row says, not only its MAC: a row whose MAC fails
// can change again while it keeps the same MAC.
func contentTag(r protectedRow) string {
	var payload []byte
	var err error
	switch row := r.row.(type) {
	case Endpoint:
		payload, err = endpointMACPayload(row)
	case Connection:
		payload, err = connectionMACPayload(row)
	case ToolPair:
		payload, err = toolPairMACPayload(row)
	case ClientGrant:
		payload, err = clientGrantMACPayload(row)
	default:
		return r.tag
	}
	if err != nil {
		return r.tag
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]) + " " + r.tag
}

// reviewToken binds a review to what it showed (S7).
func reviewToken(h integrityHead, rev IntegrityReview, all [][2]string) (string, error) {
	var hold any
	if h.Hold != nil {
		hold = []any{h.Hold.Kind, h.Hold.Since}
	}
	alarms := make([]string, 0, len(h.Alarms))
	for _, a := range h.Alarms {
		alarms = append(alarms, a.ID)
	}
	sort.Strings(alarms)
	rows := make([]any, 0, len(rev.Rows))
	for _, r := range rev.Rows {
		rows = append(rows, []string{r.key, r.State, r.Accept, r.content})
	}
	doc := map[string]any{"v": 1, "vault": h.Vault, "hold": hold, "alarms": alarms, "dropped": h.AlarmsDropped,
		"localized": rev.Localized, "rows": rows}
	if !rev.Localized {
		sort.Slice(all, func(i, j int) bool { return all[i][0] < all[j][0] })
		every := make([]any, 0, len(all))
		for _, r := range all {
			every = append(every, []string{r[0], r[1]})
		}
		doc["all"] = every
	}
	b, err := canonical.Marshal(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// AcceptIntegrity makes the records GRAI's again after the person reviewed
// them (design 3.5): in one transaction it applies each review row's Accept
// action, rebuilds the registry from the rows, clears the hold and the
// alarms, starts a new audit baseline and logs integrity-accepted; then it
// writes the outside record before it returns. It refuses when the review
// changed since the person loaded it (S7), when GRAI's records name another
// vault key, and while the outside record can't be read.
func (s *Store) AcceptIntegrity(ctx context.Context, req AcceptRequest) (AcceptResult, error) {
	// Problems GRAI finds now become alarms first: an Accept never covers
	// what the person didn't see.
	if _, err := s.CheckIntegrity(ctx); err != nil && !errors.Is(err, ErrRecordNotSaved) {
		return AcceptResult{}, err
	}
	var res AcceptResult
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res = AcceptResult{}
		in := s.integ
		st := in.cur
		nowMs := s.now().UnixMilli()
		if in.startupDB != nil || (st.head.Hold != nil && st.head.Hold.Kind == HoldRecordUnavailable) {
			return ErrRecordUnreadable
		}
		for _, a := range st.head.Alarms {
			if a.Kind == AlarmVaultChanged {
				return fmt.Errorf("%w: %s", ErrVaultChanged, a.Text)
			}
		}
		recSeq, err := s.recordSeqForAccept()
		if err != nil {
			return err
		}
		rev, err := s.buildReview(ctx, tx, st.head, st.merged())
		if err != nil {
			return err
		}
		if req.Token != rev.Token {
			return ErrReviewChanged
		}
		if st.head.Hold == nil && len(st.head.Alarms) == 0 && st.head.AlarmsDropped == 0 && len(rev.Rows) == 0 {
			return ErrNothingToAccept
		}
		if st.head.Hold != nil {
			res.Problems = append(res.Problems, st.head.Hold.Text)
		}
		for _, a := range st.head.Alarms {
			if st.head.Hold == nil || a.Kind != st.head.Hold.Kind || a.Text != st.head.Hold.Text {
				res.Problems = append(res.Problems, a.Text)
			}
		}
		if st.head.AlarmsDropped > 0 {
			res.Problems = append(res.Problems, fmt.Sprintf("%d more problems that GRAI didn't keep", st.head.AlarmsDropped))
		}
		for _, r := range rev.Rows {
			if err := s.acceptRow(ctx, tx, r, req, &res, nowMs); err != nil {
				return err
			}
		}
		// Every row is GRAI's now: the registry is rebuilt from them.
		rows, err := s.readProtectedRows(ctx, tx)
		if err != nil {
			return err
		}
		reg := make(map[string]regEntry, len(rows))
		for _, r := range rows {
			if r.macOK {
				reg[r.key] = regEntry{Tag: r.tag, Owner: r.owner}
			}
		}
		st.replaceRegistry(reg)
		if !rev.Localized {
			// The remembered GateRook builds may be ones the person removed:
			// GRAI asks for the code again.
			st.head.GateRook = ""
		}

		st.head.Hold = nil
		st.head.Alarms = []IntegrityAlarm{}
		st.head.AlarmsDropped = 0
		st.alarms = nil
		st.head.Origin = "accepted"
		if recSeq > st.head.Seq {
			// The next head goes past the record GRAI kept as evidence.
			st.head.Seq = recSeq
		}
		res.Text = acceptText(res)
		details, err := json.Marshal(res)
		if err != nil {
			return err
		}
		actor := req.Actor
		if actor == "" {
			actor = "loopback-user"
		}
		// The audit rows in grai.db now are the new baseline, and GRAI goes on
		// from their last rows; the accepted row after it carries its MAC like
		// every row GRAI writes from here.
		tool, err := auditTail(ctx, tx, audit.TableToolCalls)
		if err != nil {
			return err
		}
		setup, err := auditTail(ctx, tx, audit.TableSetupChanges)
		if err != nil {
			return err
		}
		st.head.Audit = audit.Heads{Tool: tool, Setup: setup}
		st.head.Base = headBase{At: nowMs, Tool: tool, Setup: setup}
		if err := s.appendSetupChangeStaged(ctx, tx, st, &audit.SetupChangeRow{
			CreatedAtMs: nowMs,
			What:        "integrity-accepted",
			Subject:     truncateText(res.Text, 400),
			ByActor:     actor,
			DetailsJSON: details,
		}); err != nil {
			return err
		}
		st.changed, st.sync, st.resume = true, true, true
		return nil
	})
	return res, err
}

// recordSeqForAccept reads the outside record: one of another vault key
// refuses the Accept, and the seq of one that verifies is the seq the
// accepted head goes past.
func (s *Store) recordSeqForAccept() (int64, error) {
	b, err := s.integ.rec.rs.Load()
	if errors.Is(err, vault.ErrRecordNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrRecordUnreadable, err)
	}
	if id := otherVault(b, s.vault.Keyring().VaultID); id != "" {
		return 0, fmt.Errorf("%w: the outside record in %s names vault %s", ErrVaultChanged, s.integ.rec.rs.Where(), id)
	}
	h, err := decodeHead(s.vault, b)
	if err != nil {
		return 0, nil
	}
	return h.Seq, nil
}

// acceptRow applies a review row's Accept action.
func (s *Store) acceptRow(ctx context.Context, tx *sql.Tx, r ReviewRow, req AcceptRequest, res *AcceptResult, nowMs int64) error {
	cas := func(res sql.Result, err error) error {
		if err != nil {
			return mapSQLiteErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrReviewChanged
		}
		return nil
	}
	switch r.Accept {
	case AcceptKeep:
		return nil
	case AcceptForget:
		res.Forgotten = append(res.Forgotten, r.Table+" "+r.ID)
		return nil
	case AcceptRecreateOff:
		res.Forgotten = append(res.Forgotten, r.Table+" "+r.ID)
		return s.acceptDefaultEndpoint(ctx, tx, res, nowMs)
	case AcceptSign:
		switch row := r.row.(type) {
		case Endpoint:
			row.LimitsJSON = validObject(row.LimitsJSON)
			if err := SignEndpoint(s.vault, &row); err != nil {
				return err
			}
			res.Signed = append(res.Signed, "endpoint "+row.Slug)
			return cas(tx.ExecContext(ctx, `UPDATE endpoints SET limits_json=?, row_mac=? WHERE id=? AND row_mac=?`,
				string(row.LimitsJSON), row.RowMAC, row.ID, r.tag))
		case Connection:
			row.ConfigJSON, row.MetadataJSON = validObject(row.ConfigJSON), validObject(row.MetadataJSON)
			if err := SignConnection(s.vault, &row); err != nil {
				return err
			}
			res.Signed = append(res.Signed, "connection "+row.Name)
			return cas(tx.ExecContext(ctx, `UPDATE connections SET config_json=?, metadata_json=?, row_mac=? WHERE id=? AND row_mac=?`,
				string(row.ConfigJSON), string(row.MetadataJSON), row.RowMAC, row.ID, r.tag))
		case ClientGrant:
			if err := SignClientGrant(s.vault, &row); err != nil {
				return err
			}
			res.Signed = append(res.Signed, "access record of client "+row.ClientName)
			return cas(tx.ExecContext(ctx, `UPDATE client_grants SET row_mac=? WHERE id=? AND row_mac=?`, row.RowMAC, row.ID, r.tag))
		}
	case AcceptAskFirst, AcceptReviewAgain:
		p, ok := r.row.(ToolPair)
		if !ok {
			break
		}
		before := p
		external := s.connectionType(ctx, tx, p.ConnectionID) == "mcp-server"
		if r.State == ReviewListed {
			// M6: what lets a call run without the person goes to Ask first.
			p.Mode = holdReset(p.Mode, external)
			if p.ProdMode != "" {
				p.ProdMode = holdReset(p.ProdMode, external)
			}
		} else {
			p.Mode = askFirstAtLeast(p.Mode)
			if p.ProdMode != "" {
				p.ProdMode = askFirstAtLeast(p.ProdMode)
			}
		}
		p.TempBypassUntil = nil
		p.LimitsJSON = validObject(p.LimitsJSON)
		turnedOff := false
		if r.Accept == AcceptReviewAgain {
			if rv, ok := req.Reviews[p.ID]; ok && rv.ReviewedDefinitionJSON != "" && rv.DefinitionHash != "" {
				p.DefinitionHash, p.ReviewedDefinitionJSON = rv.DefinitionHash, rv.ReviewedDefinitionJSON
			} else if p.Mode != string(gpp.ModeOff) {
				// Its reviewed definition isn't one GRAI wrote, and its server
				// couldn't review it again: off until the person turns it on.
				p.Mode, turnedOff = string(gpp.ModeOff), true
			}
		}
		if err := SignToolPair(s.vault, &p); err != nil {
			return err
		}
		switch {
		case turnedOff:
			res.TurnedOff = append(res.TurnedOff, r.Name)
		case before.Mode != p.Mode || before.ProdMode != p.ProdMode || before.TempBypassUntil != nil:
			res.AskFirst = append(res.AskFirst, r.Name)
		default:
			res.Signed = append(res.Signed, "tool setting "+r.Name)
		}
		return cas(tx.ExecContext(ctx,
			`UPDATE tool_pairs SET mode=?, prod_mode=?, limits_json=?, definition_hash=?, reviewed_definition_json=?, temp_bypass_until=NULL, row_mac=?
			 WHERE id=? AND row_mac=?`,
			p.Mode, p.ProdMode, string(p.LimitsJSON), p.DefinitionHash, p.ReviewedDefinitionJSON, p.RowMAC, p.ID, r.tag))
	case AcceptDelete:
		switch row := r.row.(type) {
		case ConnectionDraft:
			if _, err := tx.ExecContext(ctx, `DELETE FROM draft_secrets WHERE draft_id=?`, row.ID); err != nil {
				return err
			}
			res.Deleted = append(res.Deleted, "connection draft "+row.Name)
			res.drafts++
			return cas(tx.ExecContext(ctx, `DELETE FROM connection_drafts WHERE id=?`, row.ID))
		case storedSecret:
			table, owner := "secrets", "connection_id"
			if r.Table == "draft_secrets" {
				table, owner = "draft_secrets", "draft_id"
			} else {
				res.secrets = append(res.secrets, fmt.Sprintf("the secret %s of %s", row.Field, row.OwnerName))
			}
			res.Deleted = append(res.Deleted, r.Table+" "+r.Name)
			// A draft deleted above took its secrets along.
			_, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE `+owner+`=? AND field=?`, row.Owner, row.Field)
			return err
		}
	}
	return fmt.Errorf("store: accept: no %s action for %s %s", r.Accept, r.Table, r.ID)
}

func (s *Store) connectionType(ctx context.Context, q queryer, id string) string {
	var t string
	if err := q.QueryRowContext(ctx, `SELECT type FROM connections WHERE id=?`, id).Scan(&t); err != nil {
		return ""
	}
	return t
}

// acceptDefaultEndpoint creates the default endpoint again, turned off and
// read-only (M7), unless its id or slug is taken.
func (s *Store) acceptDefaultEndpoint(ctx context.Context, tx *sql.Tx, res *AcceptResult, nowMs int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM endpoints WHERE id=? OR slug=?`, DefaultEndpointID, DefaultEndpointSlug).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	ep := Endpoint{ID: DefaultEndpointID, Slug: DefaultEndpointSlug, Name: "Default", ReadOnly: true, Enabled: false,
		LimitsJSON: json.RawMessage(`{}`), CreatedAt: nowMs, UpdatedAt: nowMs}
	if err := SignEndpoint(s.vault, &ep); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO endpoints(id, slug, name, env, read_only, enabled, limits_json, created_at, updated_at, row_mac)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ep.ID, ep.Slug, ep.Name, ep.Env, boolInt(ep.ReadOnly), boolInt(ep.Enabled), string(ep.LimitsJSON),
		ep.CreatedAt, ep.UpdatedAt, ep.RowMAC); err != nil {
		return mapSQLiteErr(err)
	}
	res.Created = append(res.Created, "endpoint "+DefaultEndpointSlug)
	return nil
}

// acceptText is the summary the page shows.
func acceptText(r AcceptResult) string {
	var parts []string
	count := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	if n := len(r.AskFirst); n > 0 {
		parts = append(parts, count(n, "tool setting", "tool settings")+" went back to Ask first")
	}
	if n := len(r.TurnedOff); n == 1 {
		parts = append(parts, "1 tool was turned off because its server couldn't review it again: turn it on in GRAI")
	} else if n > 1 {
		parts = append(parts, fmt.Sprintf("%d tools were turned off because their servers couldn't review them again: turn them on in GRAI", n))
	}
	for i, sec := range r.secrets {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("%d more secrets were removed: enter them again", len(r.secrets)-3))
			break
		}
		parts = append(parts, sec+" was removed: enter it again")
	}
	if r.drafts > 0 {
		parts = append(parts, count(r.drafts, "connection draft was", "connection drafts were")+" removed")
	}
	if len(r.Created) > 0 {
		parts = append(parts, "the default endpoint came back turned off and read-only: review it and turn it on in GRAI")
	}
	if len(parts) == 0 {
		return "Accepted."
	}
	return "Accepted. " + upperFirst(strings.Join(parts, "; ")) + "."
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// otherVault reads the vault id a head names without verifying it: a head of
// another vault key can't verify, and its id is the evidence of the change.
// It returns "" for the current vault or when there is no id.
func otherVault(raw []byte, current string) string {
	var env struct {
		Head struct {
			Vault string `json:"vault"`
		} `json:"head"`
	}
	if json.Unmarshal(raw, &env) != nil || env.Head.Vault == "" || env.Head.Vault == current {
		return ""
	}
	return env.Head.Vault
}
