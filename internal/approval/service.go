// Package approval implements GRAI's unified ApprovalService for both tool_call
// and change_request approvals without PIN/password prompts, strictly enforcing:
//   - exact action previews with ActionInspector hidden/confusable analysis
//   - canonical SHA-256 digest and keyed actionSha256 binding (digestPrefix >= 8 on Approve)
//   - deduplication of unexpired PENDING requests per (endpointID, clientID, digest)
//   - max 10 pending requests per client
//   - versioned CAS transitions (PENDING -> RUNNING|REJECTED|EXPIRED, RUNNING -> COMPLETED|FAILED)
//   - atomic hash-chained audit rows on every transition
//   - startup reconciliation of orphaned RUNNING approvals (FAILED + outcome_unknown=true)
//   - live re-verification before execution (MAC, digest, endpoint, grant, connection version, PolicyEngine)
package approval

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/inspect"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

const (
	// MaxPendingPerClient caps concurrent PENDING approval requests per client.
	MaxPendingPerClient = 10
	// ResultRetentionDuration is how long masked results are retained for polling.
	ResultRetentionDuration = 60 * time.Minute
	// MinDigestPrefixLen is the minimum prefix length required to confirm a digest on Approve.
	MinDigestPrefixLen = 8
	// StoppedWhileRunningMsg is recorded on orphaned RUNNING rows reconciled at startup.
	StoppedWhileRunningMsg = "GateRook stopped while it ran, so whether it applied is unknown. Not retried."
)

// DecisionAction is Approve or Deny.
type DecisionAction string

const (
	DecisionApprove DecisionAction = "APPROVE"
	DecisionDeny    DecisionAction = "DENY"
)

// Only the signed-in page may approve. These other channels may decline.
var decisionChannels = map[string]bool{
	"app":                  true,
	"cli":                  true,
	"desktop-notification": true,
	"slack":                true,
	"telegram":             true,
}

var (
	ErrTooManyWaiting  = errors.New("approval: too many pending requests for client (max 10)")
	ErrNotFound        = errors.New("approval: request not found")
	ErrConflict        = errors.New("approval: request already decided or version conflict")
	ErrExpired         = errors.New("approval: request expired")
	ErrDigestRequired  = errors.New("approval: approve requires digestPrefix (>= 8 chars)")
	ErrDigestMismatch  = errors.New("approval: digest prefix does not match request")
	ErrCommentRequired = errors.New("approval: comment is required to approve on this environment")
	ErrInvalidChannel  = errors.New("approval: invalid decision channel")
	ErrProdChannel     = errors.New("approval: production requests can only be approved on the signed-in GRAI page")
	ErrVerifyRefused   = errors.New("approval: pre-execution verification failed")

	// ErrTampered reports a request whose row MAC, digest or action hash no longer
	// verifies: its content was changed in grai.db after GRAI made it. Such a request
	// can be declined but never approved, shown as an action or run.
	ErrTampered = errors.New("this request was changed outside GRAI after it was made, so it can't be approved; decline it")
)

// NewRequest specifies a tool_call or change_request awaiting human approval.
type NewRequest struct {
	Kind          store.ApprovalKind // ApprovalKindToolCall or ApprovalKindChangeRequest
	EndpointID    string
	EndpointSlug  string
	ClientID      string
	ClientLabel   string
	ConnectionID  string
	Connection    string // connection name
	ConfigVersion int64
	Env           gpp.Env
	CallID        string
	ToolName      string
	ToolKey       string
	Arguments     json.RawMessage // for tool_call
	// ArgumentsMasked is what the audit log keeps of Arguments, masked by the caller;
	// without it the log keeps none.
	ArgumentsMasked json.RawMessage
	Template        *gpp.TemplateBinding
	ChangeRequest   json.RawMessage // for change_request (e.g. create/update connection, mode change)
	Preview         gpp.ActionPreview
	PreparedState   json.RawMessage
	RuleID          string
	CommentPolicy   string        // "optional" | "recommended" | "required"
	Timeout         time.Duration // defaults to 5m (dev) / 10m (stage/prod)
	// DraftMargin keeps the draft named by ConnectionID this long past the
	// approval's expiry. Only a request to create a connection sets it.
	DraftMargin time.Duration
}

// Ticket is returned by RequestOrReuse.
type Ticket struct {
	Approval   store.Approval
	Inspection inspect.Inspection
	Reused     bool
}

// DecideRequest carries a human approval or denial decision (no PIN/password required).
type DecideRequest struct {
	ID           string
	Action       DecisionAction
	Via          string // "app" | "cli" | "desktop-notification" | "slack" | "telegram"
	ResolvedBy   string
	Comment      string
	DigestPrefix string // required (>= 8 chars) on APPROVE
}

// VerifyOptions provides optional connector classification inputs for VerifyBeforeExecute.
type VerifyOptions struct {
	Tool           gpp.ToolDefinition
	PolicySection  string
	ConfigSchema   map[string]any
	Classification *gpp.Classification
	Classify       func(ctx context.Context, conn store.Connection, view gpp.PolicyView) (*gpp.Classification, error)
}

// VerifiedApproval contains the re-verified approval, live endpoint, connection, and policy decision.
type VerifiedApproval struct {
	Approval   store.Approval
	Endpoint   store.Endpoint
	Connection *store.Connection
	ToolPair   *store.ToolPair
	Decision   *policy.Decision
}

// Service manages the unified approval lifecycle for tool calls and change requests.
type Service struct {
	store  *store.Store
	engine *policy.Engine
	now    func() time.Time
}

// NewService creates an ApprovalService backed by store and policy engine.
func NewService(st *store.Store, eng *policy.Engine) *Service {
	if eng == nil {
		eng = policy.NewEngine(nil)
	}
	return &Service{
		store:  st,
		engine: eng,
		now:    time.Now,
	}
}

// WithClock overrides the clock (for deterministic testing).
func (s *Service) WithClock(clock func() time.Time) *Service {
	s.now = clock
	return s
}

// ── Digest & Action Hash Helpers ────────────────────────────────────────────────────────────────

// CanonicalCall builds the canonical JSON payload representing the exact call or change request.
func CanonicalCall(req NewRequest) (json.RawMessage, error) {
	if req.Kind == store.ApprovalKindChangeRequest {
		var cr any
		if len(req.ChangeRequest) > 0 {
			v, err := canonical.DecodeValue(req.ChangeRequest)
			if err != nil {
				return nil, fmt.Errorf("approval: decode changeRequest: %w", err)
			}
			cr = v
		}
		doc := map[string]any{
			"kind":          string(store.ApprovalKindChangeRequest),
			"endpointId":    req.EndpointID,
			"connectionId":  req.ConnectionID,
			"changeRequest": cr,
		}
		b, err := canonical.Marshal(doc)
		return json.RawMessage(b), err
	}

	var args any = map[string]any{}
	if len(req.Arguments) > 0 {
		v, err := canonical.DecodeValue(req.Arguments)
		if err != nil {
			return nil, fmt.Errorf("approval: decode arguments: %w", err)
		}
		if v != nil {
			args = v
		}
	}
	var tpl any
	if req.Template != nil {
		var binding any
		if len(req.Template.Binding) > 0 {
			binding, _ = canonical.DecodeValue(req.Template.Binding)
		}
		tpl = map[string]any{
			"id":      req.Template.TemplateID,
			"version": req.Template.Version,
			"opKey":   req.Template.OpKey,
			"binding": binding,
		}
	}
	// The exact bytes that were classified and shown run after approval: connectors may
	// read key order (MongoDB sort and index specifications) or bind the bytes they
	// classified (SQL), and the canonical form sorts keys. The digest covers both.
	argsText := "{}"
	if len(req.Arguments) > 0 {
		argsText = string(req.Arguments)
	}
	doc := map[string]any{
		"tool":    req.ToolName,
		"toolKey": req.ToolKey,
		"connection": map[string]any{
			"id":      req.ConnectionID,
			"name":    req.Connection,
			"version": req.ConfigVersion,
		},
		"arguments":     args,
		"argumentsText": argsText,
		"template":      tpl,
	}
	b, err := canonical.Marshal(doc)
	return json.RawMessage(b), err
}

// actionKeyPurpose labels the key of action hashes. The vault derives it from
// its row-MAC key under this label, which no row MAC uses, so the key serves
// action hashes alone.
const actionKeyPurpose = "approval-action-key/v1"

// ComputeActionSHA256 computes HMAC-SHA256 under key over the exact action text
// and payload. The audit log's rows keep it beside fields the model can read,
// so an unkeyed hash would let the model test guesses of what the payload
// holds offline, such as whether a file already holds a text, or a short
// secret masked in it.
func ComputeActionSHA256(key []byte, actionPreviewJSON json.RawMessage) (string, error) {
	if len(key) == 0 {
		return "", vault.ErrClosed
	}
	v, err := canonical.DecodeValue(actionPreviewJSON)
	if err != nil {
		return "", err
	}
	obj, _ := v.(map[string]any)
	text, _ := obj["text"].(string)
	b, err := canonical.Marshal(map[string]any{
		"text":    text,
		"payload": obj["payload"],
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// actionSHA256 is ComputeActionSHA256 under the key the vault derives for
// action hashes. It fails while the vault is closed.
func (s *Service) actionSHA256(actionPreviewJSON json.RawMessage) (string, error) {
	return vaultActionSHA256(s.store.Vault(), actionPreviewJSON)
}

func vaultActionSHA256(v *vault.Vault, actionPreviewJSON json.RawMessage) (string, error) {
	if v == nil {
		return "", vault.ErrClosed
	}
	key, err := base64.RawURLEncoding.DecodeString(v.RowMAC(actionKeyPurpose, nil))
	if err != nil {
		return "", err
	}
	defer clear(key)
	return ComputeActionSHA256(key, actionPreviewJSON)
}

// VerifyContent checks what an approval row asks for: its row MAC, the digest
// recomputed from the stored call, action and prepared state, and the keyed
// action hash recomputed from the stored action. A failed check returns
// ErrTampered; a closed vault returns vault.ErrClosed. Cards, activity details
// and decisions use a row's content only after this check passes.
func VerifyContent(v *vault.Vault, row store.Approval) error {
	if v == nil || v.Closed() {
		return vault.ErrClosed
	}
	if !store.VerifyApproval(v, row) {
		return ErrTampered
	}
	digest, err := ComputeDigest(row.Kind, row.CallJSON, row.ActionPreviewJSON, row.PreparedStateJSON)
	if err != nil || !hmac.Equal([]byte(digest), []byte(row.Digest)) {
		return ErrTampered
	}
	actionSHA, err := vaultActionSHA256(v, row.ActionPreviewJSON)
	if errors.Is(err, vault.ErrClosed) {
		return err
	}
	if err != nil || !hmac.Equal([]byte(actionSHA), []byte(row.ActionSHA256)) {
		return ErrTampered
	}
	return nil
}

// ChangeRequestOf returns the change request inside the row's digest-covered
// call JSON. The change_request_json column is never consulted: no MAC or digest
// covers it. Callers use the result only after VerifyContent passed for the row.
func ChangeRequestOf(row store.Approval) (map[string]any, error) {
	if row.Kind != store.ApprovalKindChangeRequest {
		return nil, fmt.Errorf("approval: %s is not a change request", row.ID)
	}
	var call struct {
		Kind          string         `json:"kind"`
		ChangeRequest map[string]any `json:"changeRequest"`
	}
	if err := json.Unmarshal(row.CallJSON, &call); err != nil {
		return nil, fmt.Errorf("approval: decode change request %s: %w", row.ID, err)
	}
	if call.Kind != string(store.ApprovalKindChangeRequest) || call.ChangeRequest == nil {
		return nil, fmt.Errorf("approval: %s holds no change request", row.ID)
	}
	return call.ChangeRequest, nil
}

// ComputeDigest computes the canonical SHA-256 digest binding canonical call/changeRequest,
// action text+payload, and preparedState.
func ComputeDigest(kind store.ApprovalKind, callJSON, actionPreviewJSON, preparedStateJSON json.RawMessage) (string, error) {
	callVal, err := canonical.DecodeValue(callJSON)
	if err != nil {
		return "", err
	}
	callObj, _ := callVal.(map[string]any)

	actVal, err := canonical.DecodeValue(actionPreviewJSON)
	if err != nil {
		return "", err
	}
	actObj, _ := actVal.(map[string]any)
	actText, _ := actObj["text"].(string)
	actPayload := actObj["payload"]

	var prepared any
	if len(preparedStateJSON) > 0 {
		prepared, err = canonical.DecodeValue(preparedStateJSON)
		if err != nil {
			return "", err
		}
	}

	if kind == store.ApprovalKindChangeRequest {
		return canonical.SHA256Hex(map[string]any{
			"kind":          string(store.ApprovalKindChangeRequest),
			"call":          callObj,
			"action":        map[string]any{"text": actText, "payload": actPayload},
			"preparedState": prepared,
		})
	}

	connObj, _ := callObj["connection"].(map[string]any)
	doc := map[string]any{
		"tool":          callObj["tool"],
		"connection":    connObj["id"],
		"cfgVersion":    connObj["version"],
		"arguments":     callObj["arguments"],
		"action":        map[string]any{"text": actText, "payload": actPayload},
		"preparedState": prepared,
	}
	if tpl, ok := callObj["template"].(map[string]any); ok && tpl != nil {
		doc["template"] = map[string]any{
			"id":      tpl["id"],
			"version": tpl["version"],
			"opKey":   tpl["opKey"],
		}
	}
	return canonical.SHA256Hex(doc)
}

// ── RequestOrReuse ──────────────────────────────────────────────────────────────────────────────

// RequestOrReuse creates a new PENDING approval (or reuses an existing unexpired PENDING
// approval for the same endpoint, client, and canonical digest) and writes its "received"
// audit row atomically in the same transaction.
func (s *Service) RequestOrReuse(ctx context.Context, req NewRequest) (Ticket, error) {
	if req.Kind == "" {
		req.Kind = store.ApprovalKindToolCall
	}
	if req.Env == "" {
		req.Env = gpp.EnvDev
	}
	if req.ToolKey == "" {
		req.ToolKey = req.ToolName
	}
	if req.CommentPolicy == "" {
		if req.Env == gpp.EnvProd {
			req.CommentPolicy = "required"
		} else {
			req.CommentPolicy = "optional"
		}
	}
	timeout := req.Timeout
	if timeout <= 0 {
		if req.Env == gpp.EnvDev {
			timeout = 5 * time.Minute
		} else {
			timeout = 10 * time.Minute
		}
	}

	callJSON, err := CanonicalCall(req)
	if err != nil {
		return Ticket{}, err
	}

	// Run ActionInspector over exact action text and embed inspection summary in preview JSON.
	inspection := inspect.Inspect(req.Preview.Text, req.Preview.Language)
	previewBytes, err := json.Marshal(req.Preview)
	if err != nil {
		return Ticket{}, err
	}
	var previewMap map[string]any
	if err := json.Unmarshal(previewBytes, &previewMap); err != nil {
		return Ticket{}, err
	}
	previewMap["inspection"] = map[string]any{
		"hiddenChars": inspection.HiddenChars,
		"confusables": inspection.Confusables,
	}
	actionPreviewJSON, err := canonical.Marshal(previewMap)
	if err != nil {
		return Ticket{}, err
	}

	digest, err := ComputeDigest(req.Kind, callJSON, actionPreviewJSON, req.PreparedState)
	if err != nil {
		return Ticket{}, err
	}
	actionSHA, err := s.actionSHA256(actionPreviewJSON)
	if err != nil {
		return Ticket{}, err
	}

	var ticket Ticket
	ticket.Inspection = inspection

	err = s.store.WithTx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		nowMs := now.UnixMilli()

		// Dedup unexpired PENDING by (endpointID, clientID, digest).
		existing, err := s.store.FindPendingApprovalByDigestTx(ctx, tx, req.EndpointID, req.ClientID, digest, nowMs)
		if err == nil {
			if err := s.recordRequestTx(ctx, tx, req, existing, nowMs); err != nil {
				return err
			}
			ticket.Approval = existing
			ticket.Reused = true
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}

		// Enforce max 10 pending requests per client.
		pendingCount, err := s.store.CountPendingApprovalsByClientTx(ctx, tx, req.ClientID)
		if err != nil {
			return err
		}
		if pendingCount >= MaxPendingPerClient {
			return ErrTooManyWaiting
		}

		id, err := newID("ap_")
		if err != nil {
			return err
		}
		handle, err := newHandle("ah_")
		if err != nil {
			return err
		}
		if req.CallID == "" {
			req.CallID = id
		}

		row := store.Approval{
			ID:                id,
			Handle:            handle,
			Kind:              req.Kind,
			EndpointID:        req.EndpointID,
			EndpointSlug:      req.EndpointSlug,
			ClientID:          req.ClientID,
			ClientLabel:       req.ClientLabel,
			ConnectionID:      req.ConnectionID,
			ConnectionName:    req.Connection,
			Env:               string(req.Env),
			ToolName:          req.ToolName,
			ToolKey:           req.ToolKey,
			Status:            store.ApprovalStatusPending,
			Version:           0,
			Digest:            digest,
			ActionSHA256:      actionSHA,
			RuleID:            req.RuleID,
			CommentPolicy:     req.CommentPolicy,
			CallJSON:          callJSON,
			ActionPreviewJSON: actionPreviewJSON,
			PreparedStateJSON: req.PreparedState,
			CreatedAt:         nowMs,
			ExpiresAt:         now.Add(timeout).UnixMilli(),
		}
		if err := s.store.CreateApprovalTx(ctx, tx, &row); err != nil {
			return err
		}
		if err := s.recordRequestTx(ctx, tx, req, row, nowMs); err != nil {
			return err
		}
		ticket.Approval = row
		ticket.Reused = false
		return nil
	})
	return ticket, err
}

func (s *Service) recordRequestTx(ctx context.Context, tx *sql.Tx, req NewRequest, row store.Approval, nowMs int64) error {
	if req.DraftMargin > 0 {
		// On reuse, only the original, verified expiry counts. A retry
		// cannot extend the approval or slide the draft deadline forward.
		if row.Kind != store.ApprovalKindChangeRequest || row.ConnectionID != req.ConnectionID {
			return ErrTampered
		}
		if err := VerifyContent(s.store.Vault(), row); err != nil {
			return err
		}
		if err := s.store.KeepApprovalDraftTx(ctx, tx, row.ConnectionID, row.ExpiresAt+req.DraftMargin.Milliseconds()); err != nil {
			return err
		}
	}
	if row.Kind == store.ApprovalKindChangeRequest {
		return s.store.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			CreatedAtMs:    nowMs,
			What:           "change-request",
			Subject:        row.ID,
			ChangeTo:       "pending",
			Reason:         req.Preview.Summary,
			ByActor:        row.ClientLabel,
			Env:            row.Env,
			EndpointSlug:   row.EndpointSlug,
			ConnectionName: row.ConnectionName,
			DetailsJSON:    req.ChangeRequest,
		})
	}
	requestBytes := int64(len(req.Arguments))
	return s.store.AppendToolCallTx(ctx, tx, &audit.ToolCallRow{
		CallID:         req.CallID,
		Phase:          "received",
		CreatedAtMs:    nowMs,
		EndpointSlug:   row.EndpointSlug,
		ToolName:       row.ToolName,
		ToolKey:        row.ToolKey,
		ConnectionName: row.ConnectionName,
		Env:            row.Env,
		Client:         row.ClientID,
		TokenLabel:     row.ClientLabel,
		ArgsMaskedJSON: req.ArgumentsMasked,
		RequestBytes:   &requestBytes,
		Decision:       "pending",
		RuleID:         row.RuleID,
		ApprovalID:     row.ID,
		ActionSHA256:   row.ActionSHA256,
	})
}

// ── Decide (Versioned CAS without PIN/Password) ─────────────────────────────────────────────────

// Decide transitions a PENDING approval via versioned CAS to RUNNING (Approve) or REJECTED (Deny),
// enforcing digestPrefix >= 8 on Approve, expiry, channel rules, and atomic resolved audit logging.
func (s *Service) Decide(ctx context.Context, req DecideRequest) (store.Approval, error) {
	via := strings.ToLower(strings.TrimSpace(req.Via))
	if via == "" && req.Action == DecisionDeny {
		via = "app"
	}
	if !decisionChannels[via] {
		return store.Approval{}, fmt.Errorf("%w: %q", ErrInvalidChannel, via)
	}

	comment := strings.TrimSpace(req.Comment)
	if len(comment) > 2000 {
		comment = comment[:2000]
	}

	cur, err := s.store.GetApproval(ctx, req.ID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Approval{}, ErrNotFound
	}
	if err != nil {
		return store.Approval{}, err
	}
	if cur.Status != store.ApprovalStatusPending {
		return store.Approval{}, fmt.Errorf("%w: current status is %s", ErrConflict, cur.Status)
	}
	if req.Action == DecisionApprove && req.Via != "app" {
		if cur.Env == string(gpp.EnvProd) {
			return store.Approval{}, ErrProdChannel
		}
		return store.Approval{}, fmt.Errorf("%w: only the signed-in GRAI page can approve requests", ErrInvalidChannel)
	}

	nowMs := s.now().UnixMilli()
	if nowMs >= cur.ExpiresAt {
		return store.Approval{}, ErrExpired
	}

	if req.Action == DecisionApprove && strings.TrimSpace(req.DigestPrefix) == "" {
		return store.Approval{}, ErrDigestRequired
	}
	if req.DigestPrefix != "" {
		if len(req.DigestPrefix) < MinDigestPrefixLen || !strings.HasPrefix(cur.Digest, req.DigestPrefix) {
			return store.Approval{}, ErrDigestMismatch
		}
	}
	if req.Action == DecisionApprove && cur.CommentPolicy == "required" && comment == "" {
		return store.Approval{}, ErrCommentRequired
	}
	// Approve only what GRAI made: a request whose content changed in grai.db is
	// refused and stays PENDING. Declining is always allowed, so the person can
	// clear such a request.
	if req.Action == DecisionApprove {
		if err := VerifyContent(s.store.Vault(), cur); err != nil {
			return store.Approval{}, err
		}
	}

	toStatus := store.ApprovalStatusRejected
	verdict := "rejected"
	if req.Action == DecisionApprove {
		toStatus = store.ApprovalStatusRunning
		verdict = "approved"
	}
	resolvedBy := req.ResolvedBy
	if resolvedBy == "" {
		resolvedBy = "local-user"
	}

	err = s.store.WithTx(ctx, func(tx *sql.Tx) error {
		txNowMs := s.now().UnixMilli()
		if txNowMs >= cur.ExpiresAt {
			return ErrExpired
		}
		if err := s.store.TransitionApprovalTx(ctx, tx, cur.ID, store.ApprovalStatusPending, cur.Version,
			toStatus, txNowMs, resolvedBy, via, comment, "", false, nil, nil); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return ErrConflict
			}
			return err
		}
		waitMs := txNowMs - cur.CreatedAt
		if waitMs < 0 {
			waitMs = 0
		}
		commentSHA := ""
		if comment != "" {
			commentSHA = canonical.SHA256String(comment)
		}
		return s.writeResolvedAuditTx(ctx, tx, cur, verdict, via, resolvedBy, commentSHA, waitMs, txNowMs)
	})
	if err != nil {
		return store.Approval{}, err
	}
	return s.store.GetApproval(ctx, cur.ID)
}

func (s *Service) writeResolvedAuditTx(ctx context.Context, tx *sql.Tx, row store.Approval, verdict, via, by, commentSHA string, waitMs, nowMs int64) error {
	if row.Kind == store.ApprovalKindChangeRequest {
		return s.store.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			CreatedAtMs:    nowMs,
			What:           "change-request",
			Subject:        row.ID,
			ChangeFrom:     "pending",
			ChangeTo:       verdict,
			Reason:         via,
			ByActor:        by,
			Env:            row.Env,
			EndpointSlug:   row.EndpointSlug,
			ConnectionName: row.ConnectionName,
		})
	}
	return s.store.AppendToolCallTx(ctx, tx, &audit.ToolCallRow{
		CallID:         row.ID,
		Phase:          "resolved",
		CreatedAtMs:    nowMs,
		EndpointSlug:   row.EndpointSlug,
		ToolName:       row.ToolName,
		ToolKey:        row.ToolKey,
		ConnectionName: row.ConnectionName,
		Env:            row.Env,
		Client:         row.ClientID,
		TokenLabel:     row.ClientLabel,
		Decision:       verdict,
		RuleID:         row.RuleID,
		ApprovalID:     row.ID,
		ApprovalWaitMs: &waitMs,
		ActionSHA256:   row.ActionSHA256,
		DecidedVia:     via,
		CommentSHA256:  commentSHA,
	})
}

// ── Completion & Failure Transitions ────────────────────────────────────────────────────────────

// Complete marks a RUNNING approval COMPLETED, caches resultJSON for 60 minutes,
// and appends the "completed" audit row atomically.
func (s *Service) Complete(ctx context.Context, id string, expectedVersion int64, resultJSON json.RawMessage, executedSHA256 string) (store.Approval, error) {
	return s.complete(ctx, id, expectedVersion, resultJSON, executedSHA256, toolCompletion{})
}

type toolCompletion struct {
	bytes      *int64
	durationMs *int64
	isError    bool
}

// CompleteTool records the same masked result size and connector errors as
// calls that ran without an approval. Measure before acquiring the write lock.
func (s *Service) CompleteTool(ctx context.Context, id string, expectedVersion int64, result gpp.ToolResult, executedSHA256 string, durationMs int64) (store.Approval, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return store.Approval{}, err
	}
	size := limit.Size(result)
	return s.complete(ctx, id, expectedVersion, raw, executedSHA256, toolCompletion{bytes: &size, durationMs: &durationMs, isError: result.IsError})
}

func (s *Service) complete(ctx context.Context, id string, expectedVersion int64, resultJSON json.RawMessage, executedSHA256 string, result toolCompletion) (store.Approval, error) {
	cur, err := s.store.GetApproval(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Approval{}, ErrNotFound
	}
	if err != nil {
		return store.Approval{}, err
	}
	now := s.now()
	nowMs := now.UnixMilli()
	resExp := now.Add(ResultRetentionDuration).UnixMilli()
	if executedSHA256 == "" {
		executedSHA256 = cur.ActionSHA256
	}

	err = s.store.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.store.TransitionApprovalTx(ctx, tx, id, store.ApprovalStatusRunning, expectedVersion,
			store.ApprovalStatusCompleted, nowMs, "", "", "", "", false, resultJSON, &resExp); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return ErrConflict
			}
			return err
		}
		return s.writeCompletedAuditTx(ctx, tx, cur, "approved", "", false, executedSHA256, nowMs, result)
	})
	if err != nil {
		return store.Approval{}, err
	}
	return s.store.GetApproval(ctx, id)
}

// Fail marks a RUNNING approval FAILED (with optional outcomeUnknown flag) and writes its audit row.
func (s *Service) Fail(ctx context.Context, id string, expectedVersion int64, errText string, outcomeUnknown bool) (store.Approval, error) {
	return s.fail(ctx, id, expectedVersion, errText, outcomeUnknown, nil)
}

// FailTool records execution time only when the connector was actually called.
func (s *Service) FailTool(ctx context.Context, id string, expectedVersion int64, errText string, durationMs int64) (store.Approval, error) {
	return s.fail(ctx, id, expectedVersion, errText, false, &durationMs)
}

func (s *Service) fail(ctx context.Context, id string, expectedVersion int64, errText string, outcomeUnknown bool, durationMs *int64) (store.Approval, error) {
	cur, err := s.store.GetApproval(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Approval{}, ErrNotFound
	}
	if err != nil {
		return store.Approval{}, err
	}
	nowMs := s.now().UnixMilli()
	err = s.store.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.store.TransitionApprovalTx(ctx, tx, id, store.ApprovalStatusRunning, expectedVersion,
			store.ApprovalStatusFailed, nowMs, "", "", "", errText, outcomeUnknown, nil, nil); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return ErrConflict
			}
			return err
		}
		return s.writeCompletedAuditTx(ctx, tx, cur, "error", errText, outcomeUnknown, "", nowMs, toolCompletion{durationMs: durationMs})
	})
	if err != nil {
		return store.Approval{}, err
	}
	return s.store.GetApproval(ctx, id)
}

func (s *Service) writeCompletedAuditTx(ctx context.Context, tx *sql.Tx, row store.Approval, verdict, errText string, outcomeUnknown bool, executedSHA string, nowMs int64, result toolCompletion) error {
	if row.Kind == store.ApprovalKindChangeRequest {
		to := "completed"
		if verdict != "approved" {
			to = "failed"
		}
		return s.store.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
			CreatedAtMs:    nowMs,
			What:           "change-request",
			Subject:        row.ID,
			ChangeFrom:     "running",
			ChangeTo:       to,
			Reason:         errText,
			ByActor:        row.ResolvedBy,
			Env:            row.Env,
			EndpointSlug:   row.EndpointSlug,
			ConnectionName: row.ConnectionName,
		})
	}
	var outUnk *bool
	errKind := ""
	if outcomeUnknown {
		t := true
		outUnk = &t
		errKind = "OUTCOME_UNKNOWN"
	} else if errText != "" {
		errKind = "EXECUTION_ERROR"
	} else if result.isError {
		errKind = "TOOL_ERROR"
	}
	return s.store.AppendToolCallTx(ctx, tx, &audit.ToolCallRow{
		CallID:         row.ID,
		Phase:          "completed",
		CreatedAtMs:    nowMs,
		EndpointSlug:   row.EndpointSlug,
		ToolName:       row.ToolName,
		ToolKey:        row.ToolKey,
		ConnectionName: row.ConnectionName,
		Env:            row.Env,
		Client:         row.ClientID,
		TokenLabel:     row.ClientLabel,
		Decision:       verdict,
		RuleID:         row.RuleID,
		ApprovalID:     row.ID,
		ErrorKind:      errKind,
		ResultBytes:    result.bytes,
		DurationMs:     result.durationMs,
		ErrorMessage:   errText,
		ActionSHA256:   row.ActionSHA256,
		ExecutedSHA256: executedSHA,
		OutcomeUnknown: outUnk,
		DecidedVia:     row.DecidedVia,
	})
}

// ── Expiry, Retention & Startup Reconciliation ──────────────────────────────────────────────────

// ExpireDue transitions all PENDING approvals past expires_at to EXPIRED and logs audit rows.
func (s *Service) ExpireDue(ctx context.Context) (int, error) {
	nowMs := s.now().UnixMilli()
	due, err := s.store.ListExpiredPendingApprovals(ctx, nowMs)
	if err != nil {
		return 0, err
	}
	expired := 0
	for _, row := range due {
		err := s.store.WithTx(ctx, func(tx *sql.Tx) error {
			txNowMs := s.now().UnixMilli()
			if err := s.store.TransitionApprovalTx(ctx, tx, row.ID, store.ApprovalStatusPending, row.Version,
				store.ApprovalStatusExpired, txNowMs, "core", "timeout", "", "Request expired", false, nil, nil); err != nil {
				return err
			}
			waitMs := txNowMs - row.CreatedAt
			if waitMs < 0 {
				waitMs = 0
			}
			return s.writeResolvedAuditTx(ctx, tx, row, "expired", "timeout", "core", "", waitMs, txNowMs)
		})
		if err == nil {
			expired++
		}
	}
	return expired, nil
}

// ForgetExpiredResults clears cached result_json for approvals past their 60-minute window.
func (s *Service) ForgetExpiredResults(ctx context.Context) (int64, error) {
	return s.store.ForgetExpiredApprovalResults(ctx, s.now().UnixMilli())
}

// ReconcileOnStartup marks every orphaned RUNNING approval left by a previous crash/stop
// as FAILED with outcome_unknown = true and never retries execution.
func (s *Service) ReconcileOnStartup(ctx context.Context) (int, error) {
	running, err := s.store.ListRunningApprovals(ctx)
	if err != nil {
		return 0, err
	}
	reconciled := 0
	for _, row := range running {
		if _, err := s.Fail(ctx, row.ID, row.Version, StoppedWhileRunningMsg, true); err == nil {
			reconciled++
		}
	}
	return reconciled, nil
}

// ── Pre-Execution Re-Verification (matching ApprovalExecutor.check) ─────────────────────────────

// VerifyBeforeExecute re-verifies every security invariant on live DB state right before
// running an approved tool_call or change_request:
//  1. Approval row MAC, recomputed digest, and recomputed actionSha256
//  2. Endpoint exists, MAC valid, slug matches, enabled
//  3. Client grant (if present) is not revoked
//  4. For tool_call: connection exists, MAC valid, enabled, config_version unchanged;
//     tool pair exists, MAC valid, not OFF; PolicyEngine.Decide still permits execution.
func (s *Service) VerifyBeforeExecute(ctx context.Context, id string, opts VerifyOptions) (VerifiedApproval, error) {
	v := s.store.Vault()
	row, err := s.store.GetApproval(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return VerifiedApproval{}, ErrNotFound
	}
	if err != nil {
		return VerifiedApproval{}, err
	}
	if row.Status != store.ApprovalStatusRunning {
		return VerifiedApproval{}, fmt.Errorf("%w: approval status is %s, want RUNNING", ErrVerifyRefused, row.Status)
	}

	// 1. Verify Row MAC, Digest, and ActionSHA256.
	if err := VerifyContent(v, row); err != nil {
		return VerifiedApproval{}, fmt.Errorf("%w: %w", ErrVerifyRefused, err)
	}

	// 2. Verify Endpoint exists, MAC valid, slug unchanged, enabled.
	ep, err := s.store.GetEndpoint(ctx, row.EndpointID)
	if err != nil {
		return VerifiedApproval{}, fmt.Errorf("%w: endpoint %s was deleted", ErrVerifyRefused, row.EndpointSlug)
	}
	if !store.VerifyEndpoint(v, ep) {
		return VerifiedApproval{}, fmt.Errorf("%w: endpoint %s failed MAC verification", ErrVerifyRefused, ep.Slug)
	}
	if ep.Slug != row.EndpointSlug {
		return VerifiedApproval{}, fmt.Errorf("%w: endpoint slug mismatch", ErrVerifyRefused)
	}
	if !ep.Enabled {
		return VerifiedApproval{}, fmt.Errorf("%w: endpoint %s is disabled", ErrVerifyRefused, ep.Slug)
	}

	// 3. The client's access record must exist, be the one GRAI wrote last and
	// be active: a grant removed or changed outside GRAI counts as revoked.
	grant, err := s.store.GetClientGrant(ctx, row.ClientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return VerifiedApproval{}, err
	}
	if err != nil || !store.VerifyClientGrant(v, grant) || grant.EndpointID != row.EndpointID {
		label := row.ClientLabel
		if label == "" {
			label = row.ClientID
		}
		return VerifiedApproval{}, fmt.Errorf("%w: the access record of client %s is missing or was changed outside GRAI", ErrVerifyRefused, label)
	}
	if grant.Status != "active" || grant.RevokedAt != nil {
		return VerifiedApproval{}, fmt.Errorf("%w: client grant %s was revoked", ErrVerifyRefused, row.ClientID)
	}

	res := VerifiedApproval{
		Approval: row,
		Endpoint: ep,
	}

	if row.Kind == store.ApprovalKindChangeRequest {
		// The rows a change request changes must be the ones GRAI wrote last:
		// the connection it names when it exists (a new connection's request
		// names its draft, which the commit reads through the store, refusing
		// a changed one) and the tool pair of a tool's change.
		conn, err := s.store.GetConnection(ctx, row.ConnectionID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return VerifiedApproval{}, err
		}
		if err == nil {
			if !store.VerifyConnection(v, conn) {
				return VerifiedApproval{}, fmt.Errorf("%w: connection %s failed MAC verification", ErrVerifyRefused, conn.Name)
			}
			res.Connection = &conn
			tp, err := s.store.GetToolPair(ctx, row.EndpointID, row.ConnectionID, row.ToolName)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return VerifiedApproval{}, err
			}
			if err == nil {
				if !store.VerifyToolPair(v, tp) {
					return VerifiedApproval{}, fmt.Errorf("%w: tool pair %s failed MAC verification", ErrVerifyRefused, row.ToolName)
				}
				res.ToolPair = &tp
			}
		}
		return res, nil
	}

	// 4. For tool_call: verify Connection (MAC, enabled, config_version unchanged), ToolPair, and PolicyEngine!
	conn, err := s.store.GetConnection(ctx, row.ConnectionID)
	if err != nil {
		return VerifiedApproval{}, fmt.Errorf("%w: connection %s was deleted", ErrVerifyRefused, row.ConnectionName)
	}
	if !store.VerifyConnection(v, conn) {
		return VerifiedApproval{}, fmt.Errorf("%w: connection %s failed MAC verification", ErrVerifyRefused, conn.Name)
	}
	if !conn.Enabled {
		return VerifiedApproval{}, fmt.Errorf("%w: connection %s is disabled", ErrVerifyRefused, conn.Name)
	}
	approvedCfgVer, err := approvedConfigVersion(row.CallJSON)
	if err != nil || conn.ConfigVersion != approvedCfgVer {
		return VerifiedApproval{}, fmt.Errorf("%w: connection %s changed after approval (v%d != v%d)",
			ErrVerifyRefused, conn.Name, conn.ConfigVersion, approvedCfgVer)
	}
	res.Connection = &conn

	tp, err := s.store.GetToolPair(ctx, row.EndpointID, row.ConnectionID, row.ToolName)
	if err != nil {
		return VerifiedApproval{}, fmt.Errorf("%w: tool %s is no longer enabled on %s", ErrVerifyRefused, row.ToolName, ep.Slug)
	}
	if !store.VerifyToolPair(v, tp) {
		return VerifiedApproval{}, fmt.Errorf("%w: tool pair %s failed MAC verification", ErrVerifyRefused, row.ToolName)
	}
	if gpp.Mode(tp.Mode) == gpp.ModeOff {
		return VerifiedApproval{}, fmt.Errorf("%w: tool %s is now Off on %s", ErrVerifyRefused, row.ToolName, ep.Slug)
	}
	res.ToolPair = &tp

	// Re-check PolicyEngine.Decide on current state!
	var epLimits, pairOverrides map[string]any
	_ = json.Unmarshal(ep.LimitsJSON, &epLimits)
	_ = json.Unmarshal(tp.LimitsJSON, &pairOverrides)
	var bypass *time.Time
	if tp.TempBypassUntil != nil {
		t := time.UnixMilli(*tp.TempBypassUntil)
		bypass = &t
	}
	toolDef := opts.Tool
	if toolDef.Name == "" {
		toolDef.Name = row.ToolName
	}
	pv := policy.PairView{
		EndpointID:       ep.ID,
		EndpointSlug:     ep.Slug,
		EndpointEnv:      gpp.ParseEndpointEnv(ep.Env),
		EndpointReadOnly: ep.ReadOnly,
		ConnectionID:     conn.ID,
		ConnectionName:   conn.Name,
		ConnectionEnv:    gpp.ParseEnv(conn.Env),
		ConnectorType:    conn.Type,
		PolicySection:    opts.PolicySection,
		ConfigSchema:     opts.ConfigSchema,
		Tool:             toolDef,
		ToolKey:          row.ToolKey,
		Mode:             gpp.Mode(tp.Mode),
		TempBypassUntil:  bypass,
		EndpointLimits:   epLimits,
		Overrides:        pairOverrides,
	}
	connCfg := &gpp.ConnectionConfig{
		ID:      conn.ID,
		Name:    conn.Name,
		Type:    conn.Type,
		Env:     gpp.ParseEnv(conn.Env),
		Version: conn.ConfigVersion,
		Config:  conn.ConfigJSON,
	}

	cls := opts.Classification
	if cls == nil && opts.Classify != nil {
		cls, err = opts.Classify(ctx, conn, s.engine.View(pv, connCfg))
		if err != nil {
			cls = nil
		}
	}
	if cls == nil {
		// Default to MUTATION if no classifier callback was supplied during re-verification.
		cls = &gpp.Classification{Kind: gpp.ClassificationMutation}
	}
	dec := s.engine.Decide(pv, connCfg, cls)
	res.Decision = &dec
	if dec.Outcome == policy.OutcomeDeny || dec.Outcome == policy.OutcomeUnknownTool {
		return VerifiedApproval{}, fmt.Errorf("%w: denied by policy %s (%s)", ErrVerifyRefused, dec.RuleID, dec.Reason)
	}
	return res, nil
}

func approvedConfigVersion(callJSON json.RawMessage) (int64, error) {
	v, err := canonical.DecodeValue(callJSON)
	if err != nil {
		return 0, err
	}
	obj, _ := v.(map[string]any)
	conn, _ := obj["connection"].(map[string]any)
	switch n := conn["version"].(type) {
	case json.Number:
		return n.Int64()
	case float64:
		return int64(n), nil
	case int64:
		return n, nil
	default:
		return 0, errors.New("missing connection.version")
	}
}

func newID(prefix string) (string, error) {
	var b [12]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func newHandle(prefix string) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}
