package gpp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxSecretReads is the maximum number of secret reads a single call may perform.
	MaxSecretReads = 16
	// MaxTaints is the maximum number of taint/add values a single call may send.
	MaxTaints = 64
	// MaxTaintChars is the maximum rune/char length of a single taint/add value (24 KiB for PEM private keys).
	MaxTaintChars = 24 * 1024
)

// ResolvedSecret is returned by a SecretProvider for secrets/get.
type ResolvedSecret struct {
	Text     []byte // UTF-8 secret bytes (zeroed by registry after marshaling)
	Binary   []byte // raw binary bytes (if non-nil, encoded as base64)
	Version  string
	NotAfter *time.Time
}

// ResolvedLogin is returned by a SecretProvider for secrets/login.
type ResolvedLogin struct {
	Username string
	Password []byte // UTF-8 password bytes (zeroed after marshaling)
	Version  string
	NotAfter *time.Time
}

// SecretProvider supplies connection-scoped secrets to SecretCallbackRegistry.
type SecretProvider interface {
	GetSecret(ctx context.Context, connID, field string) (ResolvedSecret, error)
	GetLogin(ctx context.Context, connID, field string) (ResolvedLogin, error)
	GetMeta(ctx context.Context, connID, field string) (SecretMetaResult, error)
}

// HandleSealer seals and opens opaque connector handles bound to (purpose, connID).
type HandleSealer interface {
	SealHandle(purpose, connID string, payload []byte, ttl ...time.Duration) (string, error)
	OpenHandle(purpose, connID, handle string) ([]byte, error)
}

// TaintSink receives secrets resolved or derived during a call so the masker redacts them.
type TaintSink interface {
	Add(value string)
	AddBytes(value []byte)
	AddLogin(username, password string)
}

// CallServices optionally provides module-only core callbacks (quota, mask preview, caller scope, ssh cert, progress, client logs).
type CallServices struct {
	AcquireQuota func(key string, permitsPerMinute int) bool
	MaskPreview  func(tree json.RawMessage) (json.RawMessage, error) // with the policy that masks the call's result
	CallerScope  func() string
	SignSSHCert  func(ctx context.Context, connID string, params SecretSSHCertParams) (SecretSSHCertResult, error)
	OnProgress   func(progress float64, total *float64, message string)
	OnClientLog  func(level, logger string, data json.RawMessage)
	OnLog        func(level, logger, callID, message string)
}

type callScope struct {
	hostInstance int64
	generation   string
	connID       string
	callID       string
	fields       map[string]struct{}
	provider     SecretProvider
	sealer       HandleSealer
	taint        TaintSink
	services     *CallServices
	moduleCall   bool

	reads      atomic.Int32
	taints     atomic.Int32
	taintOver  atomic.Bool
}

// CallPermit represents an active call's callback token. Close() revokes it immediately.
type CallPermit struct {
	reg   *SecretCallbackRegistry
	token string
	scope *callScope
}

// Token returns the 128-bit "ct_<base64url>" call token passed to the plugin host.
func (p *CallPermit) Token() string { return p.token }

// TaintOverLimit reports whether the host exceeded MaxTaints (64) or MaxTaintChars (24576).
// Callers MUST fail closed and withhold the call's answer when true.
func (p *CallPermit) TaintOverLimit() bool {
	return p.scope.taintOver.Load() || int(p.scope.taints.Load()) > MaxTaints
}

// ReadCount returns how many secret reads were performed during this call.
func (p *CallPermit) ReadCount() int {
	return int(p.scope.reads.Load())
}

// Close revokes the call token so subsequent host callbacks fail with SECRET_DENIED.
func (p *CallPermit) Close() {
	p.reg.revoke(p.token)
}

// SecretCallbackRegistry manages active per-call tokens and handles host -> core
// callbacks (secrets/*, taint/add, handles/*, quota/acquire, mask/preview, progress, logs).
type SecretCallbackRegistry struct {
	mu      sync.RWMutex
	byToken map[string]*callScope
}

// NewSecretCallbackRegistry creates an empty callback registry.
func NewSecretCallbackRegistry() *SecretCallbackRegistry {
	return &SecretCallbackRegistry{
		byToken: make(map[string]*callScope),
	}
}

// Open registers a 128-bit call token scoped to (hostInstance, generation, connID, secretFields).
func (r *SecretCallbackRegistry) Open(
	hostInstance int64,
	generation, connID, callID string,
	secretFields []string,
	provider SecretProvider,
	sealer HandleSealer,
	taint TaintSink,
	services *CallServices,
	isModule bool,
) (*CallPermit, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return nil, fmt.Errorf("gpp: generate call token: %w", err)
	}
	token := "ct_" + base64.RawURLEncoding.EncodeToString(raw[:])
	fields := make(map[string]struct{}, len(secretFields))
	for _, f := range secretFields {
		fields[f] = struct{}{}
	}
	scope := &callScope{
		hostInstance: hostInstance,
		generation:   generation,
		connID:       connID,
		callID:       callID,
		fields:       fields,
		provider:     provider,
		sealer:       sealer,
		taint:        taint,
		services:     services,
		moduleCall:   isModule,
	}
	r.mu.Lock()
	r.byToken[token] = scope
	r.mu.Unlock()
	return &CallPermit{reg: r, token: token, scope: scope}, nil
}

func (r *SecretCallbackRegistry) revoke(token string) {
	r.mu.Lock()
	delete(r.byToken, token)
	r.mu.Unlock()
}

// LiveTokens returns the number of currently active call tokens.
func (r *SecretCallbackRegistry) LiveTokens() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byToken)
}

func (r *SecretCallbackRegistry) lookupScope(hostInstance int64, token string) (*callScope, error) {
	if token == "" {
		return nil, &RPCError{Code: ErrCodeSecretDenied, Message: "No secret for this token: the call is over."}
	}
	r.mu.RLock()
	s := r.byToken[token]
	r.mu.RUnlock()
	if s == nil {
		return nil, &RPCError{Code: ErrCodeSecretDenied, Message: "No secret for this token: the call is over."}
	}
	if s.hostInstance != hostInstance {
		return nil, &RPCError{Code: ErrCodeSecretDenied, Message: "This token isn't this host's."}
	}
	return s, nil
}

func checkField(s *callScope, field string) error {
	if field == "" {
		return &RPCError{Code: ErrCodeSecretDenied, Message: "The connection has no secret field ."}
	}
	if _, ok := s.fields[field]; !ok {
		return &RPCError{Code: ErrCodeSecretDenied, Message: "The connection has no secret field " + field + "."}
	}
	return nil
}

func countRead(s *callScope) error {
	if int(s.reads.Add(1)) > MaxSecretReads {
		return &RPCError{Code: ErrCodeSecretDenied, Message: fmt.Sprintf("A call may read at most %d secrets.", MaxSecretReads)}
	}
	return nil
}

// HandlerForHost returns a PeerHandler bound to hostInstance that dispatches all
// host -> core requests and notifications.
func (r *SecretCallbackRegistry) HandlerForHost(hostInstance int64, onLog func(LogParams), onToolsChanged func()) PeerHandler {
	return &hostInboundHandler{
		reg:            r,
		hostInstance:   hostInstance,
		onLog:          onLog,
		onToolsChanged: onToolsChanged,
	}
}

type hostInboundHandler struct {
	reg            *SecretCallbackRegistry
	hostInstance   int64
	onLog          func(LogParams)
	onToolsChanged func()
}

func (h *hostInboundHandler) HandleRequest(ctx context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case MethodSecretsGet:
		return h.handleSecretsGet(ctx, params)
	case MethodSecretsLogin:
		return h.handleSecretsLogin(ctx, params)
	case MethodSecretsMeta:
		return h.handleSecretsMeta(ctx, params)
	case MethodSecretsSSHCertificate:
		return h.handleSecretsSSHCertificate(ctx, params)
	case MethodHandlesSeal:
		return h.handleHandlesSeal(params)
	case MethodHandlesOpen:
		return h.handleHandlesOpen(params)
	case MethodQuotaAcquire:
		return h.handleQuotaAcquire(params)
	case MethodMaskPreview:
		return h.handleMaskPreview(params)
	case MethodCallerScope:
		return h.handleCallerScope(params)
	default:
		return nil, &RPCError{Code: ErrCodeMethodNotFound, Message: "Unknown method: " + method}
	}
}

func (h *hostInboundHandler) HandleNotification(method string, params json.RawMessage) {
	switch method {
	case MethodTaintAdd:
		h.handleTaintAdd(params)
	case MethodLog:
		if h.onLog != nil {
			var lp LogParams
			if err := json.Unmarshal(params, &lp); err == nil {
				h.onLog(lp)
			}
		}
	case MethodToolsChanged:
		if h.onToolsChanged != nil {
			h.onToolsChanged()
		}
	case MethodProgress:
		var pp ProgressParams
		if err := json.Unmarshal(params, &pp); err == nil {
			if s, err := h.reg.lookupScope(h.hostInstance, pp.CallToken); err == nil && s.moduleCall && s.services != nil && s.services.OnProgress != nil {
				s.services.OnProgress(pp.Progress, pp.Total, pp.Message)
			}
		}
	case MethodClientLog:
		var cl ClientLogParams
		if err := json.Unmarshal(params, &cl); err == nil {
			if s, err := h.reg.lookupScope(h.hostInstance, cl.CallToken); err == nil && s.moduleCall && s.services != nil && s.services.OnClientLog != nil {
				s.services.OnClientLog(cl.Level, cl.Logger, cl.Data)
			}
		}
	}
}

func (h *hostInboundHandler) handleSecretsGet(ctx context.Context, raw json.RawMessage) (any, error) {
	var p SecretFieldParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if err := checkField(scope, p.Field); err != nil {
		return nil, err
	}
	if err := countRead(scope); err != nil {
		return nil, err
	}
	if scope.provider == nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: "No secret provider configured."}
	}
	sec, err := scope.provider.GetSecret(ctx, scope.connID, p.Field)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: err.Error()}
	}
	defer wipeBytes(sec.Text)
	defer wipeBytes(sec.Binary)

	res := SecretResult{Version: sec.Version}
	if sec.NotAfter != nil {
		res.NotAfter = sec.NotAfter.UTC().Format(time.RFC3339)
	}
	if sec.Binary != nil {
		if scope.taint != nil {
			scope.taint.AddBytes(sec.Binary)
		}
		res.Value = base64.StdEncoding.EncodeToString(sec.Binary)
		res.Encoding = "base64"
	} else {
		val := string(sec.Text)
		if scope.taint != nil {
			scope.taint.Add(val)
		}
		res.Value = val
		res.Encoding = "utf8"
	}
	return res, nil
}

func (h *hostInboundHandler) handleSecretsLogin(ctx context.Context, raw json.RawMessage) (any, error) {
	var p SecretFieldParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if err := checkField(scope, p.Field); err != nil {
		return nil, err
	}
	if err := countRead(scope); err != nil {
		return nil, err
	}
	if scope.provider == nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: "No secret provider configured."}
	}
	login, err := scope.provider.GetLogin(ctx, scope.connID, p.Field)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: err.Error()}
	}
	defer wipeBytes(login.Password)

	pw := string(login.Password)
	if scope.taint != nil {
		scope.taint.AddLogin(login.Username, pw)
	}
	res := SecretLoginResult{
		Username: login.Username,
		Password: pw,
		Encoding: "utf8",
		Version:  login.Version,
	}
	if login.NotAfter != nil {
		res.NotAfter = login.NotAfter.UTC().Format(time.RFC3339)
	}
	return res, nil
}

func (h *hostInboundHandler) handleSecretsMeta(ctx context.Context, raw json.RawMessage) (any, error) {
	var p SecretFieldParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if err := checkField(scope, p.Field); err != nil {
		return nil, err
	}
	if scope.provider == nil {
		return SecretMetaResult{Set: false}, nil
	}
	meta, err := scope.provider.GetMeta(ctx, scope.connID, p.Field)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: err.Error()}
	}
	return meta, nil
}

func (h *hostInboundHandler) handleTaintAdd(raw json.RawMessage) {
	var p TaintAddParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return
	}
	if len(p.Value) == 0 {
		return
	}
	if len(p.Value) > MaxTaintChars || int(scope.taints.Add(1)) > MaxTaints {
		scope.taintOver.Store(true)
		return
	}
	if scope.taint != nil {
		scope.taint.Add(p.Value)
	}
}

func (h *hostInboundHandler) handleHandlesSeal(raw json.RawMessage) (any, error) {
	var p HandlesSealParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if scope.sealer == nil {
		return nil, &RPCError{Code: ErrCodeInternalError, Message: "Handle sealing is not available."}
	}
	var ttl time.Duration
	if p.TTLSeconds > 0 {
		ttl = time.Duration(p.TTLSeconds) * time.Second
	}
	handle, err := scope.sealer.SealHandle(p.Purpose, scope.connID, p.Payload, ttl)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: err.Error()}
	}
	return HandlesSealResult{Handle: handle}, nil
}

func (h *hostInboundHandler) handleHandlesOpen(raw json.RawMessage) (any, error) {
	var p HandlesOpenParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if scope.sealer == nil {
		return nil, &RPCError{Code: ErrCodeInternalError, Message: "Handle opening is not available."}
	}
	payload, err := scope.sealer.OpenHandle(p.Purpose, scope.connID, p.Handle)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: err.Error()}
	}
	return HandlesOpenResult{Payload: json.RawMessage(payload)}, nil
}

func (h *hostInboundHandler) handleQuotaAcquire(raw json.RawMessage) (any, error) {
	var p QuotaAcquireParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if !scope.moduleCall || scope.services == nil || scope.services.AcquireQuota == nil {
		return QuotaAcquireResult{Granted: true}, nil
	}
	return QuotaAcquireResult{Granted: scope.services.AcquireQuota(p.Key, p.PermitsPerMinute)}, nil
}

func (h *hostInboundHandler) handleMaskPreview(raw json.RawMessage) (any, error) {
	var p MaskPreviewParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if !scope.moduleCall || scope.services == nil || scope.services.MaskPreview == nil {
		return nil, &RPCError{Code: ErrCodeMethodNotFound, Message: "mask/preview not enabled for this call"}
	}
	masked, err := scope.services.MaskPreview(p.Tree)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeInternalError, Message: err.Error()}
	}
	return MaskPreviewResult{Tree: masked}, nil
}

func (h *hostInboundHandler) handleCallerScope(raw json.RawMessage) (any, error) {
	var p struct {
		CallToken string `json:"callToken"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	var scopeVal any
	if scope.services != nil && scope.services.CallerScope != nil {
		if s := scope.services.CallerScope(); s != "" {
			scopeVal = s
		}
	}
	return map[string]any{"scope": scopeVal}, nil
}

func checkSSHCertField(field string) error {
	switch field {
	case "/credentials/vault", "/jump/credentials/vault", "/sshTunnel/credentials/vault":
		return nil
	default:
		return &RPCError{Code: ErrCodeSecretDenied, Message: "Vault SSH CA signing is not permitted for field " + field + "."}
	}
}

func (h *hostInboundHandler) handleSecretsSSHCertificate(ctx context.Context, raw json.RawMessage) (any, error) {
	var p SecretSSHCertParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "Invalid params: " + err.Error()}
	}
	scope, err := h.reg.lookupScope(h.hostInstance, p.CallToken)
	if err != nil {
		return nil, err
	}
	if err := checkSSHCertField(p.Field); err != nil {
		return nil, err
	}
	if err := countRead(scope); err != nil {
		return nil, err
	}
	if scope.services == nil || scope.services.SignSSHCert == nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: "Vault SSH CA certificate signing is not configured for this connection."}
	}
	res, err := scope.services.SignSSHCert(ctx, scope.connID, p)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeSecretUnavailable, Message: err.Error()}
	}
	if scope.taint != nil && res.Certificate != "" {
		scope.taint.Add(res.Certificate)
	}
	return res, nil
}

// ParseMajorSemver extracts the major version number from a semver string like "2.1.0".
func ParseMajorSemver(v string) (int, error) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if v == "" {
		return 0, fmt.Errorf("empty semver")
	}
	part := v
	if dot := strings.IndexByte(part, '.'); dot >= 0 {
		part = part[:dot]
	}
	var n int
	if _, err := fmt.Sscanf(part, "%d", &n); err != nil {
		return 0, fmt.Errorf("invalid semver %q", v)
	}
	return n, nil
}
