package ops

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/policy"
	"github.com/gaterook/grai/internal/store"
)

const (
	suggestLocalTimeout       = 5 * time.Second
	suggestServiceTimeout     = 15 * time.Second
	discoverHelperTimeout     = 15 * time.Second
	schemeProbeTimeout        = 1200 * time.Millisecond
	suggestMaxFields          = 64
	suggestMaxOptionsPerField = 200
	suggestMaxNotes           = 8
	suggestMaxSchemeProbes    = 4
	maxRemoteBrowsePathLen    = 4096
)

// HelperRequest is the shared request payload for interactive connection form helpers
// (suggest, discoverDatabases, discoverProjects, browseFiles) in both Create and Edit modes.
// When Existing is set (connection ID or name), untouched stored secrets are resolved from
// vault server-side without ever sending secret values to the browser.
type HelperRequest struct {
	Automatic      bool           `json:"automatic,omitempty"`
	StartConnector bool           `json:"startConnector,omitempty"` // Explicit request to load local settings suggestions.
	Type           string         `json:"type"`
	Env            string         `json:"env,omitempty"`
	Config         map[string]any `json:"config,omitempty"`
	Secrets        map[string]any `json:"secrets,omitempty"`
	Existing       string         `json:"existing,omitempty"`
	Scope          string         `json:"scope,omitempty"`
	Path           string         `json:"path,omitempty"`
	TrustHostKey   bool           `json:"trustHostKey,omitempty"`
}

// SuggestResult is the bounded, secret-masked JSON payload returned by SuggestConnection.
type SuggestResult struct {
	Skipped bool                          `json:"skipped,omitempty"`
	Fields  map[string]gpp.SuggestedField `json:"fields"`
	Notes   []string                      `json:"notes"`
}

func (r SuggestResult) MarshalJSON() ([]byte, error) {
	type alias SuggestResult
	a := alias(r)
	if a.Fields == nil {
		a.Fields = map[string]gpp.SuggestedField{}
	}
	if a.Notes == nil {
		a.Notes = []string{}
	}
	return json.Marshal(a)
}

// DiscoverDatabasesResult is returned by DiscoverDatabases.
type DiscoverDatabasesResult struct {
	Skipped                bool                     `json:"skipped,omitempty"`
	OK                     bool                     `json:"ok"`
	Databases              []string                 `json:"databases"`
	DiscoveryComplete      bool                     `json:"discoveryComplete"`
	AutoTrustedHostKeys    []gpp.AutoTrustedHostKey `json:"autoTrustedHostKeys,omitempty"`
	AutoTrustedConfigPatch json.RawMessage          `json:"autoTrustedConfigPatch,omitempty"`
	NeedsConfirmation      *gpp.TestConfirmation    `json:"needsConfirmation,omitempty"`
	Error                  *gpp.TestError           `json:"error,omitempty"`
}

// DiscoveredProject represents a single project returned by DiscoverProjects.
type DiscoveredProject struct {
	ProjectID   string `json:"projectId"`
	DisplayName string `json:"displayName,omitempty"`
}

// DiscoverProjectsResult is returned by DiscoverProjects.
type DiscoverProjectsResult struct {
	OK                bool                `json:"ok"`
	Projects          []DiscoveredProject `json:"projects"`
	DiscoveryComplete bool                `json:"discoveryComplete"`
	Error             *gpp.TestError      `json:"error,omitempty"`
}

// RemoteFileEntry represents one directory or file entry returned by BrowseRemoteFiles.
type RemoteFileEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
	Size int64  `json:"size"`
}

// BrowseFilesResult is returned by BrowseRemoteFiles.
type BrowseFilesResult struct {
	OK                     bool                     `json:"ok"`
	Path                   string                   `json:"path"`
	Parent                 string                   `json:"parent,omitempty"`
	Entries                []RemoteFileEntry        `json:"entries"`
	Truncated              bool                     `json:"truncated"`
	AutoTrustedHostKeys    []gpp.AutoTrustedHostKey `json:"autoTrustedHostKeys,omitempty"`
	AutoTrustedConfigPatch json.RawMessage          `json:"autoTrustedConfigPatch,omitempty"`
	NeedsConfirmation      *gpp.TestConfirmation    `json:"needsConfirmation,omitempty"`
	Error                  *gpp.TestError           `json:"error,omitempty"`
}

type preparedHelper struct {
	skipped         bool
	connType        string
	connName        string
	env             gpp.Env
	cfgMap          map[string]any
	baseProvider    *connSecretProvider
	overrides       map[string][]byte
	overrideSources map[string]string
	allSecretFields []string
	cleanup         func()
}

func (e *Engine) prepareHelperCall(ctx context.Context, req HelperRequest, mayStartConnector bool) (*preparedHelper, error) {
	var (
		existingConn *store.Connection
		storedFields []string
		baseProvider *connSecretProvider
	)

	if existingKey := strings.TrimSpace(req.Existing); existingKey != "" {
		c, err := e.savedConnection(ctx, existingKey)
		if err != nil {
			return nil, err
		}
		existingConn = &c
		baseProvider = &connSecretProvider{store: e.store, conn: c}
		storedFields, _ = e.store.ListSecretFields(ctx, c.ID)
	}

	rawType := strings.ToLower(strings.TrimSpace(req.Type))
	if rawType == "" && existingConn != nil {
		rawType = existingConn.Type
	}
	if card, ok := catalog.FindCard(rawType); ok {
		rawType = card.Type
	}
	if _, ok := catalog.FindConnectorType(rawType); !ok {
		return nil, fmt.Errorf("%w: unknown connector type %q", ErrInvalidInput, req.Type)
	}

	rawEnv := strings.TrimSpace(req.Env)
	if rawEnv == "" && existingConn != nil {
		rawEnv = existingConn.Env
	}
	env := gpp.ParseEnv(rawEnv)

	var cfgMap map[string]any
	if req.Config != nil {
		cfgMap = cloneMap(req.Config)
		stripEmptyOptionalHostSections(cfgMap)
		if err := e.rejectPlaintextSecretsInConfig(rawType, cfgMap); err != nil {
			return nil, err
		}
	} else if existingConn != nil {
		_ = json.Unmarshal(existingConn.ConfigJSON, &cfgMap)
	}
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}

	if err := e.checkLocalPathSettings(rawType, cfgMap); err != nil {
		return nil, err
	}

	// Keep local scheme detection available, but don't resolve file, environment
	// or vault references for a helper that cannot use its connector yet.
	if !mayStartConnector && e.inactivePackage(rawType) {
		return &preparedHelper{
			skipped: true, connType: rawType, cfgMap: cfgMap,
			allSecretFields: storedFields, cleanup: func() {},
		}, nil
	}
	overrides, overrideSources, cleanup, err := e.resolveHelperSecrets(ctx, req.Secrets)
	if err != nil {
		return nil, err
	}

	overrideFieldList := make([]string, 0, len(overrides))
	for ptr := range overrides {
		overrideFieldList = append(overrideFieldList, ptr)
	}

	allFields := mergeFieldLists(storedFields, overrideFieldList)

	connName := "draft"
	if existingConn != nil && existingConn.Name != "" {
		connName = existingConn.Name
	}

	return &preparedHelper{
		connType:        rawType,
		connName:        connName,
		env:             env,
		cfgMap:          cfgMap,
		baseProvider:    baseProvider,
		overrides:       overrides,
		overrideSources: overrideSources,
		allSecretFields: allFields,
		cleanup:         cleanup,
	}, nil
}

func (e *Engine) resolveHelperSecrets(ctx context.Context, raw map[string]any) (map[string][]byte, map[string]string, func(), error) {
	if len(raw) == 0 {
		return map[string][]byte{}, map[string]string{}, func() {}, nil
	}
	direct := make(map[string]string)
	sources := make(map[string]EditSecretSource)
	for rawPtr, val := range raw {
		ptr := normalizePointer(rawPtr)
		if ptr == "" || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if v != "" {
				direct[ptr] = v
			}
		case map[string]any:
			src := EditSecretSource{
				Source:   stringFromMap(v, "source"),
				Value:    stringFromMap(v, "value"),
				Path:     stringFromMap(v, "path"),
				Selector: stringFromMap(v, "selector"),
				Key:      stringFromMap(v, "key"),
				Ref:      stringFromMap(v, "ref"),
			}
			sources[ptr] = src
		}
	}
	resolved, sourceNames, _, cleanup, err := e.resolveEditSecrets(ctx, direct, sources)
	if err != nil {
		return nil, nil, func() {}, err
	}
	return resolved, sourceNames, cleanup, nil
}

// SuggestConnection invokes connector/suggest on the backing JVM connector module
// (scope="local" with 5s timeout, or scope="service" with 15s timeout using typed/stored secrets
// under per-call Taint + Masker), augments "local" scope with a fast Go TLS/HTTP scheme probe
// for bare host[:port] URL fields, and bounds & masks every suggestion so secrets never leak.
func (e *Engine) SuggestConnection(ctx context.Context, req HelperRequest) (*SuggestResult, error) {
	scopeLower := strings.ToLower(strings.TrimSpace(req.Scope))
	gppScope := gpp.SuggestScopeLocal
	timeout := suggestLocalTimeout
	isService := false
	switch scopeLower {
	case "", "local":
		gppScope = gpp.SuggestScopeLocal
		timeout = suggestLocalTimeout
	case "service":
		gppScope = gpp.SuggestScopeService
		timeout = suggestServiceTimeout
		isService = true
	default:
		return nil, fmt.Errorf("%w: invalid suggest scope %q (want local or service)", ErrInvalidInput, req.Scope)
	}

	start := req.StartConnector && !req.Automatic && !isService
	prep, err := e.prepareHelperCall(ctx, req, start)
	if err != nil {
		return nil, err
	}
	defer prep.cleanup()

	callTaint := newDraftCallTaint()
	defer callTaint.Clear()
	for _, b := range prep.overrides {
		callTaint.AddBytes(b)
	}

	rawSuggestions := gpp.Suggestions{
		Fields: map[string]gpp.SuggestedField{},
		Notes:  []string{},
	}

	var schemaMap map[string]any
	var schemaSecretFields []string
	if schemaResp, serr := e.GetConnectorSchema(prep.connType); serr == nil {
		schemaMap = schemaResp.Schema
		schemaSecretFields = schemaResp.SecretFields
	}

	if !prep.skipped && prep.connType != "mcp-server" {
		cfgBytes, merr := json.Marshal(prep.cfgMap)
		if merr != nil {
			return nil, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
		}
		callID, _ := randomPrefixedID("sugg_")
		connCfg, _ := gpp.ConnectionConfig{
			ID:           "draft-" + callID,
			Name:         prep.connName,
			Type:         prep.connType,
			Env:          prep.env,
			Version:      1,
			Config:       json.RawMessage(cfgBytes),
			SecretFields: prep.allSecretFields,
		}.WithComputedHash()

		if isService {
			if _, err := e.localDBFiles(connCfg); err != nil {
				return nil, err
			}
		}
		mod, hp, release, herr := e.draftHost(ctx, prep.connType, false)
		if errors.Is(herr, gpp.ErrDisposableBusy) {
			rawSuggestions.Notes = append(rawSuggestions.Notes, draftBusyMessage)
		} else if herr != nil && start {
			prep.skipped = true
			rawSuggestions.Notes = append(rawSuggestions.Notes, "Could not start the connector. Check the download and retry.")
		} else if herr == nil {
			defer release()
			provider := &overlaySecretProvider{
				base:            prep.baseProvider,
				denyBaseReads:   !isService,
				overrides:       prep.overrides,
				overrideSources: prep.overrideSources,
				configJSON:      json.RawMessage(cfgBytes),
			}
			allowedFields := mergeFieldLists(prep.allSecretFields, mod.SecretPointers)
			permit, perr := e.hosts.Registry().Open(
				hp.Instance, mod.Generation, connCfg.ID, callID, allowedFields,
				provider, e.vault, callTaint, e.callServices(callTaint, "suggest", connCfg.Config, mask.DefaultPolicy(connCfg.Env)), true,
			)
			if perr == nil {
				callCtx, cancel := context.WithTimeout(ctx, timeout+draftCallGrace)
				lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
				sugg, serr := hp.Suggest(callCtx, gpp.SuggestParams{
					Generation: mod.Generation,
					CallID:     callID,
					CallToken:  permit.Token(),
					Connection: connCfg,
					TimeoutMs:  int64(timeout / time.Millisecond),
					Limits:     lim,
					Egress:     e.egressGrantFor(connCfg),
					Scope:      gppScope,
				})
				failure := draftWorkerFailure(ctx, callCtx, hp, serr, "suggesting settings")
				cancel()
				taintOver := permit.TaintOverLimit()
				permit.Close()
				release()

				if taintOver {
					// Fail closed: withhold all suggestions if connector exceeded per-call taint cap.
					return &SuggestResult{
						Fields: map[string]gpp.SuggestedField{},
						Notes:  []string{},
					}, nil
				}
				if failure != nil {
					rawSuggestions.Notes = append(rawSuggestions.Notes, failure.Message)
				} else if serr != nil {
					if note := suggestErrorNote(serr); note != "" {
						rawSuggestions.Notes = append(rawSuggestions.Notes, note)
					}
				} else {
					rawSuggestions = sugg
					if rawSuggestions.Fields == nil {
						rawSuggestions.Fields = map[string]gpp.SuggestedField{}
					}
				}
			}
		}
	}

	// For "local" scope, also run fast Go TLS/HTTP scheme probe (1.2s timeout) for bare host[:port] URL fields.
	if !isService && schemaMap != nil {
		e.augmentWithSchemeProbes(ctx, prep.connType, schemaMap, prep.cfgMap, &rawSuggestions)
	}

	secretSet := make(map[string]struct{}, len(schemaSecretFields)+len(prep.allSecretFields))
	for _, p := range mergeFieldLists(schemaSecretFields, prep.allSecretFields) {
		secretSet[normalizePointer(p)] = struct{}{}
	}
	result := e.sanitizeSuggestions(rawSuggestions, callTaint.taint, secretSet)
	result.Skipped = prep.skipped
	return result, nil
}

func suggestErrorNote(err error) string {
	if err == nil {
		return ""
	}
	var rpcErr *gpp.RPCError
	if errors.As(err, &rpcErr) {
		if rpcErr.Code == gpp.ErrCodeMethodNotFound {
			return ""
		}
		return strings.TrimSpace(rpcErr.Message)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Suggestions timed out before completing."
	}
	return strings.TrimSpace(err.Error())
}

func (e *Engine) sanitizeSuggestions(raw gpp.Suggestions, taint *mask.Taint, secretPtrs map[string]struct{}) *SuggestResult {
	out := &SuggestResult{
		Fields: make(map[string]gpp.SuggestedField),
		Notes:  make([]string, 0),
	}

	isClean := func(s string) bool {
		if s == "" {
			return true
		}
		res := e.masker.Text(s, taint, mask.SecretsOnly)
		return res.Text == s && !res.Outcome.Masked()
	}

	keys := make([]string, 0, len(raw.Fields))
	for k := range raw.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rawPtr := range keys {
		if len(out.Fields) >= suggestMaxFields {
			break
		}
		ptr := normalizePointer(rawPtr)
		if ptr == "" {
			continue
		}
		if _, isSecret := secretPtrs[ptr]; isSecret {
			continue
		}
		if lastSeg := pointerLastSegment(ptr); mask.IsSensitiveKey(lastSeg) {
			continue
		}

		f := raw.Fields[rawPtr]
		cleanVal := strings.TrimSpace(f.Value)
		if cleanVal != "" && !isClean(cleanVal) {
			cleanVal = ""
		}

		cleanOpts := make([]gpp.SuggestedOption, 0, min(len(f.Options), suggestMaxOptionsPerField))
		seenVals := make(map[string]struct{}, len(f.Options))
		for _, opt := range f.Options {
			if len(cleanOpts) >= suggestMaxOptionsPerField {
				break
			}
			val := opt.Value
			if val == "" {
				continue
			}
			// Omit any option whose value is mutated by secret masking so secrets never leak!
			if !isClean(val) {
				continue
			}
			if _, dup := seenVals[val]; dup {
				continue
			}
			if taint != nil && ((opt.Label != "" && taint.OccursIn(opt.Label)) || (opt.Detail != "" && taint.OccursIn(opt.Detail))) {
				continue
			}
			label := opt.Label
			if label != "" && !isClean(label) {
				label = ""
			}
			detail := opt.Detail
			if detail != "" && !isClean(detail) {
				detail = ""
			}
			seenVals[val] = struct{}{}
			cleanOpts = append(cleanOpts, gpp.SuggestedOption{
				Value:  val,
				Label:  label,
				Detail: detail,
			})
		}

		source := f.Source
		if source != "" && !isClean(source) {
			source = ""
		}

		if len(cleanOpts) == 0 && cleanVal == "" && !f.Complete {
			continue
		}
		out.Fields[ptr] = gpp.SuggestedField{
			Options:  cleanOpts,
			Value:    cleanVal,
			Source:   source,
			Complete: f.Complete,
		}
	}

	seenNotes := make(map[string]struct{}, suggestMaxNotes)
	for _, note := range raw.Notes {
		if len(out.Notes) >= suggestMaxNotes {
			break
		}
		masked := strings.TrimSpace(e.masker.Text(note, taint, mask.SecretsOnly).Text)
		if masked == "" {
			continue
		}
		if len(masked) > 512 {
			masked = masked[:512]
		}
		if _, dup := seenNotes[masked]; dup {
			continue
		}
		seenNotes[masked] = struct{}{}
		out.Notes = append(out.Notes, masked)
	}

	return out
}

func pointerLastSegment(ptr string) string {
	idx := strings.LastIndexByte(ptr, '/')
	if idx < 0 || idx+1 >= len(ptr) {
		return ptr
	}
	seg := ptr[idx+1:]
	return strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
}

// ── Fast Go TLS/HTTP Scheme Probe (1.2s timeout) ────────────────────────────────────────────────

type schemeProbeTarget struct {
	pointer string
	rawVal  string
}

func (e *Engine) augmentWithSchemeProbes(ctx context.Context, connType string, schema map[string]any, cfg map[string]any, out *gpp.Suggestions) {
	ptrs := extractHTTPURLPointers(schema)
	if connType == "mcp-server" {
		ptrs = mergeFieldLists(ptrs, []string{"/connection/url"})
	}
	if len(ptrs) == 0 {
		return
	}

	var targets []schemeProbeTarget
	for _, ptr := range ptrs {
		if len(targets) >= suggestMaxSchemeProbes {
			break
		}
		if existing, ok := out.Fields[ptr]; ok && (len(existing.Options) > 0 || existing.Value != "") {
			continue
		}
		rawVal := strings.TrimSpace(lookupStringByPointer(cfg, ptr))
		if rawVal == "" || strings.Contains(rawVal, "://") {
			continue
		}
		if !looksLikeBareHostTarget(rawVal) {
			continue
		}
		targets = append(targets, schemeProbeTarget{pointer: ptr, rawVal: rawVal})
	}
	if len(targets) == 0 {
		return
	}

	probeCtx, cancel := context.WithTimeout(ctx, schemeProbeTimeout)
	defer cancel()

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, tgt := range targets {
		wg.Add(1)
		go func(t schemeProbeTarget) {
			defer wg.Done()
			opts := probeScheme(probeCtx, t.rawVal)
			if len(opts) == 0 {
				return
			}
			mu.Lock()
			out.Fields[t.pointer] = gpp.SuggestedField{
				Options:  opts,
				Value:    opts[0].Value,
				Source:   "scheme-probe",
				Complete: false,
			}
			mu.Unlock()
		}(tgt)
	}
	wg.Wait()
}

func extractHTTPURLPointers(schema map[string]any) []string {
	if len(schema) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	visitedRefs := make(map[string]bool)

	var walk func(node map[string]any, prefix string, depth int)
	walk = func(node map[string]any, prefix string, depth int) {
		if node == nil || depth > 24 {
			return
		}
		if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") && !visitedRefs[ref] {
			if target := resolveLocalSchemaRef(schema, ref); target != nil {
				visitedRefs[ref] = true
				walk(target, prefix, depth+1)
				delete(visitedRefs, ref)
			}
		}
		if props, ok := node["properties"].(map[string]any); ok {
			for k, raw := range props {
				prop, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				ptr := prefix + "/" + escapeJSONPointer(k)
				if isSchemaPropSecret(prop) {
					continue
				}
				if pat, ok := prop["pattern"].(string); ok && strings.Contains(pat, "https?://") {
					t, _ := prop["type"].(string)
					if t == "" || t == "string" {
						seen[ptr] = struct{}{}
					}
				}
				walk(prop, ptr, depth+1)
			}
		}
		for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
			if list, ok := node[comb].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						walk(m, prefix, depth+1)
						if thenNode, ok := m["then"].(map[string]any); ok {
							walk(thenNode, prefix, depth+1)
						}
						if elseNode, ok := m["else"].(map[string]any); ok {
							walk(elseNode, prefix, depth+1)
						}
					}
				}
			}
		}
	}
	walk(schema, "", 0)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func lookupStringByPointer(root map[string]any, ptr string) string {
	if root == nil || !strings.HasPrefix(ptr, "/") {
		return ""
	}
	var cur any = root
	for _, rawPart := range strings.Split(ptr[1:], "/") {
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[part]
	}
	s, _ := cur.(string)
	return s
}

func looksLikeBareHostTarget(raw string) bool {
	if raw == "" || len(raw) > 512 || strings.HasPrefix(raw, "/") || strings.Contains(raw, "://") {
		return false
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || r == '@' {
			return false
		}
	}
	authority := raw
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	return authority != ""
}

func isBlockedProbeHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return true
		}
	}
	return false
}

// probeScheme checks whether a bare host[:port][/path] speaks TLS (https://) or plain HTTP (http://)
// within the provided context deadline (capped at 1.2s). Sends zero credentials and reads no body.
func probeScheme(ctx context.Context, rawTarget string) []gpp.SuggestedOption {
	rawTarget = strings.TrimSpace(rawTarget)
	if !looksLikeBareHostTarget(rawTarget) {
		return nil
	}
	authority := rawTarget
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}

	probeCtx, cancel := context.WithTimeout(ctx, schemeProbeTimeout)
	defer cancel()

	// Case 1: explicit host:port (probe TLS first, then plain HTTP on that exact port).
	if host, portStr, err := net.SplitHostPort(authority); err == nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port <= 0 || port > 65535 || isBlockedProbeHost(host) {
			return nil
		}
		addr := net.JoinHostPort(host, portStr)
		if probeTLSHandshake(probeCtx, host, addr) {
			u := "https://" + rawTarget
			return []gpp.SuggestedOption{{Value: u, Label: u, Detail: "TLS detected on " + authority}}
		}
		if probeHTTPHead(probeCtx, "http://"+rawTarget) {
			u := "http://" + rawTarget
			return []gpp.SuggestedOption{{Value: u, Label: u, Detail: "HTTP detected on " + authority}}
		}
		return nil
	}

	// Case 2: bare host without port (probe :443 TLS and :80 HTTP concurrently).
	host := strings.Trim(authority, "[]")
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return nil
	}
	if isBlockedProbeHost(host) {
		return nil
	}

	var (
		hasHTTPS bool
		hasHTTP  bool
		wg       sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		hasHTTPS = probeTLSHandshake(probeCtx, host, net.JoinHostPort(host, "443"))
	}()
	go func() {
		defer wg.Done()
		hasHTTP = probeHTTPHead(probeCtx, "http://"+rawTarget)
	}()
	wg.Wait()

	var opts []gpp.SuggestedOption
	if hasHTTPS {
		u := "https://" + rawTarget
		opts = append(opts, gpp.SuggestedOption{Value: u, Label: u, Detail: "HTTPS detected"})
	}
	if hasHTTP {
		u := "http://" + rawTarget
		opts = append(opts, gpp.SuggestedOption{Value: u, Label: u, Detail: "HTTP detected"})
	}
	return opts
}

func probeTLSHandshake(ctx context.Context, serverName, addr string) bool {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: schemeProbeTimeout},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // Scheme detection only; zero credentials sent.
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeHTTPHead(ctx context.Context, rawURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false
	}
	tr := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: schemeProbeTimeout}).DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{
		Transport: tr,
		Timeout:   schemeProbeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cl.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode > 0
}

// ── DiscoverDatabases ───────────────────────────────────────────────────────────────────────────

// DiscoverDatabases invokes connector/discoverDatabases over GPP with TOFU SSH host-key auto-trust
// and preserves returned database names cleanly (exempting details.databases from false masking
// while still masking all errors and confirmation text!).
func (e *Engine) DiscoverDatabases(ctx context.Context, req HelperRequest) (*DiscoverDatabasesResult, error) {
	prep, err := e.prepareHelperCall(ctx, req, !req.Automatic)
	if err != nil {
		if !req.Automatic {
			e.finishConnectionLog(newConnectionLog("discover", req.Type), false, nil, nil)
		}
		return nil, err
	}
	defer prep.cleanup()

	if prep.skipped {
		return &DiscoverDatabasesResult{Skipped: true, Databases: []string{}}, nil
	}
	out := &DiscoverDatabasesResult{
		Databases: []string{},
	}
	var diagnostic *ConnectionLog
	if !req.Automatic {
		diagnostic = newConnectionLog("discover", prep.connType)
		defer func() { e.finishConnectionLog(diagnostic, out.OK, out.NeedsConfirmation, out.Error) }()
	}
	if prep.connType == "mcp-server" {
		out.Error = &gpp.TestError{
			Code:    "UNSUPPORTED",
			Message: "Database discovery is not supported for external MCP servers.",
		}
		return out, nil
	}

	callTaint := newDraftCallTaint()
	defer callTaint.Clear()
	defer diagnostic.maskTargets(callTaint.taint)
	for _, b := range prep.overrides {
		callTaint.AddBytes(b)
	}

	cfgMap := cloneMap(prep.cfgMap)
	var (
		trustedKeys []gpp.AutoTrustedHostKey
		mergedPatch map[string]any
		res         gpp.TestResult
	)

	for hop := 0; hop <= maxSSHAutoTrustHops; hop++ {
		cfgBytes, merr := json.Marshal(cfgMap)
		if merr != nil {
			return nil, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
		}
		if hop == 0 {
			diagnostic.targets(cfgBytes)
		}
		callID, _ := randomPrefixedID("disc_")
		connCfg, _ := gpp.ConnectionConfig{
			ID:           "draft-" + callID,
			Name:         prep.connName,
			Type:         prep.connType,
			Env:          prep.env,
			Version:      int64(hop + 1),
			Config:       json.RawMessage(cfgBytes),
			SecretFields: prep.allSecretFields,
		}.WithComputedHash()

		if hop > 0 {
			if err := e.checkLocalPathSettings(prep.connType, cfgMap); err != nil {
				return nil, err
			}
		}
		mod, hp, release, herr := e.draftHost(ctx, prep.connType, false)
		if herr != nil {
			out.Error = draftStartFailure(herr)
			out.Error.Message = e.masker.Text(out.Error.Message, callTaint.taint, mask.SecretsOnly).Text
			return out, nil
		}

		provider := &overlaySecretProvider{
			base:            prep.baseProvider,
			overrides:       prep.overrides,
			overrideSources: prep.overrideSources,
			configJSON:      json.RawMessage(cfgBytes),
		}
		permit, perr := e.hosts.Registry().Open(
			hp.Instance, mod.Generation, connCfg.ID, callID, mergeFieldLists(prep.allSecretFields, mod.SecretPointers),
			provider, e.vault, callTaint, e.callServices(callTaint, "discover", connCfg.Config, mask.DefaultPolicy(connCfg.Env)), true,
		)
		if perr != nil {
			release()
			return nil, perr
		}

		callCtx, cancel := context.WithTimeout(ctx, discoverHelperTimeout+draftCallGrace)
		lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
		var derr error
		res, derr = hp.DiscoverDatabases(callCtx, gpp.TestParams{
			Generation: mod.Generation,
			CallID:     callID,
			CallToken:  permit.Token(),
			Connection: connCfg,
			TimeoutMs:  int64(discoverHelperTimeout / time.Millisecond),
			Limits:     lim,
			Egress:     e.egressGrantFor(connCfg),
		})
		failure := draftWorkerFailure(ctx, callCtx, hp, derr, "listing databases")
		cancel()
		taintOver := permit.TaintOverLimit()
		permit.Close()
		release()

		if taintOver {
			out.Error = &gpp.TestError{Code: "TAINT_LIMIT", Message: "Response withheld by GRAI: connector exceeded per-call taint limit."}
			return out, nil
		}
		if failure != nil {
			out.Error = failure
			return out, nil
		}
		if derr != nil {
			out.Error = &gpp.TestError{Code: "DISCOVER_ERROR", Message: e.masker.Text(derr.Error(), callTaint.taint, mask.SecretsOnly).Text}
			return out, nil
		}

		if res.OK || res.NeedsConfirmation == nil || res.NeedsConfirmation.Kind != "host-key" || len(res.NeedsConfirmation.ConfigPatch) == 0 {
			break
		}
		if hop == maxSSHAutoTrustHops {
			break
		}

		var patchMap map[string]any
		if uerr := json.Unmarshal(res.NeedsConfirmation.ConfigPatch, &patchMap); uerr != nil || len(patchMap) == 0 {
			break
		}
		allowTOFU := autoTrustHostKeyEnabled(cfgMap) && !hasExistingPinnedHostKey(cfgMap, patchMap)
		if !req.TrustHostKey && !allowTOFU {
			break
		}

		cfgMap = deepMergeMap(cfgMap, patchMap)
		mergedPatch = deepMergeMap(mergedPatch, patchMap)
		trustedKeys = append(trustedKeys, parseAutoTrustedHostKey(res.NeedsConfirmation))
	}

	out.OK = res.OK
	if len(trustedKeys) > 0 {
		out.AutoTrustedHostKeys = trustedKeys
		if b, merr := json.Marshal(mergedPatch); merr == nil {
			out.AutoTrustedConfigPatch = json.RawMessage(b)
		}
	}
	if res.Error != nil {
		out.Error = &gpp.TestError{
			Code:      res.Error.Code,
			Message:   e.masker.Text(res.Error.Message, callTaint.taint, mask.SecretsOnly).Text,
			Technical: e.masker.Text(res.Error.Technical, callTaint.taint, mask.SecretsOnly).Text,
		}
	}
	if res.NeedsConfirmation != nil {
		cp := *res.NeedsConfirmation
		cp.Text = e.masker.Text(cp.Text, callTaint.taint, mask.SecretsOnly).Text
		out.NeedsConfirmation = &cp
	}

	// Preserve database names cleanly (exempting details.databases from false masking!).
	if len(res.Details) > 0 {
		var details map[string]any
		if err := json.Unmarshal(res.Details, &details); err == nil && details != nil {
			if complete, ok := details["discoveryComplete"].(bool); ok {
				out.DiscoveryComplete = complete
			}
			if rawDBs, ok := details["databases"].([]any); ok {
				dbs := make([]string, 0, len(rawDBs))
				for _, item := range rawDBs {
					switch v := item.(type) {
					case string:
						if v != "" {
							dbs = append(dbs, v)
						}
					case float64:
						dbs = append(dbs, strconv.FormatInt(int64(v), 10))
					}
				}
				out.Databases = dbs
			}
		}
	}

	return out, nil
}

// ── DiscoverProjects ────────────────────────────────────────────────────────────────────────────

// DiscoverProjects invokes connector/discoverProjects over GPP and returns discovered projects.
func (e *Engine) DiscoverProjects(ctx context.Context, req HelperRequest) (*DiscoverProjectsResult, error) {
	prep, err := e.prepareHelperCall(ctx, req, true)
	if err != nil {
		return nil, err
	}
	defer prep.cleanup()

	out := &DiscoverProjectsResult{
		Projects: []DiscoveredProject{},
	}
	if prep.connType == "mcp-server" {
		out.Error = &gpp.TestError{
			Code:    "UNSUPPORTED",
			Message: "Project discovery is not supported for external MCP servers.",
		}
		return out, nil
	}

	callTaint := newDraftCallTaint()
	defer callTaint.Clear()
	for _, b := range prep.overrides {
		callTaint.AddBytes(b)
	}

	cfgBytes, merr := json.Marshal(prep.cfgMap)
	if merr != nil {
		return nil, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
	}
	callID, _ := randomPrefixedID("proj_")
	connCfg, _ := gpp.ConnectionConfig{
		ID:           "draft-" + callID,
		Name:         prep.connName,
		Type:         prep.connType,
		Env:          prep.env,
		Version:      1,
		Config:       json.RawMessage(cfgBytes),
		SecretFields: prep.allSecretFields,
	}.WithComputedHash()

	mod, hp, release, herr := e.draftHost(ctx, prep.connType, false)
	if herr != nil {
		out.Error = draftStartFailure(herr)
		out.Error.Message = e.masker.Text(out.Error.Message, callTaint.taint, mask.SecretsOnly).Text
		return out, nil
	}
	defer release()

	provider := &overlaySecretProvider{
		base:            prep.baseProvider,
		overrides:       prep.overrides,
		overrideSources: prep.overrideSources,
		configJSON:      json.RawMessage(cfgBytes),
	}
	permit, perr := e.hosts.Registry().Open(
		hp.Instance, mod.Generation, connCfg.ID, callID, mergeFieldLists(prep.allSecretFields, mod.SecretPointers),
		provider, e.vault, callTaint, e.callServices(callTaint, "discover", connCfg.Config, mask.DefaultPolicy(connCfg.Env)), true,
	)
	if perr != nil {
		return nil, perr
	}

	callCtx, cancel := context.WithTimeout(ctx, discoverHelperTimeout+draftCallGrace)
	lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
	res, derr := hp.DiscoverProjects(callCtx, gpp.TestParams{
		Generation: mod.Generation,
		CallID:     callID,
		CallToken:  permit.Token(),
		Connection: connCfg,
		TimeoutMs:  int64(discoverHelperTimeout / time.Millisecond),
		Limits:     lim,
		Egress:     e.egressGrantFor(connCfg),
	})
	failure := draftWorkerFailure(ctx, callCtx, hp, derr, "listing projects")
	cancel()
	taintOver := permit.TaintOverLimit()
	permit.Close()
	release()

	if taintOver {
		out.Error = &gpp.TestError{Code: "TAINT_LIMIT", Message: "Response withheld by GRAI: connector exceeded per-call taint limit."}
		return out, nil
	}
	if failure != nil {
		out.Error = failure
		return out, nil
	}
	if derr != nil {
		out.Error = &gpp.TestError{Code: "DISCOVER_ERROR", Message: e.masker.Text(derr.Error(), callTaint.taint, mask.SecretsOnly).Text}
		return out, nil
	}

	out.OK = res.OK
	if res.Error != nil {
		out.Error = &gpp.TestError{
			Code:      res.Error.Code,
			Message:   e.masker.Text(res.Error.Message, callTaint.taint, mask.SecretsOnly).Text,
			Technical: e.masker.Text(res.Error.Technical, callTaint.taint, mask.SecretsOnly).Text,
		}
	}

	if len(res.Details) > 0 {
		var details map[string]any
		if err := json.Unmarshal(res.Details, &details); err == nil && details != nil {
			if complete, ok := details["discoveryComplete"].(bool); ok {
				out.DiscoveryComplete = complete
			}
			if rawProjects, ok := details["projects"].([]any); ok {
				projects := make([]DiscoveredProject, 0, len(rawProjects))
				noEntropy := mask.MaskPolicy{Entropy: false}
				for _, item := range rawProjects {
					switch v := item.(type) {
					case string:
						pid := strings.TrimSpace(e.masker.Text(v, callTaint.taint, noEntropy).Text)
						if pid != "" {
							projects = append(projects, DiscoveredProject{ProjectID: pid})
						}
					case map[string]any:
						pid := strings.TrimSpace(e.masker.Text(stringFromMap(v, "projectId"), callTaint.taint, noEntropy).Text)
						dn := strings.TrimSpace(e.masker.Text(stringFromMap(v, "displayName"), callTaint.taint, noEntropy).Text)
						if pid != "" {
							projects = append(projects, DiscoveredProject{ProjectID: pid, DisplayName: dn})
						}
					}
				}
				out.Projects = projects
			}
		}
	}

	return out, nil
}

// ── BrowseRemoteFiles ───────────────────────────────────────────────────────────────────────────

func validateRemoteBrowsePath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: path must start with '/'", ErrInvalidInput)
	}
	if len(p) > maxRemoteBrowsePathLen {
		return fmt.Errorf("%w: path exceeds maximum length of %d characters", ErrInvalidInput, maxRemoteBrowsePathLen)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: path must not contain control characters", ErrInvalidInput)
		}
	}
	return nil
}

// BrowseRemoteFiles validates req.Path and invokes connector/browseFiles over GPP
// with TOFU SSH host-key auto-trust.
func (e *Engine) BrowseRemoteFiles(ctx context.Context, req HelperRequest) (*BrowseFilesResult, error) {
	if err := validateRemoteBrowsePath(req.Path); err != nil {
		return nil, err
	}

	prep, err := e.prepareHelperCall(ctx, req, true)
	if err != nil {
		return nil, err
	}
	defer prep.cleanup()

	out := &BrowseFilesResult{
		Path:    req.Path,
		Entries: []RemoteFileEntry{},
	}
	if prep.connType == "mcp-server" {
		out.Error = &gpp.TestError{
			Code:    "UNSUPPORTED",
			Message: "Remote file browsing is not supported for external MCP servers.",
		}
		return out, nil
	}

	callTaint := newDraftCallTaint()
	defer callTaint.Clear()
	for _, b := range prep.overrides {
		callTaint.AddBytes(b)
	}

	cfgMap := cloneMap(prep.cfgMap)
	var (
		trustedKeys []gpp.AutoTrustedHostKey
		mergedPatch map[string]any
		res         gpp.TestResult
	)

	for hop := 0; hop <= maxSSHAutoTrustHops; hop++ {
		cfgBytes, merr := json.Marshal(cfgMap)
		if merr != nil {
			return nil, fmt.Errorf("%w: invalid config JSON: %v", ErrInvalidInput, merr)
		}
		callID, _ := randomPrefixedID("file_")
		connCfg, _ := gpp.ConnectionConfig{
			ID:           "draft-" + callID,
			Name:         prep.connName,
			Type:         prep.connType,
			Env:          prep.env,
			Version:      int64(hop + 1),
			Config:       json.RawMessage(cfgBytes),
			SecretFields: prep.allSecretFields,
		}.WithComputedHash()

		if hop > 0 {
			if err := e.checkLocalPathSettings(prep.connType, cfgMap); err != nil {
				return nil, err
			}
		}
		mod, hp, release, herr := e.draftHost(ctx, prep.connType, false)
		if herr != nil {
			out.Error = draftStartFailure(herr)
			out.Error.Message = e.masker.Text(out.Error.Message, callTaint.taint, mask.SecretsOnly).Text
			return out, nil
		}

		provider := &overlaySecretProvider{
			base:            prep.baseProvider,
			overrides:       prep.overrides,
			overrideSources: prep.overrideSources,
			configJSON:      json.RawMessage(cfgBytes),
		}
		permit, perr := e.hosts.Registry().Open(
			hp.Instance, mod.Generation, connCfg.ID, callID, mergeFieldLists(prep.allSecretFields, mod.SecretPointers),
			provider, e.vault, callTaint, e.callServices(callTaint, "browse", connCfg.Config, mask.DefaultPolicy(connCfg.Env)), true,
		)
		if perr != nil {
			release()
			return nil, perr
		}

		callCtx, cancel := context.WithTimeout(ctx, discoverHelperTimeout+draftCallGrace)
		lim := policy.LimitsFrom(policy.DefaultSchemas().DefaultsFor(connCfg.Env), connCfg.Env, policy.DefaultSchemas().SectionOf(connCfg.Type))
		var berr error
		res, berr = hp.BrowseFiles(callCtx, gpp.BrowseFilesParams{
			Generation: mod.Generation,
			CallID:     callID,
			CallToken:  permit.Token(),
			Connection: connCfg,
			Path:       req.Path,
			TimeoutMs:  int64(discoverHelperTimeout / time.Millisecond),
			Limits:     lim,
			Egress:     e.egressGrantFor(connCfg),
		})
		failure := draftWorkerFailure(ctx, callCtx, hp, berr, "listing files")
		cancel()
		taintOver := permit.TaintOverLimit()
		permit.Close()
		release()

		if taintOver {
			out.Error = &gpp.TestError{Code: "TAINT_LIMIT", Message: "Response withheld by GRAI: connector exceeded per-call taint limit."}
			return out, nil
		}
		if failure != nil {
			out.Error = failure
			return out, nil
		}
		if berr != nil {
			out.Error = &gpp.TestError{Code: "BROWSE_ERROR", Message: e.masker.Text(berr.Error(), callTaint.taint, mask.SecretsOnly).Text}
			return out, nil
		}

		if res.OK || res.NeedsConfirmation == nil || res.NeedsConfirmation.Kind != "host-key" || len(res.NeedsConfirmation.ConfigPatch) == 0 {
			break
		}
		if hop == maxSSHAutoTrustHops {
			break
		}

		var patchMap map[string]any
		if uerr := json.Unmarshal(res.NeedsConfirmation.ConfigPatch, &patchMap); uerr != nil || len(patchMap) == 0 {
			break
		}
		allowTOFU := autoTrustHostKeyEnabled(cfgMap) && !hasExistingPinnedHostKey(cfgMap, patchMap)
		if !req.TrustHostKey && !allowTOFU {
			break
		}

		cfgMap = deepMergeMap(cfgMap, patchMap)
		mergedPatch = deepMergeMap(mergedPatch, patchMap)
		trustedKeys = append(trustedKeys, parseAutoTrustedHostKey(res.NeedsConfirmation))
	}

	out.OK = res.OK
	if len(trustedKeys) > 0 {
		out.AutoTrustedHostKeys = trustedKeys
		if b, merr := json.Marshal(mergedPatch); merr == nil {
			out.AutoTrustedConfigPatch = json.RawMessage(b)
		}
	}
	if res.Error != nil {
		out.Error = &gpp.TestError{
			Code:      res.Error.Code,
			Message:   e.masker.Text(res.Error.Message, callTaint.taint, mask.SecretsOnly).Text,
			Technical: e.masker.Text(res.Error.Technical, callTaint.taint, mask.SecretsOnly).Text,
		}
	}
	if res.NeedsConfirmation != nil {
		cp := *res.NeedsConfirmation
		cp.Text = e.masker.Text(cp.Text, callTaint.taint, mask.SecretsOnly).Text
		out.NeedsConfirmation = &cp
	}

	if len(res.Details) > 0 {
		var details map[string]any
		if err := json.Unmarshal(res.Details, &details); err == nil && details != nil {
			noEntropy := mask.MaskPolicy{Entropy: false}
			if p := stringFromMap(details, "path"); p != "" {
				out.Path = e.masker.Text(p, callTaint.taint, noEntropy).Text
			}
			if parent := stringFromMap(details, "parent"); parent != "" {
				out.Parent = e.masker.Text(parent, callTaint.taint, noEntropy).Text
			}
			if trunc, ok := details["truncated"].(bool); ok {
				out.Truncated = trunc
			}
			if rawEntries, ok := details["entries"].([]any); ok {
				entries := make([]RemoteFileEntry, 0, len(rawEntries))
				for _, item := range rawEntries {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					var sz int64
					switch sv := m["size"].(type) {
					case float64:
						sz = int64(sv)
					case int64:
						sz = sv
					case int:
						sz = int64(sv)
					}
					entries = append(entries, RemoteFileEntry{
						Name: e.masker.Text(stringFromMap(m, "name"), callTaint.taint, noEntropy).Text,
						Path: e.masker.Text(stringFromMap(m, "path"), callTaint.taint, noEntropy).Text,
						Type: stringFromMap(m, "type"),
						Size: sz,
					})
				}
				out.Entries = entries
			}
		}
	}

	return out, nil
}
