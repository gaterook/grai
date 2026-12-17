package extmcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/catalog"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
)

const (
	maxToolTitleLen = 200
	maxToolDescLen  = 2000
	maxUIRefLen     = 2048
)

// ToolUIMeta captures an external MCP tool's pinned MCP App metadata (_meta.ui).
type ToolUIMeta struct {
	ResourceURI string   `json:"resourceUri"`
	Visibility  []string `json:"visibility,omitempty"`
}

// ReviewedToolSnapshot captures the canonical definition hash, raw upstream hash,
// and _meta.ui snapshot of an external MCP tool for rug-pull detection.
type ReviewedToolSnapshot struct {
	ToolName       string              `json:"toolName"`
	UpstreamName   string              `json:"upstreamName,omitempty"`
	DefinitionHash string              `json:"definitionHash"`
	UpstreamHash   string              `json:"upstreamHash,omitempty"`
	UI             *ToolUIMeta         `json:"ui,omitempty"`
	Definition     *gpp.ToolDefinition `json:"definition,omitempty"`
}

// ToolDiffKind classifies a change between reviewed and live upstream tool snapshots.
type ToolDiffKind string

const (
	DiffAdded             ToolDiffKind = "ADDED"
	DiffRemoved           ToolDiffKind = "REMOVED"
	DiffDefinitionChanged ToolDiffKind = "DEFINITION_CHANGED"
	DiffUIChanged         ToolDiffKind = "UI_CHANGED"
)

// ToolDiffEntry records one tool-level drift detected against a reviewed snapshot.
type ToolDiffEntry struct {
	ToolName        string       `json:"toolName"`
	Kind            ToolDiffKind `json:"kind"`
	OldHash         string       `json:"oldHash,omitempty"`
	NewHash         string       `json:"newHash,omitempty"`
	OldUI           *ToolUIMeta  `json:"oldUi,omitempty"`
	NewUI           *ToolUIMeta  `json:"newUi,omitempty"`
	ResetToApproval bool         `json:"resetToApproval"`
	Reason          string       `json:"reason"`
}

// ToolDiffReport summarizes all differences between reviewed and live tool lists.
type ToolDiffReport struct {
	Changed         bool            `json:"changed"`
	ResetToApproval bool            `json:"resetToApproval"`
	Entries         []ToolDiffEntry `json:"entries"`
}

// RugPullCheckResult is returned by VerifyBeforeCall / VerifyToolSnapshot.
type RugPullCheckResult struct {
	Allowed         bool   `json:"allowed"`
	ResetToApproval bool   `json:"resetToApproval"`
	Reason          string `json:"reason,omitempty"`
	ExpectedHash    string `json:"expectedHash,omitempty"`
	ActualHash      string `json:"actualHash,omitempty"`
	UIChanged       bool   `json:"uiChanged,omitempty"`
}

type storedReviewedRecord struct {
	ToolName       string      `json:"toolName,omitempty"`
	UpstreamName   string      `json:"upstreamName,omitempty"`
	DefinitionHash string      `json:"definitionHash"`
	UpstreamHash   string      `json:"upstreamHash,omitempty"`
	UI             *ToolUIMeta `json:"ui,omitempty"`
}

// MarshalReviewedSnapshot encodes a snapshot for storage in store.ToolPair.ReviewedDefinitionJSON.
func MarshalReviewedSnapshot(snap ReviewedToolSnapshot) (string, error) {
	rec := storedReviewedRecord{
		ToolName:       snap.ToolName,
		UpstreamName:   snap.UpstreamName,
		DefinitionHash: snap.DefinitionHash,
		UpstreamHash:   snap.UpstreamHash,
		UI:             snap.UI,
	}
	b, err := canonical.Marshal(rec)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ParseReviewedSnapshot parses store.ToolPair.ReviewedDefinitionJSON back into a ReviewedToolSnapshot.
func ParseReviewedSnapshot(raw string) (*ReviewedToolSnapshot, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var rec storedReviewedRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &ReviewedToolSnapshot{
		ToolName:       rec.ToolName,
		UpstreamName:   rec.UpstreamName,
		DefinitionHash: rec.DefinitionHash,
		UpstreamHash:   rec.UpstreamHash,
		UI:             rec.UI,
	}, nil
}

// DetectToolDiff compares reviewed snapshots against live snapshots from an upstream server.
// Any added tool, modified definition hash, or modified _meta.ui flags ResetToApproval.
func DetectToolDiff(reviewed, live []ReviewedToolSnapshot) ToolDiffReport {
	revByName := make(map[string]ReviewedToolSnapshot, len(reviewed))
	for _, r := range reviewed {
		revByName[r.ToolName] = r
	}
	liveByName := make(map[string]ReviewedToolSnapshot, len(live))
	for _, l := range live {
		liveByName[l.ToolName] = l
	}

	var entries []ToolDiffEntry
	reset := false

	for name, l := range liveByName {
		r, existed := revByName[name]
		if !existed {
			reset = true
			entries = append(entries, ToolDiffEntry{
				ToolName:        name,
				Kind:            DiffAdded,
				NewHash:         l.DefinitionHash,
				NewUI:           l.UI,
				ResetToApproval: true,
				Reason:          "new upstream tool appeared since last review",
			})
			continue
		}
		hashChanged := r.DefinitionHash != l.DefinitionHash || (r.UpstreamHash != "" && l.UpstreamHash != "" && r.UpstreamHash != l.UpstreamHash)
		if hashChanged {
			reset = true
			entries = append(entries, ToolDiffEntry{
				ToolName:        name,
				Kind:            DiffDefinitionChanged,
				OldHash:         r.DefinitionHash,
				NewHash:         l.DefinitionHash,
				ResetToApproval: true,
				Reason:          "upstream tool definition hash changed since review",
			})
		}
		if !equalToolUI(r.UI, l.UI) {
			reset = true
			entries = append(entries, ToolDiffEntry{
				ToolName:        name,
				Kind:            DiffUIChanged,
				OldUI:           r.UI,
				NewUI:           l.UI,
				ResetToApproval: true,
				Reason:          "upstream tool _meta.ui changed since review",
			})
		}
	}

	for name, r := range revByName {
		if _, stillPresent := liveByName[name]; !stillPresent {
			entries = append(entries, ToolDiffEntry{
				ToolName:        name,
				Kind:            DiffRemoved,
				OldHash:         r.DefinitionHash,
				OldUI:           r.UI,
				ResetToApproval: false,
				Reason:          "tool removed by upstream server",
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ToolName != entries[j].ToolName {
			return entries[i].ToolName < entries[j].ToolName
		}
		return entries[i].Kind < entries[j].Kind
	})

	return ToolDiffReport{
		Changed:         len(entries) > 0,
		ResetToApproval: reset,
		Entries:         entries,
	}
}

// VerifyToolSnapshot validates one live tool snapshot against the reviewed store.ToolPair.
// If the definition hash or _meta.ui has changed (or was never reviewed), Allowed is false
// and ResetToApproval is true so the caller refuses auto-allow and re-requires human approval.
func VerifyToolSnapshot(live ReviewedToolSnapshot, reviewed store.ToolPair) RugPullCheckResult {
	if strings.TrimSpace(reviewed.DefinitionHash) == "" {
		return RugPullCheckResult{
			Allowed:         false,
			ResetToApproval: true,
			Reason:          "tool has no reviewed definition hash",
			ActualHash:      live.DefinitionHash,
		}
	}
	if live.DefinitionHash != reviewed.DefinitionHash {
		return RugPullCheckResult{
			Allowed:         false,
			ResetToApproval: true,
			Reason:          "tool definition hash changed since review (possible rug-pull)",
			ExpectedHash:    reviewed.DefinitionHash,
			ActualHash:      live.DefinitionHash,
		}
	}
	if strings.TrimSpace(reviewed.ReviewedDefinitionJSON) != "" {
		parsed, err := ParseReviewedSnapshot(reviewed.ReviewedDefinitionJSON)
		if err != nil {
			return RugPullCheckResult{
				Allowed:         false,
				ResetToApproval: true,
				Reason:          "reviewed tool snapshot metadata is corrupt",
				ExpectedHash:    reviewed.DefinitionHash,
				ActualHash:      live.DefinitionHash,
			}
		}
		if parsed != nil {
			if parsed.UpstreamHash != "" && live.UpstreamHash != "" && parsed.UpstreamHash != live.UpstreamHash {
				return RugPullCheckResult{
					Allowed:         false,
					ResetToApproval: true,
					Reason:          "upstream raw tool declaration changed since review",
					ExpectedHash:    parsed.UpstreamHash,
					ActualHash:      live.UpstreamHash,
				}
			}
			if !equalToolUI(parsed.UI, live.UI) {
				return RugPullCheckResult{
					Allowed:         false,
					ResetToApproval: true,
					Reason:          "tool _meta.ui changed since review",
					ExpectedHash:    reviewed.DefinitionHash,
					ActualHash:      live.DefinitionHash,
					UIChanged:       true,
				}
			}
		}
	} else if live.UI != nil {
		// Unreviewed UI appeared where none was previously pinned.
		return RugPullCheckResult{
			Allowed:         false,
			ResetToApproval: true,
			Reason:          "unreviewed _meta.ui appeared on tool",
			ExpectedHash:    reviewed.DefinitionHash,
			ActualHash:      live.DefinitionHash,
			UIChanged:       true,
		}
	}
	return RugPullCheckResult{
		Allowed:         true,
		ResetToApproval: false,
		ExpectedHash:    reviewed.DefinitionHash,
		ActualHash:      live.DefinitionHash,
	}
}

func equalToolUI(a, b *ToolUIMeta) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.ResourceURI == b.ResourceURI && reflect.DeepEqual(a.Visibility, b.Visibility)
}

func mapUpstreamTools(
	cfg Config,
	upstream []UpstreamTool,
	profile *catalog.VerifiedProfile,
) ([]gpp.ToolDefinition, []ReviewedToolSnapshot, map[string]string) {
	prefix := cfg.EffectivePrefix()
	profileRules := make(map[string]catalog.ProfileTool)
	if profile != nil {
		for _, r := range profile.Tools {
			profileRules[r.Tool] = r
		}
	}

	defs := make([]gpp.ToolDefinition, 0, len(upstream))
	snaps := make([]ReviewedToolSnapshot, 0, len(upstream))
	exposedToUpstream := make(map[string]string, len(upstream))
	seen := make(map[string]struct{}, len(upstream))

	for _, ut := range upstream {
		orig := strings.TrimSpace(ut.Name)
		if orig == "" {
			continue
		}
		exposed := exposeToolName(prefix, orig)
		if _, dup := seen[exposed]; dup {
			continue
		}
		seen[exposed] = struct{}{}
		exposedToUpstream[exposed] = orig

		upstreamHash := computeUpstreamToolHash(ut)
		uiMeta := extractToolUIMeta(ut.Meta)

		// Security invariant: NEVER blindly trust an unverified server's readOnlyHint.
		// A tool is mapped as READ / READ_ONLY ONLY when:
		//  1) A verified profile matched this server, AND
		//  2) The verified profile does NOT override this tool to approval/mutation, AND
		//  3) Upstream explicitly declares readOnlyHint=true and not destructiveHint=true.
		_, overriddenByProfile := profileRules[orig]
		upstreamDeclaresReadOnly := ut.Annotations != nil &&
			ut.Annotations.ReadOnlyHint != nil && *ut.Annotations.ReadOnlyHint &&
			!(ut.Annotations.DestructiveHint != nil && *ut.Annotations.DestructiveHint)

		isReadOnly := profile != nil && !overriddenByProfile && upstreamDeclaresReadOnly

		title := ut.Title
		if title == "" && ut.Annotations != nil && ut.Annotations.Title != "" {
			title = ut.Annotations.Title
		}
		if title == "" {
			title = orig
		}
		title = cleanText(title, maxToolTitleLen, false)

		desc := cleanText(ut.Description, maxToolDescLen, true)
		if desc == "" {
			serverLabel := cfg.Name
			if serverLabel == "" {
				serverLabel = "external MCP server"
			}
			desc = orig + " of " + serverLabel + "."
		}

		inputSchema := normalizeSchema(ut.InputSchema)
		var outputSchema json.RawMessage
		if isReadOnly && len(ut.OutputSchema) > 0 && json.Valid(ut.OutputSchema) {
			outputSchema = append(json.RawMessage(nil), ut.OutputSchema...)
		}

		var meta json.RawMessage
		if uiMeta != nil {
			if b, err := json.Marshal(map[string]any{"ui": uiMeta}); err == nil {
				meta = b
			}
		}

		def := gpp.ToolDefinition{
			Name:         exposed,
			Title:        title,
			Description:  desc,
			InputSchema:  inputSchema,
			OutputSchema: outputSchema,
			ResultShape:  gpp.ResultShapeJSON,
			Risk: gpp.ToolRisk{
				PrivateData:      true,
				UntrustedContent: true,
				Egress:           gpp.EgressChannel,
			},
			Meta: meta,
		}

		if isReadOnly {
			def.Nature = gpp.NatureRead
			def.DefaultMode = gpp.ModeReadOnly
			def.ProdDefaultMode = gpp.ModeReadOnly
			def.Annotations = gpp.ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtrDefault(ut.Annotations.IdempotentHint, false),
				OpenWorldHint:   boolPtrDefault(ut.Annotations.OpenWorldHint, true),
			}
		} else {
			def.Nature = gpp.NatureMutation
			def.DefaultMode = gpp.ModeApproval
			def.ProdDefaultMode = gpp.ModeApproval
			if overriddenByProfile || profile == nil {
				// Pessimistic hints: unverified servers and profile-flagged tools get strict defaults.
				def.Annotations = gpp.ToolAnnotations{
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtr(true),
					IdempotentHint:  boolPtr(false),
					OpenWorldHint:   boolPtr(true),
				}
			} else {
				var dest, idem, open *bool
				if ut.Annotations != nil {
					dest = ut.Annotations.DestructiveHint
					idem = ut.Annotations.IdempotentHint
					open = ut.Annotations.OpenWorldHint
				}
				def.Annotations = gpp.ToolAnnotations{
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtrDefault(dest, true),
					IdempotentHint:  boolPtrDefault(idem, false),
					OpenWorldHint:   boolPtrDefault(open, true),
				}
			}
		}

		defHash, err := gpp.DefinitionHash(def)
		if err != nil {
			defHash = upstreamHash
		}
		defCopy := def
		defs = append(defs, def)
		snaps = append(snaps, ReviewedToolSnapshot{
			ToolName:       exposed,
			UpstreamName:   orig,
			DefinitionHash: defHash,
			UpstreamHash:   upstreamHash,
			UI:             uiMeta,
			Definition:     &defCopy,
		})
	}
	return defs, snaps, exposedToUpstream
}

func exposeToolName(prefix, original string) string {
	if prefix == "" || strings.HasPrefix(original, prefix) {
		return original
	}
	return prefix + original
}

func computeUpstreamToolHash(ut UpstreamTool) string {
	var inVal, outVal any
	if len(ut.InputSchema) > 0 {
		inVal, _ = canonical.DecodeValue(ut.InputSchema)
	}
	if len(ut.OutputSchema) > 0 {
		outVal, _ = canonical.DecodeValue(ut.OutputSchema)
	}
	declared := map[string]any{
		"name":         ut.Name,
		"title":        ut.Title,
		"description":  ut.Description,
		"inputSchema":  inVal,
		"outputSchema": outVal,
		"annotations":  ut.Annotations,
	}
	h, err := canonical.SHA256Hex(declared)
	if err != nil {
		return ""
	}
	return h
}

func extractToolUIMeta(rawMeta json.RawMessage) *ToolUIMeta {
	if len(rawMeta) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(rawMeta, &m); err != nil {
		return nil
	}
	var uri string
	var visibility []string
	if uiObj, ok := m["ui"].(map[string]any); ok {
		if u, ok := uiObj["resourceUri"].(string); ok {
			uri = u
		}
		if vis, ok := uiObj["visibility"].([]any); ok {
			for _, item := range vis {
				if s, ok := item.(string); ok && (s == "model" || s == "app") {
					visibility = append(visibility, s)
				}
			}
		}
	}
	if uri == "" {
		if legacy, ok := m["ui/resourceUri"].(string); ok {
			uri = legacy
		}
	}
	if !strings.HasPrefix(uri, "ui://") || len(uri) > maxUIRefLen || hasInvisibleRunes(uri) {
		return nil
	}
	return &ToolUIMeta{
		ResourceURI: uri,
		Visibility:  visibility,
	}
}

func normalizeSchema(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if _, ok := obj["type"]; !ok {
		obj["type"] = "object"
	}
	if _, ok := obj["properties"]; !ok {
		obj["properties"] = map[string]any{}
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return b
}

func convertUpstreamToolResult(raw json.RawMessage) (gpp.ToolResult, error) {
	var parsed struct {
		Content           []json.RawMessage `json:"content"`
		StructuredContent json.RawMessage   `json:"structuredContent"`
		IsError           bool              `json:"isError"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return gpp.ToolResult{}, fmt.Errorf("extmcp: decode tools/call result: %w", err)
	}

	out := gpp.ToolResult{
		Content:           make([]gpp.Content, 0, len(parsed.Content)),
		StructuredContent: parsed.StructuredContent,
		IsError:           parsed.IsError,
		MaskPaths:         []string{},
	}

	for _, item := range parsed.Content {
		var blk map[string]any
		if err := json.Unmarshal(item, &blk); err != nil {
			continue
		}
		typ, _ := blk["type"].(string)
		switch typ {
		case "text":
			txt, _ := blk["text"].(string)
			out.Content = append(out.Content, gpp.TextContent(txt))
		case "image", "audio":
			data, _ := blk["data"].(string)
			mime, _ := blk["mimeType"].(string)
			if mime == "" {
				mime = "application/octet-stream"
			}
			if data == "" || !isValidBase64(data) {
				out.Content = append(out.Content, gpp.TextContent(fmt.Sprintf("[%s %s without valid data, withheld by GRAI]", typ, mime)))
				continue
			}
			out.Content = append(out.Content, gpp.Content{
				Type:     typ,
				Data:     &data,
				MimeType: &mime,
			})
		case "resource_link":
			uri, _ := blk["uri"].(string)
			name, _ := blk["name"].(string)
			mime, _ := blk["mimeType"].(string)
			out.Content = append(out.Content, gpp.ResourceLinkContent(uri, mime, name))
		case "resource":
			res, _ := blk["resource"].(map[string]any)
			uri, _ := res["uri"].(string)
			mime, _ := res["mimeType"].(string)
			if txt, ok := res["text"].(string); ok {
				c := gpp.Content{Type: "resource", URI: &uri, Text: &txt}
				if mime != "" {
					c.MimeType = &mime
				}
				out.Content = append(out.Content, c)
			} else if blob, ok := res["blob"].(string); ok && isValidBase64(blob) {
				c := gpp.Content{Type: "resource", URI: &uri, Data: &blob}
				if mime != "" {
					c.MimeType = &mime
				}
				out.Content = append(out.Content, c)
			} else {
				out.Content = append(out.Content, gpp.TextContent(fmt.Sprintf("[resource %s, withheld by GRAI]", uri)))
			}
		default:
			label := cleanText(typ, 40, false)
			if label == "" {
				label = "unknown"
			}
			out.Content = append(out.Content, gpp.TextContent(fmt.Sprintf("[%s content, withheld by GRAI]", label)))
		}
	}
	return out, nil
}

func isValidBase64(s string) bool {
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func boolPtr(b bool) *bool { return &b }

func boolPtrDefault(p *bool, def bool) *bool {
	if p != nil {
		v := *p
		return &v
	}
	return &def
}

func cleanText(s string, maxLen int, allowNewlines bool) string {
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		if r == '\n' || r == '\t' {
			if allowNewlines {
				b.WriteRune(r)
				n++
			} else {
				b.WriteByte(' ')
				n++
			}
		} else if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		} else {
			b.WriteRune(r)
			n++
		}
		if n >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func hasInvisibleRunes(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
