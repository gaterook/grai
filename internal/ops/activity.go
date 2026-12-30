package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/ui"
)

const (
	maxAuditDetailFieldBytes = 16 * 1024
	maxSummaryReasonRunes    = 140
)

type toolCallDetailInput struct {
	CallID         string
	ConnectionType string
	ConnectionEnv  string
	ClientName     string
	ToolName       string
	ArgsRaw        json.RawMessage
	MaskedArgs     json.RawMessage
	Preview        gpp.ActionPreview
	Result         *gpp.ToolResult
	ResultPreview  string
	PolicyReason   string
	ErrorDetail    string
	ApprovalID     string
	MaskMode       mask.MaskPolicy
	Taint          *mask.Taint
}

func boundAuditText(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxBytes <= 0 {
		return s
	}
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "\n… (truncated)"
	budget := maxBytes - len(suffix)
	if budget < 64 {
		return limit.UTF8Prefix(s, int64(maxBytes))
	}
	return limit.UTF8Prefix(s, int64(budget)) + suffix
}

func compactOneLine(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s))
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes-1]) + "…"
}

func prettyJSONText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return trimmed
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return trimmed
	}
	return string(b)
}

func normalizeActivityLanguage(lang, connType, toolName string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	switch l {
	case "sql", "redis", "json", "http", "sh", "yaml", "diff", "text", "cql", "cypher", "promql":
		return l
	case "arguments":
		return "json"
	case "bash", "shell":
		return "sh"
	case "yml":
		return "yaml"
	}
	ct := strings.ToLower(strings.TrimSpace(connType))
	tl := strings.ToLower(strings.TrimSpace(toolName))
	switch {
	case strings.Contains(tl, "sql") || ct == "postgres" || ct == "mysql" || ct == "sqlite" || ct == "duckdb" || ct == "clickhouse" || ct == "oracle" || ct == "sqlserver" || ct == "trino" || ct == "snowflake" || ct == "bigquery" || ct == "redshift" || ct == "databricks" || ct == "athena" || ct == "spanner":
		return "sql"
	case ct == "redis" || strings.HasPrefix(tl, "redis"):
		return "redis"
	case ct == "cassandra" || strings.Contains(tl, "cql"):
		return "cql"
	case ct == "neo4j" || strings.Contains(tl, "cypher"):
		return "cypher"
	case ct == "prometheus" || strings.Contains(tl, "promql"):
		return "promql"
	case ct == "http" || strings.HasPrefix(tl, "http_"):
		return "http"
	case ct == "ssh" || strings.HasPrefix(tl, "ssh_"):
		return "sh"
	default:
		return "json"
	}
}

func extractActionFromArgs(connType, toolName string, maskedArgs json.RawMessage) (string, string) {
	pretty := prettyJSONText(maskedArgs)
	var m map[string]any
	if err := json.Unmarshal(maskedArgs, &m); err != nil || len(m) == 0 {
		if pretty == "" || pretty == "{}" {
			return "text", ""
		}
		return "json", pretty
	}

	pickStr := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}

	if sqlText := pickStr("sql", "query", "statement"); sqlText != "" {
		return normalizeActivityLanguage("sql", connType, toolName), sqlText
	}
	if cypher := pickStr("cypher"); cypher != "" {
		return "cypher", cypher
	}
	if cql := pickStr("cql"); cql != "" {
		return "cql", cql
	}
	if promql := pickStr("promql", "expr"); promql != "" {
		return "promql", promql
	}
	if cmd := pickStr("command", "cmd", "script"); cmd != "" {
		var parts []string
		parts = append(parts, cmd)
		if argsArr, ok := m["args"].([]any); ok {
			for _, item := range argsArr {
				parts = append(parts, fmt.Sprint(item))
			}
		}
		lang := normalizeActivityLanguage("", connType, toolName)
		if lang == "json" {
			lang = "text"
		}
		return lang, strings.Join(parts, " ")
	}
	if method := pickStr("method"); method != "" {
		target := pickStr("url", "path", "endpoint")
		if target != "" {
			head := strings.ToUpper(method) + " " + target
			if body := pickStr("body"); body != "" {
				return "http", head + "\n\n" + body
			}
			return "http", head
		}
	}
	if pretty == "{}" {
		return "json", "{}"
	}
	return "json", pretty
}

func formatToolResultPreview(res gpp.ToolResult, maxBytes int) string {
	var b strings.Builder
	for _, c := range res.Content {
		switch {
		case c.Text != nil && strings.TrimSpace(*c.Text) != "":
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(strings.TrimSpace(*c.Text))
		case c.URI != nil && strings.TrimSpace(*c.URI) != "":
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(strings.TrimSpace(*c.URI))
		case c.Binary():
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			mime := "binary"
			if c.MimeType != nil && *c.MimeType != "" {
				mime = *c.MimeType
			}
			fmt.Fprintf(&b, "[%s %s]", c.Type, mime)
		}
		if b.Len() >= maxBytes {
			break
		}
	}
	if b.Len() == 0 && len(res.StructuredContent) > 0 {
		b.WriteString(prettyJSONText(res.StructuredContent))
	}
	return boundAuditText(b.String(), maxBytes)
}

func extractToolErrorText(res gpp.ToolResult) string {
	if !res.IsError {
		return ""
	}
	return formatToolResultPreview(res, maxAuditDetailFieldBytes)
}

func formatPolicyReason(ruleID, reason, hint string) string {
	ruleID = strings.TrimSpace(ruleID)
	reason = strings.TrimSpace(reason)
	hint = strings.TrimSpace(hint)
	var b strings.Builder
	if ruleID != "" && reason != "" {
		fmt.Fprintf(&b, "[%s] %s", ruleID, reason)
	} else if reason != "" {
		b.WriteString(reason)
	} else if ruleID != "" {
		b.WriteString(ruleID)
	}
	if hint != "" && !strings.Contains(reason, hint) {
		if b.Len() > 0 {
			b.WriteString(" — ")
		}
		b.WriteString(hint)
	}
	return b.String()
}

func (e *Engine) recordToolCallDetail(ctx context.Context, in toolCallDetailInput) {
	if strings.TrimSpace(in.CallID) == "" {
		return
	}
	maskMode := in.MaskMode
	if !maskMode.Entropy && len(maskMode.PII) == 0 && len(maskMode.Fields) == 0 {
		maskMode = mask.SecretsOnly
	}
	maskStr := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		return boundAuditText(e.masker.Text(s, in.Taint, maskMode).Text, maxAuditDetailFieldBytes)
	}

	maskedArgs := in.MaskedArgs
	if len(maskedArgs) == 0 && len(in.ArgsRaw) > 0 {
		if m, _, err := e.masker.TreeJSON(in.ArgsRaw, in.Taint, maskMode); err == nil {
			maskedArgs = m
		} else {
			maskedArgs = json.RawMessage(fmt.Sprintf("%q", e.masker.Text(string(in.ArgsRaw), in.Taint, maskMode).Text))
		}
	}

	argsText := ""
	if len(maskedArgs) > 0 {
		argsText = maskStr(prettyJSONText(maskedArgs))
	}

	actionLang := normalizeActivityLanguage(in.Preview.Language, in.ConnectionType, in.ToolName)
	actionText := maskStr(in.Preview.Text)
	if actionText == "" && len(maskedArgs) > 0 {
		l, t := extractActionFromArgs(in.ConnectionType, in.ToolName, maskedArgs)
		if l != "" {
			actionLang = l
		}
		actionText = maskStr(t)
	}

	resultPreview := maskStr(in.ResultPreview)
	if resultPreview == "" && in.Result != nil {
		resultPreview = maskStr(formatToolResultPreview(*in.Result, maxAuditDetailFieldBytes))
	}

	policyReason := maskStr(in.PolicyReason)
	errorDetail := maskStr(in.ErrorDetail)

	_ = e.store.UpsertAuditCallDetail(ctx, &store.AuditCallDetail{
		CallID:         in.CallID,
		ConnectionType: strings.TrimSpace(in.ConnectionType),
		ConnectionEnv:  strings.TrimSpace(in.ConnectionEnv),
		ClientName:     strings.TrimSpace(in.ClientName),
		ActionLanguage: actionLang,
		ActionText:     actionText,
		ArgumentsJSON:  argsText,
		ResultPreview:  resultPreview,
		PolicyReason:   policyReason,
		ErrorDetail:    errorDetail,
		ApprovalID:     strings.TrimSpace(in.ApprovalID),
		CreatedAtMs:    e.store.Now().UnixMilli(),
	})
}

func (e *Engine) recordSetupDetail(ctx context.Context, changeID int64, detailObj any, errDetail string) {
	if changeID <= 0 {
		return
	}
	detailJSON := ""
	if detailObj != nil {
		if raw, err := json.Marshal(detailObj); err == nil {
			if masked, _, merr := e.masker.TreeJSON(raw, nil, mask.SecretsOnly); merr == nil {
				detailJSON = boundAuditText(prettyJSONText(masked), maxAuditDetailFieldBytes)
			}
		}
	}
	errStr := ""
	if strings.TrimSpace(errDetail) != "" {
		errStr = boundAuditText(e.masker.Text(errDetail, nil, mask.SecretsOnly).Text, maxAuditDetailFieldBytes)
	}
	if detailJSON == "" && errStr == "" {
		return
	}
	_ = e.store.UpsertAuditSetupDetail(ctx, &store.AuditSetupDetail{
		ChangeID:    strconv.FormatInt(changeID, 10),
		DetailJSON:  detailJSON,
		ErrorDetail: errStr,
	})
}

func deriveToolCallOutcome(r audit.ToolCallRow) string {
	dec := strings.ToLower(strings.TrimSpace(r.Decision))
	if dec == "denied" || dec == "blocked" {
		return "denied"
	}
	if dec == "rejected" || dec == "expired" || dec == "cancelled" {
		return dec
	}
	if r.ErrorKind != "" {
		return "error"
	}
	if dec != "" {
		return dec
	}
	if r.Phase != "" {
		return r.Phase
	}
	return "ok"
}

func (e *Engine) ListActivity(ctx context.Context, limitN int, includeVerify bool) (ActivityReport, error) {
	return e.listActivity(ctx, limitN, includeVerify, nil)
}

// ListActivityForClient lists the activity a model's session may read: the tool calls of
// its own client, whose results it already had, and the setup changes, which carry none.
// An action whose connector wrote a version for the model (ActionPreview.ModelText) is
// summarized from that version. Rows and the chain check come without audit hashes (see
// modelChain).
func (e *Engine) ListActivityForClient(ctx context.Context, clientName string, limitN int, includeVerify bool) (ActivityReport, error) {
	return e.listModelActivity(ctx, limitN, includeVerify, func(it ActivityEntry) bool {
		return it.Kind != "tool_call" || sameClient(it.Client, clientName)
	})
}

// ListActivityModelView lists the activity of every client as a model reads it, for the
// CLI: a program in a terminal can run it, so it proves no person and reads what a model
// reads. An action whose connector wrote a version for the model is summarized from that
// version, and rows and the chain check come without audit hashes. The person reads
// ListActivity in GRAI's page.
func (e *Engine) ListActivityModelView(ctx context.Context, limitN int, includeVerify bool) (ActivityReport, error) {
	return e.listModelActivity(ctx, limitN, includeVerify, nil)
}

// listModelActivity lists the activity rows keep allows (all for nil) as a model reads
// them.
func (e *Engine) listModelActivity(ctx context.Context, limitN int, includeVerify bool, keep func(ActivityEntry) bool) (ActivityReport, error) {
	rep, err := e.listActivity(ctx, limitN, includeVerify, func(it ActivityEntry) bool {
		return !aboutUpdates(it.Event) && (keep == nil || keep(it))
	})
	if err != nil {
		return rep, err
	}
	type version struct {
		text     string
		replaces bool
	}
	versions := map[string]version{}
	for i := range rep.Items {
		it := &rep.Items[i]
		it.Hash = ""
		if !it.quotesAction || it.ApprovalID == "" {
			continue
		}
		v, seen := versions[it.ApprovalID]
		if !seen {
			v.text, v.replaces = e.modelApprovalText(ctx, it.ApprovalID)
			versions[it.ApprovalID] = v
		}
		if v.replaces {
			it.SummaryReason = compactOneLine(v.text, maxSummaryReasonRunes)
		}
	}
	if rep.Chain != nil {
		chain := modelChain(*rep.Chain)
		rep.Chain = &chain
	}
	return rep, nil
}

// modelChain is a check of the audit chain as a model's session reads it. A
// row's audit hash covers every field of the row, the action hash too, which
// no model's view shows, and the rows before it: with the hashes a model could
// test guesses of what it isn't shown offline. So a model's views leave out
// every audit hash, and keep whether the chain verified, how many rows it
// holds and where it broke. The person's views keep the hashes.
func modelChain(c AuditChainUI) AuditChainUI {
	c.HeadHash = ""
	return c
}

// GetActivityDetailForClient returns the detail of a tool call of the client or of a
// setup change, and ErrNotFound for another client's tool call. The action of a tool call
// is the version its connector wrote for the model, when it wrote one. The detail comes
// without the row's audit hashes.
func (e *Engine) GetActivityDetailForClient(ctx context.Context, clientName, kind string, id int64) (ActivityDetail, error) {
	det, err := e.activityDetail(ctx, kind, id, true)
	if err != nil {
		return ActivityDetail{}, err
	}
	if det.Kind == "tool_call" && !sameClient(det.Client, clientName) || det.Kind != "tool_call" && aboutUpdates(det.Event) {
		return ActivityDetail{}, ErrNotFound
	}
	// See modelChain.
	det.RowSHA256, det.PrevSHA256 = "", ""
	return det, nil
}

// modelApprovalText returns what a model's session reads in place of the action text the
// activity log keeps for approval id: the version its connector wrote for the model, masked
// and bounded as the log keeps action text, or nothing when the approval cannot be read to
// tell. It reports false when the session reads the log's text.
func (e *Engine) modelApprovalText(ctx context.Context, id string) (string, bool) {
	ap, err := e.store.GetApproval(ctx, id)
	var preview gpp.ActionPreview
	if err != nil || approval.VerifyContent(e.vault, ap) != nil || json.Unmarshal(ap.ActionPreviewJSON, &preview) != nil {
		return "", true
	}
	if preview.ModelText == "" {
		return "", false
	}
	return boundAuditText(e.masker.Text(preview.ModelText, nil, mask.SecretsOnly).Text, maxAuditDetailFieldBytes), true
}

func (e *Engine) listActivity(ctx context.Context, limitN int, includeVerify bool, keep func(ActivityEntry) bool) (ActivityReport, error) {
	if limitN <= 0 || limitN > 500 {
		limitN = 100
	}
	calls, err := e.store.ListToolCalls(ctx, 0)
	if err != nil {
		return ActivityReport{}, err
	}
	changes, err := e.store.ListSetupChanges(ctx, 0)
	if err != nil {
		return ActivityReport{}, err
	}

	detailsByCall, _ := e.store.ListAuditCallDetails(ctx)
	items := e.activityEntries(ctx, calls, changes, detailsByCall, false)

	if keep != nil {
		kept := items[:0]
		for _, it := range items {
			if keep(it) {
				kept = append(kept, it)
			}
		}
		items = kept
	}

	if len(items) > limitN {
		items = items[:limitN]
	}

	rep := ActivityReport{Items: items}
	if includeVerify {
		chain, err := e.VerifyAuditChain(ctx)
		if err == nil {
			rep.Chain = &chain
		}
	}
	return rep, nil
}

func (e *Engine) activityEntries(ctx context.Context, calls []audit.ToolCallRow, changes []audit.SetupChangeRow, detailsByCall map[string]store.AuditCallDetail, browser bool) []ActivityEntry {
	conns, _ := e.store.ListConnections(ctx)
	connByName := make(map[string]store.Connection, len(conns))
	for _, c := range conns {
		connByName[strings.ToLower(c.Name)] = c
	}

	base := e.store.AuditBaseline()
	items := make([]ActivityEntry, 0, len(calls)+len(changes))
	for _, r := range calls {
		outcome := deriveToolCallOutcome(r)
		connType := ""
		connEnv := r.Env
		if c, ok := connByName[strings.ToLower(r.ConnectionName)]; ok {
			connType = c.Type
			if connEnv == "" {
				connEnv = c.Env
			}
		}
		det, hasDet := detailsByCall[r.CallID]
		if !hasDet && r.ApprovalID != "" {
			det, hasDet = detailsByCall[r.ApprovalID]
		}
		if connType == "" && hasDet {
			connType = det.ConnectionType
		}
		if connEnv == "" && hasDet {
			connEnv = det.ConnectionEnv
		}
		iconURL := ""
		if connType != "" {
			iconURL = ui.IconURL(connType, "")
		}

		summaryReason := ""
		quotesAction := false
		switch outcome {
		case "denied", "blocked":
			summaryReason = firstNonEmptyStr(det.PolicyReason, r.ErrorMessage, formatPolicyReason(r.RuleID, "", ""))
		case "error", "failed":
			summaryReason = firstNonEmptyStr(det.ErrorDetail, r.ErrorMessage, r.ErrorKind)
		case "rejected":
			summaryReason = firstNonEmptyStr(det.ErrorDetail, det.PolicyReason, "Declined by reviewer")
		case "pending":
			summaryReason = firstNonEmptyStr(det.PolicyReason, "Waiting for human approval")
		default:
			if det.ActionText != "" {
				summaryReason = det.ActionText
				quotesAction = true
			} else if r.ResultPreview != "" {
				summaryReason = r.ResultPreview
			}
		}
		clientLabel := r.TokenLabel
		if clientLabel == "" && hasDet {
			clientLabel = det.ClientName
		}
		if clientLabel == "" {
			clientLabel = r.Client
		}

		entry := ActivityEntry{
			ID:             r.ID,
			Kind:           "tool_call",
			NotByGrai:      e.unverifiedToolRow(base, r),
			CallID:         r.CallID,
			Timestamp:      time.UnixMilli(r.CreatedAtMs).UTC().Format(time.RFC3339),
			CreatedMs:      r.CreatedAtMs,
			Tool:           r.ToolName,
			Connection:     r.ConnectionName,
			ConnectionType: connType,
			ConnectionEnv:  connEnv,
			IconURL:        iconURL,
			Env:            connEnv,
			Client:         clientLabel,
			Decision:       r.Decision,
			Outcome:        outcome,
			RuleID:         r.RuleID,
			ApprovalID:     firstNonEmptyStr(r.ApprovalID, det.ApprovalID),
			DurationMs:     r.DurationMs,
			Hash:           r.RowSHA256,
			Detail:         firstNonEmptyStr(r.ErrorMessage, det.ErrorDetail),
			SummaryReason:  summaryReason,
			HasDetails:     true,
			quotesAction:   quotesAction,
		}
		if browser {
			entry.Detail = e.browserSummary(entry.Detail)
			entry.SummaryReason = e.browserSummary(summaryReason)
			entry.BrowserActivityFields = &BrowserActivityFields{
				BrowserMeasurements: measurements(r), Phase: r.Phase, Classification: r.Classification,
				ErrorKind: r.ErrorKind, ResultBytes: r.ResultBytes, MaskedCount: r.MaskedCount,
				Truncated: r.Truncated, DecidedVia: r.DecidedVia,
			}
		} else {
			entry.SummaryReason = compactOneLine(summaryReason, maxSummaryReasonRunes)
		}
		items = append(items, entry)
	}

	for _, r := range changes {
		connType := ""
		connEnv := r.Env
		if c, ok := connByName[strings.ToLower(r.ConnectionName)]; ok {
			connType = c.Type
			if connEnv == "" {
				connEnv = c.Env
			}
		}
		iconURL := ""
		if connType != "" {
			iconURL = ui.IconURL(connType, "")
		}
		summaryReason := r.Reason
		if summaryReason == "" && (r.ChangeFrom != "" || r.ChangeTo != "") {
			if r.ChangeFrom != "" {
				summaryReason = r.ChangeFrom + " → " + r.ChangeTo
			} else {
				summaryReason = r.Subject + " → " + r.ChangeTo
			}
		}
		entry := ActivityEntry{
			ID:             r.ID,
			Kind:           "setup_change",
			NotByGrai:      e.unverifiedSetupRow(base, r),
			Timestamp:      time.UnixMilli(r.CreatedAtMs).UTC().Format(time.RFC3339),
			CreatedMs:      r.CreatedAtMs,
			Event:          r.What,
			Connection:     r.ConnectionName,
			ConnectionType: connType,
			ConnectionEnv:  connEnv,
			IconURL:        iconURL,
			Env:            connEnv,
			Client:         r.ByActor,
			Outcome:        r.ChangeTo,
			Hash:           r.RowSHA256,
			Detail:         r.Reason,
			SummaryReason:  summaryReason,
			HasDetails:     true,
		}
		if browser {
			e.browserSetup(r, &entry)
		} else {
			entry.SummaryReason = compactOneLine(summaryReason, maxSummaryReasonRunes)
		}
		items = append(items, entry)
	}
	// Newest first.
	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedMs != items[j].CreatedMs {
			return items[i].CreatedMs > items[j].CreatedMs
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].ID > items[j].ID
	})
	return items
}

// GetActivityDetail fetches and enriches full masked details for one audit_tool_calls or
// audit_setup_changes row (supporting both new audit_call_details rows and historical rows).
func (e *Engine) GetActivityDetail(ctx context.Context, kind string, id int64) (ActivityDetail, error) {
	return e.activityDetail(ctx, kind, id, false)
}

// activityDetail reads one activity row for the person, or for a model's session when
// forModel is set.
func (e *Engine) activityDetail(ctx context.Context, kind string, id int64, forModel bool) (ActivityDetail, error) {
	if id <= 0 {
		return ActivityDetail{}, fmt.Errorf("%w: activity id must be positive", ErrInvalidInput)
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	switch k {
	case "tool_call":
		return e.getToolCallActivityDetail(ctx, id, forModel)
	case "setup_change":
		return e.getSetupChangeActivityDetail(ctx, id)
	case "":
		if det, err := e.getToolCallActivityDetail(ctx, id, forModel); err == nil {
			return det, nil
		} else if !errors.Is(err, ErrNotFound) {
			return ActivityDetail{}, err
		}
		return e.getSetupChangeActivityDetail(ctx, id)
	default:
		return ActivityDetail{}, fmt.Errorf("%w: unsupported activity kind %q", ErrInvalidInput, kind)
	}
}

func (e *Engine) getToolCallActivityDetail(ctx context.Context, id int64, forModel bool) (ActivityDetail, error) {
	row, err := e.store.GetToolCallByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ActivityDetail{}, ErrNotFound
	}
	if err != nil {
		return ActivityDetail{}, err
	}

	// 1. Companion detail table lookup (primary: call_id, fallback: approval_id).
	var det store.AuditCallDetail
	hasDet := false
	if d, derr := e.store.GetAuditCallDetail(ctx, row.CallID); derr == nil {
		det = d
		hasDet = true
	} else if row.ApprovalID != "" {
		if d, derr := e.store.GetAuditCallDetail(ctx, row.ApprovalID); derr == nil {
			det = d
			hasDet = true
		} else if d, derr := e.store.GetAuditCallDetailByApproval(ctx, row.ApprovalID); derr == nil {
			det = d
			hasDet = true
		}
	}

	// 2. Connection metadata lookup (for vendor icon, type, env).
	connType := det.ConnectionType
	connEnv := firstNonEmptyStr(row.Env, det.ConnectionEnv)
	if row.ConnectionName != "" {
		if c, cerr := e.store.GetConnectionByName(ctx, row.ConnectionName); cerr == nil {
			if connType == "" {
				connType = c.Type
			}
			if connEnv == "" {
				connEnv = c.Env
			}
		}
	}

	// 3. Linked approval enrichment (especially valuable for historical rows and approved mutations!).
	var linkedAp *store.Approval
	apID := firstNonEmptyStr(row.ApprovalID, det.ApprovalID)
	if apID != "" {
		if ap, aerr := e.store.GetApproval(ctx, apID); aerr == nil {
			linkedAp = &ap
		}
	} else if strings.HasPrefix(row.CallID, "ap_") {
		if ap, aerr := e.store.GetApproval(ctx, row.CallID); aerr == nil {
			linkedAp = &ap
			apID = ap.ID
		}
	} else if !hasDet && row.ConnectionName != "" && row.ToolName != "" {
		if ap, aerr := e.store.FindApprovalForToolCall(ctx, row.ConnectionName, row.ToolName, row.CreatedAtMs); aerr == nil {
			linkedAp = &ap
			apID = ap.ID
		}
	}

	if linkedAp != nil && approval.VerifyContent(e.vault, *linkedAp) != nil {
		linkedAp = nil
		det.ErrorDetail = changedRequest
	}
	maskSafe := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		return boundAuditText(e.masker.Text(s, nil, mask.SecretsOnly).Text, maxAuditDetailFieldBytes)
	}

	argsText := det.ArgumentsJSON
	if argsText == "" && len(row.ArgsMaskedJSON) > 0 {
		argsText = maskSafe(prettyJSONText(row.ArgsMaskedJSON))
	}
	if argsText == "" && linkedAp != nil && len(linkedAp.CallJSON) > 0 {
		var callDoc struct {
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(linkedAp.CallJSON, &callDoc) == nil && len(callDoc.Arguments) > 0 {
			if masked, _, merr := e.masker.TreeJSON(callDoc.Arguments, nil, mask.SecretsOnly); merr == nil {
				argsText = boundAuditText(prettyJSONText(masked), maxAuditDetailFieldBytes)
			}
		}
	}

	actionLang := det.ActionLanguage
	actionText := det.ActionText
	if actionText == "" && linkedAp != nil && len(linkedAp.ActionPreviewJSON) > 0 {
		var prev gpp.ActionPreview
		if json.Unmarshal(linkedAp.ActionPreviewJSON, &prev) == nil && strings.TrimSpace(prev.Text) != "" {
			actionLang = normalizeActivityLanguage(prev.Language, connType, row.ToolName)
			actionText = maskSafe(prev.Text)
		}
	}
	if forModel && apID != "" {
		// The log keeps the action as the person reviewed it. A model's session reads the
		// version its connector wrote for the model, and nothing when the approval cannot
		// be read to tell.
		if text, replaces := e.modelApprovalText(ctx, apID); replaces {
			actionText = text
		}
	}
	if actionText == "" && len(row.ArgsMaskedJSON) > 0 {
		l, t := extractActionFromArgs(connType, row.ToolName, row.ArgsMaskedJSON)
		if actionLang == "" {
			actionLang = l
		}
		actionText = maskSafe(t)
	}
	if actionText == "" && argsText != "" {
		l, t := extractActionFromArgs(connType, row.ToolName, json.RawMessage(argsText))
		if actionLang == "" {
			actionLang = l
		}
		actionText = maskSafe(t)
	}
	if actionLang == "" {
		actionLang = normalizeActivityLanguage("", connType, row.ToolName)
	}

	resultPreview := det.ResultPreview
	if resultPreview == "" && strings.TrimSpace(row.ResultPreview) != "" {
		resultPreview = maskSafe(row.ResultPreview)
	}
	if resultPreview == "" && linkedAp != nil && len(linkedAp.ResultJSON) > 0 {
		var tr gpp.ToolResult
		if json.Unmarshal(linkedAp.ResultJSON, &tr) == nil && (len(tr.Content) > 0 || len(tr.StructuredContent) > 0) {
			resultPreview = maskSafe(formatToolResultPreview(tr, maxAuditDetailFieldBytes))
		} else if masked, _, merr := e.masker.TreeJSON(linkedAp.ResultJSON, nil, mask.SecretsOnly); merr == nil {
			resultPreview = boundAuditText(prettyJSONText(masked), maxAuditDetailFieldBytes)
		}
	}

	outcome := deriveToolCallOutcome(row)
	policyReason := det.PolicyReason
	if policyReason == "" && (outcome == "denied" || outcome == "blocked" || row.ErrorKind == "POLICY_DENIED") {
		policyReason = maskSafe(formatPolicyReason(row.RuleID, row.ErrorMessage, ""))
	} else if policyReason == "" && row.RuleID != "" {
		policyReason = row.RuleID
	}

	errorDetail := det.ErrorDetail
	if errorDetail == "" && strings.TrimSpace(row.ErrorMessage) != "" {
		errorDetail = maskSafe(row.ErrorMessage)
	}
	if errorDetail == "" && linkedAp != nil && strings.TrimSpace(linkedAp.ErrorText) != "" {
		errorDetail = maskSafe(linkedAp.ErrorText)
	}

	approvalStatus := ""
	if linkedAp != nil {
		approvalStatus = strings.ToLower(string(linkedAp.Status))
	}

	iconURL := ""
	iconDataURI := ""
	if connType != "" {
		iconURL = ui.IconURL(connType, "")
		iconDataURI = ui.IconDataURI(connType, "")
	}

	clientLabel := firstNonEmptyStr(row.TokenLabel, det.ClientName, row.Client)

	var extra *BrowserMeasurements
	if !forModel {
		m := measurements(row)
		extra = &m
	}
	return ActivityDetail{
		BrowserMeasurements: extra,
		NotByGrai:           e.unverifiedToolRow(e.store.AuditBaseline(), row),
		ID:                  row.ID,
		Kind:                "tool_call",
		CallID:              row.CallID,
		Phase:               row.Phase,
		Timestamp:           time.UnixMilli(row.CreatedAtMs).UTC().Format(time.RFC3339),
		CreatedMs:           row.CreatedAtMs,
		Client:              clientLabel,
		Connection:          row.ConnectionName,
		ConnectionType:      connType,
		ConnectionEnv:       connEnv,
		IconURL:             iconURL,
		IconDataURI:         iconDataURI,
		Tool:                row.ToolName,
		Decision:            row.Decision,
		Outcome:             outcome,
		Classification:      row.Classification,
		RuleID:              row.RuleID,
		ActionLanguage:      actionLang,
		ActionText:          actionText,
		Arguments:           argsText,
		ResultPreview:       resultPreview,
		PolicyReason:        policyReason,
		ErrorKind:           row.ErrorKind,
		ErrorDetail:         errorDetail,
		ApprovalID:          apID,
		ApprovalStatus:      approvalStatus,
		DecidedVia:          row.DecidedVia,
		DurationMs:          row.DurationMs,
		ResultBytes:         row.ResultBytes,
		MaskedCount:         row.MaskedCount,
		Truncated:           row.Truncated,
		ResultSHA256:        row.ResultSHA256,
		RowSHA256:           row.RowSHA256,
		PrevSHA256:          row.PrevSHA256,
	}, nil
}

func (e *Engine) getSetupChangeActivityDetail(ctx context.Context, id int64) (ActivityDetail, error) {
	row, err := e.store.GetSetupChangeByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ActivityDetail{}, ErrNotFound
	}
	if err != nil {
		return ActivityDetail{}, err
	}

	var setupDet store.AuditSetupDetail
	if sd, derr := e.store.GetAuditSetupDetail(ctx, strconv.FormatInt(row.ID, 10)); derr == nil {
		setupDet = sd
	}

	connType := ""
	connEnv := row.Env
	if row.ConnectionName != "" {
		if c, cerr := e.store.GetConnectionByName(ctx, row.ConnectionName); cerr == nil {
			connType = c.Type
			if connEnv == "" {
				connEnv = c.Env
			}
		}
	}

	detailsJSON := setupDet.DetailJSON
	if detailsJSON == "" && len(row.DetailsJSON) > 0 {
		if masked, _, merr := e.masker.TreeJSON(row.DetailsJSON, nil, mask.SecretsOnly); merr == nil {
			detailsJSON = boundAuditText(prettyJSONText(masked), maxAuditDetailFieldBytes)
		}
	}

	apID := ""
	apStatus := ""
	errDetail := setupDet.ErrorDetail
	if row.What == "change-request" && strings.HasPrefix(row.Subject, "ap_") {
		apID = row.Subject
		if ap, aerr := e.store.GetApproval(ctx, row.Subject); aerr == nil {
			apStatus = strings.ToLower(string(ap.Status))
			if approval.VerifyContent(e.vault, ap) != nil {
				detailsJSON = ""
				errDetail = changedRequest
			} else if cr, crErr := approval.ChangeRequestOf(ap); crErr == nil {
				if t, ok := cr["type"].(string); ok && connType == "" {
					connType = t
				}
				if crJSON, jerr := json.Marshal(cr); jerr == nil && detailsJSON == "" {
					if masked, _, merr := e.masker.TreeJSON(crJSON, nil, mask.SecretsOnly); merr == nil {
						detailsJSON = boundAuditText(prettyJSONText(masked), maxAuditDetailFieldBytes)
					}
				}
			}
			if errDetail == "" && ap.ErrorText != "" {
				errDetail = boundAuditText(e.masker.Text(ap.ErrorText, nil, mask.SecretsOnly).Text, maxAuditDetailFieldBytes)
			}
		}
	}
	if errDetail == "" && strings.EqualFold(row.ChangeTo, "failed") && row.Reason != "" {
		errDetail = boundAuditText(e.masker.Text(row.Reason, nil, mask.SecretsOnly).Text, maxAuditDetailFieldBytes)
	}

	iconURL := ""
	iconDataURI := ""
	if connType != "" {
		iconURL = ui.IconURL(connType, "")
		iconDataURI = ui.IconDataURI(connType, "")
	}

	return ActivityDetail{
		NotByGrai:      e.unverifiedSetupRow(e.store.AuditBaseline(), row),
		ID:             row.ID,
		Kind:           "setup_change",
		Timestamp:      time.UnixMilli(row.CreatedAtMs).UTC().Format(time.RFC3339),
		CreatedMs:      row.CreatedAtMs,
		Client:         row.ByActor,
		Connection:     row.ConnectionName,
		ConnectionType: connType,
		ConnectionEnv:  connEnv,
		IconURL:        iconURL,
		IconDataURI:    iconDataURI,
		Event:          row.What,
		Decision:       row.ChangeTo,
		Outcome:        row.ChangeTo,
		ErrorDetail:    errDetail,
		ApprovalID:     apID,
		ApprovalStatus: apStatus,
		RowSHA256:      row.RowSHA256,
		PrevSHA256:     row.PrevSHA256,
		SetupDetail: &SetupDetailView{
			What:         row.What,
			Subject:      row.Subject,
			ChangeFrom:   row.ChangeFrom,
			ChangeTo:     row.ChangeTo,
			Reason:       row.Reason,
			ByActor:      row.ByActor,
			EndpointSlug: row.EndpointSlug,
			DetailsJSON:  detailsJSON,
		},
	}, nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Authenticate both the displayed values and their stored hash. A modified
// row can still carry a valid MAC for its previous hash.
func (e *Engine) unverifiedToolRow(base audit.Heads, r audit.ToolCallRow) bool {
	if r.ID <= base.Tool.ID {
		return false
	}
	sha, err := audit.HashStoredToolCall(r.PrevSHA256, r)
	return err != nil || sha != r.RowSHA256 || !e.vault.VerifyAuditMAC(audit.RowMACPurpose, audit.RowMACData(audit.TableToolCalls, sha), r.RowMAC)
}

func (e *Engine) unverifiedSetupRow(base audit.Heads, r audit.SetupChangeRow) bool {
	if r.ID <= base.Setup.ID {
		return false
	}
	sha, err := audit.HashSetupChange(r.PrevSHA256, r)
	return err != nil || sha != r.RowSHA256 || !e.vault.VerifyAuditMAC(audit.RowMACPurpose, audit.RowMACData(audit.TableSetupChanges, sha), r.RowMAC)
}
