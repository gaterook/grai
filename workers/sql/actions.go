package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"time"
)

type object = map[string]any

func encode(v any) json.RawMessage { raw, _ := json.Marshal(v); return raw }

type decision struct {
	Digest  string
	Policy  json.RawMessage
	Expires time.Time
}

// Classify is the one request that receives the merged policy. Carry it to
// execute without retaining SQL, values, credentials or open connections.
func digest(c gpp.ConnectionConfig, tool string, args json.RawMessage) string {
	return fmt.Sprintf("%x", sha256.Sum256(encode([]any{c.ID, c.Version, c.Type, c.Config, tool, args})))
}

func (w *worker) remember(p gpp.ClassifyParams) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.decisions == nil {
		w.decisions = map[string]decision{}
	}
	now := time.Now()
	for id, d := range w.decisions {
		if now.After(d.Expires) {
			delete(w.decisions, id)
		}
	}
	if len(w.decisions) >= 2048 {
		return
	}
	w.decisions[p.Call.CallID] = decision{digest(p.Connection, p.Call.Tool, p.Call.Arguments), p.Policy.Section, now.Add(15 * time.Minute)}
}

func (w *worker) decision(id string, c gpp.ConnectionConfig, tool string, args json.RawMessage, consume bool) (decision, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	d, ok := w.decisions[id]
	if !ok || time.Now().After(d.Expires) || d.Digest != digest(c, tool, args) {
		return decision{}, errPolicy
	}
	if consume {
		delete(w.decisions, id)
	}
	return d, nil
}

func (q query) preview(c gpp.ConnectionConfig) gpp.ActionPreview {
	preview := gpp.ActionPreview{Kind: "sql", Language: "sql", Text: q.statement, Target: c.Name, Summary: q.tool}
	payload := object{"arguments": q.args}
	if q.statement != "" {
		payload = object{"sql": q.statement}
	}
	if q.database != "" {
		payload["database"] = q.database
		preview.Target += " / " + q.database
	}
	if q.args.Rehearse {
		payload["rehearse"] = true
		preview.Warnings = append(preview.Warnings, "Rehearsal only. All statements will be rolled back.")
	}
	if q.args.Analyze {
		payload["analyze"] = true
	}
	if q.tool == "sql_cancel_query" {
		preview.Text = "Stop SQL read " + q.args.QueryHandle
		payload = object{"queryHandle": q.args.QueryHandle}
	}
	if preview.Text == "" {
		preview.Text = q.tool
	}
	if len(q.statements) > 0 {
		var verbs []string
		for _, s := range q.statements {
			verbs = append(verbs, s.verb)
		}
		preview.AuditFacets = map[string]string{"statement": strings.Join(verbs, ",")}
		preview.Summary = strings.Join(verbs, ", ")
	}
	preview.Payload = encode(payload)
	return preview
}

func (w *worker) classify(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	var p gpp.ClassifyParams
	if json.Unmarshal(raw, &p) != nil || w.tools(p.Connection.Type) == nil {
		return nil, badParams
	}
	if method == gpp.MethodConnectorPrepare {
		d, err := w.decision(p.Call.CallID, p.Connection, p.Call.Tool, p.Call.Arguments, false)
		if err != nil {
			return nil, badParams
		}
		p.Policy.Section = d.Policy
	}
	q, err := plan(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy.Section)
	if p.Call.Template != nil {
		err = errStatement
	}
	if err != nil {
		if method != gpp.MethodConnectorClassify {
			return nil, badParams
		}
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule("forbidden"), Reason: err.Error()}, nil
	}
	if method == gpp.MethodConnectorDescribeAction {
		return q.preview(p.Connection), nil
	}
	if method == gpp.MethodConnectorPrepare {
		if q.tool == "sql_cancel_query" {
			var prep gpp.PrepareParams
			if json.Unmarshal(raw, &prep) != nil {
				return nil, badParams
			}
			owner := w.scope(ctx, gpp.ExecuteParams{Connection: p.Connection, CallToken: prep.CallToken}, q)
			w.mu.Lock()
			active := w.reads[q.args.QueryHandle]
			ok := active != nil && active.owner == owner && !active.requested
			w.mu.Unlock()
			if !ok {
				return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: errScope.Error()}, nil
			}
		}
		preview := q.preview(p.Connection)
		d := decision{Digest: digest(p.Connection, p.Call.Tool, p.Call.Arguments), Policy: p.Policy.Section}
		return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &preview, PreparedState: encode(d)}, nil
	}
	w.remember(p)
	cls := gpp.Classification{Kind: gpp.ClassificationRead}
	if q.mutation {
		cls.Kind = gpp.ClassificationMutation
		cls.Reason = q.preview(p.Connection).Summary + " requires approval."
		cls.Facts = encode(object{"requiresHumanApproval": q.human, "statementCount": len(q.statements)})
	}
	return cls, nil
}

func (w *worker) execute(ctx context.Context, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	d, err := w.decision(p.CallID, p.Connection, p.Tool, p.Arguments, true)
	if err != nil && p.Approved && p.ApprovalID != "" && json.Unmarshal(p.PreparedState, &d) == nil && d.Digest == digest(p.Connection, p.Tool, p.Arguments) {
		err = nil
	}
	if err != nil {
		return empty, err
	}
	q, err := plan(p.Connection, p.Tool, p.Arguments, d.Policy)
	if err != nil {
		return empty, err
	}
	if q.mutation && !p.Approved || q.human && p.ApprovalID == "" {
		return empty, errApproval
	}
	if len(p.ApprovedPayload) > 0 && p.Approved {
		var approved arguments
		if json.Unmarshal(p.ApprovedPayload, &approved) != nil || approved.SQL != q.statement || approved.Rehearse != q.args.Rehearse || approved.Analyze != q.args.Analyze || approved.QueryHandle != q.args.QueryHandle {
			return empty, errApproval
		}
	}
	switch q.tool {
	case "sql_activity", "sql_top_queries", "sql_cancel_query", "sql_query", "sql_explain":
		q.owner = w.scope(ctx, p, q)
		if q.tool != "sql_query" && q.tool != "sql_explain" {
			return w.activity(q, p.Limits)
		}
	}
	return w.perform(ctx, p, q)
}
