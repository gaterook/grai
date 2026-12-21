package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
)

type object = map[string]any

func encode(v any) json.RawMessage { raw, _ := json.Marshal(v); return raw }

// decision is the state prepare returns with an action's preview: the digest
// of the exact call and the policy section it was planned under. The core
// keeps it with the approval and sends it back with the approved execute.
// The worker itself keeps nothing between requests: classify, prepare and
// execute each plan under the policy the core sends with that request.
// States from earlier versions also carry an expiry, which is ignored.
type decision struct {
	Digest string
	Policy json.RawMessage
}

// digest identifies the exact call: the connection's ID, version, type and
// settings, the tool and its arguments. It never holds SQL, values,
// credentials or connections.
func digest(c gpp.ConnectionConfig, tool string, args json.RawMessage) string {
	return fmt.Sprintf("%x", sha256.Sum256(encode([]any{c.ID, c.Version, c.Type, c.Config, tool, args})))
}

// isObject reports whether raw is one JSON object. The core sends every
// policy section as one, at least {}. Anything else, null included, is a
// protocol mistake and never stands for "no policy".
func isObject(raw json.RawMessage) bool {
	return json.Valid(raw) && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))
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
	// Prepare plans under the policy that comes with it, and that policy
	// goes into the prepared state. Without one there is nothing to prepare.
	if method == gpp.MethodConnectorPrepare && !isObject(p.Policy.Section) {
		return nil, badParams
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
	// Every call runs under the policy the core sends with it, never under
	// none: a missing or malformed section fails closed.
	if !isObject(p.Policy.Section) {
		return empty, errPolicy
	}
	q, err := plan(p.Connection, p.Tool, p.Arguments, p.Policy.Section)
	if err != nil {
		return empty, err
	}
	// The state prepare returned comes back with an approved call. The call
	// must be the one that was prepared, and so the one the person saw, and
	// it must still plan under the policy it was prepared with. A state
	// that is present but does not hold both fails closed.
	if len(p.PreparedState) > 0 {
		var d decision
		if json.Unmarshal(p.PreparedState, &d) != nil || d.Digest != digest(p.Connection, p.Tool, p.Arguments) || !isObject(d.Policy) {
			return empty, errPolicy
		}
		if _, err := plan(p.Connection, p.Tool, p.Arguments, d.Policy); err != nil {
			return empty, errPolicy
		}
	}
	// A change also needs the state of its prepare, which binds it to the
	// approved call. An approved read may come without one: the core
	// prepares changes and only describes reads.
	if q.mutation && (!p.Approved || len(p.PreparedState) == 0) || q.human && p.ApprovalID == "" {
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
