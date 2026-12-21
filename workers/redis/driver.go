package redis

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"slices"
	"strconv"
	"strings"
)

func endpoint(p gpp.ToolsParams, defs []gpp.ToolDefinition) ([]gpp.ToolDefinition, error) {
	n := 0
	for _, lim := range p.Endpoint.LimitsByConnection {
		if lim.MaxRows > 0 && (n == 0 || lim.MaxRows < n) {
			n = lim.MaxRows
		}
	}
	if n == 0 {
		return defs, nil
	}
	units := map[string]string{"redis_get": "elements", "redis_scan": "keys", "redis_del": "keys", "redis_hdel": "fields", "redis_srem": "members", "redis_zrem": "members", "redis_lpop": "values", "redis_rpop": "values"}
	out := slices.Clone(defs)
	for i, t := range out {
		if unit, ok := units[t.Name]; ok {
			count := min(n, 1000)
			if unit == "values" {
				count = min(count, 100)
			}
			s := strconv.Itoa(count)
			if count == 1000 {
				s = "1,000"
			}
			out[i].Description += " Max " + s + " " + unit + " per call."
		}
	}
	return out, nil
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	r, e := parse(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if e != nil {
		rule := map[error]string{denied: "key-not-allowed", bad: "bad-argument", dbDenied: "database-not-allowed", configErr: "config-invalid"}[e]
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: "redis." + rule, Reason: e.Error()}
	}
	if r.write {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: r.tool + " changes Redis."}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func quoted(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c < ' ' || c > 126:
			fmt.Fprintf(&b, "\\x%02x", c)
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
func (r request) action() gpp.ActionPreview {
	t := r.Connection
	target := fmt.Sprintf("%s · %s:%d/%d", r.conn.Name, t.Host, t.Port, t.Database)
	view := gpp.ActionPreview{Kind: "COMMAND", Language: "text", Target: target, Summary: r.tool + " · " + r.conn.Name + " (" + string(r.conn.Env) + ")", AuditFacets: map[string]string{}, Payload: raw(r.payload)}
	key := quoted(r.key)
	if r.key != "" {
		label := "Key"
		facet := "redis.key"
		if r.tool == "redis_publish" {
			label = "Channel"
			facet = "redis.channel"
		}
		view.AuditFacets[facet] = field(r.key)
		view.Fields = []gpp.ActionField{{Label: label, Value: key}}
	}
	var line []string
	for i, v := range r.cmd {
		word := fmt.Sprint(v)
		if i > 0 {
			word = quoted(word)
		}
		line = append(line, word)
	}
	view.Text = strings.Join(line, " ")
	switch r.tool {
	case "redis_get":
		view.Text = fmt.Sprintf("TYPE %s\nPTTL %s\nMEMORY USAGE %s\nRead by type with GETRANGE, HSCAN, SSCAN, LRANGE, ZRANGE, XREVRANGE or JSON.GET (up to %d elements).", key, key, key, r.limit)
	case "redis_info":
		var cmds []string
		for _, v := range arr(r.payload["sections"]) {
			cmds = append(cmds, "INFO "+text(v))
		}
		view.Text = strings.Join(append(cmds, "DBSIZE"), "\n")
	case "redis_scan":
		view.AuditFacets["redis.pattern"] = text(r.payload["pattern"])
		if flag(r.payload["details"]) {
			view.Text += "\nTYPE and PTTL for the returned keys."
		}
	case "redis_rename":
		view.Fields = append(view.Fields, gpp.ActionField{Label: "Destination key", Value: quoted(text(r.cmd[2]))})
	case "redis_del", "redis_lpop", "redis_rpop":
		view.Warnings = []string{"Removed data cannot be restored by the connector."}
	case "redis_publish":
		view.Warnings = []string{"Every subscriber of this channel across all databases will receive this message."}
	case "redis_xadd":
		if r.payload["maxLen"] != nil {
			view.Warnings = []string{"MAXLEN can permanently remove the oldest stream entries."}
		}
	}
	return view
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	r, e := parse(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if e != nil {
		return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(p.Call.Arguments), Target: p.Connection.Name}
	}
	return r.action()
}
func prepare(_ context.Context, _ worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	r, e := parse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Limits)
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: e.Error()}, nil
	}
	view := r.action()
	if (r.tool == "redis_lpop" || r.tool == "redis_rpop") && number(r.args["count"], 1) > r.items {
		view.Warnings = append(view.Warnings, "The row limit reduced the number of items to remove.")
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view}, nil
}
func execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	r, e := parse(p.Connection, p.Tool, p.Arguments, p.Limits)
	if e != nil {
		return empty, e
	}
	if r.write && !p.Approved || r.tool == "redis_rename" && p.ApprovalID == "" {
		return empty, worker.PublicError("Approval is required for this Redis change.")
	}
	if p.Approved {
		stored, e := parse(p.Connection, p.Tool, p.ApprovedPayload, p.Limits)
		if e != nil || stored.args["tool"] != p.Tool || !bytes.Equal(raw(stored.payload), raw(r.payload)) {
			return empty, worker.PublicError("Approved Redis request does not match.")
		}
		r = stored
	}
	ch, e := r.open(ctx, s, p.Connection)
	if e != nil {
		return empty, e
	}
	defer ch.client.Close()
	stop := context.AfterFunc(ctx, func() { ch.client.Close() })
	defer stop()
	cell := r.cell(p.Limits)
	budget := responseBudget(p.Limits)
	var out obj
	switch {
	case r.write:
		out, e = r.change(ch, cell, budget)
	case p.Tool == "redis_get":
		out, e = r.get(ch, s, cell, budget)
	case p.Tool == "redis_scan":
		out, e = r.scan(ch, s, cell)
	case p.Tool == "redis_info":
		out, e = r.info(ch, cell, budget)
	default:
		out, e = r.inspect(ch, cell)
	}
	if refusal := ch.replies.refused(); refusal != nil && !r.write {
		// A read with a refused reply fails with the limit that the reply
		// passed: also where the read does without the answer, as with the
		// key count of redis_info, or reports another failure for it, as
		// FT.INFO does when it cannot tell the version of Redis. A change
		// reports its own outcome.
		e = refusal
	}
	if e != nil {
		return empty, e
	}
	b, e := r.encode(out, budget)
	if e != nil {
		return empty, e
	}
	result := gpp.ToolResult{StructuredContent: b, Content: []gpp.Content{gpp.TextContent(string(b))}}
	if flag(out["truncated"]) {
		result.Truncated = true
		result.TruncatedReason = "partial"
	}
	return result, nil
}

// encode returns a result in JSON within the response budget and within the
// frame that carries it to the core, where it travels twice. Its size is
// measured first, so a result over either is refused before json.Marshal
// copies and escapes it; past the frame limit it would otherwise reach the
// core as a generic error. It is measured only up to the budget, so a result
// far over it is refused after reading about the budget's bytes of it. The
// answer to a change is refused with an error that says the change may have
// been applied, so that it is checked before it is asked for again.
func (r request) encode(out obj, budget int64) ([]byte, error) {
	large, unframed, odd := beyond(budget), frameTooLarge, mismatch
	if r.write {
		large, unframed, odd = answeredTooLarge, answeredTooLarge, unconfirmed
	}
	n := measureTo(out, budget)
	if n.bytes > budget {
		return nil, large
	}
	if n.framed() > frameRoom {
		return nil, unframed
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, odd
	}
	return b, nil
}
