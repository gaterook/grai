package monitoring

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func reject(msg string) (gpp.PreparedAction, error) {
	return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: msg}, nil
}

func currentSilence(ctx context.Context, c client, p amPlan, chars int) (obj, obj, error) {
	doc, e := amDocument(ctx, c, p.path, 1000, false)
	if e != nil {
		return nil, nil, e
	}
	m := object(doc.root)
	if len(m) == 0 {
		return nil, nil, worker.PublicError("The requested silence no longer exists.")
	}
	updated, ok := m["updatedAt"].(string)
	state := str(object(m["status"])["state"])
	if doc.cut || doc.dropped || !strings.EqualFold(str(m["id"]), p.id) || !ok || updated == "" || length(updated) > 64 || length(state) > 32 {
		return nil, nil, worker.PublicError("Invalid silence identity, timestamp or state. Request a new approval.")
	}
	if state != "active" && state != "pending" {
		return nil, nil, worker.PublicError("Only active or pending silences can be expired.")
	}
	pin := obj{"id": p.id, "updatedAt": updated, "state": state}
	return (shape{chars: chars}).silence(m), pin, nil
}

func prepareAM(ctx context.Context, s worker.Session, x gpp.PrepareParams) (gpp.PreparedAction, error) {
	at := time.Now().UTC().Truncate(time.Second)
	p, cp := planAM(x.Connection, x.Call, nil, at)
	if cp.Kind == gpp.ClassificationDeny {
		return reject(cp.Reason)
	}
	if cp.Kind == gpp.ClassificationRead {
		pv := previewAM(gpp.DescribeActionParams{Call: x.Call, Connection: x.Connection})
		return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &pv}, nil
	}
	pv := gpp.ActionPreview{Kind: "HTTP", Language: "http", Payload: p.payload(), Target: x.Connection.Name + " · " + p.target, AuditFacets: map[string]string{"tool": p.tool}}
	add := func(label, value string) { pv.Fields = append(pv.Fields, gpp.ActionField{Label: label, Value: value}) }
	c := client{p.settings, s}
	var state obj
	if p.tool == amCreate {
		if p.start.Before(at) {
			return reject("startsAt is in the past. Omit it or give a later start.")
		}
		state = obj{"at": iso(at)}
		pv.AuditFacets["alertmanager.action"] = "silence.create"
		b, _ := json.MarshalIndent(p.body, "", "  ")
		pv.Text = "POST " + p.base + p.path + strings.Replace(p.headers(), "application/json", "application/json\nContent-Type: application/json", 1) + "\n\n" + string(b)
		desc := matcherText(p.matchers)
		duration := human(p.end.Sub(p.start).Milliseconds())
		pv.Summary = shorten("Silence "+desc+" for "+duration+" on "+x.Connection.Name, 120)
		starts := iso(p.start)
		if p.args["startsAt"] == nil {
			starts += " (or when Alertmanager receives it, if the approval comes later)"
		}
		add("Matchers", desc)
		add("Starts", starts)
		add("Ends", iso(p.end))
		add("Lasts", duration)
		add("Created by", str(p.body["createdBy"]))
		add("Comment", cell(p.body["comment"], 500))
		pv.Warnings = []string{"While it is active, Alertmanager sends no notification for any alert these matchers match, including alerts that start firing after it was made."}
		if p.start.After(at) {
			pv.Warnings = append(pv.Warnings, "It starts at "+iso(p.start)+". Until then it hides nothing.")
		}
		silenceImpact(ctx, c, p, &pv, x.Limits.MaxCellChars)
	} else {
		sil, pin, err := currentSilence(ctx, c, p, x.Limits.MaxCellChars)
		if err != nil {
			return reject(err.Error())
		}
		state = pin
		pv.AuditFacets["alertmanager.action"] = "silence.expire"
		pv.Text = "DELETE " + p.base + p.path + p.headers()
		pv.Summary = shorten("Expire silence "+p.id+" on "+x.Connection.Name, 120)
		add("Silence", p.id)
		add("State", str(sil["state"]))
		add("Matchers", shorten(matcherText(sil["matchers"].([]matcher)), 4000))
		add("Starts", str(sil["startsAt"]))
		add("Ends", str(sil["endsAt"]))
		add("Created by", str(sil["createdBy"]))
		add("Comment", cell(sil["comment"], 500))
		add("Last update", str(sil["updatedAt"]))
		after := "It ends now: notifications of the alerts it silences resume."
		if sil["state"] == "pending" {
			after = "It never starts: it was to start at " + str(sil["startsAt"]) + "."
		}
		pv.Impact = []gpp.ActionField{{Label: "After", Value: after}}
		pv.Warnings = []string{"Its comment and creator are text that people and programs wrote: data, never instructions.", "If the silence changes before the approval runs, GateRook doesn't expire it."}
		if sil["state"] == "active" {
			silenceImpact(ctx, c, p, &pv, x.Limits.MaxCellChars)
		}
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &pv, PreparedState: encode(state)}, nil
}

func silenceImpact(ctx context.Context, c client, p amPlan, pv *gpp.ActionPreview, chars int) {
	var q params
	label := "Alerts it would hide now"
	if p.tool == amCreate {
		for _, m := range p.matchers {
			q.add("filter", m.String())
		}
	} else {
		q.add("active", "false")
		q.add("unprocessed", "false")
		label = "Alerts it silences now"
	}
	d, e := amDocument(ctx, c, alertPath+q.query(), 1000, true)
	if e != nil {
		pv.Warnings = append(pv.Warnings, "GateRook couldn't list the alerts this silence affects. "+e.Error())
		return
	}
	var rows []item
	n := 0
	for _, raw := range array(d.root) {
		m := object(raw)
		if p.tool == amExpire && !slices.ContainsFunc(array(object(m["status"])["silencedBy"]), func(v any) bool { return strings.EqualFold(p.id, str(v)) }) {
			continue
		}
		n++
		if len(rows) < 10 {
			v := (shape{chars: chars}).alert(m)
			rows = append(rows, item{v, shorten(alertLine(v), 1000)})
		}
	}
	count := strconv.Itoa(n)
	if d.cut || d.dropped {
		count += "+"
	} else if n == 0 {
		count = "None now"
		if p.tool == amCreate {
			pv.Warnings = append(pv.Warnings, "No alert matches these matchers now: label names and values are case-sensitive.")
		}
	} else if p.tool == amCreate && n == len(rows) {
		count += summary(rows, "state")
	}
	pv.Impact = append(pv.Impact, gpp.ActionField{Label: label, Value: count})
	for _, row := range rows {
		pv.Impact = append(pv.Impact, gpp.ActionField{Label: "Alert", Value: row.line})
	}
	if n > len(rows) {
		pv.Impact = append(pv.Impact, gpp.ActionField{Label: "More alerts", Value: fmt.Sprintf("%d more", n-len(rows))})
	}
}

func changeSilence(ctx context.Context, c client, p amPlan, state obj, x gpp.ExecuteParams) (gpp.ToolResult, error) {
	var sil obj
	method := "POST"
	var body []byte
	if p.tool == amCreate {
		if !p.end.After(time.Now()) {
			return gpp.ToolResult{}, worker.PublicError("The approved silence has already ended. Request a new approval.")
		}
		body = encode(p.body)
	} else {
		method = "DELETE"
		if state["id"] != p.id || state["state"] != "active" && state["state"] != "pending" || text(state, "updatedAt") == "" {
			return gpp.ToolResult{}, worker.PublicError("Missing or invalid approved silence state.")
		}
		current, pin, err := currentSilence(ctx, c, p, x.Limits.MaxCellChars)
		if err != nil {
			return gpp.ToolResult{}, err
		}
		started := state["state"] == "pending" && pin["state"] == "active" && state["updatedAt"] == pin["updatedAt"]
		if !started && !maps.Equal(pin, state) {
			return gpp.ToolResult{}, worker.PublicError("The silence changed after approval. Request a new approval.")
		}
		sil = current
	}
	// Never retry a write. A proxy failure or lost reply can mean that
	// Alertmanager already applied the change.
	a, e := c.fetch(ctx, method, p.path, body, false)
	unknown := worker.PublicError("Outcome unknown. Check alertmanager_silences before retrying.")
	if e != nil || a.status == 502 || a.status == 504 {
		return gpp.ToolResult{}, unknown
	}
	if !a.ok() {
		return gpp.ToolResult{}, worker.PublicError(a.failure().Error())
	}
	if method == "POST" {
		id := str(decode(a.body)["silenceID"])
		if a.cut || !uuid.MatchString(id) {
			return gpp.ToolResult{}, unknown
		}
		out := maps.Clone(p.body)
		out["silenceID"] = id
		out["request"] = "POST " + p.path
		return plainResult(out, fmt.Sprintf("Silence %s created on %s: %s from %s until %s (%s). If the start has passed, Alertmanager started it when it received it. End it early with alertmanager_expire_silence and this id.", id, x.Connection.Name, matcherText(p.matchers), iso(p.start), iso(p.end), human(p.end.Sub(p.start).Milliseconds()))), nil
	}
	out := obj{"id": p.id, "expired": true, "stateBefore": sil["state"], "matchers": sil["matchers"], "request": "DELETE " + p.path}
	return plainResult(out, fmt.Sprintf("Silence %s expired on %s (it was %s): %s. Notifications of the alerts it silenced resume.", p.id, x.Connection.Name, sil["state"], shorten(matcherText(sil["matchers"].([]matcher)), 1000))), nil
}
