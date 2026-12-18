package search

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (c *call) summary() string {
	noun := "index " + c.target
	switch c.op {
	case "delete":
		return "Deletes " + count(len(c.ids), "document") + " from " + c.target
	case "merge":
		return "Merges " + count(len(c.docs), "document") + " into " + c.target
	case "create":
		s := "Creates " + noun
		if n := len(arr(c.spec["fields"])); n > 0 {
			s += " with " + count(n, "field")
		}
		return s
	case "drop":
		return "Deletes " + noun + " with every document"
	case "relevance":
		return str(c.spec["action"]) + " " + str(c.spec["family"]) + "/" + str(c.spec["objectID"]) + " in " + noun
	case "settings":
		return "Changes " + strings.Join(slices.Sorted(maps.Keys(obj(c.spec["settings"]))), ", ") + " of " + c.target
	case "shared":
		return str(c.spec["action"]) + " " + str(c.spec["family"]) + " resource " + str(c.spec["name"])
	default:
		return "Indexes " + count(len(c.docs), "document") + " into " + c.target
	}
}
func (c *call) payload() object {
	if c.tool == updateShared {
		return object{"tool": c.tool, "connectionId": c.conn.ID, "connectionVersion": c.conn.Version, "engine": c.conn.Type, "request": c.spec, "snapshot": c.resolved}
	}
	p := object{"op": c.op, "target": c.target, "records": c.docs, "ids": c.ids, "resolved": c.resolved}
	if len(c.spec) > 0 {
		p["spec"] = c.spec
	}
	return p
}
func (e engine) preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	action := e.review(context.Background(), worker.Session{}, p.Connection, p.Call, false)
	if action.Preview != nil {
		return *action.Preview
	}
	return gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: action.Message, Target: p.Connection.Name, Summary: p.Call.Tool + " is not runnable", Payload: raw(object{"arguments": p.Call.Arguments})}
}
func (e engine) prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	return e.review(ctx, s, p.Connection, p.Call, true), nil
}
func (e engine) review(ctx context.Context, s worker.Session, conn gpp.ConnectionConfig, cmd gpp.ToolCall, live bool) gpp.PreparedAction {
	c, err := e.start(ctx, s, conn)
	if err == nil {
		err = c.parse(cmd.Tool, cmd.Arguments, 100)
	}
	if err == nil {
		action := gpp.ActionPreview{Kind: "JSON", Language: "json", Summary: cmd.Tool + " on " + conn.Name, Target: conn.Name + " · " + c.base, Text: string(raw(c.args)), Payload: raw(object{"arguments": c.args}), AuditFacets: map[string]string{"tool": cmd.Tool}}
		if !isChange(cmd.Tool) {
			action.Impact = []gpp.ActionField{{Label: "Reads", Value: "Documents, no change"}}
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &action}
		}
		var unchanged bool
		unchanged, err = c.reviewAction(&action, live)
		if err == nil {
			if unchanged {
				return gpp.PreparedAction{Outcome: gpp.PreparedNoChange, Message: "The requested state already exists."}
			}
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &action}
		}
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: err.Error()}
}
func (c *call) reviewAction(a *gpp.ActionPreview, live bool) (bool, error) {
	a.Summary += ": " + c.summary()
	a.AuditFacets["op"] = c.op
	a.Payload = nil
	if c.target != "" {
		a.Target += " · " + c.target
		a.AuditFacets["index"] = c.target
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Index", Value: c.target})
	}
	if c.tool == index || c.tool == remove {
		c.resolved["idField"] = text(c.idField, "id")
		a.AuditFacets["documents"] = fmt.Sprint(len(c.docs) + len(c.ids))
	}
	if live {
		unchanged, err := c.resolve(c, a)
		if err != nil || unchanged {
			return unchanged, err
		}
		if c.tool == index || c.tool == remove {
			key := str(c.resolved["idField"])
			if key == "" {
				return false, errors.New("The document id field could not be determined.")
			}
			if err := c.docsValid(key); err != nil {
				return false, err
			}
			ids := c.ids
			for _, item := range c.docs {
				ids = append(ids, obj(item)[key])
			}
			ids = ids[:min(len(ids), 100)]
			found, missing, err := c.documents(c, ids, []string{key})
			if err != nil {
				a.Warnings = append(a.Warnings, "Could not verify existing documents. "+err.Error())
			} else if c.tool == index && len(found) > 0 {
				a.Warnings = append(a.Warnings, fmt.Sprintf("%d existing documents will be changed.", len(found)))
			} else if c.tool == remove && len(missing) > 0 {
				a.Warnings = append(a.Warnings, fmt.Sprintf("%d of the first %d ids did not match.", len(missing), len(ids)))
			}
		}
	}
	if c.tool == updateShared {
		details := maps.Clone(c.spec)
		if live {
			details["previous"] = c.resolved["previous"]
			details["affectedIndexes"] = c.resolved["indexes"]
			a.Payload = raw(c.payload())
		}
		a.Text = string(raw(details))
		a.Warnings = append(a.Warnings, "This change affects every index using the shared resource, including indexes attached concurrently.")
		return false, nil
	}
	r, err := c.mutation(c)
	if err != nil {
		return false, err
	}
	h, err := c.headers(c, true)
	if err != nil {
		return false, err
	}
	if r.body != nil {
		h.Set("Content-Type", "application/json")
	}
	maps.Copy(h, r.headers)
	var text strings.Builder
	fmt.Fprintf(&text, "%s %s\n", r.method, r.url)
	for _, key := range slices.Sorted(maps.Keys(h)) {
		fmt.Fprintf(&text, "%s: %s\n", key, h.Get(key))
	}
	if r.body != nil {
		text.WriteString("\n")
		text.Write(r.bytes())
	}
	a.Kind = "HTTP"
	a.Language = "http"
	a.Text = text.String()
	a.Payload = raw(c.payload())
	if len(a.Text) > 3000 {
		a.Warnings = append(a.Warnings, "Review the complete request here. It exceeds 3,000 characters.")
	}
	if c.tool == drop {
		a.Warnings = append(a.Warnings, "All documents in this index will be deleted.")
	}
	a.Impact = []gpp.ActionField{{Label: "Change", Value: c.summary()}, {Label: "Undo", Value: "No automatic rollback"}, {Label: "Retried", Value: "No"}}
	return false, nil
}
func (c *call) apply(p gpp.ExecuteParams) (object, string, error) {
	denied := errors.New("Missing or invalid approval for this change.")
	if !p.Approved || (p.Tool == update || p.Tool == updateShared) && strings.TrimSpace(p.ApprovalID) == "" {
		return nil, "", denied
	}
	value, err := decode(p.ApprovedPayload)
	if err != nil {
		return nil, "", denied
	}
	payload := obj(value)
	args := object{"index": payload["target"]}
	maps.Copy(args, obj(payload["spec"]))
	switch p.Tool {
	case index:
		args["documents"] = payload["records"]
		if payload["op"] == "merge" {
			args["mode"] = "merge"
		}
	case remove:
		args["ids"] = payload["ids"]
	case updateShared:
		args = obj(payload["request"])
	}
	if err := c.parse(p.Tool, raw(args), 100); err != nil {
		return nil, "", denied
	}
	c.resolved = obj(payload["resolved"])
	if p.Tool == updateShared {
		c.resolved = obj(payload["snapshot"])
	}
	if c.resolved == nil || !eq(payload, c.payload()) {
		return nil, "", denied
	}
	if p.Tool == updateShared {
		sharedChanges.Lock()
		defer sharedChanges.Unlock()
	}
	if p.Tool == update || p.Tool == updateShared {
		c.resolved = object{}
		if unchanged, err := c.resolve(c, &gpp.ActionPreview{}); err != nil || unchanged || !eq(payload, c.payload()) {
			return nil, "", errors.New("The resource, connection or affected indexes changed. Request a new review.")
		}
	}
	if p.Tool == index || p.Tool == remove {
		id := str(c.resolved["idField"])
		if id == "" || c.idField != "" && id != c.idField || c.docsValid(id) != nil {
			return nil, "", denied
		}
	}
	r, err := c.mutation(c)
	if err != nil {
		return nil, "", err
	}
	v, err := c.send(r, true)
	if err != nil {
		return nil, "", err
	}
	result, err := c.changed(c, v)
	if err != nil {
		return nil, "", err
	}
	if p.Tool != updateShared {
		result["index"] = c.target
	}
	message := c.summary() + "."
	if result["applied"] == false {
		message += " The engine has not confirmed completion."
	}
	return result, message, nil
}
