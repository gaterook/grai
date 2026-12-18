package kubernetes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"net/url"
	"slices"
	"time"
)

type edit struct {
	Method, Path, Media, Before, After, Source string
	Query                                      url.Values
	Body                                       obj
}

func stable(m obj) string {
	var o obj
	json.Unmarshal(raw(m), &o)
	normalize(o)
	for _, k := range []string{"creationTimestamp", "generation", "resourceVersion", "uid"} {
		delete(asObj(o["metadata"]), k)
	}
	delete(o, "status")
	return hash(raw(o))
}
func (p *plan) review(ctx context.Context, c *cluster, t target, stamp string) (edit, error) {
	var action edit
	path := t.Kind.path(t.Namespace, t.Name)
	if p.tool == "k8s_scale" {
		path += "/scale"
	}
	live, status, e := c.call(ctx, "GET", path, nil, nil, "")
	create := status == 404 && (p.tool == "k8s_apply" || p.tool == "k8s_job_from_cronjob")
	if e != nil && !create {
		return action, e
	}
	uid, rv := text(live, "metadata", "uid"), text(live, "metadata", "resourceVersion")
	if !create && (uid == "" || rv == "") {
		return action, stale
	}
	meta := obj{"resourceVersion": rv, "uid": uid}
	action = edit{Method: "PATCH", Path: path, Media: "application/merge-patch+json", Query: url.Values{"fieldManager": {"gaterook"}, "fieldValidation": {"Strict"}}, Before: hash(raw(meta))}
	switch p.tool {
	case "k8s_exec":
		container := text(p.args, "container")
		containers := items(at(live, "spec", "containers"))
		if container == "" && len(containers) == 1 {
			container = text(containers[0], "name")
		}
		if !label(container) || text(live, "status", "phase") != "Running" || !slices.ContainsFunc(containers, func(item any) bool { return text(item, "name") == container }) {
			return edit{}, invalid
		}
		if p.DenyPrivileged && privileged(live["spec"]) {
			return edit{}, denied
		}
		id := ""
		for _, v := range items(at(live, "status", "containerStatuses")) {
			if text(v, "name") == container && at(v, "state", "running") != nil {
				id = text(v, "containerID")
			}
		}
		if id == "" {
			return edit{}, invalid
		}
		action.Method = "GET"
		action.Path += "/exec"
		action.Query = url.Values{"container": {container}, "stdout": {"true"}, "stderr": {"true"}}
		for _, arg := range items(p.args["command"]) {
			action.Query.Add("command", str(arg))
		}
		action.Source = hash(raw([]string{uid, id}))
		return action, nil
	case "k8s_delete":
		action.Method = "DELETE"
		action.Media = "application/json"
		action.Query = url.Values{}
		action.Body = obj{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": meta, "propagationPolicy": or(text(p.args, "propagationPolicy"), "Background")}
		if has(p.args, "gracePeriodSeconds") {
			action.Body["gracePeriodSeconds"] = p.args["gracePeriodSeconds"]
		}
	case "k8s_apply":
		if json.Unmarshal(raw(t.Manifest), &action.Body) != nil {
			return edit{}, invalid
		}
		metadata := asObj(action.Body["metadata"])
		if has(metadata, "uid") || has(metadata, "resourceVersion") || has(metadata, "managedFields") || has(metadata, "generateName") {
			return edit{}, invalid
		}
		if create {
			// POST has create-only semantics. A new object taking this name after
			// review must never be overwritten by server-side apply.
			action.Method = "POST"
			action.Path = t.Kind.path(t.Namespace, "")
			action.Media = "application/json"
		} else {
			metadata["uid"] = uid
			metadata["resourceVersion"] = rv
			action.Media = "application/apply-patch+yaml"
			if p.args["force"] == true {
				action.Query.Set("force", "true")
			}
		}
	case "k8s_patch":
		if json.Unmarshal(raw(p.args["patch"]), &action.Body) != nil {
			return edit{}, invalid
		}
		for k, v := range asObj(action.Body["metadata"]) {
			meta[k] = v
		}
		action.Body["metadata"] = meta
	case "k8s_scale":
		if integer(at(live, "spec", "replicas"), -1) == integer(p.args["replicas"], -2) {
			return edit{}, nil
		}
		action.Query.Set("fieldManager", "gaterook-scale")
		action.Body = obj{"metadata": meta, "spec": obj{"replicas": p.args["replicas"]}}
	case "k8s_rollout_restart":
		action.Query.Set("fieldManager", "gaterook-rollout")
		action.Body = obj{"metadata": meta, "spec": obj{"template": obj{"metadata": obj{"annotations": obj{"kubectl.kubernetes.io/restartedAt": stamp}}}}}
	case "k8s_rollout_undo":
		revs, e := p.revisions(ctx, c, live)
		if e != nil {
			return edit{}, e
		}
		want := integer(p.args["toRevision"], 0)
		var template obj
		for _, r := range revs {
			if want != 0 && r.number == want && r.current {
				return edit{}, nil
			}
			if !r.current && (want == 0 || r.number == want) {
				template = r.template
			}
		}
		if template == nil {
			return edit{}, invalid
		}
		// JSON patch replaces the entire pod template, including removed fields.
		// Use strategic merge with the explicit replace directive.
		template["$patch"] = "replace"
		action.Media = "application/strategic-merge-patch+json"
		action.Body = obj{"metadata": meta, "spec": obj{"template": template}}
	case "k8s_job_from_cronjob":
		if !create {
			return edit{}, stale
		}
		cron, e := c.get(ctx, "apis/batch/v1/namespaces/"+t.Namespace+"/cronjobs/"+text(p.args, "cronJob"), nil)
		if e != nil {
			return edit{}, e
		}
		job := asObj(at(cron, "spec", "jobTemplate"))
		if at(job, "spec", "template", "spec") == nil || at(job, "spec", "selector") != nil || at(job, "spec", "manualSelector") == true {
			return edit{}, invalid
		}
		action.Source = hash(raw([]any{at(cron, "metadata", "uid"), at(cron, "metadata", "resourceVersion"), job}))
		action.Method = "POST"
		action.Path = t.Kind.path(t.Namespace, "")
		action.Media = "application/json"
		jm := obj{"name": t.Name, "namespace": t.Namespace}
		for _, k := range []string{"labels", "annotations"} {
			if v := at(job, "metadata", k); v != nil {
				jm[k] = v
			}
		}
		action.Body = obj{"apiVersion": "batch/v1", "kind": "Job", "metadata": jm, "spec": job["spec"]}
	default:
		return edit{}, invalid
	}
	action.Query.Set("dryRun", "All")
	after, _, e := c.call(ctx, action.Method, action.Path, action.Query, action.Body, action.Media)
	if e != nil {
		return edit{}, e
	}
	action.Query.Del("dryRun")
	if p.tool != "k8s_delete" {
		if p.DenyPrivileged && privileged(after) {
			return edit{}, denied
		}
		if !create && stable(live) == stable(after) {
			return edit{}, nil
		}
	}
	action.After = stable(after)
	return action, nil
}
func (p *plan) reviewed(ctx context.Context, c *cluster, stamp string) ([]edit, error) {
	edits := []edit{}
	for _, t := range p.changes {
		a, e := p.review(ctx, c, t, stamp)
		if e != nil {
			return nil, e
		}
		if a.Method != "" {
			edits = append(edits, a)
		}
	}
	return edits, nil
}
func (p *plan) preview(edits []edit, stamp string) gpp.ActionPreview {
	a := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(p.args)), Target: p.conn.Name, Summary: p.tool + " " + p.k.S + " " + p.name, Payload: raw(obj{"call": p.binding(), "review": hash(raw(edits)), "time": stamp})}
	if edits != nil {
		out, _ := json.MarshalIndent(obj{"arguments": p.args, "requests": edits}, "", "  ")
		a.Text = string(out)
		a.Fields = []gpp.ActionField{{Label: "Requests", Value: fmt.Sprint(len(edits))}}
	}
	if p.change {
		a.Warnings = []string{"The cluster will be checked again before execution."}
	}
	if privileged(p.args) || slices.ContainsFunc(edits, func(a edit) bool { return privileged(a.Body) }) {
		a.Warnings = append(a.Warnings, "This workload requests privileged access to the host.")
	}
	return a
}
func prepare(ctx context.Context, s worker.Session, v gpp.PrepareParams) (gpp.PreparedAction, error) {
	p, e := makePlan(v.Connection, v.Call, v.Policy)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	if !p.change {
		a := p.preview(nil, "")
		return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &a}, nil
	}
	c, e := connect(ctx, s, v.Connection, v.Egress)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	edits, e := p.reviewed(ctx, c, stamp)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	if len(edits) == 0 {
		return gpp.PreparedAction{Outcome: gpp.PreparedNoChange, Message: "The cluster already matches the requested state."}, nil
	}
	a := p.preview(edits, stamp)
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &a, PreparedState: a.Payload}, nil
}
func execute(ctx context.Context, s worker.Session, v gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	p, e := makePlan(v.Connection, gpp.ToolCall{Tool: v.Tool, Arguments: v.Arguments, Template: v.Template}, v.Policy)
	if e != nil {
		return empty, e
	}
	var approved obj
	if p.change || v.Approved {
		if !v.Approved || json.Unmarshal(v.ApprovedPayload, &approved) != nil || text(approved, "call") != p.binding() {
			return empty, stale
		}
	}
	if p.tool == "k8s_api_resources" && p.k.K == "" {
		return p.resources(ctx, nil)
	}
	c, e := connect(ctx, s, v.Connection, v.Egress)
	if e != nil {
		return empty, e
	}
	if !p.change {
		return p.read(ctx, s, c, v.Limits)
	}
	stamp := text(approved, "time")
	edits, e := p.reviewed(ctx, c, stamp)
	if e != nil {
		return empty, e
	}
	if len(edits) == 0 || !bytes.Equal(raw(approved), p.preview(edits, stamp).Payload) {
		return empty, stale
	}
	if p.tool == "k8s_exec" {
		return p.exec(ctx, c, edits[0], v.Limits)
	}
	done := []obj{}
	for _, a := range edits {
		_, _, e := c.call(ctx, a.Method, a.Path, a.Query, a.Body, a.Media)
		if e != nil {
			if len(done) == 0 {
				return empty, e
			}
			r, _ := result(obj{"status": "partial", "objects": done, "failed": a.Path}, "Some changes succeeded. Verify the cluster before retrying.")
			r.IsError = true
			return r, nil
		}
		done = append(done, obj{"path": a.Path, "method": a.Method})
	}
	m := obj{"status": "completed", "object": p.name, "objects": done, "namespace": p.ns}
	if p.tool == "k8s_scale" {
		m["replicas"] = p.args["replicas"]
	}
	if p.tool == "k8s_apply" {
		m["fieldManager"] = "gaterook"
	}
	return result(m, "")
}
