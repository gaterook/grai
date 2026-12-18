package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func result(m obj, msg string) (gpp.ToolResult, error) {
	if msg == "" {
		msg = string(raw(m))
	}
	r := gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(msg)}, StructuredContent: raw(m)}
	if m["truncated"] == true {
		r.Truncated = true
		r.TruncatedReason = or(text(m, "truncatedReason"), "row_limit")
	}
	return r, nil
}
func normalize(m obj) obj {
	if meta := asObj(m["metadata"]); meta != nil {
		delete(meta, "managedFields")
		delete(asObj(meta["annotations"]), "kubectl.kubernetes.io/last-applied-configuration")
	}
	if m["kind"] == "Secret" {
		for _, k := range []string{"data", "stringData"} {
			for name := range asObj(m[k]) {
				asObj(m[k])[name] = "‹masked›"
			}
		}
	}
	return m
}
func (p *plan) query() url.Values {
	q := url.Values{}
	for _, k := range []string{"labelSelector", "fieldSelector"} {
		if v := text(p.args, k); v != "" {
			q.Set(k, v)
		}
	}
	return q
}
func (p *plan) header() obj {
	m := obj{"kind": p.k.P, "connection": p.conn.Name, "namespace": nil, "apiVersion": p.k.api()}
	if p.ns != "" {
		m["namespace"] = p.ns
	}
	return m
}
func (p *plan) read(ctx context.Context, s worker.Session, c *cluster, l gpp.Limits) (gpp.ToolResult, error) {
	if l.MaxRows > 0 {
		p.limit = min(l.MaxRows, p.limit)
	}
	switch p.tool {
	case "k8s_api_resources":
		return p.resources(ctx, c)
	case "k8s_logs":
		return p.logs(ctx, c, l)
	case "k8s_top":
		return p.top(ctx, c)
	case "k8s_rollout_history":
		return p.history(ctx, c)
	}
	m := p.header()
	if p.name != "" {
		live, e := c.get(ctx, p.k.path(p.ns, p.name), nil)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		m["mode"] = "object"
		m["object"] = normalize(live)
		if p.k.K == "Pod" {
			m["containers"] = at(live, "status", "containerStatuses")
		}
		if p.k.G == "apps" {
			m["rollout"] = live["status"]
		}
		if p.args["events"] != false && p.verbAllowed("describe") && p.verbAllowed("list") && p.ns != "" {
			if ev, e := p.resolve("events", ""); e == nil && text(live, "metadata", "uid") != "" {
				events, e := c.get(ctx, ev.path(p.ns, ""), url.Values{"fieldSelector": {"involvedObject.uid=" + text(live, "metadata", "uid")}, "limit": {strconv.Itoa(p.limit)}})
				if e == nil {
					m["events"] = events["items"]
				}
			}
		}
		return result(m, "")
	}
	m["mode"] = "list"
	m["cursor"] = nil
	q := p.query()
	key := hash(raw([]any{p.conn.ID, p.conn.Version, p.k, p.scopes, q, p.args["wide"]}))
	var page struct {
		Key, Continue string
		Index         int
	}
	if token := text(p.args, "cursor"); token != "" {
		if !strings.HasPrefix(token, "k8c.") || s.Open == nil {
			return gpp.ToolResult{}, invalid
		}
		data, e := s.Open(ctx, "k8s-list", token[4:])
		if e != nil || json.Unmarshal(data, &page) != nil || page.Key != key || page.Index < 0 || page.Index >= len(p.scopes) {
			return gpp.ToolResult{}, invalid
		}
	}
	page.Key = key
	rows := []obj{}
	columns := []string{"Name", "Created"}
	if p.args["wide"] == true {
		columns = append(columns, "Labels")
	}
	m["columns"] = columns
	for page.Index < len(p.scopes) && len(rows) < p.limit {
		ns := p.scopes[page.Index]
		q.Set("limit", strconv.Itoa(p.limit-len(rows)))
		q.Del("continue")
		if page.Continue != "" {
			q.Set("continue", page.Continue)
		}
		data, e := c.get(ctx, p.k.path(ns, ""), q)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		for _, v := range items(data["items"]) {
			if len(rows) >= p.limit {
				return gpp.ToolResult{}, invalid
			}
			n := text(v, "metadata", "name")
			namespace := text(v, "metadata", "namespace")
			if ns != "" && namespace != ns {
				return gpp.ToolResult{}, denied
			}
			cells := []string{n, text(v, "metadata", "creationTimestamp")}
			if p.args["wide"] == true {
				cells = append(cells, string(raw(at(v, "metadata", "labels"))))
			}
			rows = append(rows, obj{"name": n, "namespace": namespace, "cells": cells})
		}
		page.Continue = text(data, "metadata", "continue")
		if page.Continue != "" {
			break
		}
		page.Index++
	}
	if page.Index < len(p.scopes) {
		if s.Seal == nil {
			return gpp.ToolResult{}, invalid
		}
		tok, e := s.Seal(ctx, "k8s-list", raw(page), 900)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		m["cursor"] = "k8c." + tok
	}
	m["rows"] = rows
	m["truncated"] = m["cursor"] != nil
	return result(m, "")
}
func (p *plan) resources(ctx context.Context, c *cluster) (gpp.ToolResult, error) {
	m := obj{"source": "built-in", "truncated": false}
	if p.k.K == "" {
		if p.discovered {
			m["source"] = "discovery"
		}
		rows := []obj{}
		for _, k := range p.kinds {
			if !p.allows(k) {
				continue
			}
			if len(rows) == p.limit {
				m["truncated"] = true
				break
			}
			rows = append(rows, obj{"kind": k.K, "resource": k.resource(), "apiVersion": k.api(), "namespaced": k.N})
		}
		m["resources"] = rows
		return result(m, "")
	}
	path := "openapi/v3/apis/" + p.k.api()
	if p.k.G == "" {
		path = "openapi/v3/api/" + p.k.V
	}
	data, e := c.get(ctx, path, nil)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	defs := asObj(at(data, "components", "schemas"))
	resolve := func(t obj) obj {
		for range 12 {
			ref := text(t, "$ref")
			if ref == "" {
				return t
			}
			t = asObj(defs[strings.TrimPrefix(ref, "#/components/schemas/")])
		}
		return nil
	}
	var found obj
	for _, v := range defs {
		for _, t := range items(at(v, "x-kubernetes-group-version-kind")) {
			if text(t, "group") == p.k.G && text(t, "version") == p.k.V && text(t, "kind") == p.k.K {
				found = asObj(v)
			}
		}
	}
	m["source"] = "openapi-v3"
	m["kind"] = p.k.K
	m["apiVersion"] = p.k.api()
	if path := text(p.args, "field"); path != "" {
		m["field"] = path
		for _, seg := range strings.Split(path, ".") {
			found = resolve(asObj(at(found, "properties", seg)))
			if found["type"] == "array" {
				found = resolve(asObj(found["items"]))
			}
		}
	}
	if found == nil {
		return gpp.ToolResult{}, invalid
	}
	m["type"] = found["type"]
	m["description"] = found["description"]
	rows := []obj{}
	for _, n := range slices.Sorted(maps.Keys(asObj(found["properties"]))) {
		if len(rows) == p.limit {
			m["truncated"] = true
			break
		}
		spec := resolve(asObj(at(found, "properties", n)))
		rows = append(rows, obj{"name": n, "type": spec["type"], "description": spec["description"], "required": slices.Contains(items(found["required"]), any(n))})
	}
	m["fields"] = rows
	return result(m, "")
}
func (p *plan) logs(ctx context.Context, c *cluster, l gpp.Limits) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	sel := text(p.args, "labelSelector")
	name := p.name
	if owner, n, ok := strings.Cut(name, "/"); ok {
		k, e := p.resolve(owner, "")
		if e != nil {
			return empty, e
		}
		name = n
		if k.P != "pods" {
			o, e := c.get(ctx, k.path(p.ns, n), nil)
			if e != nil {
				return empty, e
			}
			labels := asObj(at(o, "spec", "selector", "matchLabels"))
			if k.K == "ReplicationController" {
				labels = asObj(at(o, "spec", "selector"))
			}
			var match []string
			for _, k := range slices.Sorted(maps.Keys(labels)) {
				match = append(match, k+"="+str(labels[k]))
			}
			if len(match) == 0 || len(items(at(o, "spec", "selector", "matchExpressions"))) > 0 {
				return empty, invalid
			}
			sel = strings.Join(match, ",")
		}
	}
	names := []string{name}
	more := false
	if sel != "" {
		limit := max(1, min(20, integer(p.args["podLimit"], 5)))
		listing, e := c.get(ctx, p.k.path(p.ns, ""), url.Values{"labelSelector": {sel}, "limit": {strconv.Itoa(limit + 1)}})
		if e != nil {
			return empty, e
		}
		names = nil
		for _, o := range items(listing["items"]) {
			if len(names) >= limit {
				more = true
				break
			}
			n := text(o, "metadata", "name")
			if !nameOK(n) || text(o, "metadata", "namespace") != p.ns {
				return empty, invalid
			}
			names = append(names, n)
		}
	}
	q := url.Values{}
	lines := max(1, min(p.LogsTailMax, integer(p.args["tailLines"], 200)))
	if l.MaxLines > 0 {
		lines = min(lines, l.MaxLines)
	}
	limit := min(1<<20, max(1, integer(p.args["maxBytes"], 256<<10)))
	if l.MaxResponseBytes > 0 {
		limit = min(limit, int(l.MaxResponseBytes))
	}
	q.Set("tailLines", strconv.Itoa(lines))
	q.Set("limitBytes", strconv.Itoa(limit))
	for _, k := range []string{"container", "previous", "sinceSeconds", "timestamps"} {
		if v, ok := p.args[k]; ok {
			q.Set(k, fmt.Sprint(v))
		}
	}
	var output strings.Builder
	groups := []obj{}
	cut := false
	for _, name := range names {
		if limit <= 0 || lines <= 0 {
			cut = true
			break
		}
		b, _, e := c.send(ctx, "GET", p.k.path(p.ns, name)+"/log", q, nil, "")
		if e != nil {
			return empty, e
		}
		trimmed := false
		if len(b) > limit {
			b = b[len(b)-limit:]
			trimmed = true
		}
		entries := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(b) == 0 {
			entries = nil
		}
		if len(entries) > lines {
			entries = entries[len(entries)-lines:]
			trimmed = true
		}
		m := obj{"pod": name, "namespace": p.ns, "container": p.args["container"], "previous": p.args["previous"] == true, "lines": len(entries), "bytes": len(b), "truncated": trimmed, "truncatedReason": nil}
		if trimmed {
			m["truncatedReason"] = "head"
			cut = true
		}
		groups = append(groups, m)
		fmt.Fprintf(&output, "pod/%s\n%s\n", name, strings.Join(entries, "\n"))
		limit -= len(b)
		lines -= len(entries)
	}
	if sel == "" {
		return result(groups[0], output.String())
	}
	return result(obj{"pods": groups, "morePods": more, "truncated": cut}, output.String())
}
