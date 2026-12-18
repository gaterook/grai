// Package kubernetes implements Kubernetes API operations in an isolated worker.
package kubernetes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gorilla/websocket"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"kubernetes": {Tools: names, Classify: classify, Preview: preview, Prepare: prepare, Execute: execute, Test: test, Health: health, Suggest: suggest, Describe: describe}}
}
func classify(v gpp.ClassifyParams) gpp.Classification {
	p, e := makePlan(v.Connection, v.Call, v.Policy)
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, Reason: e.Error(), RuleID: v.Policy.Rule("resource-not-allowed")}
	}
	if !p.change {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	facts := obj{"k8s.kind": p.k.S, "k8s.namespace": p.ns, "k8s.name": p.name}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: p.verb + " on " + v.Connection.Name, Facts: raw(facts)}
}
func preview(v gpp.DescribeActionParams) gpp.ActionPreview {
	p, e := makePlan(v.Connection, v.Call, gpp.PolicyView{})
	if e != nil {
		return gpp.ActionPreview{Kind: "TEXT", Text: e.Error()}
	}
	return p.preview(nil, "")
}
func discover(ctx context.Context, c *cluster) []obj {
	paths := []string{"api/v1"}
	if data, e := c.get(ctx, "apis", nil); e == nil {
		for _, g := range items(data["groups"]) {
			api := text(g, "preferredVersion", "groupVersion")
			name, v, found := strings.Cut(api, "/")
			if found && nameOK(name) && version.MatchString(v) && len(paths) < 128 {
				paths = append(paths, "apis/"+api)
			}
		}
	}
	rows := []obj{}
	for _, path := range paths {
		data, e := c.get(ctx, path, nil)
		if e != nil {
			continue
		}
		api := text(data, "groupVersion")
		g, v, ok := strings.Cut(api, "/")
		if !ok {
			v = api
			g = ""
		}
		for _, r := range items(data["resources"]) {
			name := text(r, "name")
			if !label(name) || !label(strings.ToLower(text(r, "kind"))) {
				continue
			}
			rows = append(rows, obj{"g": g, "v": v, "k": at(r, "kind"), "p": name, "s": or(text(r, "singularName"), strings.ToLower(text(r, "kind"))), "n": at(r, "namespaced") == true, "sn": at(r, "shortNames")})
			if len(rows) >= 4096 {
				return rows
			}
		}
	}
	return rows
}
func test(ctx context.Context, s worker.Session, v gpp.TestParams) gpp.TestResult {
	start := time.Now()
	c, e := connect(ctx, s, v.Connection, v.Egress)
	if c != nil && c.confirmation != nil {
		return gpp.TestResult{NeedsConfirmation: c.confirmation}
	}
	if e == nil {
		if data, err := c.get(ctx, "version", nil); err == nil {
			version := text(data, "gitVersion")
			meta := obj{"serverVersion": version, "discovery": obj{"resources": discover(ctx, c)}}
			return gpp.TestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), ServerVersion: version, Identity: c.Server, MetadataUpdate: raw(meta)}
		} else {
			e = err
		}
	}
	return gpp.TestResult{LatencyMs: time.Since(start).Milliseconds(), Error: &gpp.TestError{Code: "K8S_CONNECTION", Message: e.Error()}}
}
func health(ctx context.Context, s worker.Session, v gpp.TestParams) gpp.HealthResult {
	start := time.Now()
	c, e := connect(ctx, s, v.Connection, v.Egress)
	if e == nil {
		_, e = c.get(ctx, "version", nil)
	}
	state := "healthy"
	if e != nil {
		state = "unhealthy"
	}
	return gpp.HealthResult{State: state, LatencyMs: time.Since(start).Milliseconds()}
}
func describe(_ context.Context, _ worker.Session, v gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	cfg, e := load(v.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	kinds, fromCluster := known(v.Connection)
	m := obj{"server": or(cfg.Server, or(cfg.PinnedCluster.ServerURL, cfg.Context)), "defaultNamespace": cfg.Namespace, "kindsFrom": "built-in"}
	if fromCluster {
		m["kindsFrom"] = "discovery"
	}
	var meta obj
	json.Unmarshal(v.Connection.Metadata, &meta)
	m["version"] = meta["serverVersion"]
	if v.Object != "" {
		p := plan{kinds: kinds}
		if k, e := p.resolve(v.Object, ""); e == nil {
			m["kind"] = obj{"kind": k.K, "apiVersion": k.api(), "resource": k.resource(), "namespaced": k.N}
		}
	}
	return gpp.DescribeConnectionResult{Value: raw(m)}, nil
}
func suggest(ctx context.Context, s worker.Session, v gpp.SuggestParams) gpp.Suggestions {
	cfg := config{Auth: "token", KubeconfigPath: "~/.kube/config"}
	json.Unmarshal(v.Connection.Config, &cfg)
	fields := map[string]gpp.SuggestedField{}
	if cfg.Auth == "kubeconfig-file" || cfg.Auth == "kubeconfig" {
		if doc, _, e := kubeconfig(cfg, s, ctx); e == nil {
			f := gpp.SuggestedField{Value: text(doc, "current-context"), Source: "kubeconfig", Complete: true}
			for _, item := range items(doc["contexts"]) {
				f.Options = append(f.Options, gpp.SuggestedOption{Value: text(item, "name")})
			}
			fields["/context"] = f
			cx := named(doc, "context", or(cfg.Context, f.Value))
			if ns := text(cx, "namespace"); label(ns) {
				fields["/namespace"] = gpp.SuggestedField{Value: ns, Source: "kubeconfig"}
			}
		}
	}
	if v.Scope == gpp.SuggestScopeService {
		if c, e := connect(ctx, s, v.Connection, v.Egress); e == nil {
			if data, e := c.get(ctx, "api/v1/namespaces", nil); e == nil {
				f := fields["/namespace"]
				f.Source = "cluster"
				f.Complete = true
				for _, item := range items(data["items"]) {
					if name := text(item, "metadata", "name"); label(name) {
						f.Options = append(f.Options, gpp.SuggestedOption{Value: name})
					}
				}
				fields["/namespace"] = f
			}
		}
	}
	return gpp.Suggestions{Fields: fields}
}
func (p *plan) exec(ctx context.Context, c *cluster, a edit, l gpp.Limits) (gpp.ToolResult, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(integer(p.args["timeoutSeconds"], 30))*time.Second)
	defer cancel()
	protocols := []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}
	d := websocket.Dialer{Subprotocols: protocols, TLSClientConfig: c.tlsConfig, NetDialContext: c.client.DialContext, Proxy: c.client.Proxy, HandshakeTimeout: 10 * time.Second}
	url := "wss://" + strings.TrimSuffix(strings.TrimPrefix(c.Server, "https://"), "/") + "/" + a.Path + "?" + a.Query.Encode()
	header := http.Header{}
	if c.token != "" {
		header.Set("Authorization", "Bearer "+c.token)
	}
	ws, res, e := d.DialContext(ctx, url, header)
	if e != nil {
		if res != nil {
			res.Body.Close()
		}
		return gpp.ToolResult{}, worker.PublicError("Kubernetes exec could not open a command stream. Check the container before retrying.")
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { ws.Close() })
	defer stop()
	if !slices.Contains(protocols, ws.Subprotocol()) {
		return gpp.ToolResult{}, invalid
	}
	ws.SetReadLimit(2 << 20)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	limit := l.MaxOutputBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	var code any
	cut := false
	var status bytes.Buffer
	for {
		typ, data, e := ws.ReadMessage()
		if e != nil {
			break
		}
		if typ != websocket.BinaryMessage || len(data) == 0 {
			break
		}
		if data[0] == 255 && ws.Subprotocol() == protocols[0] {
			continue
		}
		if data[0] == 3 {
			if status.Len()+len(data) > 65536 {
				break
			}
			status.Write(data[1:])
			var m obj
			if json.Unmarshal(status.Bytes(), &m) != nil {
				continue
			}
			if m["status"] == "Success" {
				code = 0
			} else {
				for _, cause := range items(at(m, "details", "causes")) {
					if text(cause, "reason") == "ExitCode" {
						if n, e := strconv.Atoi(text(cause, "message")); e == nil && n > 0 {
							code = n
						}
					}
				}
			}
			break
		}
		buf := stdout
		if data[0] == 2 {
			buf = stderr
		} else if data[0] != 1 {
			break
		}
		n := int(limit) - stdout.Len() - stderr.Len()
		if buf == stderr && l.MaxStderrBytes > 0 {
			n = min(n, int(l.MaxStderrBytes)-stderr.Len())
		}
		chunk := data[1:]
		if len(chunk) > n {
			chunk = chunk[:max(0, n)]
			cut = true
		}
		buf.Write(chunk)
		if l.MaxLines > 0 && bytes.Count(stdout.Bytes(), []byte("\n"))+bytes.Count(stderr.Bytes(), []byte("\n")) >= l.MaxLines {
			cut = true
		}
		if cut {
			break
		}
	}
	m := obj{"namespace": p.ns, "pod": p.name, "container": a.Query.Get("container"), "exitCode": code, "stdoutBytes": stdout.Len(), "stderrBytes": stderr.Len(), "truncated": cut, "durationMs": time.Since(start).Milliseconds(), "protocol": ws.Subprotocol(), "mayStillRun": code == nil, "status": "exited"}
	if code == nil {
		m["status"] = "unknown"
	}
	if cut {
		m["status"] = "output_cut"
		m["truncatedReason"] = "output_limit"
	}
	r, _ := result(m, fmt.Sprintf("%s\nstdout\n%s\nstderr\n%s", raw(m), stdout, stderr))
	r.IsError = code != 0
	return r, nil
}
