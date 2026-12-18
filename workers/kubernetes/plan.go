package kubernetes

import (
	"encoding/json"
	"github.com/gaterook/grai/internal/gpp"
	"gopkg.in/yaml.v3"
	"io"
	"regexp"
	"slices"
	"strings"
)

var (
	dns     = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
	version = regexp.MustCompile("^v[0-9]+((alpha|beta)[0-9]+)?$")
	names   = []string{"k8s_get", "k8s_logs", "k8s_top", "k8s_rollout_history", "k8s_rollout_restart", "k8s_rollout_undo", "k8s_scale", "k8s_apply", "k8s_delete", "k8s_exec", "k8s_api_resources", "k8s_patch", "k8s_job_from_cronjob"}
)

func label(s string) bool { return len(s) <= 63 && dns.MatchString(s) }
func nameOK(s string) bool {
	return len(s) <= 253 && !slices.ContainsFunc(strings.Split(s, "."), func(v string) bool { return !label(v) })
}
func has(o obj, k string) bool { _, ok := o[k]; return ok }

type kind struct {
	G, V, K, P, S string
	N             bool
	SN            []string
}

func (k kind) api() string {
	if k.G == "" {
		return k.V
	}
	return k.G + "/" + k.V
}
func (k kind) resource() string {
	if k.G == "" {
		return k.P
	}
	return k.P + "." + k.G
}
func (k kind) path(ns, name string) string {
	path := "apis/" + k.api()
	if k.G == "" {
		path = "api/" + k.V
	}
	if k.N && ns != "" {
		path += "/namespaces/" + ns
	}
	path += "/" + k.P
	if name != "" {
		path += "/" + name
	}
	return path
}
func (k kind) forbidden() bool {
	return slices.Contains([]string{"/Secret", "/ServiceAccount", "/Namespace", "/Node", "scheduling.k8s.io/PriorityClass", "certificates.k8s.io/CertificateSigningRequest"}, k.G+"/"+k.K) || slices.Contains([]string{"rbac.authorization.k8s.io", "admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io"}, k.G)
}
func (k kind) standard() bool {
	return slices.ContainsFunc(builtin, func(b kind) bool { return b.resource() == k.resource() && b.V == k.V && b.K == k.K && b.N == k.N })
}
func (k kind) valid() bool {
	return (k.G == "" || nameOK(k.G)) && version.MatchString(k.V) && label(k.P) && label(strings.ToLower(k.K))
}
func known(c gpp.ConnectionConfig) ([]kind, bool) {
	var m struct{ Discovery struct{ Resources []kind } }
	if json.Unmarshal(c.Metadata, &m) != nil || len(m.Discovery.Resources) == 0 {
		return builtin, false
	}
	return slices.DeleteFunc(m.Discovery.Resources, func(k kind) bool { return !k.valid() }), true
}

type policy struct {
	Namespaces, Verbs, Resources          []string
	ListMax, LogsTailMax, ApplyMaxObjects int
	DenyPrivileged                        bool
}

func (p policy) allows(k kind) bool {
	secret := k.resource() == "secrets"
	if len(p.Resources) == 0 {
		return !secret
	}
	if secret && slices.Contains(p.Resources, "\x00within-default") {
		return false
	}
	return slices.Contains(p.Resources, k.resource()) || k.standard() && slices.Contains(p.Resources, k.P)
}
func (p policy) verb(v string) bool { return len(p.Verbs) == 0 || slices.Contains(p.Verbs, v) }
func (p policy) namespace(ns string) bool {
	return label(ns) && (len(p.Namespaces) == 0 || slices.Contains(p.Namespaces, ns))
}

type target struct {
	Kind            kind
	Namespace, Name string
	Manifest        obj
}
type plan struct {
	policy
	args                 obj
	conn                 gpp.ConnectionConfig
	config               config
	tool, verb, ns, name string
	k                    kind
	kinds                []kind
	limit                int
	scopes               []string
	changes              []target
	discovered, change   bool
}

func (p *plan) resolve(n, api string) (kind, error) {
	n = strings.ToLower(n)
	simple, group, qualified := strings.Cut(n, ".")
	for _, k := range p.kinds {
		if qualified && group != k.G || api != "" && api != k.api() {
			continue
		}
		if simple == k.P || simple == strings.ToLower(k.K) || simple == k.S || slices.Contains(k.SN, simple) {
			if !p.allows(k) {
				return kind{}, denied
			}
			return k, nil
		}
	}
	return kind{}, invalid
}
func (p *plan) binding() string {
	return hash(raw([]any{p.conn.ID, p.conn.Version, hash(p.conn.Config), p.tool, p.args, p.scopes, p.k, p.changes}))
}
func (p *plan) validateManifest() error {
	input := text(p.args, "manifest")
	if input == "" || len(input) > 1<<20 {
		return invalid
	}
	dec := yaml.NewDecoder(strings.NewReader(input))
	seen := map[string]bool{}
	for {
		var o obj
		e := dec.Decode(&o)
		if e == io.EOF {
			break
		}
		if e != nil {
			return invalid
		}
		if len(o) == 0 {
			continue
		}
		api := text(o, "apiVersion")
		name := text(o, "metadata", "name")
		k, e := p.resolve(text(o, "kind"), api)
		if e != nil || api == "" || k.K != text(o, "kind") || k.forbidden() || !nameOK(name) || has(o, "status") || has(asObj(at(o, "metadata", "annotations")), "kubectl.kubernetes.io/last-applied-configuration") {
			return denied
		}
		ns := text(o, "metadata", "namespace")
		if k.N {
			if ns != "" && text(p.args, "namespace") != "" && p.ns != ns {
				return denied
			}
			ns = or(ns, p.ns)
			if !p.namespace(ns) {
				return denied
			}
			asObj(o["metadata"])["namespace"] = ns
		} else if ns != "" {
			return denied
		}
		key := k.path(ns, name)
		if seen[key] || len(p.changes) >= min(20, p.ApplyMaxObjects) || p.DenyPrivileged && privileged(o) {
			return denied
		}
		seen[key] = true
		p.changes = append(p.changes, target{k, ns, name, o})
	}
	if len(p.changes) == 0 {
		return invalid
	}
	return nil
}
func privileged(v any) bool {
	for k, x := range asObj(v) {
		if (k == "privileged" || k == "hostNetwork" || k == "hostPID" || k == "hostIPC") && x == true || k == "hostPath" && x != nil || privileged(x) {
			return true
		}
	}
	for _, x := range items(v) {
		if privileged(x) {
			return true
		}
	}
	return false
}
func makePlan(c gpp.ConnectionConfig, call gpp.ToolCall, view gpp.PolicyView) (*plan, error) {
	cfg, e := load(c)
	if e != nil {
		return nil, e
	}
	p := &plan{conn: c, tool: call.Tool, config: cfg, policy: policy{ListMax: 500, LogsTailMax: 5000, ApplyMaxObjects: 20}}
	if call.Template != nil || !slices.Contains(names, call.Tool) || json.Unmarshal(call.Arguments, &p.args) != nil || p.args == nil || len(view.Section) > 0 && json.Unmarshal(view.Section, &p.policy) != nil {
		return nil, invalid
	}
	p.Namespaces = slices.DeleteFunc(p.Namespaces, func(s string) bool { return s == "\x00within-default" })
	p.kinds, p.discovered = known(c)
	a := p.args
	p.name = text(a, "name")
	p.ns = or(text(a, "namespace"), cfg.Namespace)
	n := text(a, "kind")
	p.limit = integer(a["limit"], min(50, p.ListMax))
	if p.limit <= 0 || p.limit > min(p.ListMax, 500) || p.name != "" && !nameOK(p.name) {
		return nil, invalid
	}
	for _, key := range []string{"labelSelector", "fieldSelector"} {
		s := text(a, key)
		if len(s) > 1024 || strings.ContainsAny(s, "\r\n\x00") {
			return nil, invalid
		}
	}
	p.verb = strings.ReplaceAll(strings.TrimPrefix(p.tool, "k8s_"), "_", "-")
	switch p.tool {
	case "k8s_api_resources":
		p.verb = "list"
		if n != "" {
			p.verb = "describe"
		} else if text(a, "field") != "" {
			return nil, invalid
		}
	case "k8s_get":
		if p.name == "" {
			p.verb = "list"
		} else if has(a, "cursor") {
			return nil, invalid
		}
	case "k8s_top":
		n = or(n, "pods")
	case "k8s_logs", "k8s_exec":
		n = "pods"
		p.name = text(a, "pod")
		p.change = p.tool == "k8s_exec"
	case "k8s_rollout_history":
		p.verb = "get"
		if !p.verbAllowed("list") {
			return nil, denied
		}
	case "k8s_apply":
		p.change = true
		if !p.verbAllowed("apply") {
			return nil, denied
		}
		return p, p.validateManifest()
	case "k8s_job_from_cronjob":
		p.change = true
		n = "jobs.batch"
		p.verb = "create-job"
		if !label(text(a, "cronJob")) || !label(p.name) || !p.verbAllowed("get") {
			return nil, denied
		}
		if _, e = p.resolve("cronjobs.batch", ""); e != nil {
			return nil, e
		}
	default:
		p.change = true
	}
	if !p.verbAllowed(p.verb) {
		return nil, denied
	}
	if n == "" && p.tool == "k8s_api_resources" {
		return p, nil
	}
	if p.k, e = p.resolve(n, ""); e != nil {
		return nil, e
	}
	if p.tool == "k8s_api_resources" {
		return p, nil
	}
	if a["allNamespaces"] == true {
		if (p.tool != "k8s_get" && p.tool != "k8s_top") || p.name != "" || has(a, "namespace") || !p.k.N {
			return nil, invalid
		}
		p.ns = ""
		if len(p.Namespaces) == 0 {
			p.scopes = []string{""}
		} else {
			for _, ns := range p.Namespaces {
				if label(ns) {
					p.scopes = append(p.scopes, ns)
				}
			}
			if len(p.scopes) == 0 {
				return nil, denied
			}
		}
	} else {
		if p.k.N {
			if !p.namespace(p.ns) {
				return nil, denied
			}
		} else {
			if has(a, "namespace") {
				return nil, invalid
			}
			p.ns = ""
		}
		p.scopes = []string{p.ns}
	}
	if (p.change || p.tool == "k8s_rollout_history") && !nameOK(p.name) {
		return nil, invalid
	}
	switch p.tool {
	case "k8s_logs":
		if (p.name == "") == (text(a, "labelSelector") == "") {
			return nil, invalid
		}
		if p.name != "" && !nameOK(p.name) {
			owner, name, _ := strings.Cut(p.name, "/")
			k, e := p.resolve(owner, "")
			if e != nil || !nameOK(name) || !k.standard() || !slices.Contains([]string{"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "ReplicationController", "Pod"}, k.K) {
				return nil, invalid
			}
		}
	case "k8s_top":
		if p.k.G != "" || p.k.P != "pods" && p.k.P != "nodes" {
			return nil, invalid
		}
	case "k8s_scale":
		replicas := integer(a["replicas"], -1)
		if !p.k.standard() || !slices.Contains([]string{"Deployment", "StatefulSet", "ReplicaSet"}, p.k.K) || replicas < 0 || replicas > 1000 {
			return nil, invalid
		}
	case "k8s_rollout_history", "k8s_rollout_undo", "k8s_rollout_restart":
		if p.k.G != "apps" || !p.k.standard() || !slices.Contains([]string{"Deployment", "StatefulSet", "DaemonSet"}, p.k.K) {
			return nil, invalid
		}
		if p.tool == "k8s_rollout_history" {
			if _, e = p.resolve(p.revisionKind(), ""); e != nil {
				return nil, e
			}
		}
	case "k8s_delete":
		if p.k.forbidden() && p.k.resource() != "secrets" {
			return nil, denied
		}
		if !slices.Contains([]string{"", "Background", "Foreground", "Orphan"}, text(a, "propagationPolicy")) || integer(a["gracePeriodSeconds"], 0) < 0 || integer(a["gracePeriodSeconds"], 0) > 3600 {
			return nil, invalid
		}
	case "k8s_exec":
		args := items(a["command"])
		timeout := integer(a["timeoutSeconds"], 30)
		if len(args) < 1 || len(args) > 64 || str(args[0]) == "" || timeout < 1 || timeout > 300 {
			return nil, invalid
		}
		for _, v := range args {
			if s, ok := v.(string); !ok || len(s) > 4096 || strings.ContainsRune(s, 0) {
				return nil, invalid
			}
		}
	case "k8s_patch":
		patch := asObj(a["patch"])
		if !p.verbAllowed("get") || !p.k.N || !p.k.standard() || p.k.forbidden() || len(patch) == 0 || len(raw(patch)) > 65536 || has(patch, "status") || has(patch, "apiVersion") || has(patch, "kind") {
			return nil, denied
		}
		if has(patch, "metadata") {
			meta := asObj(patch["metadata"])
			if meta == nil {
				return nil, denied
			}
			for k := range meta {
				if k != "labels" && k != "annotations" {
					return nil, denied
				}
			}
			if has(meta, "annotations") && (asObj(meta["annotations"]) == nil || has(asObj(meta["annotations"]), "kubectl.kubernetes.io/last-applied-configuration")) {
				return nil, denied
			}
		}
		if p.DenyPrivileged && privileged(patch) {
			return nil, denied
		}
	}
	if p.change {
		p.changes = []target{{p.k, p.ns, p.name, nil}}
	}
	return p, nil
}
func (p *plan) verbAllowed(v string) bool { return p.policy.verb(v) }
func (p *plan) revisionKind() string {
	if p.k.K == "Deployment" {
		return "replicasets.apps"
	}
	return "controllerrevisions.apps"
}
