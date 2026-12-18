package kubernetes

import (
	"cmp"
	"context"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"k8s.io/apimachinery/pkg/api/resource"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func usage(o any) (int64, int64) {
	cpu, _ := resource.ParseQuantity(text(o, "cpu"))
	memory, _ := resource.ParseQuantity(text(o, "memory"))
	return cpu.MilliValue(), memory.Value()
}
func (p *plan) top(ctx context.Context, c *cluster) (gpp.ToolResult, error) {
	rows := []obj{}
	m := p.header()
	for _, ns := range p.scopes {
		k := p.k
		k.G = "metrics.k8s.io"
		k.V = "v1beta1"
		metrics, e := c.get(ctx, k.path(ns, p.name), p.query())
		if e != nil {
			return gpp.ToolResult{}, e
		}
		data := items(metrics["items"])
		if p.name != "" {
			data = []any{metrics}
		}
		details := map[string]any{}
		if live, e := c.get(ctx, p.k.path(ns, p.name), p.query()); e == nil {
			if p.name != "" {
				details[ns+"/"+p.name] = live
			} else {
				for _, o := range items(live["items"]) {
					details[text(o, "metadata", "namespace")+"/"+text(o, "metadata", "name")] = o
				}
			}
		}
		for _, x := range data {
			n := text(x, "metadata", "name")
			namespace := text(x, "metadata", "namespace")
			if ns != "" && ns != namespace {
				return gpp.ToolResult{}, denied
			}
			live := details[namespace+"/"+n]
			row := func(container string, cpu, mem int64) {
				r := obj{"name": n, "cpuMillicores": cpu, "memoryBytes": mem}
				if k.N {
					r["namespace"] = namespace
					if container != "" {
						r["container"] = container
					}
					for _, res := range []string{"requests", "limits"} {
						var a, b int64
						ok := false
						for _, v := range items(at(live, "spec", "containers")) {
							if container != "" && text(v, "name") != container {
								continue
							}
							if u := at(v, "resources", res); u != nil {
								c, m := usage(u)
								a += c
								b += m
								ok = true
							}
						}
						if v := at(live, "spec", "resources", res); container == "" && v != nil {
							a, b = usage(v)
							ok = true
						}
						if ok {
							suffix := map[string]string{"requests": "Request", "limits": "Limit"}[res]
							r["cpu"+suffix+"Millicores"] = a
							r["memory"+suffix+"Bytes"] = b
						}
					}
				} else if u := at(live, "status", "allocatable"); u != nil {
					a, b := usage(u)
					r["cpuAllocatableMillicores"] = a
					r["memoryAllocatableBytes"] = b
					if a > 0 {
						r["cpuPercent"] = 100 * float64(cpu) / float64(a)
					}
					if b > 0 {
						r["memoryPercent"] = 100 * float64(mem) / float64(b)
					}
				}
				rows = append(rows, r)
			}
			if !k.N {
				a, b := usage(at(x, "usage"))
				row("", a, b)
				continue
			}
			var cpu, mem int64
			for _, container := range items(at(x, "containers")) {
				a, b := usage(at(container, "usage"))
				cpu += a
				mem += b
				if p.args["containers"] == true {
					row(text(container, "name"), a, b)
				}
			}
			if p.args["containers"] != true {
				row("", cpu, mem)
			}
		}
	}
	sortBy := text(p.args, "sortBy")
	slices.SortStableFunc(rows, func(a, b obj) int {
		key := map[string]string{"cpu": "cpuMillicores", "memory": "memoryBytes"}[sortBy]
		if key != "" && a[key] != b[key] {
			return cmp.Compare(b[key].(int64), a[key].(int64))
		}
		return cmp.Compare(text(a, "namespace")+"/"+text(a, "name"), text(b, "namespace")+"/"+text(b, "name"))
	})
	m["sortBy"] = p.args["sortBy"]
	m["total"] = len(rows)
	m["truncated"] = len(rows) > p.limit
	m["rows"] = rows[:min(p.limit, len(rows))]
	return result(m, "")
}

type revision struct {
	number         int
	current        bool
	meta, template obj
}

func (p *plan) revisions(ctx context.Context, c *cluster, live obj) ([]revision, error) {
	uid := text(live, "metadata", "uid")
	if uid == "" {
		return nil, invalid
	}
	path := "apis/apps/v1/namespaces/" + p.ns + "/" + strings.TrimSuffix(p.revisionKind(), ".apps")
	data, e := c.get(ctx, path, url.Values{"limit": {"500"}})
	if e != nil {
		return nil, e
	}
	if text(data, "metadata", "continue") != "" {
		return nil, invalid
	}
	current := text(live, "metadata", "annotations", "deployment.kubernetes.io/revision")
	active := text(live, "status", "currentRevision")
	var revs []revision
	for _, item := range items(data["items"]) {
		meta := asObj(at(item, "metadata"))
		if !slices.ContainsFunc(items(meta["ownerReferences"]), func(o any) bool { return text(o, "uid") == uid && at(o, "controller") == true }) {
			continue
		}
		rev := integer(at(item, "revision"), 0)
		template := asObj(at(item, "data", "spec", "template"))
		if p.k.K == "Deployment" {
			rev, _ = strconv.Atoi(text(meta, "annotations", "deployment.kubernetes.io/revision"))
			template = asObj(at(item, "spec", "template"))
			delete(asObj(at(template, "metadata", "labels")), "pod-template-hash")
		}
		delete(template, "$patch")
		if rev <= 0 {
			continue
		}
		revs = append(revs, revision{rev, current == strconv.Itoa(rev) || active != "" && text(meta, "name") == active, meta, template})
	}
	slices.SortFunc(revs, func(a, b revision) int { return cmp.Compare(a.number, b.number) })
	if len(revs) > 0 && !slices.ContainsFunc(revs, func(r revision) bool { return r.current }) {
		revs[len(revs)-1].current = true
	}
	return revs, nil
}
func (p *plan) history(ctx context.Context, c *cluster) (gpp.ToolResult, error) {
	live, e := c.get(ctx, p.k.path(p.ns, p.name), nil)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	revs, e := p.revisions(ctx, c, live)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	m := p.header()
	m["kind"] = p.k.S
	m["name"] = p.name
	m["current"] = nil
	requested := integer(p.args["revision"], 0)
	rows := []obj{}
	for _, r := range revs {
		if r.current {
			m["current"] = r.number
		}
		images := []obj{}
		for _, v := range items(at(r.template, "spec", "containers")) {
			images = append(images, obj{"container": at(v, "name"), "image": at(v, "image")})
		}
		rows = append(rows, obj{"name": r.meta["name"], "created": r.meta["creationTimestamp"], "changeCause": at(r.meta, "annotations", "kubernetes.io/change-cause"), "revision": r.number, "current": r.current, "images": images})
		if r.number == requested {
			m["revision"] = requested
			m["template"] = normalize(r.template)
		}
	}
	if requested > 0 && m["revision"] == nil {
		return gpp.ToolResult{}, invalid
	}
	m["revisions"] = rows
	return result(m, fmt.Sprintf("%s/%s (%d revisions)\n%s", p.k.S, p.name, len(rows), raw(m)))
}
