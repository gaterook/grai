package logs

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func googleNames(m obj, listed bool) map[string]string {
	names := map[string]string{}
	for k, v := range m {
		switch k {
		case "resource":
			r := object(v)
			if name := field(r, "type"); name != "" {
				names[name] = "resourceType"
			}
			for key := range object(r["labels"]) {
				names["resource.labels."+segment(key)] = "label"
			}
		case "labels":
			for key := range object(v) {
				names["labels."+segment(key)] = "label"
			}
		case "logName":
			if name := logID(str(v)); !listed && name != "" {
				names[name] = "log"
			}
		case "timestamp", "receiveTimestamp", "insertId":
		case "jsonPayload", "protoPayload", "httpRequest", "operation", "sourceLocation", "split":
			if object(v) == nil {
				names[k] = "field"
			} else {
				for key := range object(v) {
					names[k+"."+segment(key)] = "field"
				}
			}
		default:
			names[k] = "field"
		}
	}
	return names
}
func (c *gcpLogs) discover(ctx context.Context, p plan, s worker.Session, l gpp.Limits) (gpp.ToolResult, error) {
	size := 100
	resources := p.selected()
	listed := c.scope == "" && len(resources) <= 5 && !slices.ContainsFunc(resources, func(name string) bool { return strings.Contains(name, "/locations/") })
	requests := 0
	more := false
	items := []obj{}
	var parts []string
	var filter string
	switch {
	case p.values():
		size = 300
		parts, filter = gcpPath(p.field)
		if !slices.Contains([]string{"severity", "logName", "resource.type", "insertId", "timestamp", "receiveTimestamp"}, filter) {
			p.query = filter + ":*"
		}
	case listed:
		seen := map[string]bool{}
		for _, r := range resources {
			data, e := c.request(ctx, s, "/v2/"+r+"/logs?pageSize=1000", nil, loggingRead)
			if e != nil {
				listed = false
				items = nil
				p.notes = append(p.notes, "Listing log names was refused. Names come from the sample.")
				break
			}
			requests++
			for _, v := range array(data["logNames"]) {
				id := logID(str(v))
				if id != "" && !seen[id] {
					seen[id] = true
					items = append(items, obj{"name": id, "kind": "log"})
				}
			}
			more = more || field(data, "nextPageToken") != ""
		}
	case c.scope != "":
		p.notes = append(p.notes, "Log names come from the sample: the connection's scope filter keeps the whole list out of reach.")
	default:
		p.notes = append(p.notes, "Log names come from the sample.")
	}
	sample, e := c.list(ctx, s, p, pageWindow{from: p.from.UnixNano(), to: p.to.UnixNano()}, size, "")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	requests++
	entries := array(sample["entries"])
	p.sampled = len(entries)
	counts := map[string]int{}
	kinds := map[string]string{}
	for _, v := range entries {
		if p.values() {
			for _, name := range parts {
				v = object(v)[name]
			}
			if v == nil {
				continue
			}
			text := str(v)
			if array(v) != nil || object(v) != nil {
				text = string(raw(v))
			}
			counts[text]++
		} else {
			for name, kind := range googleNames(object(v), listed) {
				if counts[name] == 0 && len(counts) >= 5000 {
					more = true
					continue
				}
				if counts[name] == 0 {
					kinds[name] = kind
				}
				counts[name]++
			}
		}
	}
	order := map[string]int{"log": 0, "resourceType": 1, "label": 2, "field": 3}
	names := slices.Collect(maps.Keys(counts))
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(order[kinds[a]], order[kinds[b]]), cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b))
	})
	for _, key := range names {
		if p.values() {
			items = append(items, obj{"value": key, "count": counts[key]})
		} else {
			items = append(items, obj{"name": key, "count": counts[key], "kind": kinds[key]})
		}
	}
	if p.values() {
		note := fmt.Sprintf("Counts are of the newest %d entries of the range that have %s (a sample, not the whole range)", p.sampled, filter)
		if field(sample, "nextPageToken") != "" {
			note += "; older entries weren't read"
		}
		p.notes = append(p.notes, note+".")
	} else {
		p.notes = append(p.notes, fmt.Sprintf("Cloud Logging's API doesn't list label or payload keys: resource types, labels and fields come from the newest %d entries of the range, counted by the entries that have them. Filter a log with log_id(\"<log>\").", p.sampled))
	}
	return p.discoveryResult(ctx, client{p.config, s}, l, items, true, more, requests)
}

var projectName = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var bucket = regexp.MustCompile(`^projects/([A-Za-z0-9._:-]+)/locations/([a-z0-9-]+)/buckets/([A-Za-z0-9_-]+)$`)
var accountProject = regexp.MustCompile(`^[a-z0-9-]+@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$`)

func discoverGoogleProjects(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	start := time.Now()
	cfg, e := googleSettings(x.Connection)
	if e != nil {
		return testFailure(out, "logs.config", e)
	}
	c := cfg.cloud.(*gcpLogs)
	found := map[string]string{}
	tokens := map[string]bool{}
	next := ""
	complete := true
	for page := 0; page < 10; page++ {
		path := "/v3/projects:search?pageSize=200&query=state%3AACTIVE"
		if next != "" {
			path += "&pageToken=" + url.QueryEscape(next)
		}
		data, e := c.request(ctx, s, path, nil, platformRead)
		if e != nil {
			return testFailure(out, "logs.projects", e)
		}
		if data["projects"] != nil && array(data["projects"]) == nil {
			return testFailure(out, "logs.projects", worker.PublicError("Invalid Google Cloud project list."))
		}
		for _, v := range array(data["projects"]) {
			project := object(v)
			if getOr(project, "state", "ACTIVE") != "ACTIVE" {
				continue
			}
			id := field(project, "projectId")
			if !projectName.MatchString(id) {
				complete = false
				continue
			}
			if _, exists := found[id]; exists {
				continue
			}
			if len(found) >= 1000 {
				complete = false
				break
			}
			found[id] = cut(clean(getOr(project, "displayName", id)), 200)
		}
		next = field(data, "nextPageToken")
		if next == "" {
			break
		}
		if len(found) >= 1000 || page == 9 || len(next) > 8192 || tokens[next] {
			complete = false
			break
		}
		tokens[next] = true
	}
	projects := []obj{}
	for _, id := range slices.Sorted(maps.Keys(found)) {
		projects = append(projects, obj{"projectId": id, "displayName": found[id]})
	}
	out.OK = true
	out.ServerVersion = "Cloud Resource Manager API v3"
	out.Identity = c.credentials.Identity
	out.LatencyMs = time.Since(start).Milliseconds()
	out.Details = raw(obj{"discoveryComplete": complete, "projects": projects})
	return out
}

func suggestGoogle(ctx context.Context, s worker.Session, x gpp.SuggestParams) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	cfg, e := googleSettings(x.Connection)
	if e != nil {
		out.Notes = []string{e.Error()}
		return out
	}
	c := cfg.cloud.(*gcpLogs)
	names := texts(cfg.settings["resourceNames"])
	f := gpp.SuggestedField{Source: "Cloud Logging", Complete: true}
	local := x.Scope != gpp.SuggestScopeService
	var projects []string
	add := func(name string) {
		if validResource(name) && strings.HasPrefix(name, "projects/") && !strings.Contains(name, "/locations/") && !slices.Contains(projects, name) && len(projects) < 3 {
			projects = append(projects, name)
		}
	}
	if local || len(names) == 0 {
		id, _, ok := c.credentials.Local(ctx, s)
		if !ok && local {
			out.Notes = append(out.Notes, "Select a service account key or run gcloud auth application-default login.")
		}
		if id != "" {
			add("projects/" + id)
		}
		if m := accountProject.FindStringSubmatch(c.credentials.Impersonate); m != nil {
			add("projects/" + m[1])
		}
		for _, name := range projects {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: name})
		}
		if local {
			if len(projects) > 0 {
				f.Source = "Google credentials"
				if id != "" {
					f.Value = projects[0]
				}
				out.Fields["/resourceNames"] = f
			}
			return out
		}
	} else {
		for _, name := range names {
			add(name)
		}
	}
	if len(projects) == 0 {
		out.Notes = []string{"Use Load projects or enter a Google Cloud project."}
		return out
	}
	for _, name := range projects {
		list, e := c.request(ctx, s, "/v2/"+name+"/locations/-/buckets?pageSize=50", nil, loggingRead)
		if e != nil {
			out.Notes = append(out.Notes, e.Error())
			f.Complete = false
			break
		}
		if field(list, "nextPageToken") != "" {
			f.Complete = false
		}
		count := 0
		for _, v := range array(list["buckets"]) {
			b := object(v)
			key := field(b, "name")
			m := bucket.FindStringSubmatch(key)
			if m == nil || !strings.HasPrefix(key, name+"/") || getOr(b, "lifecycleState", "ACTIVE") != "ACTIVE" {
				continue
			}
			if count >= 10 || len(f.Options) >= 200 {
				f.Complete = false
				break
			}
			count++
			views, e := c.request(ctx, s, "/v2/"+key+"/views?pageSize=50", nil, loggingRead)
			if e != nil {
				out.Notes = append(out.Notes, e.Error())
				f.Complete = false
				break
			}
			if field(views, "nextPageToken") != "" {
				f.Complete = false
			}
			for _, v := range array(views["views"]) {
				view := field(object(v), "name")
				if len(f.Options) >= 200 {
					f.Complete = false
					break
				}
				if validResource(view) && strings.HasPrefix(view, key+"/views/") && !slices.Contains(names, view) {
					f.Options = append(f.Options, gpp.SuggestedOption{Value: view, Detail: "bucket " + m[3] + " in " + m[2]})
				}
			}
		}
	}
	out.Fields["/resourceNames"] = f
	out.Notes = append(out.Notes, fmt.Sprintf("Found %d resources in Cloud Logging.", len(f.Options)))
	return out
}
