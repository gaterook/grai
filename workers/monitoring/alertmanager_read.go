package monitoring

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func amDocument(ctx context.Context, c client, path string, n int, list bool) (document, error) {
	a, e := c.get(ctx, path, false)
	if e != nil {
		if a.status == 404 && strings.HasPrefix(path, silencePath) {
			return document{root: obj{}}, nil
		}
		return document{}, worker.PublicError(e.Error())
	}
	d, e := readJSON(a, n, false)
	if e != nil || list && array(d.root) == nil || !list && object(d.root) == nil {
		return document{}, worker.PublicError("Invalid Alertmanager response. Check the server URL.")
	}
	return d, nil
}

func readAM(ctx context.Context, c client, p amPlan, s shape) (gpp.ToolResult, error) {
	n := s.rows
	if p.state != "" {
		n = 10000
	}
	doc, e := amDocument(ctx, c, p.path, n, p.tool != amStatus && p.id == "")
	if e != nil {
		return gpp.ToolResult{}, e
	}
	s.cut = doc.cut
	if p.tool == amStatus {
		rc, e := amDocument(ctx, c, receiversPath, s.rows, true)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return amStatusResult(s, doc, rc), nil
	}
	rows := array(doc.root)
	l := newList("alerts", "alert")
	l.more = doc.dropped
	filtered := strings.Contains(p.path, "?")
	switch p.tool {
	case amAlerts:
		for _, a := range rows {
			if m := object(a); m != nil {
				v := s.alert(m)
				l.add(v, alertText(v))
			}
		}
	case amGroups:
		l.key, l.singular = "groups", "group"
		left := s.rows
		for _, v := range rows {
			m := object(v)
			if m == nil {
				continue
			}
			if left == 0 {
				l.more = true
				break
			}
			labels := s.labels(m["labels"])
			receiver := cell(object(m["receiver"])["name"], 256)
			var b strings.Builder
			b.WriteString("group " + labelsText(labels) + " · to " + receiver)
			a := array(m["alerts"])
			alerts := []obj{}
			for _, x := range a {
				if left == 0 {
					break
				}
				if object(x) == nil {
					continue
				}
				v := s.alert(object(x))
				alerts = append(alerts, v)
				left--
				b.WriteString("\n  " + strings.ReplaceAll(alertText(v), "\n", "\n  "))
			}
			if len(alerts) < len(a) {
				l.more = true
				fmt.Fprintf(&b, "\n  … %d more alerts in this group", len(a)-len(alerts))
			}
			l.add(obj{"labels": labels, "receiver": receiver, "alerts": alerts, "alertCount": len(a)}, b.String())
		}
		l.header = func(a []item, more bool) string {
			n := 0
			for _, v := range a {
				n += len(object(v.node)["alerts"].([]obj))
			}
			return count(len(a), more, "group", "groups") + " with " + count(n, false, "alert", "alerts")
		}
	case amSilences:
		l.key, l.singular = "silences", "silence"
		if p.id != "" && object(doc.root)["id"] != nil {
			rows = []any{doc.root}
		}
		for _, v := range rows {
			if object(v) == nil {
				continue
			}
			r := s.silence(object(v))
			if p.state != "" && r["state"] != p.state {
				continue
			}
			line := fmt.Sprintf("%s · %s · %s · %s → %s", r["id"], r["state"], shorten(matcherText(r["matchers"].([]matcher)), 1000), r["startsAt"], r["endsAt"])
			if r["createdBy"] != "" {
				line += " · by " + shorten(str(r["createdBy"]), 200)
			}
			if r["comment"] != "" {
				line += "\n  comment: " + shorten(str(r["comment"]), 500)
			}
			l.add(r, line)
		}
		note := "No silence"
		if p.id != "" {
			note += " " + p.id
		} else if filtered {
			note += " matches"
		}
		if p.state != "" {
			note += " is " + p.state
			l.extra["state"] = p.state
		}
		l.empty(note + ".")
	}
	if p.tool != amSilences {
		if filtered {
			l.empty("No alert matches.")
		} else {
			l.empty("Alertmanager has no alerts.")
		}
	}
	if l.header == nil {
		l.header = func(a []item, more bool) string { return count(len(a), more, l.singular, l.key) + summary(a, "state") }
	}
	return l.fit(s), nil
}

func (s shape) alert(a obj) obj {
	v := getFields(a, 64, "fingerprint", "startsAt", "endsAt", "updatedAt")
	v["labels"] = s.labels(a["labels"])
	v["annotations"] = s.labels(a["annotations"])
	st := object(a["status"])
	v["state"] = cell(st["state"], 32)
	for _, k := range []string{"silencedBy", "inhibitedBy", "mutedBy", "receivers"} {
		ids := array(st[k])
		if k == "mutedBy" && ids == nil {
			continue
		}
		if k == "receivers" {
			ids = array(a[k])
		}
		values := []string{}
		for _, id := range ids[:min(50, len(ids))] {
			if k == "receivers" {
				values = append(values, cell(object(id)["name"], 256))
			} else {
				values = append(values, cell(id, 64))
			}
		}
		v[k] = values
	}
	v["generatorURL"] = ""
	if u, e := url.Parse(str(a["generatorURL"])); e == nil && u.Host != "" && u.Scheme != "" {
		if u.User != nil {
			u.User = nil
			u.Fragment = ""
		}
		v["generatorURL"] = cell(u.String(), s.chars)
	}
	return v
}
func alertLine(a obj) string {
	line := labelsText(object(a["labels"])) + " · " + str(a["state"])
	if a["startsAt"] != "" {
		line += " since " + str(a["startsAt"])
	}
	return line
}
func alertText(a obj) string {
	line := alertLine(a)
	for _, x := range [][2]string{{"receivers", " · to "}, {"silencedBy", "\n  silenced by "}, {"inhibitedBy", "\n  inhibited by "}, {"mutedBy", "\n  muted by "}} {
		if values, ok := a[x[0]].([]string); ok && len(values) > 0 {
			line += x[1] + strings.Join(values, ", ")
		}
	}
	notes := object(a["annotations"])
	about := str(notes["summary"])
	if about == "" {
		about = str(notes["description"])
	}
	if about != "" {
		line += "\n  " + shorten(about, 500)
	}
	return line
}
func (s shape) silence(a obj) obj {
	v := getFields(a, 64, "id", "startsAt", "endsAt", "updatedAt")
	v["state"] = cell(object(a["status"])["state"], 32)
	v["createdBy"], v["comment"] = cell(a["createdBy"], s.chars), cell(a["comment"], s.chars)
	ms := []matcher{}
	for _, raw := range array(a["matchers"]) {
		if len(ms) >= 1000 {
			break
		}
		m := object(raw)
		ms = append(ms, matcher{cell(m["name"], 256), cell(m["value"], s.chars), m["isRegex"] == true, m["isEqual"] != false})
	}
	v["matchers"] = ms
	return v
}
func plainResult(out obj, line string) gpp.ToolResult {
	return gpp.ToolResult{StructuredContent: encode(out), Content: []gpp.Content{gpp.TextContent(clean(line))}}
}

func amStatusResult(s shape, doc, receivers document) gpp.ToolResult {
	// Status also contains the complete configuration, including credentials.
	// Only project the fixed, non-sensitive fields below.
	m := object(doc.root)
	out := getFields(object(m["versionInfo"]), 64, "version", "revision", "branch", "buildDate", "goVersion")
	out["uptime"] = cell(m["uptime"], 64)
	line := "Alertmanager " + str(out["version"])
	if out["uptime"] != "" {
		line += " · up since " + str(out["uptime"])
	}
	cl := object(m["cluster"])
	cluster := getFields(cl, 32, "status")
	if _, ok := cl["name"].(string); ok {
		cluster["name"] = cell(cl["name"], 128)
	}
	line += " · cluster " + str(cluster["status"])
	peers := []obj{}
	var shown []string
	all := array(cl["peers"])
	for _, v := range all[:min(100, len(all))] {
		r := getFields(object(v), 128, "name", "address")
		peers = append(peers, r)
		shown = append(shown, str(r["name"])+" "+str(r["address"]))
	}
	cluster["peers"], cluster["peerCount"] = peers, len(all)
	out["cluster"] = cluster
	if len(peers) > 0 {
		line += ", " + count(len(all), false, "peer", "peers") + ": " + shorten(strings.Join(shown, ", "), 2000)
	}
	names := []string{}
	for _, v := range array(receivers.root) {
		if name, ok := object(v)["name"].(string); ok {
			names = append(names, cell(name, 256))
		}
	}
	for keep := min(s.rows, len(names)); ; keep = keep * 4 / 5 {
		more := receivers.dropped || receivers.cut || keep < len(names) || doc.cut
		notes := []string{"The configuration isn't shown: it holds the receivers' secrets."}
		sign := ""
		if more {
			notes = append(notes, fmt.Sprintf("More receivers than the %d shown.", keep))
			sign = "+"
		}
		out["receivers"] = names[:keep]
		out["notes"] = notes
		out["truncated"] = more
		out["more"] = more
		r := plainResult(out, fmt.Sprintf("%s\nReceivers (%d%s): %s\n%s", line, keep, sign, strings.Join(names[:keep], ", "), strings.Join(notes, "\n")))
		if more {
			r.Truncated = true
			r.TruncatedReason = "row_limit"
		}
		if keep == 0 || len(r.StructuredContent)+len(*r.Content[0].Text) <= s.budget {
			return r
		}
	}
}
