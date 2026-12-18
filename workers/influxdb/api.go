package influxdb

import (
	"bytes"
	"context"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type client struct {
	plan
	ctx     context.Context
	session worker.Session
}
type request struct {
	path, content string
	body          []byte
	change        bool
}

func get(path string, q url.Values) request {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return request{path: path}
}
func post(path string, q url.Values, content string, body []byte) request {
	r := get(path, q)
	r.content = content
	r.body = body
	return r
}
func (c client) send(req request) (*http.Response, error) {
	method := "GET"
	if req.content != "" {
		method = "POST"
	}
	h, e := http.NewRequestWithContext(c.ctx, method, c.URL+req.path, bytes.NewReader(req.body))
	if e != nil {
		return nil, configError
	}
	if req.content != "" {
		h.Header.Set("Content-Type", req.content)
	}
	if c.Auth.Method != "none" {
		secret, e := c.session.Secret(c.ctx, "/auth/"+c.Auth.Method)
		if e != nil || secret == "" || strings.ContainsAny(secret, "\r\n") {
			return nil, configError
		}
		switch {
		case c.Auth.Method == "password":
			h.SetBasicAuth(c.Auth.Username, secret)
		case c.Version == "2":
			h.Header.Set("Authorization", "Token "+secret)
		default:
			h.Header.Set("Authorization", "Bearer "+secret)
		}
	}
	reply, e := c.session.Do(h)
	if e != nil {
		if req.change {
			return nil, unknown
		}
		return nil, failure
	}
	return reply, nil
}
func (c client) read(req request, maxBytes int) ([]byte, int, error) {
	h, e := c.send(req)
	if e != nil {
		return nil, 0, e
	}
	defer h.Body.Close()
	code := h.StatusCode
	b, e := io.ReadAll(io.LimitReader(h.Body, int64(maxBytes)+1))
	if req.change && (code >= 500 && code != 501 || e != nil || len(b) > maxBytes) {
		return nil, code, unknown
	}
	if e != nil || len(b) > maxBytes || code < 200 || code >= 300 {
		return nil, code, failure
	}
	return b, code, nil
}

var identity = regexp.MustCompile("^[0-9a-fA-F]{16}$")

func (c client) lookup(kind, name string, q url.Values) (obj, error) {
	b, _, e := c.read(get("/api/v2/"+kind, q), 65536)
	var result obj
	if e != nil || decode(b, &result) != nil || len(arr(result[kind])) != 1 {
		return nil, approval
	}
	v, _ := arr(result[kind])[0].(obj)
	if v["name"] != name || !identity.MatchString(str(v["id"])) {
		return nil, approval
	}
	return v, nil
}
func (c client) target() (obj, error) {
	out := obj{}
	if c.Version != "2" || c.tool != remove && c.tool != create {
		return out, nil
	}
	org, e := c.lookup("orgs", c.Organization, url.Values{"org": {c.Organization}, "limit": {"2"}})
	if e != nil {
		return nil, e
	}
	out["orgId"] = org["id"]
	if c.tool == remove {
		bucket, e := c.lookup("buckets", c.db, url.Values{"orgID": {str(org["id"])}, "name": {c.db}, "limit": {"2"}})
		if e != nil || bucket["orgID"] != org["id"] {
			return nil, approval
		}
		out["bucketId"] = bucket["id"]
	}
	return out, nil
}
func quote(s string) string    { return "\"" + s + "\"" }
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func (p plan) mutation(target obj) request {
	const jsonType = "application/json"
	const lines = "text/plain; charset=utf-8"
	if p.tool == write {
		data := []byte(p.lines)
		switch p.Version {
		case "3":
			prec := map[string]string{"ns": "nanosecond", "us": "microsecond", "ms": "millisecond", "s": "second"}[p.precision]
			return post("/api/v3/write_lp", url.Values{"db": {p.db}, "precision": {prec}, "accept_partial": {"false"}}, lines, data)
		case "2":
			return post("/api/v2/write", url.Values{"org": {p.Organization}, "bucket": {p.db}, "precision": {p.precision}}, lines, data)
		default:
			q := url.Values{"db": {p.db}, "precision": {p.precision}}
			if p.precision == "us" {
				q.Set("precision", "u")
			}
			if p.rp != "" {
				q.Set("rp", p.rp)
			}
			return post("/write", q, lines, data)
		}
	}
	if p.Version == "1" {
		form := url.Values{}
		q := "CREATE DATABASE " + quote(p.db)
		if p.tool == remove {
			form.Set("db", p.db)
			q = fmt.Sprintf("DELETE FROM %s.%s WHERE time >= '%s' AND time < '%s'", quote(p.rp), quote(p.measurement), stamp(p.start), stamp(p.stop))
			for _, k := range slices.Sorted(maps.Keys(p.tags)) {
				q += " AND " + quote(k) + " = '" + strings.ReplaceAll(p.tags[k], "'", "\\'") + "'"
			}
		}
		form.Set("q", q)
		return post("/query", nil, "application/x-www-form-urlencoded", []byte(form.Encode()))
	}
	if p.Version == "3" {
		return post("/api/v3/configure/database", nil, jsonType, raw(obj{"db": p.db}))
	}
	if p.tool == create {
		return post("/api/v2/buckets", nil, jsonType, raw(obj{"orgID": target["orgId"], "name": p.db, "retentionRules": []any{}}))
	}
	predicate := "_measurement=" + quote(p.measurement)
	for _, k := range slices.Sorted(maps.Keys(p.tags)) {
		predicate += " AND " + quote(k) + "=" + quote(p.tags[k])
	}
	// OSS 2 includes its stop instant. The tool accepts an exclusive upper bound.
	return post("/api/v2/delete", url.Values{"orgID": {str(target["orgId"])}, "bucketID": {str(target["bucketId"])}}, jsonType, raw(obj{"start": stamp(p.start), "stop": stamp(p.stop.Add(-time.Nanosecond)), "predicate": predicate}))
}
func (p plan) payload(target obj) obj {
	if !p.mutate {
		return obj{"arguments": p.args}
	}
	a := obj{"database": p.db}
	if p.rp != "" {
		a["retentionPolicy"] = p.rp
	}
	if p.tool == write {
		a["lines"] = p.lines
		a["precision"] = p.precision
		return a
	}
	if p.tool == remove {
		a["measurement"] = p.measurement
		a["start"] = stamp(p.start)
		a["stop"] = stamp(p.stop)
		a["tags"] = p.tags
	}
	out := obj{"connectionId": p.conn.ID, "version": p.conn.Version, "tool": p.tool, "family": p.Version, "arguments": a}
	if target != nil {
		out["target"] = target
	}
	return out
}
func (p plan) action(target obj) gpp.ActionPreview {
	data := p.payload(target)
	v := gpp.ActionPreview{Kind: "TEXT", Language: "text", Target: p.conn.Name + " · " + p.db, Summary: p.tool + " · " + p.db, Text: string(raw(p.args)), Payload: raw(data)}
	if p.tool == query {
		v.Kind = "SQL"
		v.Language = p.language
		v.Text = p.q
	}
	if p.mutate {
		if p.Version != "2" || target != nil || p.tool == write {
			req := p.mutation(target)
			v.Text = "POST " + p.URL + req.path + "\nContent-Type: " + req.content + "\n\n" + string(req.body)
		}
		if p.tool == remove {
			v.Warnings = []string{"All matching points in this time range may be permanently deleted."}
		}
		if p.tool == write {
			v.AuditFacets = map[string]string{"database": p.db, "points": fmt.Sprint(p.points), "measurements": strings.Join(p.measurements, ",")}
			v.Fields = []gpp.ActionField{{Label: "Points", Value: fmt.Sprint(p.points)}, {Label: "Precision", Value: p.precision}}
			v.Warnings = []string{"Points with the same measurement, tags and timestamp can overwrite existing field values."}
		}
	}
	return v
}
func (c client) change(p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	if !p.Approved || c.tool != write && p.ApprovalID == "" {
		return empty, approval
	}
	target, e := c.target()
	if e != nil {
		return empty, e
	}
	var stored obj
	if decode(p.ApprovedPayload, &stored) != nil || !bytes.Equal(raw(stored), raw(c.payload(target))) {
		return empty, approval
	}
	req := c.mutation(target)
	req.change = true
	b, status, e := c.read(req, 65536)
	if e != nil {
		return empty, e
	}
	if c.tool == write {
		return result(obj{"written": true, "database": c.db, "points": c.points, "measurements": c.measurements}), nil
	}
	if c.Version == "2" && (c.tool == remove && status != 204 || c.tool == create && status != 201) {
		return empty, unknown
	}
	if c.Version == "1" {
		var reply obj
		if decode(b, &reply) != nil || len(arr(reply["results"])) != 1 {
			return empty, unknown
		}
		info, ok := arr(reply["results"])[0].(obj)
		if !ok {
			return empty, unknown
		}
		if info["error"] != nil {
			return empty, failure
		}
	}
	return result(obj{"accepted": true, "database": c.db}), nil
}
