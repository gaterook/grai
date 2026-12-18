package firebase

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func Drivers() map[string]worker.Driver {
	return map[string]worker.Driver{"firebase-rtdb": {
		Tools: []string{read, rules, write}, Classify: classify, Preview: preview, Execute: execute,
		Test: test, Health: health, Suggest: suggest, Describe: describe,
	}}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	r, err := plan(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if err != nil {
		return gpp.ActionPreview{Kind: "TEXT", Text: err.Error(), Target: p.Connection.Name}
	}
	a := gpp.ActionPreview{Target: p.Connection.Name + " · " + r.place(), Summary: r.tool + " on " + p.Connection.Name, Payload: encode(r.payload)}
	masked := "‹masked›"
	if r.Advanced.Emulator != "" {
		masked = "owner"
		a.Summary += " (Realtime Database emulator)"
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Emulator", Value: r.place()})
	}
	if r.tool != write {
		a.Kind = "JSON"
		a.Language = "json"
		a.Text = string(encode(r.args))
		a.AuditFacets = map[string]string{"tool": r.tool}
		a.Impact = []gpp.ActionField{{Label: "Reads", Value: "Data at one path, no change"}}
		return a
	}
	a.Kind = "HTTP"
	a.Language = "http"
	a.Text = r.method + " " + r.address + "\nAuthorization: Bearer " + masked + "\n"
	if r.body != nil {
		a.Text += "Content-Type: application/json; charset=utf-8\n\n" + string(r.body)
	}
	a.Target += " · " + r.location
	a.Summary += " · " + r.operation + " " + r.location
	a.Fields = append(a.Fields, gpp.ActionField{Label: "Operation", Value: r.operation}, gpp.ActionField{Label: "Path", Value: r.location})
	a.AuditFacets = map[string]string{"operation": r.operation, "path": r.location}
	impact := map[string]string{"delete": "Remove the subtree", "push": "Add a new child", "set": "Replace the subtree", "update": "Replace the named children and remove null entries"}[r.operation]
	a.Impact = []gpp.ActionField{{Label: "Data", Value: impact}, {Label: "Retried", Value: "No"}}
	if r.operation == "delete" || r.operation == "set" {
		a.Warnings = []string{"All descendants at this path will be affected."}
	}
	if r.operation == "update" {
		a.Fields = append(a.Fields, gpp.ActionField{Label: "Children", Value: strings.Join(slices.Sorted(maps.Keys(r.args["value"].(object))), ", ")})
	}
	return a
}

func fits(v any, chars int) bool {
	if chars <= 0 {
		return true
	}
	switch x := v.(type) {
	case string:
		return utf8.RuneCountInString(x) <= chars
	case object:
		for _, item := range x {
			if !fits(item, chars) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !fits(item, chars) {
				return false
			}
		}
	}
	return true
}
func execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var result gpp.ToolResult
	r, err := plan(p.Connection, p.Tool, p.Arguments, p.Limits)
	if err != nil {
		return result, err
	}
	if p.Template != nil {
		return result, invalid
	}
	if r.tool == write || p.Approved {
		var approved object
		if !p.Approved || decode(p.ApprovedPayload, &approved) != nil || !reflect.DeepEqual(approved, r.payload) {
			return result, worker.PublicError("The operation does not match the approved action.")
		}
	}
	budget := p.Limits.MaxResponseBytes
	if r.tool == read && budget > 0 {
		budget = max(1, budget/2)
	}
	v, _, err := r.send(ctx, s, r, budget)
	if err != nil {
		return result, err
	}
	var text string
	switch r.tool {
	case rules:
		result.StructuredContent = encode(v)
		text = "Deployed rules of " + r.place() + "."
	case read:
		if !fits(v, p.Limits.MaxCellChars) {
			return result, worker.PublicError("Value exceeds the endpoint cell limit.")
		}
		out := object{"value": v, "path": r.location, "shallow": r.shallow}
		text = r.location
		if children, ok := v.(object); ok {
			out["children"] = len(children)
			if r.shallow {
				noun := "children"
				if len(children) == 1 {
					noun = "child"
				}
				text += fmt.Sprintf(" (keys only, %d %s)", len(children), noun)
			}
		}
		if v == nil {
			text = "No data at " + r.location + "."
		} else {
			text += ": " + string(encode(v))
		}
		if r.ordered {
			text += "\nThe database doesn't sort a REST answer: order the children yourself."
		}
		result.StructuredContent = encode(out)
	case write:
		out := object{"written": true, "operation": r.operation, "path": r.location}
		switch r.operation {
		case "set":
			text = "Set " + r.location + "."
		case "delete":
			text = "Deleted " + r.location + "."
		case "update":
			text = fmt.Sprintf("Updated %d children of %s.", len(r.args["value"].(object)), r.location)
		case "push":
			m, _ := v.(object)
			key, _ := m["name"].(string)
			if validKey(key) {
				child := r.location + "/" + key
				out["key"] = key
				out["child"] = child
				text = "Pushed " + child + "."
			} else {
				text = "Pushed a child under " + r.location + ". Read the path to find its key."
			}
		}
		result.StructuredContent = encode(out)
	}
	result.Content = []gpp.Content{gpp.TextContent(text)}
	return result, nil
}
func probe(ctx context.Context, s worker.Session, conn gpp.ConnectionConfig) (request, object, string, error) {
	r, err := plan(conn, read, json.RawMessage(`{}`), gpp.Limits{})
	if err != nil {
		return r, nil, "", err
	}
	v, id, err := r.send(ctx, s, r, 65536)
	m, _ := v.(object)
	return r, m, id, err
}
func test(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	start := time.Now()
	r, data, id, err := probe(ctx, s, p.Connection)
	out := gpp.TestResult{LatencyMs: time.Since(start).Milliseconds(), OK: err == nil, Identity: id}
	out.Checks = []gpp.TestCheck{{Name: "Read top-level keys", OK: out.OK, Ms: out.LatencyMs}}
	if err != nil {
		out.Error = &gpp.TestError{Code: "RTDB_CONNECTION", Message: err.Error()}
		return out
	}
	out.ServerVersion = "Firebase Realtime Database · " + r.host
	meta := object{"database": r.host}
	if r.Advanced.Emulator != "" {
		out.ServerVersion = "Realtime Database emulator · " + r.origin
		meta["endpoint"] = "emulator"
		meta["namespace"] = r.namespace
		out.Hints = []gpp.TestHint{{Severity: "WARNING", Text: "The local emulator uses the admin token. Security rules do not apply."}}
	}
	out.Checks[0].Detail = fmt.Sprintf("%d visible keys", len(data))
	meta["serverVersion"] = out.ServerVersion
	out.MetadataUpdate = encode(meta)
	return out
}
func health(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	t := test(ctx, s, p)
	h := gpp.HealthResult{State: "healthy", LatencyMs: t.LatencyMs}
	if !t.OK {
		h.State = "unhealthy"
		h.Message = t.Error.Message
	}
	return h
}
func describe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	c, err := settings(p.Connection)
	if err != nil {
		return gpp.DescribeConnectionResult{}, err
	}
	out := object{"database": c.DatabaseURL, "paths": "The whole database", "reads": "Use rtdb_get for one path. The root defaults to a shallow read.", "changes": "One approved set, push, update or delete."}
	if len(c.Paths) > 0 {
		out["paths"] = c.Paths
	}
	if c.Advanced.Emulator != "" {
		out["emulator"] = c.place()
	}
	if p.Object != "" {
		out["path"] = "Call rtdb_get with path " + p.Object + "."
	}
	return gpp.DescribeConnectionResult{Value: encode(out)}, nil
}
func suggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	result := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	c, err := settings(p.Connection)
	if err != nil {
		result.Notes = []string{err.Error()}
		return result
	}
	result.Fields["/databaseUrl"] = gpp.SuggestedField{Source: "connection", Options: []gpp.SuggestedOption{{Value: c.DatabaseURL}}}
	if p.Scope != gpp.SuggestScopeService {
		return result
	}
	if dbs, err := c.databases(ctx, s); err != nil {
		result.Notes = append(result.Notes, err.Error())
	} else if len(dbs.Options) > 0 {
		result.Fields["/databaseUrl"] = dbs
	}
	_, data, _, err := probe(ctx, s, p.Connection)
	if err != nil {
		result.Notes = []string{err.Error()}
		return result
	}
	field := gpp.SuggestedField{Source: c.place(), Complete: true}
	for _, k := range slices.Sorted(maps.Keys(data)) {
		field.Options = append(field.Options, gpp.SuggestedOption{Value: k})
	}
	result.Fields["/paths"] = field
	return result
}
