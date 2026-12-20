package httpconn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"io"
	"maps"
	"math/big"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type expect struct {
	Status, MaxElapsedMs *int
	Headers              map[string]string
	JSON                 []object
}

var pathSegment = regexp.MustCompile("\\.([a-zA-Z_][a-zA-Z0-9_-]*)|\\[(0|[1-9][0-9]{0,8})\\]")

func selectPath(v any, path string) (any, bool, bool) {
	if !strings.HasPrefix(path, "$") || len(path) > 256 {
		return nil, false, false
	}
	path = path[1:]
	present := true
	for path != "" {
		m := pathSegment.FindStringSubmatch(path)
		if m == nil || !strings.HasPrefix(path, m[0]) {
			return nil, false, false
		}
		if m[1] != "" {
			obj, _ := v.(object)
			var ok bool
			v, ok = obj[m[1]]
			present = present && ok
		} else {
			n, _ := strconv.Atoi(m[2])
			a, _ := v.([]any)
			if n >= len(a) {
				present = false
				v = nil
			} else {
				v = a[n]
			}
		}
		path = path[len(m[0]):]
	}
	return v, present, true
}
func validateChecks(v any) (*expect, error) {
	m, ok := v.(object)
	if !ok || len(m) == 0 {
		return nil, invalid
	}
	var c expect
	d := json.NewDecoder(bytes.NewReader(raw(m)))
	d.UseNumber()
	if d.Decode(&c) != nil {
		return nil, invalid
	}
	for k, val := range m {
		if val == nil {
			return nil, invalid
		}
		switch k {
		case "status":
			if *c.Status < 100 || *c.Status > 599 {
				return nil, invalid
			}
		case "maxElapsedMs":
			if *c.MaxElapsedMs < 0 || *c.MaxElapsedMs > 600000 {
				return nil, invalid
			}
		case "headers":
			if len(c.Headers) == 0 || len(c.Headers) > 16 {
				return nil, invalid
			}
			for k, v := range c.Headers {
				if !headerName.MatchString(k) || !visible(strings.ToLower(k)) || !validValue(v) {
					return nil, invalid
				}
			}
		case "json":
			if len(c.JSON) == 0 || len(c.JSON) > 16 {
				return nil, invalid
			}
			for _, q := range c.JSON {
				_, _, valid := selectPath(nil, str(q["path"]))
				eq, ok := q["equals"]
				if !valid || !ok || len(q) != 2 || len(str(eq)) > 1024 {
					return nil, invalid
				}
				switch eq.(type) {
				case object, []any:
					return nil, invalid
				}
			}
		default:
			return nil, invalid
		}
	}
	return &c, nil
}
func numericEq(x, y json.Number) bool {
	a, ok := new(big.Rat).SetString(string(x))
	if !ok {
		return false
	}
	b, ok := new(big.Rat).SetString(string(y))
	return ok && a.Cmp(b) == 0
}
func (c *expect) apply(ctx context.Context, s worker.Session, out object) error {
	if c == nil {
		return nil
	}
	if s.Mask == nil {
		return blocked
	}
	b, e := s.Mask(ctx, raw(out))
	if e != nil {
		return e
	}
	var m object
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return invalid
	}
	checks := []object{}
	add := func(k string, v bool) { checks = append(checks, object{"kind": k, "passed": v}) }
	if c.Status != nil {
		add("status", m["status"] == json.Number(strconv.Itoa(*c.Status)))
	}
	if c.MaxElapsedMs != nil {
		n, _ := m["elapsedMs"].(json.Number)
		i, e := n.Int64()
		add("maxElapsedMs", e == nil && i <= int64(*c.MaxElapsedMs))
	}
	headers, _ := m["headers"].(object)
	for _, k := range slices.Sorted(maps.Keys(c.Headers)) {
		add("header", headers[strings.ToLower(k)] == c.Headers[k])
	}
	body, parsed := m["json"]
	for _, q := range c.JSON {
		v, ok, _ := selectPath(body, str(q["path"]))
		eq := reflect.DeepEqual(v, q["equals"])
		if a, yes := v.(json.Number); yes {
			b, _ := q["equals"].(json.Number)
			eq = numericEq(a, b)
		}
		add("json", parsed && ok && eq && m["truncated"] == false)
	}
	out["checks"] = checks
	return nil
}
func attr(v any, k string) any { m, _ := v.(object); return m[k] }
func list(v any) []any         { l, _ := v.([]any); return l }
func typeRef(t any, depth int) string {
	if depth > 8 {
		return "?"
	}
	switch attr(t, "kind") {
	case "LIST":
		return "[" + typeRef(attr(t, "ofType"), depth+1) + "]"
	case "NON_NULL":
		return typeRef(attr(t, "ofType"), depth+1) + "!"
	}
	return fallback(str(attr(t, "name")), "?")
}
func (p *plan) summarize(m object, data any, maxRows int) {
	if maxRows < 1 {
		maxRows = 100
	}
	m["notes"] = []string{}
	var fields func(any, string) []any
	fields = func(v any, key string) []any {
		rows := []any{}
		limit := maxRows
		if key == "args" {
			limit = 100
		}
		for _, f := range list(v) {
			if len(rows) >= limit {
				m["truncated"] = true
				m["truncatedReason"] = "row_limit"
				break
			}
			item, _ := f.(object)
			if item == nil {
				continue
			}
			if t, ok := item["type"]; ok {
				item["type"] = typeRef(t, 0)
			}
			if a, ok := item["args"]; ok && key != "args" {
				item["args"] = fields(a, "args")
			}
			for _, k := range []string{"description", "defaultValue", "deprecationReason"} {
				if txt := []rune(str(item[k])); len(txt) > 500 {
					item[k] = string(txt[:500])
				}
			}
			if key == "interfaces" || key == "possibleTypes" {
				rows = append(rows, item["name"])
			} else {
				rows = append(rows, item)
			}
		}
		return rows
	}
	if p.name == "GateRookType" {
		t, _ := attr(data, "__type").(object)
		m["type"] = t
		if t == nil {
			m["notes"] = []string{"Type unavailable. Check the name and introspection permissions."}
			return
		}
		for _, k := range []string{"fields", "inputFields", "enumValues", "interfaces", "possibleTypes"} {
			if t[k] != nil {
				t[k] = fields(t[k], k)
			}
		}
		return
	}
	root := attr(data, "__schema")
	if root == nil {
		m["notes"] = []string{"No schema returned. Introspection may be disabled."}
	}
	for _, k := range []string{"query", "mutation", "subscription"} {
		t := attr(root, k+"Type")
		m[k+"Type"] = attr(t, "name")
		if k != "subscription" {
			m[k] = fields(attr(t, "fields"), "fields")
		}
	}
	var types []any
	for _, v := range list(attr(root, "types")) {
		n := str(attr(v, "name"))
		if gqlName.MatchString(n) && !strings.HasPrefix(n, "__") && !slices.Contains([]string{"String", "Int", "Float", "Boolean", "ID"}, n) {
			types = append(types, v)
		}
	}
	m["types"] = fields(types, "types")
	m["typeCount"] = len(types)
}
func (p *plan) read(ctx context.Context, s worker.Session, res *http.Response, limits gpp.Limits, start time.Time, hops int) (gpp.ToolResult, error) {
	var out gpp.ToolResult
	defer res.Body.Close()
	maxSize := limits.MaxResponseBytes
	if maxSize < 1 {
		maxSize = 1 << 20
	}
	maxSize = min(maxSize, 32<<20)
	data, e := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if e != nil {
		return out, e
	}
	truncated := int64(len(data)) > maxSize
	if truncated {
		data = data[:maxSize]
	}
	headers := object{}
	removed := 0
	for k, v := range res.Header {
		if name := strings.ToLower(k); visible(name) {
			headers[name] = strings.Join(v, ", ")
		} else {
			removed++
		}
	}
	m := object{"status": res.StatusCode, "ok": res.StatusCode >= 200 && res.StatusCode < 300, "method": p.method, "url": p.target.String(), "headers": headers, "contentType": headers["content-type"], "bytes": len(data), "elapsedMs": time.Since(start).Milliseconds(), "truncated": truncated, "truncatedReason": nil, "text": nil, "binary": nil, "redirect": nil}
	if truncated {
		m["truncatedReason"] = "size_limit"
	}
	if hops > 0 {
		m["redirects"] = hops
	}
	if removed > 0 {
		m["headersRemoved"] = removed
	}
	if res.StatusCode/100 == 3 {
		m["redirect"] = headers["location"]
	}
	var body any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	// A body the JSON budget refuses is returned as text instead.
	if !truncated && json.Valid(data) && jsonbudget.Check(data) == nil && dec.Decode(&body) == nil {
		m["json"] = body
	} else if len(data) > 0 {
		if utf8.Valid(data) && !bytes.ContainsRune(data, 0) && !strings.Contains(str(m["contentType"]), "octet-stream") {
			m["text"] = string(data)
		} else {
			m["binary"] = object{"bytes": len(data), "sha256": digest(data)}
		}
	}
	if p.check != nil {
		if e := p.check.apply(ctx, s, m); e != nil {
			return out, e
		}
	}
	if p.operation != "" {
		obj, _ := body.(object)
		_, hasData := obj["data"]
		_, hasErrors := obj["errors"]
		if hasData || hasErrors {
			delete(m, "json")
			m["errors"] = obj["errors"]
			if p.tool == schema {
				p.summarize(m, obj["data"], limits.MaxRows)
			} else {
				m["data"] = obj["data"]
				if x, ok := obj["extensions"]; ok {
					m["extensions"] = x
				}
			}
		}
		if p.tool != schema {
			m["operation"] = object{"type": p.operation, "name": p.name}
		}
	}
	out.StructuredContent = raw(m)
	text := fmt.Sprintf("HTTP %d %s %s", res.StatusCode, p.method, p.target)
	if int64(len(out.StructuredContent)) < maxSize/2 {
		text += "\n" + string(out.StructuredContent)
	}
	out.Content = []gpp.Content{gpp.TextContent(text)}
	return out, nil
}
