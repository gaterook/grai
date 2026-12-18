package httpconn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/gpp"
)

var (
	operationName   = regexp.MustCompile("^[a-z][a-z0-9_]{0,63}$")
	operationPrefix = regexp.MustCompile("^([a-z][a-z0-9]{0,15})?$")
	placeholder     = regexp.MustCompile("\\{([^{}/]+)\\}")
)

type parameter struct {
	Name     string `json:"name"`
	Arg      string `json:"arg"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Style    string `json:"style,omitempty"`
	Explode  *bool  `json:"explode,omitempty"`
}
type requestBody struct {
	Arg      string `json:"arg"`
	Media    string `json:"mediaType"`
	Required bool   `json:"required"`
}
type operation struct {
	Template    string       `json:"template"`
	OperationID string       `json:"operationId,omitempty"`
	OpKey       string       `json:"opKey"`
	Method      string       `json:"method"`
	Server      string       `json:"server"`
	Path        string       `json:"path"`
	Nature      string       `json:"nature"`
	Params      []parameter  `json:"params"`
	Body        *requestBody `json:"body,omitempty"`
}
type templatePlan struct {
	operation
	id, tool string
	version  int
}

func (o operation) readMethod() bool { return o.Method == "GET" || o.Method == "HEAD" }
func (o operation) validate(cfg settings, env gpp.Env) error {
	if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"}, o.Method) || o.Method+" "+o.Path != o.OpKey || len(o.Path) > 16384 || len(o.Server) > 2048 || !strings.HasPrefix(o.Path, "/") || strings.HasPrefix(o.Path, "//") || strings.ContainsAny(o.Path, "#?\\") || strings.IndexFunc(o.Path, unicode.IsControl) >= 0 {
		return invalid
	}
	if o.Nature != "read" && o.Nature != "mutation" || o.Nature == "read" && !o.readMethod() && env == gpp.EnvProd {
		return invalid
	}
	server, e := base(o.Server)
	if e != nil || !allowed(cfg.BaseURLs, server) {
		return blocked
	}
	missing := map[string]bool{}
	for _, m := range placeholder.FindAllStringSubmatch(o.Path, -1) {
		missing[m[1]] = true
	}
	path := placeholder.ReplaceAllString(o.Path, "x")
	if strings.ContainsAny(path, "{}") {
		return invalid
	}
	if _, e := parse(strings.TrimSuffix(o.Server, "/") + path); e != nil {
		return e
	}
	args := map[string]bool{"connection": true}
	used := map[string]bool{}
	for _, p := range o.Params {
		key := p.In + "\x00" + p.Name
		if p.Name == "" || len(p.Name) > 256 || strings.IndexFunc(p.Name, unicode.IsControl) >= 0 || p.Arg == "" || args[p.Arg] || used[key] {
			return invalid
		}
		args[p.Arg], used[key] = true, true
		switch p.In {
		case "path":
			if !missing[p.Name] {
				return invalid
			}
			delete(missing, p.Name)
		case "header":
			if !headerAllowed(p.Name) {
				return blocked
			}
		case "query":
			if p.Style != "" && p.Style != "form" && p.Style != "deepObject" {
				return invalid
			}
		default:
			return invalid
		}
	}
	if len(missing) > 0 {
		return invalid
	}
	if b := o.Body; b != nil {
		if b.Arg == "" || args[b.Arg] || !media.MatchString(b.Media) || b.Media != "application/x-www-form-urlencoded" && b.Media != "application/json" && !strings.HasSuffix(b.Media, "+json") {
			return invalid
		}
	}
	return nil
}

func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	v := []rune(strings.Join(strings.Fields(s), " "))
	if len(v) > limit {
		return string(v[:limit-1]) + "…"
	}
	return string(v)
}
func cleanSchema(v any, d int) bool {
	if d > 64 {
		return false
	}
	switch node := v.(type) {
	case object:
		if ref, ok := node["$ref"]; ok && !strings.HasPrefix(str(ref), "#/") {
			return false
		}
		for k, child := range node {
			if s, ok := child.(string); ok && k == "title" {
				node[k] = cleanText(s, 120)
			} else if ok && k == "description" {
				node[k] = cleanText(s, 400)
			} else if !cleanSchema(child, d+1) {
				return false
			}
		}
	case []any:
		for _, child := range node {
			if !cleanSchema(child, d+1) {
				return false
			}
		}
	}
	return true
}
func templateCompile(p gpp.TemplateParams) gpp.CompileResult {
	var result gpp.CompileResult
	var definition struct {
		Name, Prefix, Server string
		Operations           []json.RawMessage
	}
	var cfg settings
	if p.Kind != "openapi" || json.Unmarshal(p.Definition, &definition) != nil || json.Unmarshal(p.RunsOn.Config, &cfg) != nil || len(cfg.BaseURLs) == 0 || len(cfg.BaseURLs) > 5 {
		result.Errors = []string{"Invalid OpenAPI template or HTTP connection."}
		return result
	}
	if !operationPrefix.MatchString(definition.Prefix) {
		result.Errors = append(result.Errors, "Choose a lowercase tool prefix of up to 16 letters and digits.")
	}
	if server, e := base(definition.Server); e != nil || !allowed(cfg.BaseURLs, server) {
		result.Errors = append(result.Errors, "The server must be under a connection base URL.")
	}
	if n := len(definition.Operations); n == 0 || n > 200 {
		result.Errors = append(result.Errors, "Choose between 1 and 200 operations.")
	}
	if len(result.Errors) > 0 {
		return result
	}
	keys, used := map[string]bool{}, map[string]bool{}
	for i, b := range definition.Operations {
		var op struct {
			operation
			Name, Title, Description string
			ReadOnlyConfirmed        bool
			InputSchema              json.RawMessage
		}
		problem := func(text string) { result.Errors = append(result.Errors, fmt.Sprintf("Operation %d. %s", i+1, text)) }
		if json.Unmarshal(b, &op) != nil || !operationName.MatchString(op.Name) || definition.Prefix != "" && !strings.HasPrefix(op.Name, definition.Prefix+"_") || used[op.Name] || keys[op.OpKey] || slices.Contains(names, op.Name) {
			problem("Use a unique operation key and lowercase tool name with the selected prefix.")
			continue
		}
		used[op.Name], keys[op.OpKey] = true, true
		op.Template = fallback(cleanText(definition.Name, 64), "openapi")
		op.OperationID = cleanText(op.OperationID, 120)
		op.Method = strings.ToUpper(op.Method)
		op.Server = definition.Server
		if op.Params == nil {
			op.Params = []parameter{}
		}
		if op.Nature == "" {
			op.Nature = "mutation"
			if op.readMethod() {
				op.Nature = "read"
			}
		}
		if e := op.validate(cfg, p.RunsOn.Env); e != nil {
			problem("Check method, path, parameter bindings, headers, media type and read restrictions.")
			continue
		}
		read := op.Nature == "read"
		if read && !op.readMethod() {
			if !op.ReadOnlyConfirmed {
				problem("Confirm that the operation has no side effects before marking it read only.")
				continue
			}
			result.Warnings = append(result.Warnings, op.OpKey+" will run as a confirmed read without approval.")
		}
		var schema object
		dec := json.NewDecoder(bytes.NewReader(op.InputSchema))
		dec.UseNumber()
		if len(op.InputSchema) > 32<<10 || dec.Decode(&schema) != nil || schema["type"] != "object" || !cleanSchema(schema, 0) {
			problem("Use an object input schema of at most 32 KiB with local references.")
			continue
		}
		props, _ := schema["properties"].(object)
		_, bad := props["connection"]
		for _, param := range op.Params {
			if _, ok := props[param.Arg]; !ok {
				bad = true
			}
		}
		if op.Body != nil && props[op.Body.Arg] == nil {
			bad = true
		}
		if bad {
			problem("Each binding requires its own schema property. The connection argument is reserved.")
			continue
		}
		server, _ := base(op.Server)
		desc := cleanText(op.Description, 900)
		if desc != "" {
			if !strings.ContainsRune(".!?…", []rune(desc)[len([]rune(desc))-1]) {
				desc += "."
			}
			desc += " "
		}
		desc += op.Method + " " + strings.TrimSuffix(server.EscapedPath(), "/") + op.Path + "."
		mode, nature := gpp.ModeReadOnly, gpp.NatureRead
		if !read {
			mode, nature = gpp.ModeApproval, gpp.NatureMutation
			desc += " Needs approval: a person approves the exact request."
		}
		open, destructive, idempotent := true, !read, read && op.readMethod() || !read && (op.Method == "PUT" || op.Method == "DELETE")
		def := gpp.ToolDefinition{Name: op.Name, Title: cleanText(fallback(op.Title, op.OpKey), 120), Description: cleanText(desc, 1000), InputSchema: raw(schema), Nature: nature, DefaultMode: mode, ProdDefaultMode: mode, ResultShape: gpp.ResultShapeJSON,
			Annotations: gpp.ToolAnnotations{ReadOnlyHint: &read, DestructiveHint: &destructive, IdempotentHint: &idempotent, OpenWorldHint: &open},
			Risk:        gpp.ToolRisk{PrivateData: true, UntrustedContent: true, Egress: gpp.EgressChannel}}
		result.Tools = append(result.Tools, gpp.CompiledTool{OpKey: op.OpKey, Definition: def, Binding: raw(op.operation)})
	}
	if len(result.Errors) > 0 {
		result.Tools = nil
	}
	if len(result.Tools) > 40 {
		result.Warnings = append(result.Warnings, "Some clients only show the first 40 tools.")
	}
	return result
}
func templatePreview(p gpp.TemplateParams) gpp.ActionPreview {
	compiled := templateCompile(p)
	problem := func(summary string, errors ...string) gpp.ActionPreview {
		return gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: strings.Join(errors, "\n"), Summary: summary, Target: p.RunsOn.Name, Warnings: errors}
	}
	if len(compiled.Errors) > 0 {
		return problem("The template doesn't compile", compiled.Errors...)
	}
	var v struct {
		Operation string
		Arguments json.RawMessage
	}
	if len(p.Arguments) > 0 && json.Unmarshal(p.Arguments, &v) != nil {
		return problem("Can't build the request", invalid.Error())
	}
	for _, t := range compiled.Tools {
		if v.Operation != t.OpKey && v.Operation != t.Definition.Name && !(v.Operation == "" && len(compiled.Tools) == 1) {
			continue
		}
		args := v.Arguments
		if len(args) == 0 && v.Operation == "" {
			args = p.Arguments
		}
		if len(args) == 0 {
			args = raw(object{})
		}
		call := gpp.ToolCall{Tool: t.Definition.Name, Arguments: args, Template: &gpp.TemplateBinding{TemplateID: "preview", Version: 0, OpKey: t.OpKey, Binding: t.Binding}}
		plan, e := makePlan(p.RunsOn, call, nil)
		if e != nil {
			return problem("Can't build the request", e.Error())
		}
		return plan.preview(p.RunsOn)
	}
	return problem("Pick an operation", "Supply the operation key or its tool name and arguments.")
}

func scalar(v any) (string, error) {
	switch v.(type) {
	case string, json.Number, bool:
		return fmt.Sprint(v), nil
	}
	return "", invalid
}
func simple(v any, explode bool) (string, error) {
	var parts []string
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			s, e := scalar(item)
			if e != nil {
				return "", e
			}
			parts = append(parts, s)
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			s, e := scalar(x[k])
			if e != nil {
				return "", e
			}
			if explode {
				parts = append(parts, k+"="+s)
			} else {
				parts = append(parts, k, s)
			}
		}
	default:
		return scalar(v)
	}
	return strings.Join(parts, ","), nil
}
func nestedParams(q url.Values, prefix string, m object, depth int, form bool) error {
	if depth > 8 {
		return invalid
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		name := k
		if prefix != "" {
			name = prefix + "[" + k + "]"
		}
		switch x := m[k].(type) {
		case nil:
			continue
		case object:
			if e := nestedParams(q, name, x, depth+1, form); e != nil {
				return e
			}
		case []any:
			for i, item := range x {
				if fields, ok := item.(object); ok && form {
					if e := nestedParams(q, fmt.Sprintf("%s[%d]", name, i), fields, depth+1, form); e != nil {
						return e
					}
				} else {
					v, e := scalar(item)
					if e != nil {
						return e
					}
					q.Add(name+"[]", v)
				}
			}
		default:
			s, e := scalar(x)
			if e != nil {
				return e
			}
			q.Add(name, s)
		}
	}
	return nil
}
func (p parameter) query(q url.Values, v any, explode bool) error {
	if p.Style == "deepObject" {
		m, ok := v.(object)
		if !ok {
			return invalid
		}
		return nestedParams(q, p.Name, m, 0, false)
	}
	if explode {
		switch x := v.(type) {
		case []any:
			for _, item := range x {
				s, e := scalar(item)
				if e != nil {
					return e
				}
				q.Add(p.Name, s)
			}
			return nil
		case object:
			for k, item := range x {
				s, e := scalar(item)
				if e != nil {
					return e
				}
				q.Add(k, s)
			}
			return nil
		}
	}
	s, e := simple(v, false)
	if e != nil {
		return e
	}
	q.Add(p.Name, s)
	return nil
}

// Bind only the parameters the template author selected. Unbound user fields
// cannot override transport options such as path, headers, method or expect.
func (p *plan) bindTemplate(t *gpp.TemplateBinding, env gpp.Env) error {
	o := &templatePlan{id: t.TemplateID, version: t.Version, tool: p.tool}
	if o.id == "" || !operationName.MatchString(p.tool) || json.Unmarshal(t.Binding, &o.operation) != nil || o.OpKey != t.OpKey {
		return invalid
	}
	if e := o.validate(p.settings, env); e != nil {
		return e
	}
	path := map[string]string{}
	q := url.Values{}
	headers := object{}
	for _, param := range o.Params {
		v := p.args[param.Arg]
		if v == nil {
			if param.Required || param.In == "path" {
				return invalid
			}
			continue
		}
		explode := param.In == "query"
		if param.Explode != nil {
			explode = *param.Explode
		}
		if param.In == "query" {
			if e := param.query(q, v, explode); e != nil {
				return e
			}
			continue
		}
		s, e := simple(v, explode)
		if e != nil {
			return e
		}
		if param.In == "header" {
			headers[param.Name] = s
			continue
		}
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\?#") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return blocked
		}
		encoded := strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
		path[param.Name] = strings.NewReplacer("%2C", ",", "%3A", ":", "%40", "@").Replace(encoded)
	}
	// A repeated placeholder cannot amplify an untrusted value into an
	// arbitrarily large request line.
	size := len(o.Server) + len(o.Path)
	for _, m := range placeholder.FindAllStringSubmatch(o.Path, -1) {
		size += len(path[m[1]])
		if size > 1<<20 {
			return invalid
		}
	}
	target := strings.TrimSuffix(o.Server, "/") + placeholder.ReplaceAllStringFunc(o.Path, func(s string) string { return path[s[1:len(s)-1]] })
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	args := object{"path": target, "method": o.Method, "headers": headers}
	if b := o.Body; b != nil {
		if v, ok := p.args[b.Arg]; !ok {
			if b.Required {
				return invalid
			}
		} else {
			args["contentType"] = b.Media
			if b.Media == "application/x-www-form-urlencoded" {
				m, ok := v.(object)
				if !ok {
					return invalid
				}
				form := url.Values{}
				if e := nestedParams(form, "", m, 0, true); e != nil {
					return e
				}
				args["body"] = form.Encode()
			} else {
				data, e := json.MarshalIndent(v, "", "  ")
				if e != nil {
					return invalid
				}
				args["body"] = string(data)
			}
		}
	}
	p.template = o
	p.tool = request
	p.args = args
	return nil
}
