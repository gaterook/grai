package httpconn

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
	"maps"
	"mime"
	"net/url"
	"regexp"
	"strings"
)

var partName = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
var media = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.+-]{0,63}/[a-zA-Z0-9][a-zA-Z0-9.+-]{0,63}$")

const maxUpload = 256 << 10

func (p *plan) payload() error {
	typeName := str(p.args["contentType"])
	if typeName != "" {
		if _, _, e := mime.ParseMediaType(typeName); e != nil || strings.ContainsAny(typeName, "\r\n") || len(typeName) > 256 {
			return invalid
		}
	}
	for _, field := range []string{"body", "base64", "multipart", "form", "json"} {
		v, ok := p.args[field]
		if !ok {
			continue
		}
		if !p.change || p.contentType != "" || typeName != "" && field != "body" && field != "base64" {
			return invalid
		}
		switch field {
		case "json":
			p.body, _ = json.MarshalIndent(v, "", "  ")
			p.contentType = "application/json"
		case "body":
			s, ok := v.(string)
			if !ok {
				return invalid
			}
			p.body = []byte(s)
			p.contentType = fallback(typeName, "text/plain")
		case "form":
			q := url.Values{}
			if e := values(q, v, false); e != nil {
				return e
			}
			p.body = []byte(q.Encode())
			p.contentType = "application/x-www-form-urlencoded"
		case "base64":
			data, e := base64.StdEncoding.Strict().DecodeString(str(v))
			p.contentType = fallback(typeName, "application/octet-stream")
			if e != nil || len(data) == 0 || len(data) > maxUpload || !media.MatchString(p.contentType) {
				return invalid
			}
			p.body = data
			p.mandatory = true
		case "multipart":
			if e := p.multipart(v); e != nil {
				return e
			}
			p.mandatory = true
		}
	}
	if typeName != "" && p.contentType == "" {
		return invalid
	}
	return nil
}
func (p *plan) multipart(v any) error {
	parts, ok := v.([]any)
	if !ok || len(parts) == 0 || len(parts) > 16 {
		return invalid
	}
	var frames [][]byte
	var seed, buf bytes.Buffer
	for _, part := range parts {
		m, _ := part.(object)
		name := str(m["name"])
		if !partName.MatchString(name) {
			return invalid
		}
		for k := range maps.Keys(m) {
			switch k {
			case "filename", "name", "contentType", "text", "base64":
			default:
				return invalid
			}
		}
		h := fmt.Sprintf("Content-Disposition: form-data; name=\"%s\"", name)
		if file, ok := m["filename"]; ok {
			if !partName.MatchString(str(file)) {
				return invalid
			}
			h += fmt.Sprintf("; filename=\"%s\"", file)
		}
		txt, hasText := m["text"].(string)
		b, hasBinary := m["base64"].(string)
		if hasText == hasBinary {
			return invalid
		}
		data := []byte(txt)
		typ := "text/plain"
		if hasBinary {
			d, e := base64.StdEncoding.Strict().DecodeString(b)
			if e != nil || len(d) == 0 {
				return invalid
			}
			data = d
			typ = "application/octet-stream"
		}
		typ = fallback(str(m["contentType"]), typ)
		if !media.MatchString(typ) || len(data) > maxUpload {
			return invalid
		}
		h += "\r\nContent-Type: " + typ + "\r\n\r\n"
		seed.WriteString(h)
		seed.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
		seed.Write(data)
		if seed.Len() > maxUpload {
			return invalid
		}
		frames = append(frames, append([]byte(h), data...))
	}
	boundary := "gaterook-" + digest(seed.Bytes())[:48]
	for _, f := range frames {
		if bytes.Contains(f, []byte("--"+boundary)) {
			return invalid
		}
		fmt.Fprintf(&buf, "--%s\r\n", boundary)
		buf.Write(f)
		buf.WriteString("\r\n")
	}
	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	if buf.Len() > maxUpload {
		return invalid
	}
	p.contentType = "multipart/form-data; boundary=" + boundary
	p.body = buf.Bytes()
	return nil
}

var gqlName = regexp.MustCompile("^[_A-Za-z][_0-9A-Za-z]{0,255}$")

func (p *plan) graphql() error {
	doc := str(p.args["query"])
	opName := str(p.args["operationName"])
	variables := p.args["variables"]
	if p.tool == schema {
		doc = schemaQuery
		opName = ""
		variables = nil
		if name, ok := p.args["type"]; ok {
			if !gqlName.MatchString(str(name)) {
				return invalid
			}
			doc = typeQuery
			variables = object{"name": name}
		}
	}
	if len(doc) > 256<<10 {
		return invalid
	}
	// Impose a token bound before handing untrusted input to the parser.
	d, e := parser.ParseQueryWithTokenLimit(&ast.Source{Input: doc}, 32000)
	if e != nil || len(d.Operations) == 0 || len(d.Operations) > 1 && opName == "" {
		return invalid
	}
	seen := map[string]bool{}
	var selected *ast.OperationDefinition
	for _, op := range d.Operations {
		if seen[op.Name] || op.Name == "" && len(d.Operations) > 1 {
			return invalid
		}
		seen[op.Name] = true
		if p.tool != mutation && op.Operation != ast.Query {
			return blocked
		}
		if opName == "" || op.Name == opName {
			selected = op
		}
	}
	if selected == nil || p.tool == mutation && selected.Operation != ast.Mutation {
		return blocked
	}
	p.method = "POST"
	p.change = p.tool == mutation
	p.operation = string(selected.Operation)
	p.name = selected.Name
	body := object{"query": doc}
	if p.name != "" {
		body["operationName"] = p.name
	}
	if variables != nil {
		if _, ok := variables.(object); !ok {
			return invalid
		}
		body["variables"] = variables
	}
	p.headers.Set("Accept", "application/graphql-response+json, application/json;q=0.9")
	p.body = raw(body)
	p.contentType = "application/json"
	return nil
}
