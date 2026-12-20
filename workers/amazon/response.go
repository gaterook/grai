package amazon

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type element struct {
	name  string
	text  strings.Builder
	attrs map[string]string
	kids  []*element
}

func (e *element) child(k string) *element {
	if e != nil {
		for _, n := range e.kids {
			if n.name == k {
				return n
			}
		}
	}
	return nil
}
func (e *element) children(k string) []*element {
	var out []*element
	for _, n := range e.kids {
		if n.name == k {
			out = append(out, n)
		}
	}
	return out
}
func (e *element) value() string {
	if e == nil {
		return ""
	}
	return e.text.String()
}
func xmlTree(body []byte) (*element, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	stack := []*element{{}}
	for count := 0; count < 1000000; count++ {
		t, err := d.Token()
		if err == io.EOF && len(stack) == 1 && len(stack[0].kids) == 1 {
			return stack[0].kids[0], nil
		}
		if err != nil || len(stack) > 128 {
			return nil, malformed
		}
		p := stack[len(stack)-1]
		switch v := t.(type) {
		case xml.StartElement:
			n := &element{name: v.Name.Local}
			if len(v.Attr) > 0 {
				n.attrs = map[string]string{}
				for _, a := range v.Attr {
					n.attrs[a.Name.Local] = a.Value
				}
			}
			p.kids = append(p.kids, n)
			stack = append(stack, n)
		case xml.CharData:
			p.text.Write(v)
		case xml.EndElement:
			if len(stack) == 1 {
				return nil, malformed
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return nil, malformed
		}
	}
	return nil, malformed
}
func scalar(s shape, v string) any {
	x := strings.TrimSpace(v)
	switch s.T {
	case "boolean":
		if strings.EqualFold(x, "true") || strings.EqualFold(x, "false") {
			return strings.EqualFold(x, "true")
		}
	case "byte", "short", "integer", "long", "bigInteger", "float", "double", "bigDecimal":
		var n json.Number
		if json.Unmarshal([]byte(x), &n) == nil && n != "" {
			return n
		}
	case "timestamp":
		if t, e := parseTime(x); e == nil {
			return instant(t)
		}
	}
	return v
}
func (m *model) xmlValue(s shape, n *element, flat []*element) any {
	switch s.T {
	case "structure", "union":
		out := obj{}
		for key, f := range s.M {
			if f.Header != "" || f.PrefixHeaders != "" || f.Status != 0 || f.Payload != 0 {
				continue
			}
			tag := cmp.Or(f.XML, key)
			target := m.shape(f.S)
			if f.Attr != 0 {
				if v, ok := n.attrs[tag]; ok {
					out[key] = scalar(target, v)
				}
				continue
			}
			if f.Flat != 0 && (target.T == "list" || target.T == "map") {
				if kids := n.children(tag); len(kids) > 0 {
					out[key] = m.xmlValue(target, nil, kids)
				}
			} else if c := n.child(tag); c != nil {
				out[key] = m.xmlValue(target, c, nil)
			}
		}
		return out
	case "list":
		if flat == nil {
			flat = n.children(cmp.Or(s.Member.XML, "member"))
		}
		out := []any{}
		for _, c := range flat {
			out = append(out, m.xmlValue(m.shape(s.Member.S), c, nil))
		}
		return out
	case "map":
		if flat == nil {
			flat = n.children("entry")
		}
		out := obj{}
		for _, c := range flat {
			k, v := c.child(cmp.Or(s.Key.XML, "key")), c.child(cmp.Or(s.Value.XML, "value"))
			if k == nil {
				continue
			}
			if v == nil {
				out[k.value()] = nil
			} else {
				out[k.value()] = m.xmlValue(m.shape(s.Value.S), v, nil)
			}
		}
		return out
	}
	return scalar(s, n.value())
}
func (m *model) headerValue(s shape, v string) any {
	if s.T == "list" {
		a := []any{}
		for _, x := range strings.Split(v, ",") {
			a = append(a, m.headerValue(m.shape(s.Member.S), strings.TrimSpace(x)))
		}
		return a
	}
	if s.T == "string" && s.Media != "" {
		if b, e := base64.StdEncoding.DecodeString(v); e == nil {
			return string(b)
		}
	}
	return scalar(s, v)
}
func (m *model) response(op operation, a *answer) (obj, error) {
	s := m.shape(op.O)
	if m.Protocol == "ec2Query" || m.Protocol == "awsQuery" {
		if len(a.data) == 0 {
			return obj{}, nil
		}
		root, e := xmlTree(a.data)
		if e != nil {
			return nil, e
		}
		a.id = cmp.Or(root.child("ResponseMetadata").child("RequestId").value(), root.child("requestId").value(), a.id)
		if m.Protocol == "awsQuery" {
			root = root.child(op.Name + "Result")
		}
		if op.O == "" || root == nil {
			return obj{}, nil
		}
		return object(m.xmlValue(s, root, nil)), nil
	}
	out := obj{}
	if op.O == "" {
		return out, nil
	}
	payload := ""
	target := s
	for k, f := range s.M {
		if f.Payload != 0 {
			payload = k
			target = m.shape(f.S)
			break
		}
	}
	switch {
	case payload != "" && target.T == "blob":
		out[payload] = base64.StdEncoding.EncodeToString(a.data)
	case payload != "" && target.T == "string":
		out[payload] = string(a.data)
	case len(a.data) > 0:
		var v any
		if m.Protocol == "restXml" {
			root, e := xmlTree(a.data)
			if e != nil {
				return nil, e
			}
			v = m.xmlValue(target, root, nil)
		} else {
			switch e := decode(a.data, &v); {
			case jsonbudget.Refused(e) && a.change:
				// As for a server error: the change may already have happened.
				return nil, awsauth.Unknown
			case jsonbudget.Refused(e):
				return nil, e
			case e != nil:
				return nil, malformed
			}
			v = m.jsonShape(target, v, "", true)
		}
		if payload != "" {
			out[payload] = v
		} else if out = object(v); out == nil {
			return nil, malformed
		}
	}
	for k, f := range s.M {
		switch {
		case f.Status != 0:
			out[k] = a.status
		case f.Header != "":
			if v := a.headers.Get(f.Header); v != "" {
				out[k] = m.headerValue(m.shape(f.S), v)
			}
		case f.PrefixHeaders != "":
			vals := obj{}
			for key, items := range a.headers {
				if len(items) > 0 && strings.HasPrefix(strings.ToLower(key), strings.ToLower(f.PrefixHeaders)) {
					vals[key[len(f.PrefixHeaders):]] = items[0]
				}
			}
			if len(vals) > 0 {
				out[k] = vals
			}
		}
	}
	return out, nil
}

// All XML names and namespace declarations originate in the embedded models.
// Only text nodes and attribute values are populated from caller input.
func (m *model) xmlBody(name string, s shape, v any) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	text := func(v string) { _ = xml.EscapeText(&b, []byte(v)) }
	attr := func(k, v string) { b.WriteString(" " + k + "=\""); text(v); b.WriteByte('"') }
	var write func(string, shape, member, any, bool)
	write = func(tag string, s shape, f member, value any, root bool) {
		flat := f.Flat != 0 && (s.T == "map" || s.T == "list")
		if !flat {
			b.WriteString("<" + tag)
			ns := f.NS
			if ns == nil {
				ns = s.NS
			}
			if uri := get(ns, "uri"); uri != "" {
				key := "xmlns"
				if p := get(ns, "prefix"); p != "" {
					key += ":" + p
				}
				attr(key, uri)
			} else if root && m.XMLNamespace != "" {
				attr("xmlns", m.XMLNamespace)
			}
			for _, k := range s.order {
				field := s.M[k]
				if x := object(value)[k]; field.Attr != 0 && x != nil {
					attr(cmp.Or(field.XML, k), textWire(m.shape(field.S), field, x))
				}
			}
			b.WriteByte('>')
		}
		switch s.T {
		case "structure", "union":
			for _, k := range s.order {
				field := s.M[k]
				x := object(value)[k]
				if x != nil && field.Attr == 0 && field.Label == 0 && field.Query == "" && field.Header == "" && field.PrefixHeaders == "" && field.QueryParams == 0 {
					write(cmp.Or(field.XML, k), m.shape(field.S), field, x, false)
				}
			}
		case "list":
			item := cmp.Or(s.Member.XML, "member")
			if flat {
				item = tag
			}
			for _, x := range array(value) {
				write(item, m.shape(s.Member.S), s.Member, x, false)
			}
		case "map":
			item := "entry"
			if flat {
				item = tag
			}
			for _, k := range slices.Sorted(maps.Keys(object(value))) {
				b.WriteString("<" + item + ">")
				write(cmp.Or(s.Key.XML, "key"), m.shape(s.Key.S), s.Key, k, false)
				write(cmp.Or(s.Value.XML, "value"), m.shape(s.Value.S), s.Value, object(value)[k], false)
				b.WriteString("</" + item + ">")
			}
		default:
			text(textWire(s, f, value))
		}
		if !flat {
			b.WriteString("</" + tag + ">")
		}
	}
	write(name, s, member{}, v, true)
	return b.Bytes()
}
