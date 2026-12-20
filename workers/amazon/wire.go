package amazon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

type wire struct {
	endpoint
	method  string
	headers http.Header
	body    []byte
}
type answer struct {
	data    []byte
	headers http.Header
	status  int
	id      string
	// change marks the answer to an operation that may have changed something.
	change bool
}

func (r *request) exchange(m *model, op operation, params obj, policy string, change bool, quota string) (*answer, error) {
	w, e := m.wire(op, params, r.region)
	if e != nil {
		return nil, e
	}
	if r.limits.MaxRequestBytes > 0 && int64(len(w.body)) > r.limits.MaxRequestBytes {
		return nil, worker.PublicError("The AWS request exceeds the endpoint size limit.")
	}
	rate := cmp.Or(map[string]int{"ce": 30, "cloudtrail": 100, "GetMetricData": 600}[quota], 300)
	if e = r.quota(quota, rate); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	keys, e := r.Credentials(ctx, r.s, policy)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, w.method, w.url, bytes.NewReader(w.body))
	if e != nil {
		return nil, invalid
	}
	req.Header = w.headers.Clone()
	if m.Name == "lambda" && op.Name == "Invoke" {
		req.Header.Set("Content-Type", "application/json")
	}
	if e = r.Spec.SignRegion(ctx, r.s, keys, req, w.body, w.service, w.region); e != nil {
		return nil, e
	}
	failure := malformed
	if change {
		failure = awsauth.Unknown
	}
	resp, e := r.s.Do(req)
	if e != nil {
		return nil, failure
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		if change && resp.StatusCode >= 500 {
			return nil, awsauth.Unknown
		}
		return nil, worker.PublicError(fmt.Sprintf("AWS %s returned HTTP %d. Check parameters, region and permissions.", op.Name, resp.StatusCode))
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if e != nil || len(data) > 8<<20 {
		return nil, failure
	}
	return &answer{data, resp.Header, resp.StatusCode, cmp.Or(resp.Header.Get("x-amzn-requestid"), resp.Header.Get("x-amz-request-id")), change}, nil
}
func (r *request) invoke(serviceName, operation string, params obj, policy, quota string) (obj, error) {
	m, e := service(serviceName)
	if e != nil {
		return nil, e
	}
	op, e := m.operation(operation)
	if e != nil {
		return nil, e
	}
	a, e := r.exchange(m, op, params, policy, false, quota)
	if e != nil {
		return nil, e
	}
	return m.response(op, a)
}
func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

var hostLabel = regexp.MustCompile("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
var placeholder = regexp.MustCompile(`\{([^}]+)\}`)
var token = regexp.MustCompile("^[a-zA-Z0-9._-]{1,256}$")

func agentKey(k string) bool {
	return token.MatchString(k) && !strings.HasPrefix(strings.ToLower(k), "x-amz-") && !strings.EqualFold(k, "authorization") && !strings.EqualFold(k, "host")
}
func (m *model) wire(op operation, params obj, region string) (wire, error) {
	ep, e := m.endpoint(op, region)
	if e != nil {
		return wire{}, e
	}
	w := wire{endpoint: ep, method: "POST", headers: http.Header{}}
	if op.HostPrefix != "" {
		prefix := placeholder.ReplaceAllStringFunc(op.HostPrefix, func(key string) string {
			label := str(params[key[1:len(key)-1]])
			if !hostLabel.MatchString(label) {
				e = invalid
			}
			return label
		})
		if e != nil {
			return w, e
		}
		w.url = "https://" + prefix + strings.TrimPrefix(ep.url, "https://")
	}
	s := m.shape(op.I)
	switch m.Protocol {
	case "awsJson1_0", "awsJson1_1":
		ver := "1.0"
		if m.Protocol == "awsJson1_1" {
			ver = "1.1"
		}
		w.headers.Set("Content-Type", "application/x-amz-json-"+ver)
		w.headers.Set("X-Amz-Target", m.Service+"."+op.Name)
		w.url += "/"
		w.body = raw(m.jsonShape(s, params, "", false))
	case "awsQuery", "ec2Query":
		args := url.Values{"Action": {op.Name}, "Version": {m.Version}}
		m.query(args, s, params, "", member{})
		w.headers.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		w.body = []byte(strings.ReplaceAll(args.Encode(), "+", "%20"))
		w.url += "/"
	case "restJson1", "restXml":
		e = m.rest(&w, op, s, params)
	default:
		e = invalid
	}
	return w, e
}
func (m *model) rest(w *wire, op operation, s shape, params obj) error {
	if len(op.HTTP) < 2 {
		return invalid
	}
	w.method = str(op.HTTP[0])
	path, literal, _ := strings.Cut(str(op.HTTP[1]), "?")
	bad := false
	path = placeholder.ReplaceAllStringFunc(path, func(label string) string {
		name, greedy := strings.CutSuffix(label[1:len(label)-1], "+")
		value := params[name]
		if value == nil || fmt.Sprint(value) == "" {
			bad = true
			return ""
		}
		parts := strings.Split(fmt.Sprint(value), "/")
		for _, part := range parts {
			if part == "." || part == ".." || greedy && part == "" {
				bad = true
			}
		}
		encoded := escape(fmt.Sprint(value))
		if greedy {
			encoded = strings.ReplaceAll(encoded, "%2F", "/")
		}
		return encoded
	})
	if bad {
		return invalid
	}
	query := url.Values{}
	body := obj{}
	hasBody := false
	var payload string
	for key, mem := range s.M {
		value := params[key]
		sh := m.shape(mem.S)
		switch {
		case mem.Label != 0:
			continue
		case mem.Payload != 0:
			payload = key
		case mem.Query != "":
			if value != nil {
				m.addQuery(query, mem.Query, sh, mem, value)
			}
		case mem.Header != "":
			if value != nil {
				v := m.header(sh, mem, value)
				if strings.ContainsAny(v, "\r\n\x00") {
					return invalid
				}
				w.headers.Set(mem.Header, v)
			}
		case mem.PrefixHeaders != "":
			for name, v := range object(value) {
				text := m.header(m.shape(sh.Value.S), sh.Value, v)
				if !agentKey(name) || strings.ContainsAny(text, "\r\n\x00") {
					return invalid
				}
				w.headers.Set(mem.PrefixHeaders+name, text)
			}
		case mem.QueryParams != 0:
			continue
		default:
			hasBody = true
			if value != nil {
				body[key] = value
			}
		}
	}
	for key, mem := range s.M {
		if mem.QueryParams != 0 {
			sh := m.shape(mem.S)
			for k, v := range object(params[key]) {
				if !agentKey(k) || query.Has(k) {
					return invalid
				}
				m.addQuery(query, k, m.shape(sh.Value.S), sh.Value, v)
			}
		}
	}
	if len(query) > 0 {
		if literal != "" {
			literal += "&"
		}
		literal += strings.ReplaceAll(query.Encode(), "+", "%20")
	}
	w.url += path
	if literal != "" {
		w.url += "?" + literal
	}
	content := ""
	if payload != "" {
		mem := s.M[payload]
		sh := m.shape(mem.S)
		v := params[payload]
		if v == nil {
			return nil
		}
		switch sh.T {
		case "blob":
			b, e := base64.StdEncoding.DecodeString(str(v))
			if e != nil {
				return invalid
			}
			w.body = b
			content = cmp.Or(sh.Media, "application/octet-stream")
		case "string":
			w.body = []byte(str(v))
			content = cmp.Or(sh.Media, "text/plain")
		default:
			if m.Protocol == "restJson1" {
				w.body = raw(m.jsonShape(sh, v, mem.TS, false))
				content = "application/json"
			} else {
				w.body = m.xmlBody(cmp.Or(mem.XML, sh.XML, mem.S), sh, v)
				content = "application/xml"
			}
		}
	} else if hasBody && (len(body) > 0 || !slices.Contains([]string{"GET", "HEAD", "DELETE"}, w.method)) {
		if m.Protocol == "restJson1" {
			w.body = raw(m.jsonShape(s, body, "", false))
			content = "application/json"
		} else if len(body) > 0 {
			w.body = m.xmlBody(cmp.Or(s.XML, op.I), s, body)
			content = "application/xml"
		}
	}
	if content != "" && w.headers.Get("Content-Type") == "" {
		w.headers.Set("Content-Type", content)
	}
	return nil
}
func (m *model) header(s shape, mem member, v any) string {
	switch s.T {
	case "list":
		parts := []string{}
		for _, x := range array(v) {
			part := m.header(m.shape(s.Member.S), s.Member, x)
			if strings.Contains(part, ",") {
				part = strconv.Quote(part)
			}
			parts = append(parts, part)
		}
		return strings.Join(parts, ", ")
	case "string":
		if s.Media != "" {
			return base64.StdEncoding.EncodeToString([]byte(str(v)))
		}
	case "timestamp":
		return fmt.Sprint(timeWire(v, cmp.Or(mem.TS, s.TS, "http-date")))
	}
	return fmt.Sprint(v)
}
func timeWire(v any, format string) any {
	t, e := parseTime(v)
	if e != nil {
		return v
	}
	switch format {
	case "http-date":
		return t.Format(http.TimeFormat)
	case "date-time":
		return instant(t)
	default:
		return float64(t.UnixMilli()) / 1000
	}
}
func (m *model) addQuery(out url.Values, key string, sh shape, mem member, v any) {
	if sh.T == "list" {
		for _, x := range array(v) {
			m.addQuery(out, key, m.shape(sh.Member.S), sh.Member, x)
		}
		return
	}
	out.Add(key, textWire(sh, mem, v))
}
func textWire(s shape, mem member, v any) string {
	if s.T == "timestamp" {
		v = timeWire(v, cmp.Or(mem.TS, s.TS, "date-time"))
	}
	return fmt.Sprint(v)
}
func (m *model) query(out url.Values, s shape, v any, key string, mem member) {
	ec2 := m.Protocol == "ec2Query"
	switch s.T {
	case "structure", "union":
		for name, value := range object(v) {
			field := s.M[name]
			k := cmp.Or(field.XML, name)
			if ec2 {
				k = cmp.Or(field.EC2, strings.ToUpper(k[:1])+k[1:])
			}
			if key != "" {
				k = key + "." + k
			}
			m.query(out, m.shape(field.S), value, k, field)
		}
	case "list":
		if len(array(v)) == 0 && !ec2 {
			out.Set(key, "")
		}
		if !ec2 && mem.Flat == 0 {
			key += "." + cmp.Or(s.Member.XML, "member")
		}
		for i, item := range array(v) {
			m.query(out, m.shape(s.Member.S), item, key+"."+strconv.Itoa(i+1), s.Member)
		}
	case "map":
		if !ec2 && mem.Flat == 0 {
			key += ".entry"
		}
		for i, k := range slices.Sorted(maps.Keys(object(v))) {
			prefix := key + "." + strconv.Itoa(i+1) + "."
			out.Set(prefix+cmp.Or(s.Key.XML, "key"), k)
			m.query(out, m.shape(s.Value.S), object(v)[k], prefix+cmp.Or(s.Value.XML, "value"), s.Value)
		}
	default:
		out.Set(key, textWire(s, mem, v))
	}
}
func (m *model) jsonShape(s shape, v any, ts string, read bool) any {
	rest := m.Protocol == "restJson1"
	switch s.T {
	case "structure", "union":
		values := object(v)
		if values == nil {
			return v
		}
		out := obj{}
		used := map[string]bool{}
		for name, mem := range s.M {
			wire := name
			if rest {
				wire = cmp.Or(mem.JSON, name)
			}
			from, to := name, wire
			if read {
				from, to = wire, name
			}
			if value, ok := values[from]; ok {
				used[from] = true
				out[to] = m.jsonShape(m.shape(mem.S), value, mem.TS, read)
			}
		}
		if read {
			for k, value := range values {
				if !used[k] && out[k] == nil && k != "__type" {
					out[k] = value
				}
			}
		}
		return out
	case "list":
		if array(v) == nil {
			return v
		}
		out := []any{}
		for _, x := range array(v) {
			out = append(out, m.jsonShape(m.shape(s.Member.S), x, s.Member.TS, read))
		}
		return out
	case "map":
		if object(v) == nil {
			return v
		}
		out := obj{}
		for k, x := range object(v) {
			out[k] = m.jsonShape(m.shape(s.Value.S), x, s.Value.TS, read)
		}
		return out
	case "timestamp":
		if read {
			if t, e := parseTime(v); e == nil {
				return instant(t)
			}
		} else {
			return timeWire(v, cmp.Or(ts, s.TS, "epoch-seconds"))
		}
	}
	return v
}
