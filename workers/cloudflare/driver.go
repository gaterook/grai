// Package cloudflare implements the Cloudflare v4 API worker.
package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

type obj = map[string]any

const (
	base      = "https://api.cloudflare.com/client/v4"
	invalid   = worker.PublicError("Check the Cloudflare arguments and account settings.")
	denied    = worker.PublicError("The action is outside this Cloudflare connection's scope.")
	changed   = worker.PublicError("The Cloudflare target or request changed since approval. Prepare it again.")
	malformed = worker.PublicError("Cloudflare returned an unexpected response.")
	failed    = worker.PublicError("Cloudflare request failed. Check access and permissions.")
	// unconfirmed reports a change whose answer was too large to read: it may
	// have happened, so it must be checked before it is retried.
	unconfirmed = worker.PublicError("Cloudflare did not confirm this change. Check it in Cloudflare before retrying.")
)

var (
	hex32      = regexp.MustCompile("^[a-f0-9]{32}$")
	uuid       = regexp.MustCompile("(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
	domainName = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
)

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// decode returns the budget's refusal as it is and malformed for invalid JSON.
func decode(b []byte, dst any) error {
	if e := jsonbudget.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return malformed
	}
	return nil
}
func fingerprint(v any) string { return fmt.Sprintf("%x", sha256.Sum256(raw(v))) }
func str(v any) string         { s, _ := v.(string); return s }
func num(v any, def int) int {
	n, e := strconv.Atoi(fmt.Sprint(v))
	if e != nil {
		return def
	}
	return n
}
func object(v any) obj  { o, _ := v.(obj); return o }
func array(v any) []any { a, _ := v.([]any); return a }
func at(v any, keys ...string) any {
	for _, k := range keys {
		v = object(v)[k]
	}
	return v
}
func text(v any, keys ...string) string { return str(at(v, keys...)) }
func pick(v any, keys string) obj {
	o := obj{}
	for _, k := range strings.Fields(keys) {
		if x := at(v, k); x != nil {
			o[k] = x
		}
	}
	return o
}
func oneOf(v, choices string) bool { return slices.Contains(strings.Fields(choices), v) }
func norm(v string) string         { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".") }
func message(e error) string {
	var public worker.PublicError
	if errors.As(e, &public) {
		return public.Error()
	}
	return failed.Error()
}
func query(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

type field struct {
	kind, options, pattern string
	required               bool
	min, max               int
}
type contract struct {
	write  bool
	fields map[string]field
}

func (d contract) validate(args obj) error {
	for k := range args {
		if _, ok := d.fields[k]; !ok && k != "connection" {
			return invalid
		}
	}
	for k, f := range d.fields {
		v := args[k]
		if v == nil {
			if f.required {
				return invalid
			}
			continue
		}
		n := 0
		switch f.kind {
		case "string":
			x, ok := v.(string)
			if !ok || f.options != "" && !oneOf(x, f.options) || f.pattern != "" && !regexp.MustCompile(f.pattern).MatchString(x) {
				return invalid
			}
			n = utf8.RuneCountInString(x)
		case "integer":
			i, ok := v.(json.Number)
			if !ok {
				return invalid
			}
			z, e := strconv.Atoi(i.String())
			if e != nil {
				return invalid
			}
			n = z
		case "boolean":
			if _, ok := v.(bool); !ok {
				return invalid
			}
		case "array":
			if array(v) == nil {
				return invalid
			}
			n = len(array(v))
		case "object":
			if object(v) == nil {
				return invalid
			}
		default:
			return invalid
		}
		if n < f.min || f.max > 0 && n > f.max {
			return invalid
		}
	}
	return nil
}

type call struct {
	ctx                           context.Context
	s                             worker.Session
	cfg                           gpp.ConnectionConfig
	limits                        gpp.Limits
	account, token, op, view, ref string
	zones                         []string
	zone, args                    obj
	write                         bool
	sql                           []statement
	start, end                    time.Time
}

func (c *call) prefix() string   { return "/accounts/" + c.account }
func (c *call) zonePath() string { return "/zones/" + str(c.zone["id"]) }
func (c *call) budget() int {
	if c.limits.MaxResponseBytes <= 0 {
		return 16 << 20
	}
	return max(4096, int(c.limits.MaxResponseBytes*3/4)-2048)
}
func (c *call) maxRequest() int {
	if c.limits.MaxRequestBytes <= 0 {
		return 1 << 20
	}
	return int(c.limits.MaxRequestBytes)
}
func (c *call) arg(k string) string { return str(c.args[k]) }
func (c *call) has(keys ...string) bool {
	for _, k := range keys {
		if c.args[k] != nil {
			return true
		}
	}
	return false
}
func (c *call) zoneAllowed(name string) bool {
	return len(c.zones) == 0 || slices.Contains(c.zones, name)
}
func (c *call) page(def int) url.Values {
	q := url.Values{"per_page": {strconv.Itoa(num(c.args["perPage"], def))}}
	if c.has("page") {
		q.Set("page", fmt.Sprint(c.args["page"]))
	}
	return q
}
func open(ctx context.Context, s worker.Session, cfg gpp.ConnectionConfig, l gpp.Limits, tool string, b json.RawMessage) (*call, error) {
	c := &call{ctx: ctx, s: s, cfg: cfg, limits: l, op: strings.TrimPrefix(tool, "cloudflare_")}
	var conf obj
	if decode(cfg.Config, &conf) != nil || conf == nil {
		return nil, invalid
	}
	c.account = str(conf["accountId"])
	if !hex32.MatchString(c.account) && !(tool == "" && c.account == "") {
		return nil, invalid
	}
	if conf["zones"] != nil && array(conf["zones"]) == nil {
		return nil, invalid
	}
	for _, v := range array(conf["zones"]) {
		name := norm(str(v))
		if len(name) > 253 || !domainName.MatchString(name) {
			return nil, invalid
		}
		if !slices.Contains(c.zones, name) {
			c.zones = append(c.zones, name)
		}
	}
	if tool == "" {
		return c, nil
	}
	d, ok := contracts[c.op]
	if !ok || tool != "cloudflare_"+c.op || decode(b, &c.args) != nil || c.args == nil || d.validate(c.args) != nil {
		return nil, invalid
	}
	c.write = d.write
	c.view = c.arg("view")
	if c.has("zone") {
		c.ref = norm(c.arg("zone"))
		if !hex32.MatchString(c.ref) {
			if !domainName.MatchString(c.ref) {
				return nil, invalid
			}
			if !c.zoneAllowed(c.ref) {
				return nil, denied
			}
		} else {
			var metadata obj
			if decode(cfg.Metadata, &metadata) == nil {
				for _, z := range array(metadata["zones"]) {
					if text(z, "id") == c.ref && !c.zoneAllowed(norm(text(z, "name"))) {
						return nil, denied
					}
				}
			}
		}
	}
	if c.write {
		return c, c.validateChange()
	}
	return c, c.validateRead()
}

func Drivers() map[string]worker.Driver {
	names := make([]string, 0, len(contracts))
	for k := range contracts {
		names = append(names, "cloudflare_"+k)
	}
	sort.Strings(names)
	return map[string]worker.Driver{"cloudflare": {Tools: names, Quota: true, Classify: classify, Preview: preview, Prepare: prepare, Execute: execute, Test: testConnection, Health: health, Suggest: suggest, Describe: describe, EndpointTools: endpointTools}}
}
func classify(p gpp.ClassifyParams) gpp.Classification {
	var l gpp.Limits
	if p.Policy.Limits != nil {
		l = *p.Policy.Limits
	}
	c, e := open(context.Background(), worker.Session{}, p.Connection, l, p.Call.Tool, p.Call.Arguments)
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, Reason: message(e), RuleID: p.Policy.Rule("invalid")}
	}
	if c.write {
		return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: c.op + " on " + c.cfg.Name, Facts: raw(obj{"action": c.op})}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	return gpp.ActionPreview{Target: p.Connection.Name, Kind: "CODE", Language: "json", Text: string(p.Call.Arguments), Summary: p.Call.Tool + " on " + p.Connection.Name, Payload: raw(obj{"tool": p.Call.Tool, "arguments": p.Call.Arguments})}
}
func prepare(ctx context.Context, s worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	c, e := open(ctx, s, p.Connection, p.Limits, p.Call.Tool, p.Call.Arguments)
	if e == nil && !c.write {
		v := preview(gpp.DescribeActionParams{Connection: p.Connection, Call: p.Call})
		return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v}, nil
	}
	var m change
	if e == nil {
		m, e = c.change()
	}
	if e != nil {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: message(e)}, nil
	}
	if m.unchanged != "" {
		return gpp.PreparedAction{Outcome: gpp.PreparedNoChange, Message: m.unchanged}, nil
	}
	v := c.preview(m)
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &v, PreparedState: v.Payload}, nil
}
func execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	c, e := open(ctx, s, p.Connection, p.Limits, p.Tool, p.Arguments)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if c.write {
		if !p.Approved || len(p.ApprovedPayload) == 0 || c.op == "queue_send" && p.ApprovalID == "" {
			return gpp.ToolResult{}, denied
		}
		var approval obj
		if decode(p.ApprovedPayload, &approval) != nil || approval["call"] != c.binding() {
			return gpp.ToolResult{}, denied
		}
		m, e := c.change()
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if m.unchanged != "" {
			return gpp.ToolResult{}, changed
		}
		var expected obj
		if decode(c.preview(m).Payload, &expected) != nil || fingerprint(expected) != fingerprint(approval) {
			return gpp.ToolResult{}, changed
		}
		return c.apply(m)
	}
	if e := c.resolve(); e != nil {
		return gpp.ToolResult{}, e
	}
	return c.read()
}

type response struct {
	data any
	info obj
	code int
}

func (c *call) send(method, path, kind string, b []byte) ([]byte, int, error) {
	if !strings.HasPrefix(path, "/") || c.s.Do == nil || c.s.Acquire == nil || c.s.Secret == nil {
		return nil, 0, denied
	}
	key := "cloudflare:" + c.account
	if c.account == "" {
		key = "cloudflare:connection:" + c.cfg.ID
	}
	n := 180
	if path == "/graphql" {
		key += ":graphql"
		n = 40
	}
	if ok, e := c.s.Acquire(c.ctx, key, n); e != nil || !ok {
		return nil, 0, worker.PublicError("Cloudflare request quota exhausted. Try again in a minute.")
	}
	if c.token == "" {
		t, e := c.s.Secret(c.ctx, "/credentials/token")
		if e != nil || t == "" || strings.ContainsAny(t, "\r\n") {
			return nil, 0, denied
		}
		c.token = t
	}
	req, e := http.NewRequestWithContext(c.ctx, method, base+path, bytes.NewReader(b))
	if e != nil {
		return nil, 0, invalid
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "GateRook")
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	res, e := c.s.Do(req)
	if e != nil {
		return nil, 0, failed
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status < 200 || status >= 300 {
		return nil, status, worker.PublicError(fmt.Sprintf("Cloudflare rejected the request (HTTP %d).", status))
	}
	const maxBody = 16 << 20
	data, e := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if e != nil || len(data) > maxBody {
		return nil, status, malformed
	}
	return data, status, nil
}
func (c *call) api(method, path string, body any) (response, error) {
	var content string
	var b []byte
	if body != nil {
		content = "application/json"
		b = raw(body)
	}
	data, status, e := c.send(method, path, content, b)
	res := response{code: status}
	if e != nil || len(data) == 0 {
		return res, e
	}
	var envelope obj
	if e := decode(data, &envelope); e != nil {
		return res, e
	}
	if envelope == nil {
		return res, malformed
	}
	if envelope["success"] == false || len(array(envelope["errors"])) > 0 {
		return res, failed
	}
	if path == "/graphql" {
		res.data = envelope["data"]
	} else {
		res.data = envelope["result"]
	}
	res.info = object(envelope["result_info"])
	return res, nil
}
func (c *call) get(path string, q url.Values) (response, error) {
	return c.api("GET", query(path, q), nil)
}
func (c *call) resolve() error {
	if c.ref == "" || c.zone != nil {
		return nil
	}
	var zone any
	if hex32.MatchString(c.ref) {
		res, e := c.get("/zones/"+c.ref, nil)
		if e != nil {
			return e
		}
		zone = res.data
		if text(zone, "id") != c.ref {
			return denied
		}
	} else {
		res, e := c.get("/zones", url.Values{"account.id": {c.account}, "name": {c.ref}, "per_page": {"5"}})
		if e != nil {
			return e
		}
		for _, v := range array(res.data) {
			if norm(text(v, "name")) == c.ref {
				zone = v
				break
			}
		}
	}
	id, name := text(zone, "id"), norm(text(zone, "name"))
	if !domainName.MatchString(name) || !hex32.MatchString(id) || text(zone, "account", "id") != c.account || !c.zoneAllowed(name) {
		return denied
	}
	c.zone = obj{"id": id, "name": name}
	return nil
}
