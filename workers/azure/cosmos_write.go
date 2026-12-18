package azure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

var (
	cosmosETag    = regexp.MustCompile("^\"[!#-~]{1,126}\"$")
	cosmosControl = regexp.MustCompile("[\\x00-\\x1f\\x7f]")
)

func cosmosInexact(n json.Number) bool {
	if strings.ContainsAny(n.String(), ".eE") {
		return false
	}
	i, err := n.Int64()
	return err != nil || i > 1<<53 || i < -(1<<53)
}
func cosmosPK(pk []any) bool {
	if len(pk) < 1 || len(pk) > 3 {
		return false
	}
	for _, v := range pk {
		switch x := v.(type) {
		case nil, bool:
		case string:
			if len(x) > 2048 || cosmosControl.MatchString(x) {
				return false
			}
		case json.Number:
			if _, e := x.Float64(); e != nil || cosmosInexact(x) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func cosmosASCII(pk []any) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(string(raw(pk)))) {
		if u < 128 {
			b.WriteByte(byte(u))
		} else {
			fmt.Fprintf(&b, "\\u%04X", u)
		}
	}
	return b.String()
}
func (a *cosmosCall) value(v any, depth int) bool {
	if depth > 128 {
		return false
	}
	switch x := v.(type) {
	case obj:
		for _, child := range x {
			if !a.value(child, depth+1) {
				return false
			}
		}
	case []any:
		for _, child := range x {
			if !a.value(child, depth+1) {
				return false
			}
		}
	case json.Number:
		if _, e := x.Float64(); e != nil {
			return false
		}
		a.inexact = a.inexact || cosmosInexact(x)
	}
	return true
}

type cosmosChange struct {
	op, id, etag string
	body         obj
}

func cosmosPointer(s string) bool {
	if len(s) < 2 || len(utf16.Encode([]rune(s))) > 1024 || !strings.HasPrefix(s, "/") || cosmosControl.MatchString(s) {
		return false
	}
	k, _, _ := strings.Cut(s[1:], "/")
	return !oneOf(k, "id", "_rid", "_self", "_etag", "_ts", "_attachments", "_lsn")
}
func (a *cosmosCall) patch(m obj) bool {
	ops := list(m["operations"])
	if len(ops) < 1 || len(ops) > 10 {
		return false
	}
	if m["condition"] != nil {
		s := str(m["condition"])
		if len(utf16.Encode([]rune(s))) > 4096 || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "from ") || cosmosBadSQL.MatchString(s) {
			return false
		}
	}
	for _, v := range ops {
		o := object(v)
		for k := range o {
			if !oneOf(k, "op", "path", "from", "value") {
				return false
			}
		}
		op := str(o["op"])
		_, value := o["value"]
		_, from := o["from"]
		if !oneOf(op, "add", "set", "replace", "remove", "incr", "move") || !cosmosPointer(str(o["path"])) || value == oneOf(op, "remove", "move") || from != (op == "move") || from && !cosmosPointer(str(o["from"])) {
			return false
		}
		if _, n := o["value"].(json.Number); op == "incr" && !n {
			return false
		}
		if !a.value(o["value"], 0) {
			return false
		}
	}
	return true
}
func (a *cosmosCall) change(m obj) (cosmosChange, string) {
	c := cosmosChange{op: str(m["operation"]), id: str(m["id"])}
	_, hasID := m["id"]
	switch c.op {
	case "create", "upsert", "replace":
		c.body = object(m["item"])
		id := str(c.body["id"])
		if hasID && id != c.id || m["operations"] != nil || m["condition"] != nil || !a.value(c.body, 0) {
			return c, "bad-argument"
		}
		c.id = id
	case "patch":
		if m["item"] != nil || !a.patch(m) {
			return c, "bad-argument"
		}
		c.body = obj{"operations": m["operations"]}
		if m["condition"] != nil {
			c.body["condition"] = m["condition"]
		}
	case "delete":
		if m["item"] != nil || m["operations"] != nil || m["condition"] != nil {
			return c, "bad-argument"
		}
	default:
		return c, "bad-argument"
	}
	if !cosmosName(c.id, true) {
		return c, "bad-argument"
	}
	if m["ifMatch"] != nil {
		c.etag = field(m, "ifMatch")
		if !strings.HasPrefix(c.etag, "\"") {
			c.etag = "\"" + c.etag + "\""
		}
		if c.op == "create" || !cosmosETag.MatchString(c.etag) {
			return c, "bad-argument"
		}
	}
	if c.body != nil && len(raw(c.body)) > a.maxItem {
		return c, "too-large"
	}
	return c, ""
}
func (a *cosmosCall) parseWrites() string {
	r := &a.req
	r.verb = "POST"
	r.write = true
	if a.tool == cBatch {
		ops := list(a.args["operations"])
		if len(ops) < 1 || len(ops) > 100 {
			return "bad-argument"
		}
		sent := []obj{}
		for _, v := range ops {
			m := object(v)
			for k := range m {
				if !oneOf(k, "operation", "item", "id", "operations", "condition", "ifMatch") {
					return "bad-argument"
				}
			}
			c, rule := a.change(m)
			if rule != "" {
				return rule
			}
			a.changes = append(a.changes, c)
			o := obj{"operationType": strings.ToUpper(c.op[:1]) + c.op[1:]}
			if !oneOf(c.op, "create", "upsert") {
				o["id"] = c.id
			}
			if c.etag != "" {
				o["ifMatch"] = c.etag
			}
			if c.body != nil {
				o["resourceBody"] = c.body
			}
			sent = append(sent, o)
		}
		r.body = raw(sent)
		for _, key := range []string{"x-ms-cosmos-is-batch-request", "x-ms-cosmos-batch-atomic", "x-ms-cosmos-batch-ordered"} {
			r.headers[key] = "True"
		}
	} else {
		c, rule := a.change(a.args)
		if rule != "" {
			return rule
		}
		a.changes = []cosmosChange{c}
		if c.body != nil {
			r.body = raw(c.body)
		}
		if c.etag != "" {
			r.headers["If-Match"] = c.etag
		}
		if !oneOf(c.op, "create", "upsert") {
			r.path += "/" + encode(c.id)
			r.link += "/docs/" + c.id
		}
		switch c.op {
		case "upsert":
			r.headers["x-ms-documentdb-is-upsert"] = "True"
		case "replace":
			r.verb = "PUT"
		case "patch":
			r.verb = "PATCH"
			r.headers["Content-Type"] = "application/json_patch+json"
		case "delete":
			r.verb = "DELETE"
		}
	}
	if len(r.body) > 2<<20 || a.limits.MaxRequestBytes > 0 && int64(len(r.body)) > a.limits.MaxRequestBytes {
		return "too-large"
	}
	return ""
}
func cosmosSame(x, y any) bool {
	n, xn := x.(json.Number)
	m, yn := y.(json.Number)
	if xn && yn {
		nx, _ := n.Float64()
		ny, _ := m.Float64()
		return nx == ny
	}
	return string(raw(x)) == string(raw(y))
}
func (a *cosmosCall) checkPartition(paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	if len(paths) != len(a.pk) {
		return false
	}
	for i, path := range paths {
		if !strings.HasPrefix(path, "/") {
			continue
		}
		segments := strings.Split(path[1:], "/")
		for j, s := range segments {
			if len(s) > 1 && s[0] == '"' && s[len(s)-1] == '"' {
				s = s[1 : len(s)-1]
			}
			segments[j] = s
		}
		key := "/" + strings.Join(segments, "/")
		for _, c := range a.changes {
			if c.op == "delete" {
				continue
			}
			if c.op == "patch" {
				for _, v := range list(c.body["operations"]) {
					for _, name := range []string{"path", "from"} {
						p := str(object(v)[name])
						if p != "" && (p == key || strings.HasPrefix(key, p+"/") || strings.HasPrefix(p, key+"/")) {
							return false
						}
					}
				}
				continue
			}
			var v any = c.body
			for _, segment := range segments {
				var ok bool
				v, ok = object(v)[segment]
				if !ok {
					return false
				}
			}
			if !cosmosSame(v, a.pk[i]) {
				return false
			}
		}
	}
	return true
}
func (a *cosmosCall) preview() gpp.ActionPreview {
	payload := obj{"tool": a.tool, "arguments": a.args, "connection": a.cfg.ID, "version": a.cfg.Version}
	p := gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(a.args)), Summary: a.tool + " on " + a.cfg.Name, Target: a.cfg.Name + " · " + a.host, AuditFacets: map[string]string{}}
	if cosmosWrite(a.tool) {
		q := a.req
		p.Kind, p.Language = "HTTP", "http"
		p.Target += " · " + a.db + "/" + a.coll
		p.Text = q.verb + " " + a.base + q.path
		for _, k := range slices.Sorted(maps.Keys(q.headers)) {
			p.Text += "\n" + k + ": " + q.headers[k]
		}
		if len(q.body) > 0 {
			p.Text += "\n\n" + string(q.body)
		}
		if a.tool == cDelete {
			p.Warnings = append(p.Warnings, "Deleting a container removes all of its items.")
			if tag := q.headers["If-Match"]; tag != "" {
				payload["etag"] = tag
			}
		}
		// Bind the displayed request (including the exact body bytes) without
		// storing a second full copy of large items in the approval.
		payload["requestSHA256"] = fmt.Sprintf("%x", sha256.Sum256([]byte(p.Text)))
		for k, v := range a.facts() {
			p.AuditFacets[k] = fmt.Sprint(v)
		}
		p.Fields = append(p.Fields, gpp.ActionField{Label: "Container", Value: a.db + "/" + a.coll})
		if len(a.changes) > 0 {
			p.Fields = append(p.Fields, gpp.ActionField{Label: "Partition key", Value: string(raw(a.pk))})
			p.Impact = append(p.Impact, gpp.ActionField{Label: "Operations", Value: fmt.Sprint(len(a.changes))}, gpp.ActionField{Label: "Retries", Value: "None on an unknown outcome"})
		}
		if a.inexact {
			p.Warnings = append(p.Warnings, "An integer in this request exceeds the exact range of a 64-bit float.")
		}
		if a.method == "key" {
			p.Warnings = append(p.Warnings, "The account key permits changes throughout this account.")
		}
		if slices.ContainsFunc(a.changes, func(c cosmosChange) bool { return c.etag == "" && oneOf(c.op, "replace", "upsert") }) {
			p.Warnings = append(p.Warnings, "A whole item can be replaced without an ETag check.")
		}
	}
	p.Payload = raw(payload)
	return p
}
func cosmosPreview(p gpp.DescribeActionParams) gpp.ActionPreview {
	a, rule := cosmosParse(p.Connection, p.Call.Tool, p.Call.Arguments, gpp.Limits{})
	if rule != "" {
		return gpp.ActionPreview{Kind: "TEXT", Text: cosmosReason(rule).Error(), Target: p.Connection.Name}
	}
	return a.preview()
}
func cosmosPrepare(ctx context.Context, w worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	reject := func(reason string) (gpp.PreparedAction, error) {
		return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: reason}, nil
	}
	a, rule := cosmosParse(p.Connection, p.Call.Tool, p.Call.Arguments, p.Limits)
	if rule != "" {
		return reject(cosmosReason(rule).Error())
	}
	a.ctx, a.w = ctx, w
	var state json.RawMessage
	if oneOf(a.tool, cChange, cBatch, cDelete) {
		res, e := a.send(cosmosGet(a.path, "colls", a.link), 403, 404)
		if e != nil {
			return reject(e.Error())
		}
		if res.status == 404 {
			return reject("The requested Cosmos DB container does not exist.")
		}
		coll := object(decode(res.body))
		if a.tool == cDelete {
			tag := str(coll["_etag"])
			if !res.ok() || coll["id"] != a.coll || !cosmosETag.MatchString(tag) {
				return reject("Cosmos DB did not confirm the container ID and version.")
			}
			a.req.headers["If-Match"] = tag
		} else if res.ok() {
			paths := cosmosPaths(at(coll, "partitionKey", "paths"))
			if !a.checkPartition(paths) {
				return reject("The partition key must match the item and cannot be changed with a patch.")
			}
			state = raw(obj{"partitionKeyPaths": paths})
		}
	}
	show := a.preview()
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &show, PreparedState: state}, nil
}
func (a *cosmosCall) write() (gpp.ToolResult, error) {
	r, e := a.send(a.req)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	out := obj{"database": a.db, "container": a.coll, "status": r.status}
	if oneOf(a.tool, cDelete, cCreate) {
		return cosmosResult(out, fmt.Sprintf("Cosmos DB accepted %s for %s/%s.", a.req.verb, a.db, a.coll), "")
	}
	out["committed"] = true
	out["partitionKey"] = a.pk
	charge := cosmosCharge(r)
	body := decode(r.body)
	if a.tool == cBatch {
		results := list(body)
		if r.status == 207 {
			for i, v := range results {
				status := number(object(v)["statusCode"], 0)
				if status >= 400 && status != 424 {
					return gpp.ToolResult{}, worker.PublicError(fmt.Sprintf("Cosmos DB rolled back the batch at operation %d. %s", i+1, cosmosStatus(status, false)))
				}
			}
			return gpp.ToolResult{}, worker.PublicError("Cosmos DB rolled back the batch. No items changed.")
		}
		var total float64
		ops := []obj{}
		for i, c := range a.changes {
			op := obj{"operation": c.op, "id": c.id}
			if len(results) == len(a.changes) {
				v := object(results[i])
				status := number(v["statusCode"], 0)
				if status >= 400 {
					return gpp.ToolResult{}, cosmosUnknown
				}
				op["status"] = status
				if tag := str(v["eTag"]); tag != "" {
					op["etag"] = tag
				}
				total += cosmosNumber(v["requestCharge"])
			} else {
				out["note"] = "Cosmos DB committed the batch without per-operation results."
			}
			ops = append(ops, op)
		}
		if charge == 0 {
			charge = total
		}
		out["operations"] = ops
	} else {
		c := a.changes[0]
		out["operation"] = c.op
		out["id"] = c.id
		if tag := r.headers.Get("etag"); tag != "" {
			out["etag"] = tag
		}
		if body != nil {
			out["item"] = a.fit(a.shown(body, 0))
		}
	}
	out["requestCharge"] = cosmosRound(charge)
	return cosmosResult(out, fmt.Sprintf("Committed %d operation(s) in %s/%s.", len(a.changes), a.db, a.coll), "")
}
