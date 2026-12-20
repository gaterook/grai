package cloudflare

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

var credentialKey = regexp.MustCompile("(?i)(secret|token|password|passwd|credential|private[_-]?key|api[_-]?key|access[_-]?key|session[_-]?key|signing[_-]?key|[.]pem|[.]p12|[.]pfx|[.]key|[.]env|id_rsa|id_ed25519|kubeconfig|tfstate)")
var kvCursor = regexp.MustCompile("^[A-Za-z0-9_=+/-]+$")

func clean(v any) bool {
	for k, x := range object(v) {
		if !clean(k) || !clean(x) {
			return false
		}
	}
	for _, x := range array(v) {
		if !clean(x) {
			return false
		}
	}
	return strings.IndexFunc(str(v), func(r rune) bool {
		return unicode.Is(unicode.Cf, r) || unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n'
	}) < 0
}

func (c *call) validateKV() error {
	key := c.arg("key")
	if c.has("key") && (key == "" || key == "." || key == ".." || len(key) > 512 || !clean(key)) {
		return invalid
	}
	if c.write {
		if strings.IndexFunc(key, unicode.IsSpace) >= 0 {
			return invalid
		}
		if c.arg("action") == "delete" {
			if c.has("value", "expirationTtl", "metadata") {
				return invalid
			}
			return nil
		}
		if !c.has("value") || len(c.arg("value")) > min(64<<10, c.maxRequest()) || len(raw(c.args["metadata"])) > 1024 || !clean(c.args["metadata"]) || !clean(c.arg("value")) {
			return invalid
		}
		return nil
	}
	switch c.view {
	case "namespaces":
		if c.has("namespace", "prefix", "limit", "cursor", "key") {
			return invalid
		}
	case "keys":
		if !c.has("namespace") || c.has("key", "page") || c.has("cursor") && (len(c.arg("cursor")) > 1024 || !kvCursor.MatchString(c.arg("cursor"))) {
			return invalid
		}
	case "value":
		if !c.has("namespace") || !c.has("key") || c.has("prefix", "limit", "cursor", "page") {
			return invalid
		}
		if credentialKey.MatchString(key) {
			return denied
		}
	}
	return nil
}

func (c *call) catalogPath() string {
	if c.op == "d1" || c.op == "d1_execute" {
		return c.prefix() + "/d1/database"
	}
	return c.prefix() + "/storage/kv/namespaces"
}

// Both catalogs support a stable ID and a friendly name. Never use a friendly
// name directly as the path of a write.
func (c *call) resolveCatalog(details bool) (obj, error) {
	path := c.catalogPath()
	idField, nameField, value, pages, pattern := "id", "title", c.arg("namespace"), 5, hex32
	db := c.op == "d1" || c.op == "d1_execute"
	if db {
		idField, nameField, value, pages, pattern = "uuid", "name", c.arg("database"), 3, uuid
	}
	if strings.TrimSpace(value) == "" {
		return nil, invalid
	}
	if pattern.MatchString(value) {
		if !details {
			return obj{idField: value}, nil
		}
		res, e := c.get(path+"/"+value, nil)
		if e != nil {
			return nil, e
		}
		if !strings.EqualFold(text(res.data, idField), value) {
			return nil, denied
		}
		return object(res.data), nil
	}
	q := url.Values{"per_page": {"1000"}}
	if db {
		q.Set("name", value)
	}
	for i := 1; i <= pages; i++ {
		q.Set("page", strconv.Itoa(i))
		res, e := c.get(path, q)
		if e != nil {
			return nil, e
		}
		for _, v := range array(res.data) {
			if text(v, nameField) != value {
				continue
			}
			id := text(v, idField)
			if !pattern.MatchString(id) {
				return nil, malformed
			}
			if db && details {
				got, e := c.get(path+"/"+id, nil)
				if e != nil {
					return nil, e
				}
				if text(got.data, idField) != id || text(got.data, nameField) != value {
					return nil, denied
				}
				return object(got.data), nil
			}
			return object(v), nil
		}
		if i >= num(res.info["total_pages"], 1) && len(array(res.data)) < 1000 {
			break
		}
	}
	return nil, worker.PublicError("No matching resource was visible in this account.")
}
func (c *call) kvPath() (obj, string, error) {
	key := c.arg("key")
	encoded := strings.ReplaceAll(url.QueryEscape(key), "+", "%20")
	namespace, e := c.resolveCatalog(c.write || key != encoded)
	if e != nil {
		return nil, "", e
	}
	if key != encoded && namespace["supports_url_encoding"] != true {
		return nil, "", worker.PublicError("This namespace does not confirm URL decoding for keys.")
	}
	path := c.catalogPath() + "/" + str(namespace["id"])
	if key != "" {
		path += "/values/" + encoded
	}
	return pick(namespace, "id title"), path, nil
}
func (c *call) readKV() (gpp.ToolResult, error) {
	if c.view == "namespaces" {
		res, e := c.get(c.catalogPath(), c.page(100))
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return c.list(res, "id title supports_url_encoding")
	}
	namespace, path, e := c.kvPath()
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if c.view == "keys" {
		q := url.Values{"limit": {strconv.Itoa(num(c.args["limit"], 100))}}
		c.queryArgs(q, map[string]string{"prefix": "prefix", "cursor": "cursor"})
		res, e := c.get(path+"/keys", q)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		return c.list(res, "name expiration metadata")
	}
	b, _, e := c.send("GET", path, "", nil)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	item := obj{"namespace": namespace["id"], "key": c.arg("key"), "bytes": min(64<<10, len(b))}
	if len(b) > 64<<10 {
		item["cut"] = true
		b = b[:64<<10]
		for i := 0; i < 3 && !utf8.Valid(b); i++ {
			b = b[:len(b)-1]
		}
	}
	var v any
	switch {
	case !utf8.Valid(b):
		item["binary"] = true
	case item["cut"] != true && decode(b, &v) == nil && (array(v) != nil || object(v) != nil):
		item["json"] = v
	default:
		item["text"] = string(b)
	}
	return c.item(item)
}

// Redact a separate copy so the comparison against the approved state
// still detects changes to fields hidden in the approval.
func excerpt(b []byte, limit int) string {
	if !utf8.Valid(b) {
		return "Binary value hidden"
	}
	var v any
	e := decode(b, &v)
	if jsonbudget.Refused(e) {
		// Too large to redact, so none of it is shown.
		return "Value too large to show"
	}
	if e == nil && (object(v) != nil || array(v) != nil) {
		redact(v)
		b = raw(v)
	}
	text := []rune(strings.TrimSuffix(strings.TrimPrefix(strconv.Quote(string(b)), "\""), "\""))
	if len(text) > limit {
		return string(text[:limit]) + "…"
	}
	return string(text)
}
func (c *call) kvChange(m change) (change, error) {
	namespace, path, e := c.kvPath()
	if e != nil {
		return m, e
	}
	key := c.arg("key")
	id := str(namespace["id"])
	m.view = "kv." + c.arg("action")
	m.extra = namespace
	m.path = path
	m.target = id + "/" + key
	list, e := c.get(c.catalogPath()+"/"+id+"/keys", url.Values{"prefix": {key}, "limit": {"10"}})
	if e != nil {
		return m, e
	}
	var entry obj
	for _, v := range array(list.data) {
		if text(v, "name") == key {
			entry = object(v)
			break
		}
	}
	exists := entry != nil
	m.state = obj{"namespace": id, "key": key, "entry": pick(entry, "metadata expiration")}
	if entry["metadata"] != nil {
		m.fields = append(m.fields, gpp.ActionField{Label: "Current metadata", Value: excerpt(raw(entry["metadata"]), 500)})
	}
	if entry["expiration"] != nil {
		m.fields = append(m.fields, gpp.ActionField{Label: "Current expiration (Unix seconds)", Value: fmt.Sprint(entry["expiration"])})
	}
	if credentialKey.MatchString(key) {
		m.warnings = append(m.warnings, "This key may contain a credential. Its current value is never read.")
	} else {
		b, status, e := c.send("GET", path, "", nil)
		if e != nil && status != 404 {
			return m, e
		}
		exists = status != 404
		if exists {
			m.state["value"] = fingerprint(b)
			m.fields = append(m.fields, gpp.ActionField{Label: "Current value", Value: fmt.Sprintf("%d bytes · %s", len(b), excerpt(b, 1000))})
			if c.arg("action") == "put" && bytes.Equal(b, []byte(c.arg("value"))) && entry["expiration"] == nil && !c.has("expirationTtl") && fingerprint(entry["metadata"]) == fingerprint(c.args["metadata"]) {
				m.unchanged = "Cloudflare already stores this value and metadata."
				return m, nil
			}
		}
	}
	m.state["exists"] = exists
	m.fields = append(m.fields, gpp.ActionField{Label: "Key exists", Value: strconv.FormatBool(exists)})
	if c.arg("action") == "delete" {
		if !exists {
			m.unchanged = "The key does not exist."
			return m, nil
		}
		m.method = "DELETE"
		return m, nil
	}
	m.method = "PUT"
	m.body = pick(c.args, "value metadata")
	if c.has("expirationTtl") {
		m.path += "?expiration_ttl=" + fmt.Sprint(c.args["expirationTtl"])
	}
	if exists {
		m.warnings = append(m.warnings, "Replaces the value, metadata and expiration.")
	}
	// Rebuild identical multipart bytes during preparation and execution.
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	boundary := "gaterook-" + fingerprint(m.body)[:32]
	for strings.Contains(string(raw(m.body)), boundary) {
		boundary = "gaterook-" + fingerprint(boundary)[:32]
	}
	if w.SetBoundary(boundary) != nil || w.WriteField("value", c.arg("value")) != nil {
		return m, invalid
	}
	if c.has("metadata") {
		if e := w.WriteField("metadata", string(raw(c.args["metadata"]))); e != nil {
			return m, e
		}
	}
	if e := w.Close(); e != nil {
		return m, e
	}
	m.kind = w.FormDataContentType()
	m.form = buf.Bytes()
	return m, nil
}
