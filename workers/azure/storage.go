package azure

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

const storageType = "Microsoft.Storage/storageAccounts"

var (
	accountName  = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	tableName    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{2,62}$`)
	contentType  = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}(\s*;\s*[A-Za-z0-9_-]{1,32}=[A-Za-z0-9_.-]{1,64}){0,3}$`)
	confidential = regexp.MustCompile(`(?i)((^|/)(\.env(\.[^/]*)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|id_(rsa|dsa|ecdsa|ed25519)|credentials(\.json)?)|\.(pem|key|p12|pfx|jks|keystore|tfstate|tfstate\.backup|kubeconfig|publishsettings))$`)
	textType     = regexp.MustCompile(`(?i)^(text/[^;]+|application/(json|xml|yaml|x-yaml|javascript|x-ndjson|ndjson|csv|x-csv|sql|toml|x-sh|graphql|[a-z0-9.+-]+\+(json|xml)))$`)
	textPath     = regexp.MustCompile(`(?i)\.(txt|log|json|ndjson|jsonl|csv|tsv|yaml|yml|xml|md|sql|ini|cfg|conf|toml|html?|js|ts|py|java|go|rb|sh|properties)$`)
)

func (a *action) storageKey() string {
	return map[string]string{"blob": "container", "file": "share", "table": "table", "queue": "queue"}[a.service]
}
func (a *action) storageChild() string {
	return "/" + a.service + "Services/default/" + a.storageKey() + "s/" + a.entity
}
func (a *action) storageItem() string {
	if a.service == "file" {
		return strings.TrimSuffix(str(a.args["path"]), "/")
	}
	if a.op == "list_blobs" {
		return ""
	}
	return str(a.args["blob"])
}
func (a *action) storageURL() string {
	u := "https://" + a.owner + "." + a.service + "." + a.storage + "/" + a.entity
	if a.service == "table" {
		return u + "()"
	}
	if item := a.storageItem(); item != "" {
		u += "/" + encoded(item)
	}
	return u
}
func inRange(m obj, k string, lo, hi int) bool {
	if m[k] == nil {
		return true
	}
	n := number(m[k], lo-1)
	return n >= lo && n <= hi
}
func (a *action) parseStorage() string {
	switch a.op {
	case "list_blobs", "read_blob", "upload_blob", "delete_blob":
		a.service = "blob"
	case "list_files", "read_file":
		a.service = "file"
	case "peek_messages":
		a.service = "queue"
	case "query_entities":
		a.service = "table"
	default:
		return "bad_input"
	}
	if a.mutable != oneOf(a.op, "upload_blob", "delete_blob") {
		if a.mutable {
			return "is_a_read"
		}
		return "not_a_read"
	}
	m := a.args
	a.entity = field(m, a.storageKey())
	if a.service == "table" {
		if !tableName.MatchString(a.entity) {
			return "bad_input"
		}
	} else if !(a.service == "blob" && oneOf(a.entity, "$root", "$logs", "$web")) && (!dnsLabel.MatchString(a.entity) || len(a.entity) < 3 || strings.Contains(a.entity, "--")) {
		return "bad_input"
	}
	if r := a.ownerID("account", storageType, accountName, a.storageChild()); r != "" {
		return r
	}
	if oneOf(a.op, "read_blob", "upload_blob", "delete_blob", "read_file", "list_files") {
		v := a.storageItem()
		if v != "" || a.op != "list_files" {
			if len(v) > 1024 || controls.MatchString(v) || strings.Contains(v, "\\") || strings.HasSuffix(v, ".") || a.op == "read_file" && strings.HasSuffix(str(m["path"]), "/") {
				return "bad_input"
			}
			for _, part := range strings.Split(v, "/") {
				if oneOf(part, "", ".", "..") {
					return "bad_input"
				}
			}
			if !a.mutable && a.op != "list_files" && confidential.MatchString(v) {
				return "object_not_allowed"
			}
		}
	}
	if oneOf(a.op, "list_blobs", "list_files", "query_entities") && !inRange(m, "limit", 1, a.MaxItems) {
		return "bad_input"
	}
	switch a.op {
	case "list_blobs":
		if m["delimiter"] == nil {
			m["delimiter"] = "/"
		}
		if len(str(m["delimiter"])) > 8 || len(str(m["prefix"])) > 1024 || controls.MatchString(str(m["prefix"])+str(m["delimiter"])) {
			return "bad_input"
		}
	case "read_blob", "read_file":
		if !inRange(m, "offset", 0, math.MaxInt-262144) || !inRange(m, "maxBytes", 1, 256<<10) {
			return "bad_input"
		}
	case "peek_messages":
		if !inRange(m, "count", 1, 32) || !inRange(m, "maxBytes", 1, 64<<10) {
			return "bad_input"
		}
		a.limit = number(m["count"], 10)
	case "query_entities":
		if len(str(m["filter"])) > 2048 || controls.MatchString(str(m["filter"])) || len(list(m["select"])) > 50 {
			return "bad_input"
		}
		for _, v := range list(m["select"]) {
			if !property.MatchString(str(v)) {
				return "bad_input"
			}
		}
	case "upload_blob":
		text, ok := m["content"].(string)
		if !ok {
			return "bad_input"
		}
		if len(text) > 1<<20 || a.limits.MaxRequestBytes > 0 && int64(len(text)) > a.limits.MaxRequestBytes {
			return "request_too_large"
		}
		typ := choose(field(m, "contentType"), "text/plain; charset=utf-8")
		if !contentType.MatchString(typ) || controls.MatchString(typ) {
			return "bad_input"
		}
		m["contentType"] = typ
	}
	a.facts = obj{"azure.storage.action": a.op, "azure.storage.account": a.owner, "azure.subscription": a.sub}
	return ""
}

func (a *action) storageChange() (string, map[string]string, []byte) {
	h := map[string]string{"x-ms-version": storageVersion}
	if a.op == "delete_blob" {
		if boolean(a.args["deleteSnapshots"]) {
			h["x-ms-delete-snapshots"] = "include"
		}
		return "DELETE", h, nil
	}
	h["Content-Type"] = field(a.args, "contentType")
	h["x-ms-blob-type"] = "BlockBlob"
	if !boolean(a.args["overwrite"]) {
		h["If-None-Match"] = "*"
	}
	return "PUT", h, []byte(str(a.args["content"]))
}

func (a *action) storagePreview(p *gpp.ActionPreview) {
	method, h, body := a.storageChange()
	p.Kind, p.Language = "HTTP", "http"
	p.Text = method + " " + a.storageURL() + "\nAuthorization: Bearer ‹masked›"
	for _, key := range []string{"x-ms-version", "x-ms-blob-type", "Content-Type", "If-None-Match", "x-ms-delete-snapshots"} {
		if h[key] != "" {
			p.Text += "\n" + key + ": " + h[key]
		}
	}
	if body != nil {
		p.Text += "\n\n" + string(body)
		p.Fields = append(p.Fields, gpp.ActionField{Label: "Size", Value: fmt.Sprintf("%d bytes", len(body))}, gpp.ActionField{Label: "SHA-256", Value: fmt.Sprintf("%x", sha256.Sum256(body))})
	}
}

func (a *action) runStorage() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	item, e := a.lookup(storageType, storageAPI, a.storageChild())
	if e != nil {
		return empty, e
	}
	endpoints := object(at(item, "properties", "primaryEndpoints"))
	if endpoints != nil && !endpoint(field(endpoints, a.service), a.owner+"."+a.service+"."+a.storage) {
		return empty, errTarget
	}
	if e := a.quota(a.sub, "Azure Storage", 300); e != nil {
		return empty, e
	}
	out := obj{"provider": "azure", "action": a.op, "account": a.path.path, "location": a.location, a.storageKey(): a.entity, "notes": []string{}}
	u := a.storageURL()
	if a.mutable {
		method, h, body := a.storageChange()
		r, err := a.http(azureauth.Storage, method, u, h, body, 64<<10)
		if err != nil {
			return empty, err
		}
		if !r.ok() {
			return empty, errAPI
		}
		out["blob"], out["status"] = a.storageItem(), r.status
		if body != nil {
			out["bytes"] = len(body)
		}
		if etag := r.headers.Get("ETag"); etag != "" {
			out["etag"] = etag
		}
		return a.result(out, ""), nil
	}
	h := map[string]string{"x-ms-version": storageVersion}
	if a.service == "file" {
		h["x-ms-file-request-intent"] = "backup"
	}
	if a.op == "read_file" || a.op == "read_blob" {
		return a.readText(out, u, h)
	}
	token, e := a.open("azure.storage")
	if e != nil {
		return empty, e
	}
	if a.service == "table" {
		return a.entities(out, u, token)
	}
	q := url.Values{}
	if a.op == "peek_messages" {
		meta, err := a.http(azureauth.Storage, "GET", u+"?comp=metadata", h, nil, 0)
		if err != nil || !meta.ok() {
			return empty, errAPI
		}
		if n := number(meta.headers.Get("x-ms-approximate-messages-count"), -1); n >= 0 {
			out["approximateMessages"] = n
		}
		u += "/messages"
		q.Set("peekonly", "true")
		q.Set("numofmessages", strconv.Itoa(a.limit))
	} else {
		kind := "container"
		if a.service == "file" {
			kind = "directory"
			out["path"] = a.storageItem()
		} else {
			for _, k := range []string{"prefix", "delimiter"} {
				if v := str(a.args[k]); v != "" {
					q.Set(k, v)
				}
			}
			if q.Get("prefix") != "" {
				out["prefix"] = q.Get("prefix")
			}
		}
		q.Set("comp", "list")
		q.Set("restype", kind)
		q.Set("maxresults", strconv.Itoa(a.limit))
		if token != "" {
			q.Set("marker", token)
		}
	}
	h["Accept"] = "application/xml"
	r, e := a.http(azureauth.Storage, "GET", u+"?"+q.Encode(), h, nil, 4<<20)
	if e != nil || !r.ok() || r.cut {
		return empty, errAPI
	}
	return a.storageXML(out, r.body)
}
func (a *action) entities(out obj, u, token string) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	h := map[string]string{"x-ms-version": tableVersion, "Accept": "application/json;odata=fullmetadata", "DataServiceVersion": "3.0;NetFx", "MaxDataServiceVersion": "3.0;NetFx"}
	q := url.Values{"$top": {strconv.Itoa(a.limit)}}
	if v := field(a.args, "filter"); v != "" {
		q.Set("$filter", v)
	}
	if v := stringsOf(a.args["select"]); len(v) > 0 {
		q.Set("$select", strings.Join(v, ","))
	}
	if token != "" {
		t := object(decode([]byte(token)))
		if t == nil {
			return empty, errCursor
		}
		for k, name := range map[string]string{"pk": "NextPartitionKey", "rk": "NextRowKey"} {
			if t[k] != nil {
				q.Set(name, str(t[k]))
			}
		}
	}
	r, e := a.http(azureauth.Storage, "GET", u+"?"+q.Encode(), h, nil, 4<<20)
	if e != nil {
		return empty, e
	}
	body, e := r.json()
	if e != nil {
		return empty, e
	}
	items := list(body["value"])
	out["masked"] = redact(a.ctx, items, "")
	var next any
	if key := r.headers.Get("x-ms-continuation-NextPartitionKey"); key != "" {
		cursor := obj{"pk": key}
		if row := r.headers.Get("x-ms-continuation-NextRowKey"); row != "" {
			cursor["rk"] = row
		}
		next, e = a.seal("azure.storage", string(raw(cursor)))
		if e != nil {
			return empty, e
		}
	}
	return a.page(out, "entities", items, next, ""), nil
}

func binary(text string) bool {
	n := 0
	for _, r := range text {
		if r == 0 {
			return true
		}
		if r < 32 && !strings.ContainsRune("\n\r\t\f", r) {
			n++
		}
	}
	return n*100 > len(text)
}
func whole(data []byte, n int) string {
	b := data[:min(len(data), n)]
	if len(b) > 0 {
		i := len(b) - 1
		for i > 0 && !utf8.RuneStart(b[i]) {
			i--
		}
		if !utf8.FullRune(b[i:]) {
			b = b[:i]
		}
	}
	return string(b)
}
func (a *action) readText(out obj, u string, h map[string]string) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	head, e := a.http(azureauth.Storage, "HEAD", u, h, nil, 0)
	if e != nil || !head.ok() {
		return empty, errAPI
	}
	typ := head.headers.Get("Content-Type")
	base, _, _ := strings.Cut(strings.ToLower(typ), ";")
	item := a.storageItem()
	if !textType.MatchString(base) && !(oneOf(base, "", "application/octet-stream", "binary/octet-stream") && textPath.MatchString(item)) {
		return empty, errInput
	}
	size := number(head.headers.Get("Content-Length"), -1)
	off := number(a.args["offset"], 0)
	if size > 0 && off >= size {
		return empty, errInput
	}
	n := min(number(a.args["maxBytes"], 64<<10), max(1024, (a.budget()-4096)/2))
	if size >= 0 {
		n = max(0, min(n, size-off))
	}
	content := ""
	if n > 0 {
		h["x-ms-range"] = fmt.Sprintf("bytes=%d-%d", off, off+n-1)
		r, e := a.http(azureauth.Storage, "GET", u, h, nil, int64(n))
		if e != nil || !r.ok() {
			return empty, errAPI
		}
		content = whole(r.body, n)
		if binary(content) {
			return empty, errInput
		}
	}
	if a.service == "blob" {
		out["blob"] = item
		if t := head.headers.Get("x-ms-blob-type"); t != "" {
			out["blobType"] = t
		}
	} else {
		out["path"] = item
	}
	if modified := head.headers.Get("Last-Modified"); modified != "" {
		out["lastModified"] = modified
	}
	out["contentType"], out["size"], out["offset"], out["bytes"], out["text"] = typ, size, off, len(content), content
	next := off + len(content)
	more := next < size || size < 0 && len(content) == n && n > 0
	out["truncated"] = more
	if more {
		out["nextOffset"] = next
	}
	return a.result(out, ""), nil
}

type storedItem struct {
	Name        string
	Size        string `xml:"Properties>Content-Length"`
	ContentType string `xml:"Properties>Content-Type"`
	Modified    string `xml:"Properties>Last-Modified"`
	Kind        string `xml:"Properties>BlobType"`
	Tier        string `xml:"Properties>AccessTier"`
}
type storageList struct {
	NextMarker  string
	Blobs       []storedItem                                                                           `xml:"Blobs>Blob"`
	Prefixes    []string                                                                               `xml:"Blobs>BlobPrefix>Name"`
	Files       []storedItem                                                                           `xml:"Entries>File"`
	Directories []string                                                                               `xml:"Entries>Directory>Name"`
	Messages    []struct{ MessageId, MessageText, InsertionTime, ExpirationTime, DequeueCount string } `xml:"QueueMessage"`
}

func (a *action) storageXML(out obj, body []byte) (gpp.ToolResult, error) {
	var data storageList
	if xml.Unmarshal(body, &data) != nil {
		return gpp.ToolResult{}, errAPI
	}
	rows := []any{}
	key := "blobs"
	if a.service == "queue" {
		key = "messages"
		out["notes"] = []string{"Peeked without dequeuing. Messages remain visible."}
		for _, m := range data.Messages {
			text, enc := m.MessageText, "text"
			if b, e := base64.StdEncoding.DecodeString(text); text != "" && e == nil && utf8.Valid(b) && !binary(string(b)) {
				text = string(b)
				enc = "base64"
			}
			shown := whole([]byte(text), number(a.args["maxBytes"], 4096))
			row := obj{"messageId": m.MessageId, "encoding": enc, "text": shown, "truncated": shown != text}
			if m.InsertionTime != "" {
				row["insertionTime"] = m.InsertionTime
			}
			if m.ExpirationTime != "" {
				row["expirationTime"] = m.ExpirationTime
			}
			if m.DequeueCount != "" {
				row["dequeueCount"] = number(m.DequeueCount, 0)
			}
			rows = append(rows, row)
		}
	} else {
		items := data.Blobs
		if a.service == "file" {
			key = "files"
			items = data.Files
			out["directories"] = append([]string{}, data.Directories...)
		} else {
			out["prefixes"] = append([]string{}, data.Prefixes...)
		}
		for _, item := range items {
			row := obj{"name": item.Name}
			if item.Size != "" {
				row["size"] = number(item.Size, 0)
			}
			for k, v := range map[string]string{"contentType": item.ContentType, "blobType": item.Kind, "lastModified": item.Modified, "accessTier": item.Tier} {
				if v != "" {
					row[k] = v
				}
			}
			rows = append(rows, row)
		}
	}
	next, e := a.seal("azure.storage", data.NextMarker)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	return a.page(out, key, rows, next, ""), nil
}
