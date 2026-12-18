package aws

import (
	"cmp"
	"crypto/md5" // S3 requires Content-MD5 on tagging and DeleteObjects.
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

var (
	s3Tag         = regexp.MustCompile(`^[\p{L}\p{N} _.:/=+@-]*$`)
	s3ETag        = regexp.MustCompile(`^"?(?:[\x21\x23-\x7e]+)"?$`)
	s3HeaderName  = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,63}$")
	s3HeaderValue = regexp.MustCompile("^[ -~]*$")
	s3Media       = regexp.MustCompile(`(?i)^[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,127}( ?; ?[a-z0-9!#$&^_.+-]{1,64}=("[\x20-\x21\x23-\x7e]{0,64}"|[a-z0-9!#$&^_.+-]{1,64}))*$`)
	s3XML         = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;")
)

const s3XMLNS = ` xmlns="http://s3.amazonaws.com/doc/2006-03-01/"`

func s3Metadata(h http.Header, m any) error {
	meta := object(m)
	if m != nil && meta == nil {
		return invalid
	}
	size := 0
	for k, v := range meta {
		val, ok := v.(string)
		size += len(k) + len(val)
		if !ok || !s3HeaderName.MatchString(k) || len(val) > 1024 || val != strings.TrimSpace(val) || !s3HeaderValue.MatchString(val) || size > 2048 {
			return invalid
		}
		h.Set("X-Amz-Meta-"+k, val)
	}
	return nil
}
func s3XMLBody(q *s3Request, root, body string) {
	q.body = []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<" + root + s3XMLNS + ">\n" + body + "</" + root + ">\n")
	sum := md5.Sum(q.body)
	q.headers.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
	q.headers.Set("Content-Type", "application/xml")
}
func s3Tags(q *s3Request, m obj) error {
	if m == nil || len(m) > 10 {
		return invalid
	}
	var b strings.Builder
	b.WriteString("  <TagSet>\n")
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v, ok := m[k].(string)
		if !ok || k == "" || strings.HasPrefix(strings.ToLower(k), "aws:") || utf8.RuneCountInString(k) > 128 || utf8.RuneCountInString(v) > 256 || !s3Tag.MatchString(k) || !s3Tag.MatchString(v) || k != strings.TrimSpace(k) || v != strings.TrimSpace(v) {
			return invalid
		}
		b.WriteString("    <Tag><Key>" + s3XML.Replace(k) + "</Key><Value>" + s3XML.Replace(v) + "</Value></Tag>\n")
	}
	b.WriteString("  </TagSet>\n")
	s3XMLBody(q, "Tagging", b.String())
	return nil
}
func s3Upload(q *s3Request, m obj) error {
	content, text := m["content"].(string)
	encoded, binary := m["base64"].(string)
	if text == binary || m["content"] != nil && !text || m["base64"] != nil && !binary {
		return invalid
	}
	typ := get(m, "contentType")
	if binary {
		if len(encoded) > 6990508 {
			return invalid
		}
		b, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil || base64.StdEncoding.EncodeToString(b) != encoded {
			return invalid
		}
		q.body = b
		typ = cmp.Or(typ, "application/octet-stream")
	} else {
		typ = cmp.Or(typ, "text/plain; charset=utf-8")
		if !s3Text.MatchString(typ) || !slices.Contains([]string{"", "us-ascii", "utf-8"}, charset(typ)) {
			return invalid
		}
		q.body = []byte(content)
	}
	if len(typ) > 255 || !s3Media.MatchString(typ) || len(q.body) > 5<<20 {
		return invalid
	}
	q.headers.Set("Content-Type", typ)
	if e := s3Metadata(q.headers, m["metadata"]); e != nil {
		return e
	}
	overwrite, ok := m["overwrite"].(bool)
	if !ok {
		if m["overwrite"] != nil {
			return invalid
		}
		overwrite = true
	}
	if match := str(m["ifMatch"]); match != "" {
		if !overwrite || len(match) > 1024 || !s3ETag.MatchString(match) || strings.HasPrefix(match, "\"") != strings.HasSuffix(match, "\"") {
			return invalid
		}
		if !strings.HasPrefix(match, "\"") {
			match = "\"" + match + "\""
		}
		q.headers.Set("If-Match", match)
	} else if !overwrite {
		q.headers.Set("If-None-Match", "*")
	}
	return nil
}
func (s *s3) change(r *request, a action) (action, error) {
	m := r.args
	tool := r.tool
	var q s3Request
	operation := "delete"
	var keys []string
	write := tool == "s3_put_object" || tool == "s3_copy_object"
	if tool != "s3_delete_objects" && !validKey(s.key, write) {
		return action{}, invalid
	}
	src, srcKey, srcVersion := str(m["sourceBucket"]), str(m["sourceKey"]), str(m["sourceVersionId"])
	facts := obj{"bucket": s.bucket, "key": clip(s.key, 200)}
	switch tool {
	case "s3_put_object":
		q = s3Op("PUT", s.bucket, s.key, "")
		operation = "put"
		if e := s3Upload(&q, m); e != nil {
			return action{}, e
		}
		if m["base64"] != nil {
			facts["requiresHumanApproval"] = true
		}
	case "s3_copy_object":
		operation = "copy"
		q = s3Op("PUT", s.bucket, s.key, "")
		if !s.allowed(src) || !validKey(srcKey, false) || len(srcVersion) > 1024 || srcVersion != "" && !s3Version.MatchString(srcVersion) {
			return action{}, denied
		}
		typ := get(m, "contentType")
		replace := typ != "" || m["metadata"] != nil
		if !replace && src == s.bucket && s.key == srcKey && srcVersion == "" {
			return action{}, invalid
		}
		source := src + "/" + s3Path(srcKey)
		if srcVersion != "" {
			source += "?versionId=" + s3Escape(srcVersion)
		}
		q.headers.Set("X-Amz-Copy-Source", source)
		if replace {
			q.headers.Set("X-Amz-Metadata-Directive", "REPLACE")
			if typ != "" {
				if len(typ) > 255 || !s3Media.MatchString(typ) {
					return action{}, invalid
				}
				q.headers.Set("Content-Type", typ)
			}
			if e := s3Metadata(q.headers, m["metadata"]); e != nil {
				return action{}, e
			}
		}
		facts["sourceBucket"] = src
		facts["sourceKey"] = clip(srcKey, 200)
	case "s3_delete_object":
		q = s3Op("DELETE", s.bucket, s.key, s.version)
	case "s3_put_object_tags":
		operation = "tag"
		q = s3Op("PUT", s.bucket, s.key, s.version)
		q.params.Set("tagging", "")
		if e := s3Tags(&q, object(m["tags"])); e != nil {
			return action{}, e
		}
		facts["tags"] = len(object(m["tags"]))
	case "s3_delete_objects":
		q = s3Op("POST", s.bucket, "", "")
		q.params.Set("delete", "")
		keys = texts(m["keys"])
		if len(keys) < 1 || len(keys) > 100 || len(keys) != len(array(m["keys"])) {
			return action{}, invalid
		}
		var b strings.Builder
		for _, k := range keys {
			if !validKey(k, false) || strings.ContainsAny(k, "\ufffe\uffff") {
				return action{}, invalid
			}
			b.WriteString("  <Object><Key>" + s3XML.Replace(k) + "</Key></Object>\n")
		}
		s3XMLBody(&q, "Delete", b.String())
		delete(facts, "key")
		facts["keys"] = len(keys)
	default:
		return action{}, invalid
	}
	if r.limits.MaxRequestBytes > 0 && int64(len(q.body)) > r.limits.MaxRequestBytes {
		return action{}, worker.PublicError("The S3 request exceeds the endpoint's size limit.")
	}
	policy := s.writePolicy(r, operation, keys)
	facts["operation"] = operation
	a.mutation = true
	a.facts = facts
	p := &a.preview
	headers := obj{}
	uri := s.uri(q)
	hash := fmt.Sprintf("%x", sha256.Sum256(q.body))
	var view strings.Builder
	fmt.Fprintf(&view, "%s %s\n", q.method, uri)
	for _, k := range slices.Sorted(maps.Keys(q.headers)) {
		headers[strings.ToLower(k)] = q.headers.Get(k)
		fmt.Fprintf(&view, "%s: %s\n", k, q.headers.Get(k))
	}
	fmt.Fprintf(&view, "Authorization: ‹masked›\nContent-Length: %d\nX-Amz-Content-Sha256: %s\n", len(q.body), hash)
	if len(q.body) > 0 {
		view.WriteString("\n")
		if m["base64"] != nil {
			view.WriteString("Base64: " + str(m["base64"]))
		} else {
			view.Write(q.body)
		}
	}
	p.Payload = raw(obj{"tool": tool, "method": q.method, "url": uri, "headers": headers, "bodySha256": hash, "bodyBytes": len(q.body)})
	p.Kind = "HTTP"
	p.Language = "http"
	p.Text = view.String()
	p.Summary = operation + " " + s.bucket + "/" + clip(s.key, 100)
	p.AuditFacets = map[string]string{"bucket": s.bucket, "operation": operation}
	p.Fields = []gpp.ActionField{{Label: "Bucket", Value: s.bucket}}
	if len(keys) == 0 {
		p.Fields = append(p.Fields, gpp.ActionField{Label: "Key", Value: s.key})
		p.AuditFacets["key"] = clip(s.key, 200)
	} else {
		p.Summary = fmt.Sprintf("Delete %d objects from %s", len(keys), s.bucket)
		p.AuditFacets["keys"] = strconv.Itoa(len(keys))
	}
	if src != "" {
		p.Fields = append(p.Fields, gpp.ActionField{Label: "Source", Value: src + "/" + srcKey})
	}
	if s.version != "" {
		p.Fields = append(p.Fields, gpp.ActionField{Label: "Version", Value: s.version})
	}
	p.Impact = []gpp.ActionField{{Label: "Retries", Value: "None. A lost response leaves the outcome unknown."}}
	switch {
	case operation == "delete" && s.version != "":
		p.Warnings = []string{"Permanently deletes the selected version."}
	case operation == "delete":
		p.Warnings = []string{"Deletes the selected keys. Versioned buckets may retain earlier versions behind delete markers."}
	case operation == "tag":
		p.Warnings = []string{"Replaces the entire tag set."}
	case q.headers.Get("If-None-Match") == "*":
		p.Warnings = []string{"Creates a new object only if the key is absent."}
	default:
		p.Warnings = []string{"Replaces the destination object if it exists."}
	}
	if s.Spec.RoleARN == "" || s.NoPolicy {
		p.Warnings = append(p.Warnings, "The credentials' own permissions apply.")
	} else {
		p.Impact = append(p.Impact, gpp.ActionField{Label: "Session policy", Value: policy})
	}
	a.prepare = func(v *gpp.ActionPreview) error { s.prepare(r, v, keys); return nil }
	a.run = func() (gpp.ToolResult, error) {
		data, e := s.send(r, q, policy, 1<<20)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if e = data.err(); e != nil {
			return gpp.ToolResult{}, e
		}
		if len(keys) > 0 {
			return s.deleted(data, keys)
		}
		out := obj{"operation": operation, "bucket": s.bucket, "key": s.key, "changed": true}
		etag := data.headers.Get("ETag")
		if operation == "copy" {
			tree, e := data.tree()
			if e != nil || tree.name != "CopyObjectResult" {
				return gpp.ToolResult{}, awsauth.Unknown
			}
			etag = tree.get("ETag")
			put(out, "lastModified", tree.get("LastModified"))
		}
		put(out, "etag", etag)
		put(out, "versionId", data.headers.Get("x-amz-version-id"))
		if strings.EqualFold(data.headers.Get("x-amz-delete-marker"), "true") {
			out["deleteMarker"] = true
		}
		if operation == "tag" {
			out["tags"] = facts["tags"]
		}
		return result(out, p.Summary+" completed."), nil
	}
	return a, nil
}
func (s *s3) prepare(r *request, v *gpp.ActionPreview, keys []string) {
	add := func(k, value string) { v.Impact = append(v.Impact, gpp.ActionField{Label: k, Value: value}) }
	look := func(label, bucket, key, version string) {
		h, e := s.head(r, bucket, key, version)
		value := "Could not verify the current object."
		if e == nil {
			value = fmt.Sprintf("%d bytes, %s, ETag %s", sizeOf(h), h.Get("Content-Type"), h.Get("ETag"))
		}
		add(label, value)
	}
	if len(keys) > 0 {
		if config, e := s.setting(r, s3All[1]); e == nil {
			add("Versioning", cmp.Or(get(config, "status"), "Unknown"))
		}
		count, checked, total := 0, 0, 0
		for _, k := range keys {
			if r.remaining() < 2*time.Second || checked >= 100 {
				break
			}
			checked++
			if h, e := s.head(r, s.bucket, k, ""); e == nil {
				count++
				total += max(0, sizeOf(h))
			}
		}
		add("Objects", fmt.Sprintf("Confirmed %d of %d keys, %d bytes. Checked %d keys.", count, len(keys), total, checked))
		return
	}
	if r.tool == "s3_put_object_tags" {
		if before, e := s.tagData(r); e == nil {
			add("Tags now", string(raw(before["tags"])))
		} else {
			add("Tags now", "Could not read the current tags.")
		}
		add("Tags after", string(raw(r.args["tags"])))
		return
	}
	look("Destination", s.bucket, s.key, s.version)
	if r.tool == "s3_copy_object" {
		look("Source", str(r.args["sourceBucket"]), str(r.args["sourceKey"]), str(r.args["sourceVersionId"]))
	}
}
func (s *s3) deleted(data s3Response, keys []string) (gpp.ToolResult, error) {
	root, e := data.tree()
	if e != nil || root.name != "DeleteResult" {
		return gpp.ToolResult{}, awsauth.Unknown
	}
	deleted, failed := []obj{}, []obj{}
	seen := map[string]bool{}
	for _, n := range root.children {
		key := n.get("Key")
		if !slices.Contains(keys, key) || seen[key] {
			return gpp.ToolResult{}, awsauth.Unknown
		}
		m := obj{"key": key}
		switch n.name {
		case "Deleted":
			put(m, "versionId", n.get("VersionId"))
			put(m, "deleteMarkerVersionId", n.get("DeleteMarkerVersionId"))
			if strings.EqualFold(n.get("DeleteMarker"), "true") {
				m["deleteMarker"] = true
			}
			deleted = append(deleted, m)
		case "Error":
			put(m, "code", n.get("Code"))
			msg, _, _ := strings.Cut(n.get("Message"), "\n")
			put(m, "message", clip(msg, 300))
			failed = append(failed, m)
		default:
			continue
		}
		seen[key] = true
	}
	out := obj{"operation": "delete", "bucket": s.bucket, "deleted": deleted, "errors": failed, "deletedCount": len(deleted), "errorCount": len(failed), "changed": len(deleted) > 0}
	var missing []string
	for _, key := range keys {
		if !seen[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		out["unreported"] = missing
	}
	return result(out, fmt.Sprintf("Deleted %d of %d keys in %s.", len(deleted), len(keys), s.bucket)), nil
}
func (s *s3) writePolicy(r *request, op string, keys []string) string {
	if s.NoPolicy || s.Spec.RoleARN == "" {
		return ""
	}
	escape := strings.NewReplacer("*", "${*}", "?", "${?}", "$", "${$}")
	arn := s.arn(s.bucket) + "/"
	if len(keys) > 0 {
		var paths []string
		prefix := keys[0]
		for _, key := range keys {
			paths = append(paths, arn+escape.Replace(key))
			for !strings.HasPrefix(key, prefix) {
				_, n := utf8.DecodeLastRuneInString(prefix)
				prefix = prefix[:len(prefix)-n]
			}
		}
		policy := awsauth.Policy(awsauth.Allow("s3:DeleteObject", paths...))
		if len(policy) <= 2048 {
			return policy
		}
		policy = awsauth.Policy(awsauth.Allow("s3:DeleteObject", arn+escape.Replace(prefix)+"*"))
		if len(policy) <= 2048 {
			return policy
		}
		return awsauth.Policy(awsauth.Allow("s3:DeleteObject", arn+"*"))
	}
	policy := func(exact bool) string {
		objectARN := func(b, k string) string {
			if exact {
				return s.arn(b) + "/" + escape.Replace(k)
			}
			return s.arn(b) + "/*"
		}
		key := objectARN(s.bucket, s.key)
		switch op {
		case "put":
			return s3Policy(awsauth.Allow("s3:PutObject", key), s.kms(true))
		case "copy":
			get := "s3:GetObject s3:GetObjectTagging"
			if str(r.args["sourceVersionId"]) != "" {
				get += " s3:GetObjectVersion s3:GetObjectVersionTagging"
			}
			return s3Policy(awsauth.Allow(get, objectARN(str(r.args["sourceBucket"]), str(r.args["sourceKey"]))), awsauth.Allow("s3:PutObject s3:PutObjectTagging", key), s.kms(true))
		case "tag":
			action := "s3:PutObjectTagging"
			if s.version != "" {
				action += " s3:PutObjectVersionTagging"
			}
			return awsauth.Policy(awsauth.Allow(action, key))
		default:
			action := "s3:DeleteObject"
			if s.version != "" {
				action += " s3:DeleteObjectVersion"
			}
			return awsauth.Policy(awsauth.Allow(action, key))
		}
	}
	if p := policy(true); len(p) <= 2048 {
		return p
	}
	return policy(false)
}
