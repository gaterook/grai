package aws

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func (s *s3) bucketsPage(r *request, token, prefix string) ([]obj, string, error) {
	q := s3Op("GET", "", "", "")
	if !s.custom {
		q.params.Set("max-buckets", "1000")
		q.params.Set("bucket-region", s.region)
		if token != "" {
			q.params.Set("continuation-token", token)
		}
		if prefix != "" {
			q.params.Set("prefix", prefix)
		}
	}
	a, e := s.send(r, q, awsauth.Policy(awsauth.Allow("s3:ListAllMyBuckets")), 8<<20)
	if e != nil {
		return nil, "", e
	}
	if e = a.err(); e != nil {
		return nil, "", e
	}
	root, e := a.tree()
	if e != nil || root.name != "ListAllMyBucketsResult" {
		return nil, "", malformed
	}
	rows := []obj{}
	for _, n := range root.child("Buckets").children {
		if n.name != "Bucket" || n.get("Name") == "" {
			continue
		}
		m := obj{"name": n.get("Name")}
		put(m, "created", n.get("CreationDate"))
		put(m, "region", n.get("BucketRegion"))
		rows = append(rows, m)
	}
	next := ""
	if !s.custom {
		next = root.get("ContinuationToken")
	}
	return rows, next, nil
}
func (s *s3) listBuckets(r *request) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	prefix := str(r.args["prefix"])
	limit := integer(r.args["limit"], 100)
	if limit < 1 || limit > 1000 {
		return zero, invalid
	}
	pos, e := r.open(s3Cursor, "")
	if e != nil {
		return zero, e
	}
	token, after := get(object(pos), "token"), get(object(pos), "after")
	rows := []obj{}
	out := obj{}
	var next obj
pages:
	for range 10 {
		items, continuation, e := s.bucketsPage(r, token, prefix)
		if e != nil {
			return zero, e
		}
		for i, m := range items {
			name := str(m["name"])
			if after != "" {
				if name == after {
					after = ""
				}
				continue
			}
			if !strings.HasPrefix(name, prefix) || !s.allowed(name) {
				continue
			}
			rows = append(rows, m)
			if len(rows) == limit {
				if i+1 < len(items) {
					next = obj{"token": token, "after": name}
				} else if continuation != "" {
					next = obj{"token": continuation}
				}
				break pages
			}
		}
		if after != "" {
			return zero, invalidCursor
		}
		if continuation == "" {
			next = nil
			break
		}
		if token == continuation {
			return zero, malformed
		}
		next = obj{"token": continuation}
		token = continuation
		if r.remaining() < time.Second {
			break
		}
	}
	out["buckets"] = rows
	out["count"] = len(rows)
	if next != nil {
		if e = r.seal(out, s3Cursor, "", next); e != nil {
			return zero, e
		}
	}
	return result(out, fmt.Sprintf("%d visible buckets.", len(rows))), nil
}
func unescapeKey(key string, encoded bool) string {
	if encoded {
		if v, e := url.PathUnescape(key); e == nil && utf8.ValidString(v) {
			return v
		}
	}
	return key
}
func (s *s3) list(r *request, versions bool) (gpp.ToolResult, error) {
	var zero gpp.ToolResult
	limit := r.limit(100, 1000)
	binding := strconv.Itoa(limit)
	pos, e := r.open(s3Cursor, binding)
	if e != nil {
		return zero, e
	}
	p := object(pos)
	q := s3Op("GET", s.bucket, "", "")
	q.params.Set("max-keys", binding)
	q.params.Set("encoding-type", "url")
	prefix := str(r.args["prefix"])
	if prefix != "" {
		q.params.Set("prefix", prefix)
	}
	delimiter, ok := r.args["delimiter"].(string)
	if !ok {
		delimiter = "/"
	}
	rootName, action := "ListBucketResult", "s3:ListBucket"
	if versions {
		rootName, action = "ListVersionsResult", "s3:ListBucketVersions"
		q.params.Set("versions", "")
		if n := str(p["key"]); n != "" {
			q.params.Set("key-marker", n)
		}
		if n := str(p["version"]); n != "" {
			q.params.Set("version-id-marker", n)
		}
	} else {
		q.params.Set("list-type", "2")
		if delimiter != "" {
			q.params.Set("delimiter", delimiter)
		}
		if n := str(p["token"]); n != "" {
			q.params.Set("continuation-token", n)
		} else if after := str(r.args["startAfter"]); after != "" {
			q.params.Set("start-after", after)
		}
	}
	a, e := s.send(r, q, awsauth.Policy(awsauth.Allow(action, s.arn(s.bucket))), 8<<20)
	if e != nil {
		return zero, e
	}
	if e = a.err(); e != nil {
		return zero, e
	}
	root, e := a.tree()
	if e != nil || root.name != rootName {
		return zero, malformed
	}
	encoded := strings.EqualFold(root.get("EncodingType"), "url")
	more := strings.EqualFold(root.get("IsTruncated"), "true")
	entries := []obj{}
	for _, x := range root.children {
		if x.name == "CommonPrefixes" && !versions {
			entries = append(entries, obj{"prefix": unescapeKey(x.get("Prefix"), encoded)})
			continue
		}
		if versions && x.name != "Version" && x.name != "DeleteMarker" || !versions && x.name != "Contents" {
			continue
		}
		item := obj{"key": unescapeKey(x.get("Key"), encoded)}
		if versions {
			put(item, "versionId", x.get("VersionId"))
			item["isLatest"] = strings.EqualFold(x.get("IsLatest"), "true")
			item["deleteMarker"] = x.name == "DeleteMarker"
		}
		if n, e := strconv.ParseInt(x.get("Size"), 10, 64); e == nil && n >= 0 {
			item["size"] = n
		}
		put(item, "lastModified", x.get("LastModified"))
		put(item, "etag", x.get("ETag"))
		put(item, "storageClass", x.get("StorageClass"))
		entries = append(entries, item)
	}
	if !versions {
		name := func(m obj) string { return cmp.Or(str(m["prefix"]), str(m["key"])) }
		slices.SortStableFunc(entries, func(a, b obj) int { return strings.Compare(name(a), name(b)) })
	}
	skip := integer(p["skip"], 0)
	if skip < 0 || skip > len(entries) {
		return zero, invalidCursor
	}
	items := []obj{}
	prefixes := []string{}
	budget := s3Budget(r)
	count := 0
	var next obj
	cut := false
	for _, m := range entries[skip:] {
		budget -= len(raw(m)) + 1
		if count >= limit || budget < 0 && count > 0 {
			if p == nil {
				p = obj{}
			}
			p["skip"] = skip + count
			next = p
			cut = budget < 0
			break
		}
		if v, ok := m["prefix"]; ok {
			prefixes = append(prefixes, str(v))
		} else {
			items = append(items, m)
		}
		count++
	}
	if next == nil && more {
		if versions {
			if k := root.get("NextKeyMarker"); k != "" {
				next = obj{"key": unescapeKey(k, encoded), "version": root.get("NextVersionIdMarker")}
			}
		} else if t := root.get("NextContinuationToken"); t != "" {
			next = obj{"token": t}
		}
	}
	out := obj{"bucket": s.bucket, "prefix": prefix, "count": count}
	if versions {
		out["versions"] = items
	} else {
		out["delimiter"] = delimiter
		out["prefixes"] = prefixes
		out["objects"] = items
	}
	if next != nil {
		if e = r.seal(out, s3Cursor, binding, next); e != nil {
			return zero, e
		}
	}
	res := result(out, fmt.Sprintf("%d entries in %s.", count, s.bucket))
	if cut {
		res.Truncated = true
		res.TruncatedReason = "size_limit"
	}
	return res, nil
}
