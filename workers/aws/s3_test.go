package aws

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestS3(t *testing.T) {
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}}
	f := setup(t, "s3", m)
	data := "aé!"
	writes := 0
	f.s.Mask = func(_ context.Context, b json.RawMessage) (json.RawMessage, error) {
		if strings.Contains(string(b), "private") {
			return raw("masked"), nil
		}
		return b, nil
	}
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if !strings.Contains(q.Header.Get("Authorization"), "/eu-west-1/s3/aws4_request") {
			t.Fatal("not signed")
		}
		if q.URL.Host == "s3.eu-west-1.amazonaws.com" {
			if q.URL.Query().Get("bucket-region") != "eu-west-1" {
				t.Fatal(q.URL)
			}
			return reply("<ListAllMyBucketsResult><Buckets><Bucket><Name>events</Name></Bucket><Bucket><Name>logs</Name></Bucket></Buckets></ListAllMyBucketsResult>"), nil
		}
		if q.URL.Host != "events.s3.eu-west-1.amazonaws.com" || q.Header.Get("x-amz-expected-bucket-owner") != "123456789012" {
			t.Fatal("owner or host mismatch")
		}
		v := q.URL.Query()
		switch q.Method {
		case "HEAD":
			a := reply("")
			a.Header.Set("Content-Type", "text/plain")
			a.Header.Set("Content-Length", "4")
			a.Header.Set("ETag", `"abc"`)
			a.Header.Set("X-Amz-Meta-Token", "private")
			return a, nil
		case "GET":
			switch {
			case v.Has("versioning"):
				return reply("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"), nil
			case v.Has("location"):
				return reply("<LocationConstraint>eu-west-1</LocationConstraint>"), nil
			case v.Has("cors"):
				return reply("<CORSConfiguration><CORSRule><AllowedHeader>X</AllowedHeader><MaxAgeSeconds>10</MaxAgeSeconds></CORSRule></CORSConfiguration>"), nil
			case v.Has("tagging"):
				return reply("<Tagging><TagSet><Tag><Key>secret</Key><Value>private</Value></Tag></TagSet></Tagging>"), nil
			case v.Has("list-type"):
				return reply("<ListBucketResult><EncodingType>url</EncodingType><Contents><Key>k%20a%2Bb</Key><Size>1</Size></Contents><CommonPrefixes><Prefix>folder/</Prefix></CommonPrefixes></ListBucketResult>"), nil
			case v.Has("versions"):
				return reply("<ListVersionsResult><DeleteMarker><Key>k</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest></DeleteMarker><Version><Key>k</Key><VersionId>v1</VersionId></Version></ListVersionsResult>"), nil
			default:
				if q.Header.Get("If-Match") != `"abc"` {
					t.Fatal("missing ETag")
				}
				return reply(data), nil
			}
		case "PUT":
			writes++
			if source := q.Header.Get("X-Amz-Copy-Source"); source != "" {
				if source != "events/k%20a%2Bb" || q.Header.Get("x-amz-source-expected-bucket-owner") != "123456789012" {
					t.Fatal(source)
				}
				return reply("<CopyObjectResult><ETag>new</ETag></CopyObjectResult>"), nil
			}
			if v.Has("tagging") {
				if q.Header.Get("Content-MD5") == "" {
					t.Fatal("tagging integrity")
				}
			} else if q.URL.EscapedPath() != "/folder/a%20b%2B%25.txt" || q.Header.Get("If-None-Match") != "*" {
				t.Fatal(q.URL)
			}
			return reply(""), nil
		case "DELETE":
			writes++
			return reply(""), nil
		case "POST":
			writes++
			body, _ := io.ReadAll(q.Body)
			if !v.Has("delete") || !strings.Contains(string(body), "<Key>a&amp;b</Key>") || q.Header.Get("Content-MD5") == "" {
				t.Fatal("invalid XML")
			}
			return reply("<DeleteResult><Deleted><Key>a&amp;b</Key></Deleted><Error><Key>other</Key><Code>AccessDenied</Code></Error></DeleteResult>"), nil
		}
		t.Fatal("unexpected method")
		return nil, nil
	}
	bucket := obj{"bucket": "events"}
	key := obj{"bucket": "events", "key": "data.txt"}
	pos := f.run("list_buckets", obj{"limit": 1})["nextCursor"]
	if pos == nil || f.run("list_buckets", obj{"limit": 1, "cursor": pos})["count"] != float64(1) {
		t.Fatal(pos)
	}
	if got := f.run("get_bucket", obj{"bucket": "events", "sections": []string{"location", "versioning", "cors"}}); object(got["versioning"])["status"] != "Enabled" || len(array(object(got["cors"])["rules"])) != 1 {
		t.Fatal(got)
	}
	if got := f.run("list_objects", bucket); object(array(got["objects"])[0])["key"] != "k a+b" {
		t.Fatal(got)
	}
	if got := f.run("list_object_versions", bucket); object(array(got["versions"])[0])["deleteMarker"] != true {
		t.Fatal(got)
	}
	if got := f.run("head_object", key); object(got["metadata"])["token"] != "‹masked›" {
		t.Fatal(got)
	}
	if got := f.run("get_object_tags", key); object(got["tags"])["secret"] != "‹masked›" {
		t.Fatal(got)
	}
	if got := f.run("read_object", obj{"bucket": "events", "key": "data.txt", "maxBytes": 2}); got["nextOffset"] != float64(1) || got["text"] != "a" {
		t.Fatal(got)
	}
	if got := f.run("read_object", obj{"bucket": "events", "key": "data.txt", "format": "base64"}); got["base64"] != "YcOpIQ==" {
		t.Fatal(got)
	}
	data = "priv"
	f.s.Mask = func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return raw("masked"), nil }
	f.reject(f.params("read_object", obj{"bucket": "events", "key": "data.txt", "format": "base64"}))
	changes := map[string]obj{
		"put_object":      {"bucket": "events", "key": "folder/a b+%.txt", "content": "Hello", "overwrite": false},
		"put_object_tags": {"bucket": "events", "key": "data.txt", "tags": obj{"source": "service"}},
		"copy_object":     {"sourceBucket": "events", "sourceKey": "k a+b", "bucket": "events", "key": "data.txt"},
		"delete_object":   key,
		"delete_objects":  {"bucket": "events", "keys": []string{"a&b", "other", "missing"}},
	}
	for op, args := range changes {
		p := f.params(op, args)
		if f.reference != nil {
			x := gpp.DescribeActionParams{Generation: p.Generation, Call: gpp.ToolCall{Tool: p.Tool, CallID: p.CallID, Arguments: p.Arguments, Connection: f.c.Name}, Connection: f.c}
			v, e := f.reference.DescribeAction(t.Context(), x)
			if e != nil {
				t.Fatal(e)
			}
			var want, got obj
			_ = decode(v.Payload, &want)
			_ = decode(f.d.Preview(x).Payload, &got)
			if !reflect.DeepEqual(want, got) {
				t.Errorf("%s JVM %v Go %v", op, want, got)
			}
		}
		got := f.run(op, args)
		if got["changed"] != true {
			t.Fatal(got)
		}
		if op == "delete_objects" && (got["errorCount"] != float64(1) || len(array(got["unreported"])) != 1) {
			t.Fatal(got)
		}
	}
	p := f.approve(f.params("put_object", changes["put_object"]))
	changes["put_object"]["content"] = "modified"
	p.Arguments = raw(changes["put_object"])
	f.reject(p)
	if writes != 5 {
		t.Fatal(writes)
	}
	if got := f.d.Suggest(t.Context(), f.s, gpp.SuggestParams{Connection: f.c, Scope: gpp.SuggestScopeService}); len(got.Fields["/buckets"].Options) != 2 {
		t.Fatal(got)
	}
	f.check()
	for _, k := range []string{"a/../b", ".env", "aws/credentials", "token.key"} {
		if f.classify(f.params("read_object", obj{"bucket": "events", "key": k})).Kind != gpp.ClassificationDeny {
			t.Fatal(k)
		}
	}
}
func TestS3Compatible(t *testing.T) {
	m := obj{"region": "auto", "endpoint": "https://one.r2.cloudflarestorage.com/path", "credentials": obj{"source": "accessKey", "accessKeyId": "fixture"}, "buckets": []string{"app-*"}}
	f := setup(t, "s3", m)
	f.s.DoAWS = func(*http.Request) (*http.Response, error) {
		t.Fatal("sent custom credentials to STS")
		return nil, nil
	}
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if q.URL.String() != "https://one.r2.cloudflarestorage.com/path/app-logs/a.txt" || !strings.Contains(q.Header.Get("Authorization"), "/auto/s3/aws4_request") {
			t.Fatal(q.URL)
		}
		return reply(""), nil
	}
	f.run("head_object", obj{"bucket": "app-logs", "key": "a.txt"})
	f.reject(f.params("head_object", obj{"bucket": "private", "key": "a.txt"}))
	if got := f.d.Suggest(t.Context(), f.s, gpp.SuggestParams{Connection: f.c}); got.Fields["/region"].Value != "auto" {
		t.Fatal(got)
	}
	m["endpoint"] = "https://s3.eu-west-1.amazonaws.com"
	f.c.Config = raw(m)
	f.reject(f.params("head_object", obj{"bucket": "app-logs", "key": "a.txt"}))
}
