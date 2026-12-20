package aws

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// s3OwnerFake answers HEAD and copy requests and checks the expected owner of every bucket.
func s3OwnerFake(t *testing.T, owners map[string]string, copies *int) func(*http.Request) (*http.Response, error) {
	return func(q *http.Request) (*http.Response, error) {
		want, ok := owners[q.URL.Host]
		if !ok || q.Header.Get("X-Amz-Expected-Bucket-Owner") != want {
			t.Fatalf("%s: expected owner %q", q.URL.Host, q.Header.Get("X-Amz-Expected-Bucket-Owner"))
		}
		if q.Header.Get("X-Amz-Copy-Source") != "" {
			*copies++
			if got := q.Header.Get("X-Amz-Source-Expected-Bucket-Owner"); got != owners["source"] {
				t.Fatalf("source owner %q", got)
			}
			return reply("<CopyObjectResult><ETag>new</ETag></CopyObjectResult>"), nil
		}
		if q.Method != "HEAD" {
			t.Fatal(q.Method, q.URL)
		}
		a := reply("")
		a.Header.Set("Content-Length", "4")
		a.Header.Set("ETag", `"abc"`)
		return a, nil
	}
}

// ownerSetup starts a fixture whose connection keeps no account from other tests and counts
// the STS calls.
func ownerSetup(t *testing.T, config obj) (*fixture, *int) {
	t.Helper()
	f := setup(t, "s3", config)
	f.c.ID = t.Name()
	f.s.Mask = func(_ context.Context, b json.RawMessage) (json.RawMessage, error) { return b, nil }
	sts, calls := f.s.DoAWS, 0
	f.s.DoAWS = func(q *http.Request) (*http.Response, error) { calls++; return sts(q) }
	return f, &calls
}

// A pattern matches names anyone can create: requests to such buckets name the account
// that must own them, the credentials' own one unless the entry writes another.
func TestS3ExpectedOwnerForPatterns(t *testing.T) {
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}, "buckets": []string{"acme-*", "acme-data"}}
	f, calls := ownerSetup(t, m)
	copies := 0
	f.s.Do = s3OwnerFake(t, map[string]string{"acme-exfil.s3.eu-west-1.amazonaws.com": "123456789012", "acme-data.s3.eu-west-1.amazonaws.com": "123456789012", "source": "123456789012"}, &copies)
	f.run("head_object", obj{"bucket": "acme-exfil", "key": "a.txt"})
	f.run("head_object", obj{"bucket": "acme-data", "key": "a.txt"})
	f.run("copy_object", obj{"bucket": "acme-data", "key": "b.txt", "sourceBucket": "acme-exfil", "sourceKey": "a.txt"})
	if copies != 1 {
		t.Fatal(copies)
	}
	// Every call opens its own backend; the account is asked for once per connection version.
	if *calls != 1 {
		t.Fatal("STS calls", *calls)
	}
	f.c.Version++
	f.run("head_object", obj{"bucket": "acme-data", "key": "a.txt"})
	if *calls != 2 {
		t.Fatal("STS calls after a new version", *calls)
	}
}

// "name@account" lists a bucket of another account; an exact name decides before a pattern.
func TestS3BucketOwnersInList(t *testing.T) {
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}, "buckets": []string{"partner-*@210987654321", "partner-own", "acme-*", "open-data@any"}}
	f, calls := ownerSetup(t, m)
	f.reference = nil // the reference connector reads no owners in the bucket list
	copies := 0
	f.s.Do = s3OwnerFake(t, map[string]string{"partner-data.s3.eu-west-1.amazonaws.com": "210987654321", "partner-own.s3.eu-west-1.amazonaws.com": "123456789012", "acme-reports.s3.eu-west-1.amazonaws.com": "123456789012", "open-data.s3.eu-west-1.amazonaws.com": "", "source": "210987654321"}, &copies)
	f.run("head_object", obj{"bucket": "partner-data", "key": "a.txt"})
	f.run("head_object", obj{"bucket": "open-data", "key": "a.txt"}) // "@any": no owner is expected
	if *calls != 0 {
		t.Fatal("asked STS for an owner the list names", *calls)
	}
	f.run("head_object", obj{"bucket": "partner-own", "key": "a.txt"})
	f.run("copy_object", obj{"bucket": "acme-reports", "key": "b.txt", "sourceBucket": "partner-data", "sourceKey": "a.txt"})
	if copies != 1 {
		t.Fatal(copies)
	}
	res, e := f.d.Describe(t.Context(), f.s, gpp.DescribeConnectionParams{Connection: f.c})
	if e != nil || !strings.Contains(string(res.Value), `"partner-*@210987654321"`) || !strings.Contains(string(res.Value), `"open-data@any"`) || !strings.Contains(string(res.Value), "bucketOwners") {
		t.Fatal(e, string(res.Value))
	}
	for _, bad := range [][]string{
		{"acme-*@12345"},
		{"acme-*@210987654321@123456789012"},
		{"acme-*@any"},
		{"acme-data", "acme-data@210987654321"},
		{"acme-*", "acme-*@210987654321"},
		{"acme-*", "acme-rep*@210987654321"},
		{"acme-*-logs", "*-logs@210987654321"},
	} {
		c := obj{"region": "eu-west-1", "credentials": m["credentials"], "buckets": bad}
		f.c.Config = raw(c)
		f.reject(f.params("head_object", obj{"bucket": "acme-data", "key": "a.txt"}))
	}
	// Other storage has no AWS accounts.
	f.c.Config = raw(obj{"region": "auto", "endpoint": "https://storage.example.test", "credentials": obj{"source": "accessKey", "accessKeyId": "fixture"}, "buckets": []string{"acme-*@210987654321"}})
	f.reject(f.params("head_object", obj{"bucket": "acme-data", "key": "a.txt"}))
	// Patterns that cannot match one name may name different owners.
	f.c.Config = raw(obj{"region": "eu-west-1", "credentials": m["credentials"], "buckets": []string{"acme-*@210987654321", "beta-*", "acme-own"}})
	f.s.Do = s3OwnerFake(t, map[string]string{"acme-x.s3.eu-west-1.amazonaws.com": "210987654321", "beta-x.s3.eu-west-1.amazonaws.com": "123456789012", "acme-own.s3.eu-west-1.amazonaws.com": "123456789012"}, &copies)
	for _, b := range []string{"acme-x", "beta-x", "acme-own"} {
		f.run("head_object", obj{"bucket": b, "key": "a.txt"})
	}
}

// With an assumed role the credentials' own account is the role's: no lookup is needed.
func TestS3OwnerOfAssumedRole(t *testing.T) {
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456", "roleArn": "arn:aws:iam::345678901234:role/reader"}, "buckets": []string{"acme-*"}}
	f, _ := ownerSetup(t, m)
	f.s.DoAWS = func(q *http.Request) (*http.Response, error) {
		if e := q.ParseForm(); e != nil || q.PostForm.Get("Action") != "AssumeRole" {
			t.Fatal("unexpected STS call", q.PostForm.Get("Action"))
		}
		const data = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIA1234567890123456</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/xml"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
	}
	copies := 0
	f.s.Do = s3OwnerFake(t, map[string]string{"acme-data.s3.eu-west-1.amazonaws.com": "345678901234"}, &copies)
	f.run("head_object", obj{"bucket": "acme-data", "key": "a.txt"})
}

// A kept account expires after an hour, as the reference connector's does.
func TestS3AccountKeptForAnHour(t *testing.T) {
	s := &s3{accountKey: t.Name()}
	lookups := 0
	lookup := func() (string, error) { lookups++; return "123456789012", nil }
	for range 2 {
		if a, e := s.ownAccount(lookup); e != nil || a != "123456789012" {
			t.Fatal(a, e)
		}
	}
	s3Accounts.Lock()
	known := s3Accounts.m[t.Name()]
	known.at = known.at.Add(-s3AccountTTL)
	s3Accounts.m[t.Name()] = known
	s3Accounts.Unlock()
	if _, e := s.ownAccount(lookup); e != nil || lookups != 2 {
		t.Fatal(lookups, e)
	}
}

// Two patterns match a common name exactly when their literal prefixes and suffixes agree.
func TestS3PatternOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"acme-*", "acme-rep*", true},
		{"acme-*", "*-logs", true},
		{"acme-*-logs", "*-logs", true},
		{"a*b*c", "a*d*c", true},
		{"*", "x-*", true},
		{"acme-*", "beta-*", false},
		{"acme-*-logs", "acme-*-data", false},
		{"acme-*", "acme-data", false}, // an exact name decides before a pattern
	} {
		if s3Overlap(c.a, c.b) != c.want || s3Overlap(c.b, c.a) != c.want {
			t.Error(c.a, c.b, c.want)
		}
	}
}

// Among the entries that match a bucket, the exact one decides, else the pattern with the
// longest literal prefix.
func TestS3OwnerOfPrefersTheMostSpecificEntry(t *testing.T) {
	s := &s3{buckets: []string{"acme-*", "acme-reports-*", "acme-reports-eu"}, owners: []string{"111111111111", "222222222222", ""}}
	for bucket, want := range map[string]string{"acme-x": "111111111111", "acme-reports-us": "222222222222", "acme-reports-eu": "", "other": ""} {
		if got := s.ownerOf(bucket); got != want {
			t.Error(bucket, got, want)
		}
	}
}

// A connection test finds the account, and the calls after it use that account.
func TestS3TestKeepsTheAccount(t *testing.T) {
	m := obj{"region": "eu-west-1", "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}, "buckets": []string{"acme-*"}}
	f, calls := ownerSetup(t, m)
	copies := 0
	heads := s3OwnerFake(t, map[string]string{"acme-data.s3.eu-west-1.amazonaws.com": "123456789012"}, &copies)
	f.s.Do = func(q *http.Request) (*http.Response, error) {
		if q.URL.Host == "s3.eu-west-1.amazonaws.com" {
			return reply("<ListAllMyBucketsResult><Buckets><Bucket><Name>acme-data</Name></Bucket></Buckets></ListAllMyBucketsResult>"), nil
		}
		return heads(q)
	}
	if v := f.d.Test(t.Context(), f.s, gpp.TestParams{Connection: f.c, Limits: testLimits}); !v.OK || *calls != 1 {
		t.Fatal(v.Error, *calls)
	}
	f.run("head_object", obj{"bucket": "acme-data", "key": "a.txt"})
	if *calls != 1 {
		t.Fatal("STS calls", *calls)
	}
}

// The kept accounts stay bounded, as the reference connector's do.
func TestS3AccountsStayBounded(t *testing.T) {
	for i := range 1002 {
		(&s3{accountKey: t.Name() + strconv.Itoa(i)}).remember("123456789012")
	}
	s3Accounts.Lock()
	n := len(s3Accounts.m)
	s3Accounts.Unlock()
	if n > 1001 {
		t.Fatal(n)
	}
}
