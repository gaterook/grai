package warehouses

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func awsFixture(t *testing.T, kind, service, target string, m obj, call func(string, obj) obj) *fixture {
	t.Helper()
	m["region"] = "eu-west-1"
	m["credentials"] = obj{"accessKeyId": "AKIA1234567890123456"}
	f := setup(t, kind, m)
	f.s.Taint = func(string) error { return nil }
	f.s.DoAWS = func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://sts.eu-west-1.amazonaws.com/" || req.FormValue("Action") != "GetCallerIdentity" {
			t.Fatal("wrong STS endpoint")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/xml"}}, Body: io.NopCloser(strings.NewReader(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/test</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))}, nil
	}
	f.s.Do = func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != service+".eu-west-1.amazonaws.com" || req.Method != "POST" || !strings.Contains(req.Header.Get("Authorization"), "/eu-west-1/"+service+"/aws4_request") {
			t.Fatal("unexpected unsigned operation")
		}
		op, ok := strings.CutPrefix(req.Header.Get("X-Amz-Target"), target+".")
		if !ok {
			t.Fatal(op)
		}
		b, _ := io.ReadAll(req.Body)
		var body obj
		if decode(b, &body) != nil {
			t.Fatal("invalid payload")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw(call(op, body)))))}, nil
	}
	handles := map[string]json.RawMessage{}
	f.s.Seal = func(_ context.Context, purpose string, b json.RawMessage, ttl int64) (string, error) {
		if strings.Contains(purpose, "_") || ttl != 86400 {
			t.Fatal("invalid cursor domain", purpose, ttl)
		}
		handles[purpose] = b
		return "abcd", nil
	}
	f.s.Open = func(_ context.Context, purpose, h string) (json.RawMessage, error) {
		if h != "abcd" {
			return nil, invalidCursor
		}
		return handles[purpose], nil
	}
	return f
}
