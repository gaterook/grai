package logs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func cloudFixture(service, tool, args string, m obj) gpp.ExecuteParams {
	x := fixture(service, "https://example.org", tool, args)
	x.Tool = logPrefix(service) + "_" + tool
	x.Connection.Config = raw(m)
	x.Egress = gpp.EgressGrant{}
	return x
}
func watchFixture(op, args, api string) gpp.ExecuteParams {
	return cloudFixture("cloudwatch", op, args, obj{"region": "us-west-1", "searchApi": api, "credentials": obj{"accessKeyId": "AKIA1234567890123456"}, "logGroups": []string{"app"}})
}

func fakeHTTP(data string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}
}
func watchSession(t *testing.T, send func(string, obj) (obj, error)) worker.Session {
	s := (&handles{}).session(nil)
	s.Secret = func(_ context.Context, p string) (string, error) {
		if p != "/credentials/secretAccessKey" {
			t.Fatal(p)
		}
		return "test-secret", nil
	}
	s.Taint = func(string) error { return nil }
	s.Acquire = func(ctx context.Context, name string, limit int) (bool, error) {
		if !strings.HasPrefix(name, "aws:key-akia1234567890123456:us-west-1:") || limit < 60 || limit > 300 {
			t.Fatal(name, limit)
		}
		return true, nil
	}
	s.DoAWS = func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "sts.us-west-1.amazonaws.com" || r.FormValue("Action") != "GetCallerIdentity" {
			t.Fatal(r.URL)
		}
		resp := fakeHTTP(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/service</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		resp.Header = http.Header{"Content-Type": {"text/xml"}}
		return resp, nil
	}
	s.Do = func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://logs.us-west-1.amazonaws.com/" || r.Method != "POST" || !strings.Contains(r.Header.Get("Authorization"), "/us-west-1/logs/aws4_request") {
			t.Fatal("unexpected unsigned request")
		}
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		op, ok := strings.CutPrefix(r.Header.Get("X-Amz-Target"), "Logs_20140328.")
		if !ok {
			t.Fatal("invalid AWS target")
		}
		data, e := send(op, object(decode(b)))
		if e != nil {
			return nil, e
		}
		return fakeHTTP(string(raw(data))), nil
	}
	return s
}
func TestCloudWatch(t *testing.T) {
	d := workertest.Track(Drivers())["cloudwatch"]
	j := reference(t)
	if len(d.Tools) != 6 || !d.Quota {
		t.Fatal(d.Tools)
	}
	for _, tc := range []struct{ op, args, api, key string }{
		{"fields", "{" + window + "}", "insights", "names"},
		{"fields", `{"source":"app"}`, "insights", "names"},
		{"field_values", "{" + window + `,"field":"level"}`, "insights", "values"},
		{"field_values", "{" + window + `,"field":"level"}`, "filter", "reason"},
		{"search", "{" + window + `,"query":"WARN"}`, "filter", "entries"},
		{"search", "{" + window + `,"query":"filter @message like /WARN/"}`, "insights", "entries"},
		{"search", "{" + window + `,"query":"stats count(*) by bin(5m)"}`, "insights", "aggregate"},
		{"tail", `{"since":"-1m","wait":0}`, "insights", "nextCursor"},
		{"context", `{"timestamp":"2024-01-01T00:00:00Z","windowSeconds":5}`, "insights", "entries"},
		{"patterns", "{" + window + "}", "filter", "sampleSize"},
		{"patterns", "{" + window + "}", "insights", "patterns"},
	} {
		t.Run(tc.api+"-"+tc.op, func(t *testing.T) {
			x := watchFixture(tc.op, tc.args, tc.api)
			calls := 0
			query := ""
			s := watchSession(t, func(api string, m obj) (obj, error) {
				calls++
				switch api {
				case "StartQuery":
					if m["queryLanguage"] != "CWLI" || str(array(m["logGroupNames"])[0]) != "app" {
						t.Fatal(m)
					}
					query = str(m["queryString"])
					return obj{"queryId": "q"}, nil
				case "GetQueryResults":
					if m["queryId"] != "q" {
						t.Fatal(m)
					}
					row := []obj{{"field": "@timestamp", "value": "2024-01-01 00:00:01.000"}, {"field": "@message", "value": "WARN test"}, {"field": "@ptr", "value": "reference"}}
					switch {
					case strings.Contains(query, "pattern @message"):
						row = []obj{{"field": "@pattern", "value": "test <*>"}, {"field": "@sampleCount", "value": "4"}}
					case strings.Contains(query, "ispresent"):
						row = []obj{{"field": "level", "value": "WARN"}, {"field": "events", "value": "4"}}
					case strings.Contains(query, "stats"):
						row = []obj{{"field": "count", "value": "9"}}
					}
					return obj{"status": "Complete", "results": [][]obj{row}, "statistics": obj{"bytesScanned": 123.2}}, nil
				case "FilterLogEvents":
					if m["unmask"] != false || m["logGroupName"] != "app" {
						t.Fatal(m)
					}
					return obj{"events": []obj{{"timestamp": 1704067201000, "eventId": "1", "message": "WARN user 55"}}}, nil
				case "GetLogGroupFields":
					return obj{"logGroupFields": []obj{{"name": "message", "percent": 90}}}, nil
				default:
					t.Fatal(api)
					return nil, nil
				}
			})
			if tc.args == "{"+window+"}" && tc.op == "fields" || tc.key == "reason" {
				check(t, d, x, j, s, tc.key)
				if calls != 0 {
					t.Fatal("local discovery made an AWS call")
				}
			} else {
				check(t, d, x, nil, s, tc.key)
				if calls == 0 {
					t.Fatal("missing AWS operation")
				}
			}
			expected := calls
			calls = 0
			query = ""
			checkLegacyRoute(t, x, tc.op, s, tc.key)
			if calls != expected {
				t.Fatalf("legacy logs made %d requests, want %d", calls, expected)
			}
		})
	}
	x := watchFixture("search", "{}", "insights")
	s := watchSession(t, func(op string, m obj) (obj, error) {
		switch op {
		case "DescribeLogGroups":
			return obj{"logGroups": []obj{{"logGroupName": "app", "retentionInDays": 30}}}, nil
		case "FilterLogEvents", "StopQuery":
			return obj{}, nil
		case "StartQuery":
			return obj{"queryId": "id"}, nil
		default:
			t.Fatal(op)
			return nil, nil
		}
	})
	p := gpp.TestParams{Connection: x.Connection}
	if test := d.Test(t.Context(), s, p); !test.OK || len(test.Checks) != 4 {
		t.Fatal(test, test.Error)
	}
	if h := d.Health(t.Context(), s, p); h.State != "HEALTHY" {
		t.Fatal(h)
	}
	if v, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection, Object: "app"}); e != nil || object(decode(v.Value))["logGroup"] == nil {
		t.Fatal(e)
	}
	if v := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}); len(v.Fields["/logGroups"].Options) != 1 {
		t.Fatal(v)
	}
}
func TestWatchScopeQuotaAndCancellation(t *testing.T) {
	d := workertest.Track(Drivers())["cloudwatch"]
	for _, q := range []string{"SOURCE 'other'", "filter id in ( # comment\n SOURCE all)", "fields x | \u200bLOOKUP all", "fields x | unm\u200bask", "fields x | unmask"} {
		x := watchFixture("search", string(raw(obj{"query": q})), "insights")
		if c := d.Classify(gpp.ClassifyParams{Connection: x.Connection, Call: gpp.ToolCall{Tool: x.Tool, Arguments: x.Arguments}}); c.Kind != gpp.ClassificationDeny {
			t.Fatal(q)
		}
	}
	for _, x := range []gpp.ExecuteParams{watchFixture("field_values", `{"field":"x\u0060"}`, "insights"), watchFixture("search", `{"source":"foreign"}`, "filter"), watchFixture("patterns", `{"query":"ERROR"}`, "insights")} {
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal("accepted unsafe request")
		}
	}
	x := watchFixture("search", "{}", "insights")
	stopped := false
	s := watchSession(t, func(op string, m obj) (obj, error) {
		if op == "StartQuery" {
			return obj{"queryId": "q"}, nil
		}
		if op == "StopQuery" {
			stopped = true
			return obj{}, nil
		}
		return nil, errors.New("sensitive token")
	})
	if _, e := d.Execute(t.Context(), s, x); e == nil || strings.Contains(e.Error(), "sensitive") || !stopped {
		t.Fatal("did not stop billed query", e)
	}
	s.Acquire = func(context.Context, string, int) (bool, error) { return false, nil }
	if _, e := d.Execute(t.Context(), s, x); e != cwQuota {
		t.Fatal("missing quota", e)
	}
}
