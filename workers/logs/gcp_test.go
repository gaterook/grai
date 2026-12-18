package logs

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

func googleFixture(tool, args string) gpp.ExecuteParams {
	return cloudFixture("gcp-logging", tool, args, obj{"credentials": obj{"source": "adc"}, "resourceNames": []string{"projects/test-project"}, "scopeFilter": `resource.type="global"`, "quotaPerMinute": 19})
}
func googleSession(t *testing.T, reply func(*http.Request) obj) worker.Session {
	f := filepath.Join(t.TempDir(), "adc.json")
	if e := os.WriteFile(f, []byte(`{"type":"authorized_user","refresh_token":"abc","client_id":"test","client_secret":"secret","quota_project_id":"test-project"}`), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", f)
	s := (&handles{}).session(nil)
	s.Taint = func(string) error { return nil }
	s.Acquire = func(ctx context.Context, name string, rate int) (bool, error) {
		if name != "gcp:projects/test-project" || rate != 19 {
			t.Fatal(name, rate)
		}
		return true, nil
	}
	s.Do = func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == "https://oauth2.googleapis.com/token" {
			if r.FormValue("refresh_token") != "abc" {
				t.Fatal("wrong refresh request")
			}
			return fakeHTTP(`{"access_token":"google-token"}`), nil
		}
		if r.URL.Scheme != "https" || r.URL.Host != "logging.googleapis.com" && r.URL.Host != "cloudresourcemanager.googleapis.com" || r.Header.Get("Authorization") != "Bearer google-token" || r.Header.Get("X-Goog-User-Project") != "test-project" {
			t.Fatal("wrong Google API headers or host")
		}
		return fakeHTTP(string(raw(reply(r)))), nil
	}
	return s
}
func TestGoogleLogs(t *testing.T) {
	d := workertest.Track(Drivers())["gcp-logging"]
	if len(d.Tools) != 5 || !d.Quota {
		t.Fatal(d.Tools)
	}
	for _, tc := range []struct{ op, args, key string }{
		{"search", "{" + window + `,"query":"severity>=ERROR -- )"}`, "entries"},
		{"tail", `{"since":"-1m","wait":0}`, "nextCursor"},
		{"context", `{"timestamp":"2024-01-01T00:00:00Z"}`, "entries"},
		{"fields", "{" + window + "}", "names"},
		{"field_values", "{" + window + `,"field":"labels.\"test/name\""}`, "values"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			x := googleFixture(tc.op, tc.args)
			calls := 0
			s := googleSession(t, func(r *http.Request) obj {
				if r.Method != "POST" || r.URL.Path != "/v2/entries:list" {
					t.Fatal("scope bypass", r.URL)
				}
				calls++
				b, _ := io.ReadAll(r.Body)
				m := object(decode(b))
				f := str(m["filter"])
				if !strings.HasPrefix(f, `(resource.type="global")`) || !strings.Contains(f, `timestamp>="`) || !strings.Contains(f, `timestamp<="`) || strings.Contains(f, "--") || str(array(m["resourceNames"])[0]) != "projects/test-project" {
					t.Fatal(m)
				}
				if tc.op == "field_values" && !strings.Contains(f, `labels."test/name":*`) {
					t.Fatal(f)
				}
				return obj{"entries": []obj{{"timestamp": "2024-01-01T00:00:01Z", "severity": "ERROR", "logName": "projects/test-project/logs/web%2Fserver", "resource": obj{"type": "global"}, "labels": obj{"test/name": "worker"}, "jsonPayload": obj{"message": "test", "count": 1}}}}
			})
			check(t, d, x, nil, s, tc.key)
			if calls == 0 {
				t.Fatal("missing API request")
			}
			expected := calls
			calls = 0
			checkLegacyRoute(t, x, tc.op, s, tc.key)
			if calls != expected {
				t.Fatalf("legacy logs made %d requests, want %d", calls, expected)
			}
		})
	}
}
func TestGoogleDiscoveryAndChecks(t *testing.T) {
	d := workertest.Track(Drivers())["gcp-logging"]
	x := googleFixture("search", "{}")
	const bucket = "projects/test-project/locations/global/buckets/_Default"
	s := googleSession(t, func(r *http.Request) obj {
		switch r.URL.Path {
		case "/v3/projects/test-project:testIamPermissions":
			return obj{"permissions": []string{"logging.logEntries.list", "logging.logs.delete"}}
		case "/v2/entries:list":
			return obj{}
		case "/v3/projects:search":
			if r.URL.Query().Get("pageToken") == "next" {
				return obj{"projects": []obj{{"projectId": "second-project"}, {"projectId": "inactive-project", "state": "DELETE_REQUESTED"}}}
			}
			return obj{"projects": []obj{{"projectId": "test-project"}}, "nextPageToken": "next"}
		case "/v2/projects/test-project/locations/-/buckets":
			return obj{"buckets": []obj{{"name": bucket}}}
		case "/v2/" + bucket + "/views":
			return obj{"views": []obj{{"name": bucket + "/views/app"}}}
		default:
			t.Fatal(r.URL)
			return nil
		}
	})
	p := gpp.TestParams{Connection: x.Connection}
	if test := d.Test(t.Context(), s, p); !test.OK || test.Permissions.Level != "WRITE" {
		t.Fatal(test)
	}
	if d.Health(t.Context(), s, p).State != "HEALTHY" {
		t.Fatal("health check failed")
	}
	if _, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection}); e != nil {
		t.Fatal(e)
	}
	for _, scope := range []gpp.SuggestScope{gpp.SuggestScopeLocal, gpp.SuggestScopeService} {
		out := d.Suggest(t.Context(), s, gpp.SuggestParams{Connection: x.Connection, Scope: scope})
		if len(out.Fields["/resourceNames"].Options) != 1 {
			t.Fatal(out)
		}
	}
	p.Connection.Config = raw(obj{"credentials": obj{}})
	result := d.DiscoverProjects(t.Context(), s, p)
	m := object(decode(result.Details))
	if !result.OK || m["discoveryComplete"] != true || len(array(m["projects"])) != 2 {
		t.Fatal(result)
	}
}
func TestGoogleFiltersAndCursors(t *testing.T) {
	d := workertest.Track(Drivers())["gcp-logging"]
	for _, x := range []gpp.ExecuteParams{
		googleFixture("search", `{"query":") OR (resource.type=\"any\""}`),
		googleFixture("search", `{"query":"\"unfinished"}`),
		googleFixture("search", `{"source":"projects/other"}`),
		googleFixture("field_values", `{"field":"labels.x OR true"}`),
		googleFixture("field_values", `{"field":"labels.\"x\":* OR"}`),
	} {
		if _, e := d.Execute(t.Context(), worker.Session{}, x); e == nil {
			t.Fatal("unsafe filter", x.Tool)
		}
	}
	x := googleFixture("search", "{"+window+`,"limit":5}`)
	calls := 0
	s := googleSession(t, func(r *http.Request) obj {
		calls++
		b, _ := io.ReadAll(r.Body)
		m := object(decode(b))
		if intArg(m["pageSize"], 0) != 6 {
			t.Fatal(m)
		}
		if calls < 4 {
			return obj{"nextPageToken": "token"}
		}
		if m["pageToken"] != "token" {
			t.Fatal(m)
		}
		return obj{"entries": []obj{{"timestamp": "2024-01-01T00:00:01Z", "textPayload": "hello"}}}
	})
	a, e := d.Execute(t.Context(), s, x)
	if e != nil || !a.Truncated {
		t.Fatal(e)
	}
	x.Arguments = raw(obj{"cursor": object(decode(a.StructuredContent))["nextCursor"], "limit": 10})
	b, e := d.Execute(t.Context(), s, x)
	if e != nil || intArg(object(decode(b.StructuredContent))["count"], 0) != 1 {
		t.Fatal(e)
	}
	s.Acquire = nil
	if _, e := d.Execute(t.Context(), s, x); e != gcpQuota {
		t.Fatal(e)
	}
}
