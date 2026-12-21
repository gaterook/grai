package monitoring

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
)

const silenceID = "5f3c7a1e-2b4d-4c6e-8f10-9a2b3c4d5e6f"
const alertFixture = `{"labels":{"job":"web"},"annotations":{"summary":"offline"},"status":{"state":"suppressed","silencedBy":["` + silenceID + `"],"mutedBy":["weekday"]},"receivers":[{"name":"pager"}],"generatorURL":"https://user:password@host/select?query=up"}`
const silenceFixture = `{"id":"` + silenceID + `","updatedAt":"2026-01-01T00:00:00Z","status":{"state":"active"},"matchers":[{"name":"job","value":"web"}],"comment":"maintenance","createdBy":"oncall"}`
const statusFixture = `{"versionInfo":{"version":"0.35.0"},"uptime":"today","cluster":{"status":"settling","peers":[{"address":"localhost","name":"test"}]},"config":{"original":"never expose this"}}`
const createArgs = `{"matchers":[{"name":"job","value":"web"},{"name":"team","value":"dev|qa","isRegex":true}],"duration":"2h","comment":"maintenance","note":"private"}`
const expireArgs = `{"id":"` + silenceID + `","note":"private"}`

func TestAlertmanagerTools(t *testing.T) {
	d := workertest.Track(Drivers())["alertmanager"]
	h := jvmReference(t)
	if len(d.Tools) != 6 {
		t.Fatal(d.Tools)
	}
	cases := []struct{ name, path, args, data, key string }{
		{"alerts", alertPath, `{"active":true,"unprocessed":false,"filter":["team=~\"dev|qa\"","job=\"web\""],"receiver":"page.*"}`, "[" + alertFixture + "]", "alerts"},
		{"alert_groups", alertPath + "/groups", `{"limit":1,"silenced":true}`, `[{"labels":{"job":"web"},"receiver":{"name":"pager"},"alerts":[` + alertFixture + "," + alertFixture + `]}]`, "groups"},
		{"silences", silencesPath, `{"state":"active"}`, "[" + silenceFixture + "]", "silences"},
		{"silences", silencePath + silenceID, `{"id":"` + silenceID + `"}`, silenceFixture, "silences"},
		{"status", statusPath, "{}", statusFixture, "receivers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error(r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.name == "status" && r.URL.Path == receiversPath {
					io.WriteString(w, `[{"name":"pager"}]`)
					return
				}
				if r.URL.Path != tc.path {
					t.Error(r.URL.Path)
				}
				io.WriteString(w, tc.data)
			}))
			defer srv.Close()
			x := testCall("alertmanager", srv.URL, tc.name, tc.args)
			compareRead(t, d, x, h, tc.key)
			session := worker.Session{Do: srv.Client().Do}
			r, e := d.Execute(t.Context(), session, x)
			if e != nil {
				t.Fatal(e)
			}
			if strings.Contains(string(encode(r)), "never expose this") || strings.Contains(string(encode(r)), "password") {
				t.Fatal("private data in answer")
			}
			if tc.name == "status" {
				p := gpp.TestParams{Connection: x.Connection}
				if test := d.Test(t.Context(), session, p); !test.OK || test.ServerVersion != "Alertmanager 0.35.0" || len(test.Checks) != 2 {
					t.Fatal(test)
				}
				if health := d.Health(t.Context(), session, p); health.State != "HEALTHY" {
					t.Fatal(health)
				}
				desc, _ := d.Describe(t.Context(), session, gpp.DescribeConnectionParams{Connection: x.Connection, Object: "Down"})
				if decode(desc.Value)["alertname"] != "Down" {
					t.Fatal(string(desc.Value))
				}
				if o := d.Suggest(t.Context(), session, gpp.SuggestParams{Connection: x.Connection, Scope: gpp.SuggestScopeService}); len(o.Notes) == 0 {
					t.Fatal(o)
				}
			}
		})
	}
}

func TestAlertmanagerChanges(t *testing.T) {
	h := jvmReference(t)
	d := workertest.Track(Drivers())["alertmanager"]
	for _, tc := range []struct{ name, args, method, path string }{
		{"create_silence", createArgs, "POST", silencesPath}, {"expire_silence", expireArgs, "DELETE", silencePath + silenceID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			var stale, unknown, deep atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "GET" {
					switch r.URL.Path {
					case alertPath:
						io.WriteString(w, "["+alertFixture+"]")
					case silencePath + silenceID:
						data := silenceFixture
						if stale.Load() {
							data = strings.Replace(data, "2026-01-01", "2026-01-02", 1)
						}
						io.WriteString(w, data)
					default:
						t.Error(r.URL.Path)
					}
					return
				}
				if r.Method != tc.method || r.URL.Path != tc.path {
					t.Error(r.Method, r.URL.Path)
				}
				writes.Add(1)
				if unknown.Load() {
					w.WriteHeader(502)
					return
				}
				if r.Method == "POST" {
					b, _ := io.ReadAll(r.Body)
					if strings.Contains(string(b), "private") || decode(b)["createdBy"] != "GateRook (local)" {
						t.Error(string(b))
					}
					if deep.Load() {
						fmt.Fprintf(w, `{"silenceID":"%s","x":%s%s}`, silenceID, strings.Repeat("[", 600), strings.Repeat("]", 600))
						return
					}
					fmt.Fprintf(w, `{"silenceID":"%s"}`, silenceID)
				}
			}))
			defer srv.Close()
			session := worker.Session{Do: srv.Client().Do}
			x := testCall("alertmanager", srv.URL, tc.name, tc.args)
			call := gpp.ToolCall{CallID: x.CallID, Tool: x.Tool, Arguments: x.Arguments, Connection: x.Connection.Name}
			cp := gpp.ClassifyParams{Generation: x.Generation, Call: call, Connection: x.Connection, Policy: gpp.PolicyView{Env: gpp.EnvDev, Section: json.RawMessage("{}"), Limits: &x.Limits}}
			classification := d.Classify(cp)
			if classification.Kind != gpp.ClassificationMutation {
				t.Fatal(classification)
			}
			if _, e := d.Execute(t.Context(), session, x); e == nil {
				t.Fatal("unapproved change")
			}
			pp := gpp.PrepareParams{Generation: x.Generation, CallToken: x.CallToken, Call: call, Connection: x.Connection, TimeoutMs: x.TimeoutMs, Limits: x.Limits, Egress: x.Egress}
			prepared, err := d.Prepare(t.Context(), session, pp)
			if err != nil || prepared.Outcome != gpp.PreparedApproval || prepared.Preview == nil || len(prepared.Preview.Impact) < 2 || strings.Contains(prepared.Preview.Text, "private") {
				t.Fatal(prepared, err)
			}
			x.Approved = true
			x.PreparedState = prepared.PreparedState
			x.ApprovedPayload = json.RawMessage("{}")
			if _, e := d.Execute(t.Context(), session, x); e == nil {
				t.Fatal("accepted changed payload")
			}
			x.ApprovedPayload = prepared.Preview.Payload
			if tc.method == "DELETE" {
				stale.Store(true)
				if _, e := d.Execute(t.Context(), session, x); e == nil {
					t.Fatal("expired a changed silence")
				}
				stale.Store(false)
			}
			if writes.Load() != 0 {
				t.Fatal("unexpected write before execution")
			}
			got, e := d.Execute(t.Context(), session, x)
			if e != nil || writes.Load() != 1 || !strings.Contains(string(got.StructuredContent), silenceID) {
				t.Fatal(string(got.StructuredContent), writes.Load(), e)
			}
			unknown.Store(true)
			if _, e := d.Execute(t.Context(), session, x); e == nil || !strings.Contains(e.Error(), "Outcome unknown") || writes.Load() != 2 {
				t.Fatal("ambiguous change replayed or not reported", e)
			}
			unknown.Store(false)
			if tc.method == "POST" {
				// An answer the JSON budget refuses cannot confirm the silence.
				deep.Store(true)
				if _, e := d.Execute(t.Context(), session, x); e == nil || !strings.Contains(e.Error(), "Outcome unknown") || writes.Load() != 3 {
					t.Fatal("unreadable answer reported as success", e)
				}
				deep.Store(false)
			}
			if h == nil {
				return
			}
			beforeParity := writes.Load()
			cl, e := h.Classify(t.Context(), cp)
			if e != nil || cl.Kind != classification.Kind || !reflect.DeepEqual(decode(cl.Facts), decode(classification.Facts)) {
				t.Fatal(cl, e)
			}
			// The two processes may prepare in different seconds. Exchange approvals
			// in both directions so each executes exactly the other's frozen payload.
			ref, e := h.Prepare(t.Context(), pp)
			if e != nil || ref.Outcome != gpp.PreparedApproval {
				t.Fatal(ref, e)
			}
			want, e := h.Execute(t.Context(), x)
			if e != nil || !reflect.DeepEqual(decode(got.StructuredContent), decode(want.StructuredContent)) {
				t.Fatalf("JVM %s Go %s error %v", want.StructuredContent, got.StructuredContent, e)
			}
			x.PreparedState = ref.PreparedState
			x.ApprovedPayload = ref.Preview.Payload
			if _, e = d.Execute(t.Context(), session, x); e != nil {
				t.Fatal("Go refused Java approval", e)
			}
			if got := writes.Load() - beforeParity; got != 2 {
				t.Fatalf("approval exchange made %d writes, want 2", got)
			}
		})
	}
}

func TestSilenceSafeguards(t *testing.T) {
	cfg := gpp.ConnectionConfig{Type: "alertmanager", Config: json.RawMessage(`{"url":"https://example.org"}`)}
	for _, tc := range []struct{ args, policy, rule string }{
		{strings.Replace(createArgs, "web", "", 1), "{}", "silence-matches-everything"},
		{strings.Replace(createArgs, "dev|qa", ".*", 1), "{}", "silence-matches-everything"},
		{strings.Replace(createArgs, "dev|qa", "a(?=b)", 1), "{}", "bad-argument"},
		{strings.Replace(createArgs, "web", `web\u202e`, 1), "{}", "bad-argument"},
		{strings.Replace(createArgs, "2h", "30s", 1), "{}", "time"},
		{strings.Replace(createArgs, "2h", "8d", 1), "{}", "silence-too-long"},
		{createArgs, `{"maxSilenceHours":1}`, "silence-too-long"},
		{createArgs, `{"requiredMatchers":["broken"]}`, "bad-policy"},
		{createArgs, `{"requiredMatchers":["team=\"qa\""]}`, "silence-required-matchers"},
	} {
		p := gpp.PolicyView{Section: json.RawMessage(tc.policy)}
		_, c := planAM(cfg, gpp.ToolCall{Tool: amCreate, Arguments: json.RawMessage(tc.args)}, &p, time.Now())
		if c.Kind != gpp.ClassificationDeny || c.RuleID != tc.rule {
			t.Errorf("%s got %+v", tc.rule, c)
		}
	}
	for _, args := range []string{`{"receiver":"(?=unsafe)"}`, `{"filter":["invalid"]}`, `{"active":"true"}`, `{"limit":-1}`, `{"arbitrary":"endpoint"}`} {
		if _, c := planAM(cfg, gpp.ToolCall{Tool: amAlerts, Arguments: json.RawMessage(args)}, nil, time.Now()); c.Kind != gpp.ClassificationDeny {
			t.Error(args)
		}
	}
	if _, e := readSettings(gpp.ConnectionConfig{Config: encode(obj{"url": "https://example.org", "tenant": "one|two"})}, true); e == nil {
		t.Error("multiple tenants accepted")
	}
	if anchored("(abcdefghijklmnop){999}") != nil {
		t.Error("unbounded regex accepted")
	}
}

func TestSilenceCannotRunAfterEnd(t *testing.T) {
	x := testCall("alertmanager", "http://localhost", "create_silence", createArgs)
	at := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	p, c := planAM(x.Connection, gpp.ToolCall{Tool: amCreate, Arguments: x.Arguments}, nil, at)
	if c.Kind != gpp.ClassificationMutation {
		t.Fatal(c)
	}
	x.Approved = true
	x.PreparedState = encode(obj{"at": iso(at)})
	x.ApprovedPayload = p.payload()
	if _, err := workertest.Track(Drivers())["alertmanager"].Execute(context.Background(), worker.Session{}, x); err == nil {
		t.Fatal("expired approval executed")
	}
}
