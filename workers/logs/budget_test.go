package logs

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// dense builds prefix + item + "," + item ... + suffix of about size bytes.
func dense(prefix, item, suffix string, size int) []byte {
	var b bytes.Buffer
	b.Grow(size + len(item) + len(suffix))
	b.WriteString(prefix)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(suffix)
	return b.Bytes()
}

// allocated returns the bytes that f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestDecodeBudget(t *testing.T) {
	over := dense(`{"results":[`, `{"a":0}`, `]}`, 5<<20)
	if decode(over) != nil {
		t.Fatal("decoded an answer over the budget")
	}
	if _, e := parse(over); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
	if v, e := parse([]byte(`{"a":`)); v != nil || e != nil {
		t.Fatal("invalid JSON must stay a nil value without error", v, e)
	}
	if m := object(decode([]byte(`{"a":1}`))); m["a"] != json.Number("1") {
		t.Fatal(m)
	}
	if object(decode(dense(`{"results":[`, `{"a":0}`, `]}`, 1<<20))) == nil {
		t.Fatal("refused an answer within the budget")
	}
}

func TestCloudResponseBudget(t *testing.T) {
	reply := func(body []byte) worker.Session {
		return worker.Session{Do: func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}}
	}
	req, _ := http.NewRequest("GET", "https://logging.example/v2/entries", nil)
	if _, e := cloudResponse(reply(dense(`{"results":[`, `{"a":0}`, `]}`, 5<<20)), req); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
	if m, e := cloudResponse(reply(dense(`{"results":[`, `{"a":0}`, `]}`, 1<<20)), req); e != nil || array(m["results"]) == nil {
		t.Fatal(e)
	}
	if _, e := cloudResponse(reply([]byte(`{"results":`)), req); e == nil || e.Error() != "Invalid response from the cloud logs API." {
		t.Fatal(e)
	}
}

// A document that does not decode matches nothing, so two different payloads
// over the budget never pass for the approved one.
func TestSameRefusesUndecodable(t *testing.T) {
	a := dense(`{"path":"/a","pad":[`, `{"a":0}`, `]}`, 5<<20)
	b := dense(`{"path":"/b","pad":[`, `{"a":0}`, `]}`, 5<<20)
	if same(a, b) || same(a, a) || same([]byte(`{`), []byte(`{`)) {
		t.Fatal("undecodable payloads matched")
	}
	if !same([]byte(`{"path":"/a","n":1}`), []byte(`{"n":1, "path":"/a"}`)) || same([]byte(`{"n":1}`), []byte(`{"n":2}`)) {
		t.Fatal("decodable payloads compared wrongly")
	}
}

// A raw REST answer over the budget is returned as text, whole.
func TestRawBodyOverBudgetStaysText(t *testing.T) {
	body := dense(`[`, `{"a":0}`, `]`, 5<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	defer srv.Close()
	x := fixture("elasticsearch", srv.URL, "query", `{"path":"/products/_search"}`)
	x.Limits.MaxResponseBytes = 16 << 20
	got, e := workertest.Track(Drivers())["elasticsearch"].Execute(t.Context(), (&handles{}).session(srv.Client()), x)
	if e != nil {
		t.Fatal(e)
	}
	var out struct {
		Body      any
		Truncated bool
	}
	if json.Unmarshal(got.StructuredContent, &out) != nil || out.Body != string(body) || out.Truncated {
		t.Fatalf("body %T, truncated %v", out.Body, out.Truncated)
	}
}

// Buckets that are not objects are skipped, and the rows stop one past the
// limit, so an admitted answer of millions of elements stays small.
func TestFieldValuesBoundRows(t *testing.T) {
	const caps = `{"fields":{"category":{"keyword":{"aggregatable":true}},"@timestamp":{"date":{"aggregatable":true}}}}`
	for name, tc := range map[string]struct {
		buckets []byte
		want    string
		limit   uint64
	}{
		"scalars": {dense(`{"aggregations":{"values":{"buckets":[`, `0`, `,{"key":"books","doc_count":4}]}}}`, 2<<20), `"values":[{"count":4,"value":"books"}]`, 256 << 20},
		"objects": {dense(`{"aggregations":{"values":{"buckets":[`, `{"key":"a"}`, `]}}}`, 3<<20), `"count":20`, 192 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/products/_search" {
					w.Write(tc.buckets)
					return
				}
				io.WriteString(w, caps)
			}))
			defer srv.Close()
			x := fixture("elasticsearch", srv.URL, "field_values", "{"+window+`,"field":"category","source":"products"}`)
			d := workertest.Track(Drivers())["elasticsearch"]
			s := (&handles{}).session(srv.Client())
			var out []byte
			var e error
			n := allocated(func() {
				got, err := d.Execute(t.Context(), s, x)
				out, e = got.StructuredContent, err
			})
			if e != nil || !strings.Contains(string(out), tc.want) {
				t.Fatal(e, string(out[:min(len(out), 300)]))
			}
			if n > tc.limit {
				t.Fatalf("allocated %d MiB", n>>20)
			}
		})
	}
}

// lokiServer answers the probes of a connection test and serves labels.
func lokiServer(t *testing.T, labels []byte, gzipped bool) *httptest.Server {
	var compressed bytes.Buffer
	if gzipped {
		w := gzip.NewWriter(&compressed)
		w.Write(labels)
		w.Close()
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/ready":
			io.WriteString(w, "ready")
		case strings.HasSuffix(r.URL.Path, "buildinfo"):
			io.WriteString(w, `{"version":"3.0"}`)
		case strings.HasSuffix(r.URL.Path, "labels") && gzipped:
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Error("the answer would not be compressed")
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(compressed.Bytes())
		case strings.HasSuffix(r.URL.Path, "labels"):
			w.Write(labels)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
}

// A compressed answer that inflates within the read cap but past the JSON
// budget fails the connection test with the budget's message.
func TestLokiDraftRefusesInflatedAnswer(t *testing.T) {
	d := workertest.Track(Drivers())["loki"]
	bomb := lokiServer(t, dense(`{"status":"success","data":[`, `{"a":0}`, `]}`, 8<<20), true)
	defer bomb.Close()
	x := fixture("loki", bomb.URL, "labels", "{}")
	r := d.Test(t.Context(), (&handles{}).session(bomb.Client()), gpp.TestParams{Connection: x.Connection})
	if r.OK || r.Error == nil || r.Error.Code != "logs.refused" || r.Error.Message != string(jsonbudget.ErrTooLarge) {
		t.Fatal(r.OK, r.Error)
	}
	var names bytes.Buffer
	for i := 0; names.Len() < 4<<20; i++ {
		fmt.Fprintf(&names, `,"label_%d"`, i)
	}
	plain := lokiServer(t, []byte(`{"status":"success","data":[`+names.String()[1:]+`]}`), true)
	defer plain.Close()
	x = fixture("loki", plain.URL, "labels", "{}")
	if r = d.Test(t.Context(), (&handles{}).session(plain.Client()), gpp.TestParams{Connection: x.Connection}); !r.OK {
		t.Fatal(r.Error)
	}
}

// Millions of label names within the budget produce rows up to the limit only,
// and the connection test still passes.
func TestLokiLabelsBoundRows(t *testing.T) {
	d := workertest.Track(Drivers())["loki"]
	srv := lokiServer(t, dense(`{"status":"success","data":[`, `"a"`, `]}`, 4<<20), false)
	defer srv.Close()
	x := fixture("loki", srv.URL, "labels", "{"+window+`,"limit":20}`)
	s := (&handles{}).session(srv.Client())
	var got gpp.ToolResult
	var e error
	n := allocated(func() { got, e = d.Execute(t.Context(), s, x) })
	var out struct {
		Names []any
		Count int
	}
	if e != nil || json.Unmarshal(got.StructuredContent, &out) != nil || out.Count != 20 || len(out.Names) != 20 || !got.Truncated {
		t.Fatal(e, out.Count, got.Truncated)
	}
	if n > 256<<20 {
		t.Fatalf("allocated %d MiB", n>>20)
	}
	if r := d.Test(t.Context(), s, gpp.TestParams{Connection: x.Connection}); !r.OK {
		t.Fatal(r.Error)
	}
}

// A description lists at most maxListed label names, or 100 values of one label,
// and only strings, saying when the list was cut.
func TestLokiDescriptionLists(t *testing.T) {
	var answer []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) }))
	defer srv.Close()
	d := workertest.Track(Drivers())["loki"]
	s := (&handles{}).session(srv.Client())
	x := fixture("loki", srv.URL, "labels", "{}")
	for _, c := range []struct {
		object, key string
		items, want int
		cut         bool
	}{
		{"", "labels", maxListed, maxListed, false},
		{"", "labels", maxListed + 1, maxListed, true},
		{"job", "values", 100, 100, false},
		{"job", "values", 101, 100, true},
	} {
		answer = []byte(`{"status":"success","data":[1,{"a":0},` + strings.Repeat(`"x",`, c.items-1) + `"x"]}`)
		desc, e := d.Describe(t.Context(), s, gpp.DescribeConnectionParams{Connection: x.Connection, Object: c.object, Limits: limits})
		m := object(decode(desc.Value))
		list := array(m[c.key])
		if e != nil || len(list) != c.want || list[0] != "x" || m[c.key+"Truncated"] != c.cut || (m["labelsNote"] != nil) != (c.cut && c.key == "labels") {
			t.Errorf("%s of %d: %v, %d listed, %v", c.key, c.items, e, len(list), m[c.key+"Truncated"])
		}
	}
}

// A saved "logs" connection on Loki describes a labels answer just within the
// JSON budget. Encoded again as it is, the answer would be over the budget,
// since each "<" becomes \u003c. The description lists a capped number of
// label names, so the saved connection's fields can still be added to it.
func TestLegacyLokiDescriptionNearBudget(t *testing.T) {
	const itemCost = 855 // what one {"a":{"a":0}} models to
	n := (jsonbudget.MaxCost - 1<<20) / itemCost
	angles := strings.Repeat("<", 128<<10)
	items := strings.Repeat(`{"a":{"a":0}},`, n) + strings.Repeat(`"a",`, maxListed) + `"a"]}`
	answer := []byte(`{"status":"success","data":["` + angles + `",` + items)
	again := []byte(`{"status":"success","data":["` + strings.Repeat(`\u003c`, len(angles)) + `",` + items)
	if jsonbudget.Check(answer) != nil || jsonbudget.Check(again) == nil {
		t.Fatal("the answer must be within the budget, and encoded again it must not be")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) }))
	defer srv.Close()
	x := gpp.DescribeConnectionParams{Connection: gpp.ConnectionConfig{ID: "fixture", Name: "local", Type: "logs", Version: 1, Env: gpp.EnvDev, Config: raw(obj{"backend": "loki", "url": srv.URL, "auth": obj{"mode": "none"}})}, Limits: limits}
	d := workertest.Track(Drivers())["logs"]
	s := (&handles{}).session(srv.Client())
	var desc gpp.DescribeConnectionResult
	var e error
	used := allocated(func() { desc, e = d.Describe(t.Context(), s, x) })
	m := object(decode(desc.Value))
	labels := array(m["labels"])
	if e != nil || len(labels) != maxListed || labels[0] != angles || labels[1] != "a" || m["labelsTruncated"] != true || m["labelsNote"] == nil || m["discovery"] != "Use logs_fields and logs_field_values for this log source." {
		t.Fatal(e, len(labels), m["labelsTruncated"])
	}
	if used > 448<<20 {
		t.Fatalf("allocated %d MiB", used>>20)
	}
}

// A description that does not decode again, over the budget or not an object,
// is refused instead of extended.
func TestLegacyDescriptionRefusesUndecodable(t *testing.T) {
	x := gpp.DescribeConnectionParams{Connection: gpp.ConnectionConfig{Type: "loki"}, Limits: limits}
	if _, e := legacyDescription(dense(`{"labels":[`, `{"a":0}`, `]}`, 5<<20), x, obj{}); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("over the budget:", e)
	}
	if _, e := legacyDescription(json.RawMessage(`[]`), x, obj{}); e == nil || e.Error() != "The connection description could not be read." {
		t.Fatal("not an object:", e)
	}
	v, e := legacyDescription(json.RawMessage(`{"backend":"loki"}`), x, obj{})
	if m := object(decode(v.Value)); e != nil || m["backend"] != "loki" || m["discovery"] != "Use logs_fields and logs_field_values for this log source." || m["tailWaitsUpToSeconds"] != json.Number("8") {
		t.Fatal(e, string(v.Value))
	}
}

// A legacy OpenSearch search answer over the budget is refused with the
// budget's message.
func TestLegacySearchBudget(t *testing.T) {
	answer := dense(`{"hits":{"hits":[`, `{"a":0}`, `]}}`, 6<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(answer)
	}))
	defer srv.Close()
	x := legacyFixture(srv.URL, "logs_search", "{"+window+`,"query":"timeout"}`, "logs")
	if _, e := workertest.Track(Drivers())["logs"].Execute(t.Context(), (&handles{}).session(srv.Client()), x); e == nil || e.Error() != string(jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
}

// A field-values answer over the budget is refused with the budget's message.
func TestFieldValuesBudget(t *testing.T) {
	answer := dense(`{"aggregations":{"values":{"buckets":[`, `{"a":0}`, `]}}}`, 6<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/products/_search" {
			w.Write(answer)
			return
		}
		io.WriteString(w, `{"fields":{"category":{"keyword":{"aggregatable":true}},"@timestamp":{"date":{"aggregatable":true}}}}`)
	}))
	defer srv.Close()
	x := fixture("elasticsearch", srv.URL, "field_values", "{"+window+`,"field":"category","source":"products"}`)
	if _, e := workertest.Track(Drivers())["elasticsearch"].Execute(t.Context(), (&handles{}).session(srv.Client()), x); e == nil || e.Error() != string(jsonbudget.ErrTooLarge) {
		t.Fatal(e)
	}
}

// The match filter applies before the rows stop, so names that match after many
// that don't are still found.
func TestLokiLabelsMatchBeforeLimit(t *testing.T) {
	srv := lokiServer(t, dense(`{"status":"success","data":[`, `"other"`, `,"wanted_1","wanted_2"]}`, 4096), false)
	defer srv.Close()
	x := fixture("loki", srv.URL, "labels", "{"+window+`,"match":"wanted","limit":20}`)
	got, e := workertest.Track(Drivers())["loki"].Execute(t.Context(), (&handles{}).session(srv.Client()), x)
	if e != nil || !strings.Contains(string(got.StructuredContent), `"count":2`) || !strings.Contains(string(got.StructuredContent), "wanted_2") {
		t.Fatal(e, string(got.StructuredContent))
	}
}
