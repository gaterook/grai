package google

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// denseJSON is a JSON object of about n bytes whose decoded form exceeds the
// decode budget: each {"a":0} models to 56 times its size.
func denseJSON(n int) string {
	return `{"x":[` + strings.Repeat(`{"a":0},`, n/8) + `{"a":0}]}`
}

func rawResponse(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestDecodeBudget(t *testing.T) {
	var v any
	if e := decode([]byte(denseJSON(5<<20)), &v); !errors.Is(e, jsonbudget.ErrTooLarge) || v != nil {
		t.Fatal("dense document:", e)
	}
	deep := strings.Repeat("[", jsonbudget.MaxDepth+1) + strings.Repeat("]", jsonbudget.MaxDepth+1)
	if e := decode([]byte(deep), &v); !errors.Is(e, jsonbudget.ErrTooDeep) {
		t.Fatal("deep document:", e)
	}
	if e := decode([]byte(`{"a":`), &v); e != malformed {
		t.Fatal("invalid document:", e)
	}
	if e := decode([]byte(denseJSON(1<<20)), &v); e != nil || len(array(object(v)["x"])) != 1<<17+1 {
		t.Fatal("small document:", e)
	}
}

// Reads return the budget's refusal. A commit whose answer is refused may
// have been applied.
func TestFirestoreRefusesDenseAnswers(t *testing.T) {
	const root = "projects/sample-project/databases/users/documents"
	dense := denseJSON(5 << 20)
	f := setup(t, "firestore", obj{"project": "sample-project", "database": "users", "collections": []string{"orders"}}, func(r *http.Request) *http.Response {
		switch r.URL.Path {
		case "/v1/" + root + ":listCollectionIds", "/v1/" + root + ":commit":
			return rawResponse(dense)
		case "/v1/" + root + ":batchGet", "/v1/" + root + ":runQuery":
			return rawResponse("[" + dense + "]")
		}
		t.Fatal(r.URL)
		return nil
	})
	f.s.Mask = identityMask
	for op, args := range map[string]obj{
		"list_collections": nil,
		"get_document":     {"document": "orders/a"},
		"query":            {"collection": "orders", "limit": 1},
	} {
		if _, e := f.d.Execute(f.ctx, f.s, f.params(op, args)); !errors.Is(e, jsonbudget.ErrTooLarge) {
			t.Fatal(op, e)
		}
	}
	p := f.approve(f.params("write", obj{"operation": "create", "document": "orders/a", "fields": obj{"price": 2}}))
	if _, e := f.d.Execute(f.ctx, f.s, p); e == nil || e.Error() != "Firestore did not confirm the commit. Check the documents before retrying." {
		t.Fatal("refused commit answer:", e)
	}
}

// Streamed messages are priced one at a time and none may buffer more than
// 32 MiB, however long the stream. A schema change whose answer is refused
// may have been applied.
func TestSpannerRefusesDenseAnswers(t *testing.T) {
	const db = "projects/sample-project/instances/grai-instance/databases/grai"
	const session = db + "/sessions/local"
	var stream, ddl, poll string
	f := setup(t, "spanner", obj{"project": "sample-project", "instance": "grai-instance", "database": "grai"}, func(r *http.Request) *http.Response {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		switch {
		case r.Method == "POST" && path == db+"/sessions":
			return response(200, obj{"name": session})
		case r.Method == "DELETE" && path == session:
			return response(200, obj{})
		case path == session+":executeSql":
			return response(200, obj{"rows": [][]string{{"GOOGLE_STANDARD_SQL"}}})
		case path == session+":executeStreamingSql":
			return rawResponse(stream)
		case r.Method == "PATCH" && path == db+"/ddl":
			return rawResponse(ddl)
		case r.Method == "GET" && path == db+"/operations/pending":
			return rawResponse(poll)
		}
		t.Fatal("unexpected Spanner request", r.Method, r.URL)
		return nil
	})
	// Streaming can outlast the fixture's 45-second timeout under -race.
	// An expired context would skip the schema operation poll below.
	f.ctx = t.Context()
	metadataFor := func(code string) string {
		return string(raw(obj{"metadata": obj{"rowType": obj{"fields": []obj{{"name": "id", "type": obj{"code": code}}}}}}))
	}
	metadata := metadataFor("INT64")
	padding := func(n int) string { return `{"stats":{"pad":"` + strings.Repeat("a", n) + `"}}` }
	query := obj{"sql": "SELECT id FROM notes"}
	stream = "[" + metadata + "," + padding(12<<20) + "," + padding(12<<20) + "," + padding(12<<20) + `,{"values":["1"]}]`
	if rows := f.run("query", query).Table.Rows; len(rows) != 1 {
		t.Fatal("small messages over 32 MiB in all:", rows)
	}
	stream = "[" + metadata + "," + denseJSON(5<<20) + "]"
	if _, e := f.d.Execute(f.ctx, f.s, f.params("query", query)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense message:", e)
	}
	stream = "[" + metadata + "," + padding(32<<20) + "]"
	if _, e := f.d.Execute(f.ctx, f.s, f.params("query", query)); e != spTooLarge {
		t.Fatal("oversized message:", e)
	}
	stream = "[" + metadata + strings.Repeat(" ", 32<<20+1) + "]"
	if _, e := f.d.Execute(f.ctx, f.s, f.params("query", query)); e != spTooLarge {
		t.Fatal("oversized gap before the next message:", e)
	}
	// A value Spanner splits over messages is joined, up to the size no real cell reaches.
	chunk := func(s string, more bool) string {
		return string(raw(obj{"values": []string{s}, "chunkedValue": more}))
	}
	text := metadataFor("STRING")
	stream = "[" + text
	for range 10 {
		stream += "," + chunk(strings.Repeat("b", 1<<20), true)
	}
	stream += "," + chunk("end", false) + "]"
	// The cell shows the start of the joined value, cut to the cell limit.
	if rows := f.run("query", query).Table.Rows; len(rows) != 1 || !strings.HasPrefix(fmt.Sprint(rows[0].([]any)[0]), "bbbb") {
		t.Fatal("a value in eleven chunks:", rows)
	}
	stream = "[" + text
	for range 66 {
		stream += "," + chunk(strings.Repeat("b", 1<<20), true)
	}
	stream += "," + chunk("end", false) + "]"
	if _, e := f.d.Execute(f.ctx, f.s, f.params("query", query)); e != spValueTooLarge {
		t.Fatal("a value over 64 MiB:", e)
	}
	// Each row's value starts its own count.
	stream = "[" + text
	for range 40 {
		stream += "," + chunk(strings.Repeat("b", 1<<20), true) + "," + chunk("end", false)
	}
	stream += "]"
	if rows := f.run("query", query).Table.Rows; len(rows) != 40 {
		t.Fatal("forty values of 1 MiB:", len(rows))
	}
	// So does a value that starts in the message ending the one before it.
	half := strings.Repeat("c", 1<<19)
	stream = "[" + text + "," + chunk(half, true)
	for range 80 {
		stream += "," + string(raw(obj{"values": []string{half, half}, "chunkedValue": true}))
	}
	stream += "," + chunk("end", false) + "]"
	if rows := f.run("query", query).Table.Rows; len(rows) != 81 {
		t.Fatal("eighty-one values of 1 MiB, each starting where the last ends:", len(rows))
	}
	change := obj{"sql": "CREATE TABLE notes (id INT64 NOT NULL) PRIMARY KEY (id)"}
	ddl = denseJSON(5 << 20)
	if _, e := f.d.Execute(f.ctx, f.s, f.approve(f.params("execute", change))); e != spUnconfirmed {
		t.Fatal("refused schema change answer:", e)
	}
	ddl, poll = string(raw(obj{"done": false, "name": db + "/operations/pending"})), denseJSON(5<<20)
	if _, e := f.d.Execute(f.ctx, f.s, f.approve(f.params("execute", change))); e != spUnconfirmed {
		t.Fatal("refused schema operation answer:", e)
	}
}

// cutBody ends early, as a body does when the connection drops mid-answer.
type cutBody struct{ r io.Reader }

func (b *cutBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
func (b *cutBody) Close() error { return nil }

// spaces is an endless body of spaces.
type spaces struct{}

func (spaces) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

// Google may have applied an approved API change whose answer cannot be read
// (cut, over the 32 MiB cap or the JSON budget, or not JSON), is an error
// status that can follow an applied change, or never came after its request
// was written: the change is reported unconfirmed. A client error stays a
// rejection even when its body is cut or over the cap, and a request that
// failed before it was written fails. A read keeps the message of its error
// status or failure, and a refused read keeps the budget's message.
func TestCloudAPIChangeUnconfirmed(t *testing.T) {
	var answer func() *http.Response
	calls := 0
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		switch r.URL.Path {
		case "/discovery/v1/apis":
			return response(200, obj{"items": []obj{{"name": "run", "version": "v2", "preferred": true, "discoveryRestUrl": "https://run.googleapis.com/$discovery/rest?version=v2"}}})
		case "/$discovery/rest":
			path := obj{"location": "path", "required": true, "pattern": "^projects/[^/]+/locations/[^/]+"}
			methods := obj{
				"get":   obj{"id": "run.projects.locations.services.get", "httpMethod": "GET", "path": "v2/{+name}", "parameters": obj{"name": path}},
				"patch": obj{"id": "run.projects.locations.services.patch", "httpMethod": "PATCH", "path": "v2/{+name}", "request": obj{"$ref": "Service"}, "parameters": obj{"name": path, "updateMask": obj{"location": "query"}}},
			}
			return response(200, obj{"name": "run", "version": "v2", "rootUrl": "https://run.googleapis.com/", "resources": obj{"projects": obj{"methods": methods}}})
		case "/v2/" + runPath:
			calls++
			return answer()
		}
		t.Fatal(r.URL)
		return nil
	})
	f.policy.Section = raw(obj{"allowedServices": []string{"run"}, "regions": []string{"us-east1"}})
	change := obj{"service": "run", "method": "projects.locations.services.patch", "params": obj{"name": runPath, "updateMask": "labels"}, "body": obj{"labels": obj{"test": "changed"}}}
	for _, c := range []struct {
		name   string
		answer func() *http.Response
		want   string
	}{
		{"over the budget", func() *http.Response { return rawResponse(denseJSON(5 << 20)) }, string(cloudUnconfirmed)},
		{"not JSON", func() *http.Response { return rawResponse(`{"name":`) }, string(cloudUnconfirmed)},
		{"cut", func() *http.Response {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &cutBody{strings.NewReader(`{"name":"` + runPath + `",`)}}
		}, string(cloudUnconfirmed)},
		{"over the cap", func() *http.Response {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(io.LimitReader(spaces{}, 32<<20+10))}
		}, string(cloudUnconfirmed)},
		{"rejected", func() *http.Response { return response(409, obj{"error": obj{"code": 409}}) }, "Google service rejected the request (HTTP 409)."},
		{"rejected, cut", func() *http.Response {
			return &http.Response{StatusCode: 409, Header: http.Header{}, Body: &cutBody{strings.NewReader(`{"error":{"code":409,`)}}
		}, "Google service rejected the request (HTTP 409)."},
		{"rejected, over the cap", func() *http.Response {
			return &http.Response{StatusCode: 403, Header: http.Header{}, Body: io.NopCloser(io.LimitReader(spaces{}, 32<<20+10))}
		}, "Google service rejected the request (HTTP 403)."},
	} {
		answer, calls = c.answer, 0
		if _, e := f.d.Execute(f.ctx, f.s, f.approve(f.params("api_change", change))); calls != 1 || e == nil || e.Error() != c.want {
			t.Errorf("%s: %d calls, %v", c.name, calls, e)
		}
	}
	approved := f.approve(f.params("api_change", change))
	checkChange(t, &answer, string(cloudUnconfirmed), rejected, []int{403, 409}, func() error {
		calls = 0
		_, e := f.d.Execute(f.ctx, f.s, approved)
		if calls != 1 {
			t.Errorf("%d calls", calls)
		}
		return e
	})
	isMethod := func(method string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.Method == method && r.URL.Path == "/v2/"+runPath }
	}
	checkUnanswered(t, f, isMethod("PATCH"), string(cloudUnconfirmed), string(failed), func(ctx context.Context) error {
		_, e := f.d.Execute(ctx, f.s, approved)
		return e
	})
	read := obj{"service": "run", "method": "projects.locations.services.get", "params": obj{"name": runPath}}
	checkUnanswered(t, f, isMethod("GET"), string(failed), string(failed), func(ctx context.Context) error {
		_, e := f.d.Execute(ctx, f.s, f.params("api_read", read))
		return e
	})
	for _, status := range []int{499, 500, 503, 504} {
		for _, cut := range []bool{false, true} {
			answer = func() *http.Response { return googleError(status, cut) }
			if _, e := f.d.Execute(f.ctx, f.s, f.params("api_read", read)); e == nil || e.Error() != rejected(status) {
				t.Errorf("read, HTTP %d, cut %v: %v", status, cut, e)
			}
		}
	}
	answer = func() *http.Response { return rawResponse(denseJSON(5 << 20)) }
	if _, e := f.d.Execute(f.ctx, f.s, f.params("api_read", read)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("refused read answer:", e)
	}
}

// A discovery document is read whole or not at all.
func TestCloudDiscoveryLimits(t *testing.T) {
	var index string
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		if r.URL.Path != "/discovery/v1/apis" {
			t.Fatal(r.URL)
		}
		return rawResponse(index)
	})
	f.policy.Section = raw(obj{"allowedServices": []string{"run"}})
	args := obj{"service": "run", "method": "run.projects.locations.services.list", "params": obj{"parent": "projects/sample-project/locations/us-east1"}}
	document := func(size int) string { return `{"items":[],"pad":"` + strings.Repeat("a", size-21) + `"}` }
	index = document(16 << 20)
	if _, e := f.d.Execute(f.ctx, f.s, f.params("api_read", args)); e != invalid {
		t.Fatal("document of 16 MiB:", e)
	}
	index = document(16<<20 + 1)
	if _, e := f.d.Execute(f.ctx, f.s, f.params("api_read", args)); e == nil || e.Error() != "The Google API discovery document is larger than 16 MiB and cannot be read." {
		t.Fatal("oversized document:", e)
	}
	index = denseJSON(5 << 20)
	if _, e := f.d.Execute(f.ctx, f.s, f.params("api_read", args)); !errors.Is(e, jsonbudget.ErrTooLarge) {
		t.Fatal("dense document:", e)
	}
}
