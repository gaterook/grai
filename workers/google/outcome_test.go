package google

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// googleCodes are the canonical codes Google sends with each error status.
var googleCodes = map[int]string{400: "FAILED_PRECONDITION", 403: "PERMISSION_DENIED", 404: "NOT_FOUND", 409: "ABORTED", 499: "CANCELLED", 500: "INTERNAL", 501: "UNIMPLEMENTED", 503: "UNAVAILABLE", 504: "DEADLINE_EXCEEDED"}

// googleError is an error answer as Google sends it, its body whole or, with
// cut, ending early as when the connection drops mid-answer.
func googleError(status int, cut bool) *http.Response {
	body := string(raw(obj{"error": obj{"code": status, "status": googleCodes[status], "message": "The request failed."}}))
	if cut {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: &cutBody{strings.NewReader(body[:len(body)/2])}}
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

// cutSuccess is a success whose body ends early.
func cutSuccess() *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &cutBody{strings.NewReader(`{"name":`)}}
}

// rejected is what a request answered with a client error reports.
func rejected(status int) string {
	return fmt.Sprintf("Google service rejected the request (HTTP %d).", status)
}

// checkChange runs an approved change once for each error answer to the
// request that carries it and checks what it reports. Google answers
// CANCELLED with 499, INTERNAL with 500, UNAVAILABLE with 503 and
// DEADLINE_EXCEEDED with 504, and its front end answers 502 when the service
// behind it failed. Each can come after the change was applied, so with a
// readable and with a cut body it leaves the change unconfirmed. Any other
// error status refused that request, and the change with it: UNIMPLEMENTED
// (501), a server error such as 505, and each of clientErrors reject it, with
// reject's message.
func checkChange(t *testing.T, answer *func() *http.Response, unconfirmed string, reject func(int) string, clientErrors []int, run func() error) {
	t.Helper()
	for _, cut := range []bool{false, true} {
		for _, status := range []int{499, 500, 502, 503, 504} {
			*answer = func() *http.Response { return googleError(status, cut) }
			if e := run(); e == nil || e.Error() != unconfirmed {
				t.Errorf("HTTP %d, cut %v: %v", status, cut, e)
			}
		}
		for _, status := range append([]int{501, 505}, clientErrors...) {
			*answer = func() *http.Response { return googleError(status, cut) }
			if e := run(); e == nil || e.Error() != reject(status) {
				t.Errorf("HTTP %d, cut %v: %v", status, cut, e)
			}
		}
	}
}

// checkUnanswered sends the request that carries an approved change, the one
// carries picks, through a real HTTP transport shaped as the worker's (TLS,
// one connection per request, its own dialer) to a local server in place of
// Google, and checks what run reports in four cases:
//   - the server reads the whole request, then drops the connection: unconfirmed;
//   - it reads the whole request and sends nothing until the call's deadline
//     passes: unconfirmed;
//   - the dial is refused: notWritten;
//   - the TLS handshake fails: notWritten.
//
// In each case the change's request is sent once, and it reaches the server
// whole in the first two only. Every other request keeps the fixture's
// answers.
func checkUnanswered(t *testing.T, f *fixture, carries func(*http.Request) bool, unconfirmed, notWritten string, run func(context.Context) error) {
	t.Helper()
	var whole atomic.Int32
	deadline := make(chan context.CancelCauseFunc, 1)
	stop := make(chan struct{})
	serve := func(then func(http.ResponseWriter, *http.Request)) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n, e := io.Copy(io.Discard, r.Body); e != nil || n != r.ContentLength {
				t.Errorf("the server read %d of %d bytes: %v", n, r.ContentLength, e)
				return
			}
			whole.Add(1)
			then(w, r)
		}))
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	dropper := serve(func(w http.ResponseWriter, _ *http.Request) {
		if c, _, e := w.(http.Hijacker).Hijack(); e == nil {
			c.Close()
		}
	})
	holder := serve(func(_ http.ResponseWriter, r *http.Request) {
		// The call's time runs out right after the server read the request.
		select {
		case cancel := <-deadline:
			cancel(context.DeadlineExceeded)
		default:
		}
		select {
		case <-r.Context().Done():
		case <-stop:
		}
		// A normal handler return lets net/http send an implicit 200 OK.
		// This fixture must never acknowledge the write, even if the
		// client is still reading when cancellation reaches the server.
		panic(http.ErrAbortHandler)
	})
	// This runs before the servers close, which waits for their handlers.
	t.Cleanup(func() { close(stop) })
	transport := func(addr string, roots *x509.CertPool) *http.Transport {
		return &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if addr == "" {
					return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
				}
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(dropper.Certificate())
	inner := f.s.Do
	defer func() { f.s.Do = inner }()
	for _, c := range []struct {
		name  string
		via   *http.Transport
		whole int32
		want  string
	}{
		{"connection dropped after the whole request", transport(dropper.Listener.Addr().String(), trusted), 1, unconfirmed},
		{"no answer before the call's deadline", transport(holder.Listener.Addr().String(), trusted), 1, unconfirmed},
		{"dial refused", transport("", trusted), 0, notWritten},
		{"TLS handshake failed", transport(dropper.Listener.Addr().String(), x509.NewCertPool()), 0, notWritten},
	} {
		sent := 0
		f.s.Do = func(r *http.Request) (*http.Response, error) {
			if !carries(r) {
				return inner(r)
			}
			sent++
			return c.via.RoundTrip(r)
		}
		whole.Store(0)
		ctx, cancel := context.WithCancelCause(f.ctx)
		deadline <- cancel
		e := run(ctx)
		cancel(nil)
		select {
		case <-deadline:
		default:
		}
		c.via.CloseIdleConnections()
		if e == nil || e.Error() != c.want || sent != 1 || whole.Load() != c.whole {
			t.Errorf("%s: %v; sent %d, read whole %d", c.name, e, sent, whole.Load())
		}
	}
}

// A request that fails after the transport wrote it whole is unanswered; one
// that fails before, or while it is being written, failed. Either reads as
// failed, and the host, which shows the message of the PublicError an error
// holds, shows failed's.
func TestRoundTripTellsUnansweredFromFailed(t *testing.T) {
	for _, c := range []struct {
		name  string
		wrote []error
		want  error
	}{
		{"failed before it was written", nil, failed},
		{"failed while it was written", []error{errors.New("broken pipe")}, failed},
		{"failed after it was written", []error{nil}, unanswered},
	} {
		r := &request{s: worker.Session{Do: func(req *http.Request) (*http.Response, error) {
			for _, e := range c.wrote {
				httptrace.ContextClientTrace(req.Context()).WroteRequest(httptrace.WroteRequestInfo{Err: e})
			}
			return nil, errors.New("connection reset by peer")
		}}}
		req, _ := http.NewRequestWithContext(t.Context(), "POST", "https://spanner.googleapis.com/v1/x", strings.NewReader("{}"))
		var public worker.PublicError
		if _, e := r.roundTrip(req); e != c.want || e.Error() != string(failed) || !errors.As(e, &public) || public != failed {
			t.Errorf("%s: %v", c.name, e)
		}
	}
}

// An approved Firestore commit or index change that Google answers with an
// error status that can follow an applied change, or with a success whose body
// cannot be read, or that gets no answer after its request was written, may
// have been applied. Any other error status rejects it, and a request that
// failed before it was written fails.
func TestFirestoreChangeOutcome(t *testing.T) {
	const db = "projects/sample-project/databases/users"
	const fsUnconfirmed = "Firestore did not confirm the commit. Check the documents before retrying."
	var answer func() *http.Response
	f := setup(t, "firestore", obj{"project": "sample-project", "database": "users", "collections": []string{"orders"}}, func(r *http.Request) *http.Response {
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/") {
		case "POST " + db + "/documents:commit", "POST " + db + "/collectionGroups/orders/indexes", "DELETE " + db + "/collectionGroups/orders/indexes/id":
			return answer()
		}
		t.Fatal(r.Method, r.URL)
		return nil
	})
	commit := f.approve(f.params("write", obj{"operation": "create", "document": "orders/a", "fields": obj{"price": 2}}))
	create := f.approve(f.params("create_index", obj{"collectionGroup": "orders", "fields": []obj{{"fieldPath": "price", "mode": "ASCENDING"}, {"fieldPath": "tags", "mode": "CONTAINS"}}}))
	drop := f.approve(f.params("delete_index", obj{"collectionGroup": "orders", "indexId": "id"}))
	for _, c := range []struct {
		name        string
		p           gpp.ExecuteParams
		unconfirmed string
		carries     string
	}{
		{"commit", commit, fsUnconfirmed, "POST /v1/" + db + "/documents:commit"},
		{"create index", create, string(cloudUnconfirmed), "POST /v1/" + db + "/collectionGroups/orders/indexes"},
		{"delete index", drop, string(cloudUnconfirmed), "DELETE /v1/" + db + "/collectionGroups/orders/indexes/id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			run := func() error { _, e := f.d.Execute(f.ctx, f.s, c.p); return e }
			checkChange(t, &answer, c.unconfirmed, rejected, []int{403, 409}, run)
			answer = cutSuccess
			if e := run(); e == nil || e.Error() != c.unconfirmed {
				t.Errorf("success with a cut body: %v", e)
			}
			carries := func(r *http.Request) bool { return r.Method+" "+r.URL.Path == c.carries }
			checkUnanswered(t, f, carries, c.unconfirmed, string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, c.p); return e })
			answer = func() *http.Response { return response(200, obj{"name": db + "/operations/1"}) }
			if e := run(); e != nil {
				t.Errorf("success: %v", e)
			}
		})
	}
}

// An approved object delete that Google answers with an error status that can
// follow an applied change, or with a success whose body cannot be read, may
// have been applied; so may an upload answered with such an error status, and
// either when it gets no answer after its request was written. Any other error
// status rejects either, and a request that failed before it was written
// fails.
func TestCloudStorageChangeOutcome(t *testing.T) {
	var answer func() *http.Response
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		switch r.Method + " " + r.URL.EscapedPath() {
		case "GET /storage/v1/b/sample-bucket":
			return response(200, obj{"projectNumber": "123", "location": "US-EAST1"})
		case "POST /upload/storage/v1/b/sample-bucket/o", "DELETE /storage/v1/b/sample-bucket/o/folder%2Fdata.txt":
			return answer()
		}
		t.Fatal(r.Method, r.URL)
		return nil
	})
	f.policy.Section = raw(obj{"regions": []string{"us-east1"}})
	del := f.approve(f.params("storage_change", obj{"bucket": "sample-bucket", "object": "folder/data.txt", "operation": "delete", "ifGenerationMatch": "45"}))
	put := f.approve(f.params("storage_change", obj{"bucket": "sample-bucket", "object": "folder/data.txt", "operation": "put", "text": "example"}))
	runDelete := func() error { _, e := f.d.Execute(f.ctx, f.s, del); return e }
	runPut := func() error { _, e := f.d.Execute(f.ctx, f.s, put); return e }
	checkChange(t, &answer, string(cloudUnconfirmed), rejected, []int{403, 412}, runDelete)
	answer = cutSuccess
	if e := runDelete(); e != cloudUnconfirmed {
		t.Errorf("delete, success with a cut body: %v", e)
	}
	// The upload reads no answer body and reports a refusal as a failure.
	checkChange(t, &answer, string(cloudUnconfirmed), func(int) string { return string(failed) }, []int{403, 412}, runPut)
	isDelete := func(r *http.Request) bool { return r.Method == "DELETE" }
	checkUnanswered(t, f, isDelete, string(cloudUnconfirmed), string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, del); return e })
	isUpload := func(r *http.Request) bool {
		return r.Method == "POST" && r.URL.Path == "/upload/storage/v1/b/sample-bucket/o"
	}
	checkUnanswered(t, f, isUpload, string(cloudUnconfirmed), string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, put); return e })
	answer = func() *http.Response { return response(204, obj{}) }
	if e := runDelete(); e != nil {
		t.Errorf("delete: %v", e)
	}
	answer = func() *http.Response { return response(200, obj{"generation": "46"}) }
	if e := runPut(); e != nil {
		t.Errorf("put: %v", e)
	}
}

// An approved schema change that Spanner answers with an error status that can
// follow an applied change, or with an operation that cannot be read, or that
// gets no answer after its request was written, may have been applied. Any
// other error status rejects it, and a request that failed before it was
// written fails. Once Spanner has accepted the change it may still complete
// it, so a poll of its operation that fails in any way, whatever its status
// and even when it was never sent, leaves the change unconfirmed. An operation
// that comes back under another name is refused.
func TestSpannerSchemaChangeOutcome(t *testing.T) {
	const db = "projects/sample-project/instances/grai-instance/databases/grai"
	const session = db + "/sessions/local"
	var ddl, poll func() *http.Response
	f := setup(t, "spanner", obj{"project": "sample-project", "instance": "grai-instance", "database": "grai"}, func(r *http.Request) *http.Response {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		switch {
		case r.Method == "POST" && path == db+"/sessions":
			return response(200, obj{"name": session})
		case r.Method == "DELETE" && path == session:
			return response(200, obj{})
		case path == session+":executeSql":
			return response(200, obj{"rows": [][]string{{"GOOGLE_STANDARD_SQL"}}})
		case r.Method == "PATCH" && path == db+"/ddl":
			return ddl()
		case r.Method == "GET" && path == db+"/operations/pending":
			return poll()
		}
		t.Fatal("unexpected Spanner request", r.Method, r.URL)
		return nil
	})
	p := f.approve(f.params("execute", obj{"sql": "CREATE TABLE notes (id INT64 NOT NULL) PRIMARY KEY (id)"}))
	run := func() error { _, e := f.d.Execute(f.ctx, f.s, p); return e }
	runBy := func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, p); return e }
	// HTTP 409 to the schema change means that it was submitted before.
	checkChange(t, &ddl, string(spUnconfirmed), rejected, []int{400, 403}, run)
	for _, answer := range []func() *http.Response{cutSuccess, func() *http.Response { return rawResponse("[]") }} {
		ddl = answer
		if e := run(); e != spUnconfirmed {
			t.Errorf("schema change accepted, operation unreadable: %v", e)
		}
	}
	isDDL := func(r *http.Request) bool { return r.Method == "PATCH" && r.URL.Path == "/v1/"+db+"/ddl" }
	checkUnanswered(t, f, isDDL, string(spUnconfirmed), string(failed), runBy)
	ddl = func() *http.Response { return response(200, obj{"done": false, "name": db + "/operations/pending"}) }
	for _, status := range []int{302, 400, 403, 404, 409, 429, 499, 500, 501, 502, 503, 504, 505, 511} {
		for _, cut := range []bool{false, true} {
			poll = func() *http.Response { return googleError(status, cut) }
			if e := run(); e != spUnconfirmed {
				t.Errorf("poll, HTTP %d, cut %v: %v", status, cut, e)
			}
		}
	}
	poll = cutSuccess
	if e := run(); e != spUnconfirmed {
		t.Errorf("poll, success with a cut body: %v", e)
	}
	isPoll := func(r *http.Request) bool { return r.Method == "GET" && r.URL.Path == "/v1/"+db+"/operations/pending" }
	checkUnanswered(t, f, isPoll, string(spUnconfirmed), string(spUnconfirmed), runBy)
	poll = func() *http.Response { return response(200, obj{"done": true, "name": db + "/operations/other"}) }
	if e := run(); e != denied {
		t.Errorf("poll, another operation: %v", e)
	}
	poll = func() *http.Response { return response(200, obj{"done": true, "name": db + "/operations/pending"}) }
	if e := run(); e != nil {
		t.Errorf("schema change: %v", e)
	}
}

// An approved job cancellation that BigQuery answers with an error status that
// can follow an applied change, or with a success whose body cannot be read,
// or that gets no answer after its request was written, may have been
// applied. Any other error status rejects it, and a request that failed before
// it was written fails. An approved query reports every failure as
// unconfirmed.
func TestBigQueryCancelOutcome(t *testing.T) {
	var answer func() *http.Response
	job := obj{"projectId": "sample-project", "jobId": "job-1", "location": "US"}
	f := setup(t, "bigquery", obj{"project": "sample-project", "datasets": []string{"sales*"}, "location": "US"}, func(r *http.Request) *http.Response {
		switch path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/sample-project/"); path {
		case "jobs":
			ref := obj{"projectId": "sample-project", "datasetId": "sales", "tableId": "orders"}
			return response(200, obj{"statistics": obj{"query": obj{"referencedTables": []obj{ref}, "totalBytesProcessed": "512", "statementType": "INSERT"}}})
		case "queries":
			return response(200, obj{"jobReference": job, "jobComplete": true, "numDmlAffectedRows": "1"})
		case "jobs/job-1":
			return response(200, obj{"jobReference": job, "status": obj{"state": "RUNNING"}})
		case "jobs/job-1/cancel":
			return answer()
		}
		t.Fatal(r.Method, r.URL)
		return nil
	})
	f.json("execute", obj{"sql": "INSERT INTO sales.orders VALUES (1)"})
	jobs := array(f.json("job_history", nil)["jobs"])
	if len(jobs) != 1 {
		t.Fatal(jobs)
	}
	p := f.approve(f.params("job_cancel", obj{"handle": at(jobs[0], "handle")}))
	run := func() error { _, e := f.d.Execute(f.ctx, f.s, p); return e }
	checkChange(t, &answer, string(bqUnconfirmed), rejected, []int{403, 409}, run)
	answer = cutSuccess
	if e := run(); e != bqUnconfirmed {
		t.Errorf("success with a cut body: %v", e)
	}
	isCancel := func(r *http.Request) bool {
		return r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/jobs/job-1/cancel")
	}
	checkUnanswered(t, f, isCancel, string(bqUnconfirmed), string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, p); return e })
	answer = func() *http.Response { return response(200, obj{"job": job}) }
	if e := run(); e != nil {
		t.Errorf("cancel: %v", e)
	}
	insert := f.approve(f.params("execute", obj{"sql": "INSERT INTO sales.orders VALUES (1)"}))
	isQuery := func(r *http.Request) bool { return r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/queries") }
	checkUnanswered(t, f, isQuery, string(bqUnconfirmed), string(bqUnconfirmed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, insert); return e })
}

// An approved DML commit that Spanner answers with an error status that can
// follow an applied change, or with a success whose body cannot be read, or
// that gets no answer after its request was written, may have been applied.
// Any other error status, such as 409 for ABORTED, committed nothing and
// rejects it, and a commit that failed before it was written fails.
func TestSpannerCommitOutcome(t *testing.T) {
	const db = "projects/sample-project/instances/grai-instance/databases/grai"
	const session = db + "/sessions/local"
	var answer func() *http.Response
	commits := 0
	f := setup(t, "spanner", obj{"project": "sample-project", "instance": "grai-instance", "database": "grai"}, func(r *http.Request) *http.Response {
		switch path := strings.TrimPrefix(r.URL.Path, "/v1/"); {
		case r.Method == "POST" && path == db+"/sessions":
			return response(200, obj{"name": session})
		case r.Method == "DELETE" && path == session:
			return response(200, obj{})
		case path == session+":executeSql":
			return response(200, obj{"rows": [][]string{{"GOOGLE_STANDARD_SQL"}}, "stats": obj{"rowCountExact": "1"}})
		case path == session+":beginTransaction":
			return response(200, obj{"id": "tx1"})
		case path == session+":commit":
			commits++
			return answer()
		}
		// A commit that was sent is never rolled back, whatever its answer.
		t.Fatal("unexpected Spanner request", r.Method, r.URL)
		return nil
	})
	p := f.approve(f.params("execute", obj{"sql": "INSERT INTO notes (id) VALUES (1)"}))
	var res gpp.ToolResult
	run := func() error {
		commits = 0
		var e error
		res, e = f.d.Execute(f.ctx, f.s, p)
		if commits != 1 {
			t.Errorf("%d commits", commits)
		}
		return e
	}
	checkChange(t, &answer, string(spUnconfirmed), rejected, []int{400, 404, 409}, run)
	answer = cutSuccess
	if e := run(); e != spUnconfirmed {
		t.Errorf("success with a cut body: %v", e)
	}
	isCommit := func(r *http.Request) bool { return r.Method == "POST" && r.URL.Path == "/v1/"+session+":commit" }
	checkUnanswered(t, f, isCommit, string(spUnconfirmed), string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, p); return e })
	answer = func() *http.Response { return response(200, obj{"commitTimestamp": "2026-12-19T00:00:00Z"}) }
	if e := run(); e != nil || !strings.Contains(string(res.StructuredContent), `"commitTimestamp":"2026-12-19T00:00:00Z"`) {
		t.Errorf("commit: %v %s", e, res.StructuredContent)
	}
}

// An approved invocation whose request was written but got no answer may have
// run the workload, so it is reported unconfirmed; one that failed before it
// was written fails.
func TestCloudInvocationOutcome(t *testing.T) {
	f := cloudFixture(t, func(r *http.Request) *http.Response {
		if r.URL.Host == "run.googleapis.com" {
			return response(200, obj{"name": runPath, "uri": "https://sample.run.app", "etag": "v1"})
		}
		t.Fatal(r.URL)
		return nil
	})
	p := f.approve(f.params("invoke", obj{"resource": runResource, "body": "body"}))
	isWorkload := func(r *http.Request) bool { return r.Method == "POST" && r.URL.Host == "sample.run.app" }
	checkUnanswered(t, f, isWorkload, string(invokeUnconfirmed), string(failed), func(ctx context.Context) error { _, e := f.d.Execute(ctx, f.s, p); return e })
}
