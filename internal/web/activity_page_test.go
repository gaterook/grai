package web

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

func TestActivityRangePaginationAndCompatibility(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	path := base + "/api/activity"
	if code := getAPI(t, client, path+"?limit=500", "").StatusCode; code != http.StatusUnauthorized {
		t.Fatalf("no browser session: %d", code)
	}
	csrf := signIn(t, srv, client, "/console")
	if code := getAPI(t, client, path+"?limit=500", "").StatusCode; code != http.StatusForbidden {
		t.Fatalf("missing CSRF token: %d", code)
	}
	for _, query := range []string{
		"limit=0", "limit=1001", "limit=one", "limit=2&limit=1", "from=-1", "to=",
		"from=9&to=9", "from=9&to=2", "cursor=0:tool_call:0", "cursor=0:unknown:1",
		"to=25&cursor=25:setup_change:1", "from=1&cursor=0:tool_call:2", "cursor=19:tool_call:xyz",
	} {
		if code := getAPI(t, client, path+"?"+query, csrf).StatusCode; code != http.StatusBadRequest {
			t.Errorf("invalid query %q returned %d", query, code)
		}
	}
	ctx := t.Context()
	db := eng.Store()
	// A page boundary can fall inside either chain, including among rows
	// that share their timestamp across both chains.
	err := db.WithTx(ctx, func(tx *sql.Tx) error {
		for i := 0; i < 135; i++ {
			ts := int64(2000 + i%2)
			if i < 2 {
				ts = []int64{1999, 2002}[i]
			}
			if i%3 == 0 {
				err := db.AppendSetupChangeTx(ctx, tx, &audit.SetupChangeRow{
					CreatedAtMs: ts, What: "connection", Subject: "orders-dev",
				})
				if err != nil {
					return err
				}
			} else if err := db.AppendToolCallTx(ctx, tx, &audit.ToolCallRow{
				CreatedAtMs: ts, CallID: fmt.Sprintf("call-%d", i), Phase: "completed", Decision: "allowed",
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var counts struct{ ActivityCount int }
	if err := json.Unmarshal([]byte(readBody(t, getAPI(t, client, base+"/api/status", csrf))), &counts); err != nil || counts.ActivityCount != 135 {
		t.Fatalf("navigation must count the whole audit log, got %d: %v", counts.ActivityCount, err)
	}
	load := func(link string) ops.BrowserActivityPage {
		t.Helper()
		resp := getAPI(t, client, link, csrf)
		body := readBody(t, resp)
		var report ops.BrowserActivityPage
		if err := json.Unmarshal([]byte(body), &report); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("activity page: %d %.200s, %v", resp.StatusCode, body, err)
		}
		return report
	}
	for _, link := range []string{path, base + "/api/audit"} {
		report := load(link)
		if len(report.Items) != 100 || report.Chain == nil || !report.Chain.Valid {
			t.Fatalf("%s: %d items, chain %+v", link, len(report.Items), report.Chain)
		}
	}
	query := url.Values{"from": {"2000"}, "to": {"2002"}, "limit": {"17"}}
	var got []ops.ActivityEntry
	for {
		report := load(path + "?" + query.Encode())
		if report.Chain != nil || len(report.Items) > 17 || len(report.Items) == 0 || len(got) > 133 {
			t.Fatalf("unexpected page of %d items after %d", len(report.Items), len(got))
		}
		got = append(got, report.Items...)
		if report.NextCursor == "" {
			break
		}
		query.Set("cursor", report.NextCursor)
	}
	if len(got) != 133 {
		t.Fatalf("got %d rows, want 133", len(got))
	}
	for i, row := range got {
		if row.CreatedMs < 2000 || row.CreatedMs >= 2002 || row.NotByGrai {
			t.Fatalf("out of range or unverified row: %+v", row)
		}
		if i > 0 {
			prev := got[i-1]
			if row.CreatedMs > prev.CreatedMs || row.CreatedMs == prev.CreatedMs &&
				(row.Kind < prev.Kind || row.Kind == prev.Kind && row.ID >= prev.ID) {
				t.Fatalf("duplicate or out of order: %+v after %+v", row, prev)
			}
		}
	}
	if empty := load(path + "?from=2003&to=2004"); empty.Items == nil || len(empty.Items) != 0 || empty.NextCursor != "" {
		t.Fatalf("empty range: %+v", empty)
	}
}

func TestActivityBrowserFieldsAndRawPhases(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := signIn(t, srv, client, "/console")
	ctx := t.Context()
	db := eng.Store()
	zero, n := int64(0), int64(128)
	private := json.RawMessage(`{"hidden":"private-value"}`)
	first := audit.ToolCallRow{
		CreatedAtMs: 1000, CallID: "original", ApprovalID: "ap_one", ToolName: "query", EndpointSlug: "default",
		TokenLabel: "codex", ConnectionName: "orders-dev", Classification: "write", Decision: "pending", Phase: "received",
		TraceID: "trace-one", SpanID: "span-one", RequestBytes: &zero, Env: "dev",
		ClientInfoJSON: private, ArgsMaskedJSON: private, FacetsJSON: private,
	}
	if err := db.AppendToolCall(ctx, &first); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendToolCall(ctx, &audit.ToolCallRow{
		CreatedAtMs: 1001, CallID: "ap_one", ApprovalID: "ap_one", Phase: "completed", Decision: "approved",
		DurationMs: &zero, ResultBytes: &n, GatewayMs: &zero, ResourceMs: &n, DecidedVia: "app",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertAuditCallDetail(ctx, &store.AuditCallDetail{
		CallID: "ap_one", ConnectionType: "postgres", ConnectionEnv: "dev", ClientName: "codex",
		ActionText: "Update password=private-value", ArgumentsJSON: string(private),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSetupChange(ctx, &audit.SetupChangeRow{
		CreatedAtMs: 1002, What: "change-request", Subject: "ap_two", ChangeFrom: "running", ChangeTo: "completed",
		Reason: "login failed password=private-value", ByActor: "human", DetailsJSON: private, EndpointSlug: "default",
	}); err != nil {
		t.Fatal(err)
	}
	resp := getAPI(t, client, base+"/api/activity?from=1000&to=1003", csrf)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "private-value") ||
		!strings.Contains(body, `"requestBytes":null`) || !strings.Contains(body, `"resultBytes":null`) {
		t.Fatalf("unexpected activity: %d %s", resp.StatusCode, body)
	}
	var report ops.BrowserActivityPage
	if err := json.Unmarshal([]byte(body), &report); err != nil || len(report.Items) != 3 {
		t.Fatalf("%d rows, %v", len(report.Items), err)
	}
	setup, done, start := report.Items[0], report.Items[1], report.Items[2]
	if setup.Event != "change-request" || setup.Subject != "ap_two" || setup.ApprovalID != setup.Subject ||
		setup.ChangeFrom != "running" || setup.ChangeTo != "completed" || setup.Client != "human" || setup.Endpoint != "default" {
		t.Fatalf("setup summary: %+v", setup)
	}
	if start.TraceID != "trace-one" || start.SpanID != "span-one" || start.Endpoint != "default" || start.Phase != "received" ||
		start.CallID != "original" || start.ApprovalID != "ap_one" || start.RequestBytes == nil || *start.RequestBytes != 0 ||
		start.ResultBytes != nil || start.Client != "codex" || start.Env != "dev" || start.Classification != "write" || start.ConnectionType != "postgres" {
		t.Fatalf("received: %+v", start)
	}
	if done.Phase != "completed" || done.ApprovalID != start.ApprovalID || done.RequestBytes != nil || done.ResultBytes == nil ||
		*done.ResultBytes != 128 || done.DurationMs == nil || *done.DurationMs != 0 || done.GatewayMs == nil || *done.GatewayMs != 0 ||
		done.ResourceMs == nil || *done.ResourceMs != 128 || done.Client != "codex" || done.Env != "dev" || done.DecidedVia != "app" {
		t.Fatalf("completed: %+v", done)
	}
	for _, route := range []string{"activity", "audit"} {
		path := fmt.Sprintf("%s/api/%s/%d?kind=tool_call", base, route, first.ID)
		resp := getAPI(t, client, path, csrf)
		var detail ops.ActivityDetail
		if err := json.Unmarshal([]byte(readBody(t, resp)), &detail); err != nil || resp.StatusCode != http.StatusOK ||
			detail.BrowserMeasurements == nil || detail.TraceID != "trace-one" || detail.RequestBytes == nil || *detail.RequestBytes != 0 {
			t.Fatalf("%s detail: %d %+v, %v", route, resp.StatusCode, detail, err)
		}
	}
	model, err := eng.ListActivityForClient(ctx, "codex", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := eng.GetActivityDetailForClient(ctx, "codex", "tool_call", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]any{model, detail})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"traceId", "spanId", "gatewayMs", "resourceMs", "requestBytes", "endpoint"} {
		if strings.Contains(string(raw), `"`+key+`":`) {
			t.Errorf("browser-only field %s leaked to the model", key)
		}
	}
}
