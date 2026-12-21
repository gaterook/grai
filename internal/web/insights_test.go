package web

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/store"
)

func TestInsightsRequiresSignedInPageAndReturnsOnlyAggregates(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	url := base + "/api/insights"
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if code := getAPI(t, client, url, "").StatusCode; code != http.StatusUnauthorized {
		t.Fatalf("no browser session: %d", code)
	}
	csrf := signIn(t, srv, client, "/console")
	if code := getAPI(t, client, url, "").StatusCode; code != http.StatusForbidden {
		t.Fatalf("missing CSRF token: %d", code)
	}
	input := int64(32)
	err := eng.Store().AppendToolCall(t.Context(), &audit.ToolCallRow{
		EndpointSlug: store.DefaultEndpointSlug, CallID: "private-call", ToolName: "private-tool",
		Phase: "completed", Decision: "allowed", RequestBytes: &input,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := getAPI(t, client, url, csrf)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "private-") {
		t.Fatalf("unexpected response: %d %.300s", resp.StatusCode, body)
	}
	var report struct {
		Days []store.InsightDay `json:"days"`
	}
	if err := json.Unmarshal([]byte(body), &report); err != nil || len(report.Days) != 30 {
		t.Fatalf("got %d days, %v", len(report.Days), err)
	}
	today := report.Days[29]
	if today.Calls != 1 || today.RequestBytes != 32 || today.RequestSamples != 1 || today.ResultSamples != 0 {
		t.Fatalf("wrong summary: %+v", today)
	}
}
