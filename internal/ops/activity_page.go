package ops

import (
	"context"
	"fmt"
	"strings"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
)

// BrowserMeasurements is populated only for the signed-in page. Missing
// measurements stay unknown, even if another phase of the call has a value.
type BrowserMeasurements struct {
	Endpoint       string `json:"endpoint,omitempty"`
	TraceID        string `json:"traceId,omitempty"`
	SpanID         string `json:"spanId,omitempty"`
	RequestBytes   *int64 `json:"requestBytes"`
	GatewayMs      *int64 `json:"gatewayMs,omitempty"`
	ResourceMs     *int64 `json:"resourceMs,omitempty"`
	ApprovalWaitMs *int64 `json:"approvalWaitMs,omitempty"`
}

func measurements(r audit.ToolCallRow) BrowserMeasurements {
	return BrowserMeasurements{
		Endpoint: r.EndpointSlug, TraceID: r.TraceID, SpanID: r.SpanID,
		RequestBytes: r.RequestBytes, GatewayMs: r.GatewayMs, ResourceMs: r.ResourceMs,
		ApprovalWaitMs: r.ApprovalWaitMs,
	}
}

// BrowserActivityFields supplements a list item without exposing payloads,
// transport headers, client metadata or extra fields to MCP and CLI callers.
type BrowserActivityFields struct {
	BrowserMeasurements
	Phase          string `json:"phase,omitempty"`
	Classification string `json:"classification,omitempty"`
	ErrorKind      string `json:"errorKind,omitempty"`
	ResultBytes    *int64 `json:"resultBytes"`
	MaskedCount    *int   `json:"maskedCount,omitempty"`
	Truncated      *bool  `json:"truncated,omitempty"`
	DecidedVia     string `json:"decidedVia,omitempty"`
	Subject        string `json:"subject,omitempty"`
	ChangeFrom     string `json:"changeFrom,omitempty"`
	ChangeTo       string `json:"changeTo,omitempty"`
}

type BrowserActivityPage struct {
	ActivityReport
	NextCursor string `json:"nextCursor,omitempty"`
}

// BrowserActivity returns raw phases for drill-down. The browser groups them
// by approval ID, then by call ID for calls that needed no approval.
func (e *Engine) BrowserActivity(ctx context.Context, page store.ActivityRange, verify bool) (BrowserActivityPage, error) {
	if page.Limit < 1 || page.Limit > 1000 || page.From < 0 || page.To <= page.From {
		return BrowserActivityPage{}, ErrInvalidInput
	}
	calls, changes, details, err := e.store.ActivityRows(ctx, page)
	if err != nil {
		return BrowserActivityPage{}, err
	}
	items := e.activityEntries(ctx, calls, changes, details, true)
	var result BrowserActivityPage
	if len(items) > page.Limit {
		items = items[:page.Limit]
		last := items[len(items)-1]
		result.NextCursor = fmt.Sprintf("%d:%s:%d", last.CreatedMs, last.Kind, last.ID)
	}
	result.Items = items
	if verify {
		if chain, err := e.VerifyAuditChain(ctx); err == nil {
			result.Chain = &chain
		}
	}
	return result, nil
}

func (e *Engine) browserSummary(s string) string {
	return compactOneLine(e.masker.Text(s, nil, mask.SecretsOnly).Text, maxSummaryReasonRunes)
}

func (e *Engine) browserSetup(r audit.SetupChangeRow, entry *ActivityEntry) {
	short := e.browserSummary
	entry.BrowserActivityFields = &BrowserActivityFields{
		BrowserMeasurements: BrowserMeasurements{Endpoint: r.EndpointSlug},
		Subject:             short(r.Subject), ChangeFrom: short(r.ChangeFrom), ChangeTo: short(r.ChangeTo),
	}
	entry.Detail = short(entry.Detail)
	entry.SummaryReason = short(entry.SummaryReason)
	entry.Outcome = entry.ChangeTo
	if r.What == "change-request" && strings.HasPrefix(r.Subject, "ap_") {
		entry.ApprovalID = entry.Subject
	}
}
