package limit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

const tablePageCursor = "cs1.after-the-worker-page"

func tablePage(rows, chars int) gpp.ToolResult {
	r := makeTable(rows, chars)
	r.Table.NextCursor = tablePageCursor
	r.StructuredContent = json.RawMessage(`{"statement":"SELECT","nextCursor":"structured-only","warnings":["slow query"]}`)
	r.Meta = json.RawMessage(`{"page":{"nextCursor":"result-only","index":2},"tag":9007199254740993}`)
	r.Content = []gpp.Content{
		gpp.TextContent("Pass nextCursor with the same SQL to continue this result."),
		gpp.TextContent("A warning\nMore rows: call again with cursor " + tablePageCursor),
	}
	r.Content[1].Meta = json.RawMessage(`{"nextCursor":"content-only","severity":"warning"}`)
	return r
}

func TestTableCursorStopsAtOmittedRows(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		rows, chars, maxRows int
		maxBytes             int64
		reason               string
	}{
		{"row limit", 3, 6, 2, kb512, "row_limit"},
		{"zero rows", 3, 6, 0, kb512, "row_limit"},
		{"first row too large", 1, 3000, 1, 1024, "size_limit"},
		{"partial by size", 20, 90, 20, 1024, "size_limit"},
		{"both limits", 20, 90, 10, 1024, "size_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tablePage(tc.rows, tc.chars)
			r.Truncated = true
			r.TruncatedReason = "response_limit"
			before, _ := json.Marshal(r)
			got := Limit(r, makeLimits(tc.maxRows, tc.maxBytes), 1)
			if !got.Truncated || got.TruncatedReason != tc.reason || len(got.Table.Rows) >= tc.rows || Size(got) > tc.maxBytes {
				t.Fatalf("unexpected page of %d rows, reason %q, %d bytes", len(got.Table.Rows), got.TruncatedReason, Size(got))
			}
			if tc.maxRows > 0 && tc.rows > 1 && len(got.Table.Rows) == 0 {
				t.Fatal("dropped rows that fit")
			}
			after, _ := json.Marshal(r)
			if !bytes.Equal(before, after) {
				t.Fatal("limiting modified the original worker result")
			}
			wire, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, stale := range []string{"nextCursor", tablePageCursor, "structured-only", "result-only", "content-only", "More rows:"} {
				if bytes.Contains(wire, []byte(stale)) {
					t.Fatalf("stale pagination %q in %s", stale, wire)
				}
			}
			for _, keep := range []string{"SELECT", "slow query", "A warning", `"index":2`, `"tag":9007199254740993`, `"severity":"warning"`} {
				if !bytes.Contains(wire, []byte(keep)) {
					t.Fatalf("lost non-pagination information %q in %s", keep, wire)
				}
			}
		})
	}
}

func TestTableCursorPreservesWholeWorkerPage(t *testing.T) {
	for _, n := range []int{0, 2} {
		for _, reason := range []string{"", "row_limit", "size_limit"} {
			r := tablePage(n, 500)
			r.Truncated = reason != ""
			r.TruncatedReason = reason
			got := Limit(r, makeLimits(n, kb512), 3)
			var s map[string]any
			if err := json.Unmarshal(got.StructuredContent, &s); err != nil {
				t.Fatal(err)
			}
			if len(got.Table.Rows) != n || got.Truncated != r.Truncated || got.TruncatedReason != reason || got.Table.NextCursor != tablePageCursor || s["nextCursor"] != tablePageCursor || !strings.HasSuffix(*got.Content[0].Text, "with cursor "+tablePageCursor) {
				t.Fatalf("whole %d-row page (%q) lost its continuation: %s", n, reason, got.StructuredContent)
			}
			if !bytes.Equal(got.Meta, r.Meta) || len(got.Content) != len(r.Content)+1 || !bytes.Equal(got.Content[2].Meta, r.Content[1].Meta) {
				t.Fatal("lost metadata on an intact page")
			}
			if n > 0 {
				// An exact fit must include the full page and both cursor copies.
				same := Limit(r, makeLimits(n, Size(got)), 3)
				if same.Table.NextCursor != tablePageCursor {
					t.Fatal("exact fit lost its cursor")
				}
				short := Limit(r, makeLimits(n, Size(got)-1), 3)
				if len(short.Table.Rows) >= n || short.Table.NextCursor != "" || Size(short) > Size(got)-1 {
					t.Fatal("one-byte overflow was treated as an intact page")
				}
			}
		}
	}
}

func TestTrimmedTablePreservesDataNamedNextCursor(t *testing.T) {
	r := gpp.ToolResult{
		Table: &gpp.Table{
			Columns: []gpp.Column{{Name: "nextCursor"}},
			Rows:    []any{map[string]any{"nextCursor": "actual cell"}, map[string]any{"nextCursor": "second cell"}},
		},
		StructuredContent: json.RawMessage(`{"nextCursor":"worker metadata only"}`),
	}
	got := Limit(r, makeLimits(1, kb512), 0)
	var s map[string]any
	if err := json.Unmarshal(got.StructuredContent, &s); err != nil {
		t.Fatal(err)
	}
	if _, has := s["nextCursor"]; has {
		t.Fatal("structured-only cursor survived row trimming")
	}
	if s["rows"].([]any)[0].(map[string]any)["nextCursor"] != "actual cell" || !strings.Contains(*got.Content[0].Text, "actual cell") {
		t.Fatal("removed ordinary column data")
	}
}

func TestTrimmedTableKeepsWarningsContainingShortCursor(t *testing.T) {
	r := makeTable(2, 1)
	r.Table.NextCursor = "1"
	r.Content = []gpp.Content{
		gpp.TextContent("1 warning about column nextCursor\nCursor: 1"),
		gpp.TextContent("1"),
		gpp.TextContent("The first row took 11 ms."),
	}
	got := Limit(r, makeLimits(1, kb512), 0)
	if len(got.Content) != 3 || strings.TrimSpace(*got.Content[1].Text) != "1 warning about column nextCursor" || *got.Content[2].Text != "The first row took 11 ms." {
		t.Fatalf("lost a warning or emitted a stale paging note: %+v", got.Content)
	}
}
