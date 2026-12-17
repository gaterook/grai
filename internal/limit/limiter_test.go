package limit

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
)

const kb512 = 512 * 1024

func makeTable(rows, cellChars int) gpp.ToolResult {
	r := make([]any, rows)
	cell := strings.Repeat("x", cellChars)
	for i := 0; i < rows; i++ {
		r[i] = []any{i, cell}
	}
	return gpp.ToolResult{
		Table: &gpp.Table{
			Columns: []gpp.Column{
				{Name: "id", Type: "int4"},
				{Name: "status", Type: "text"},
			},
			Rows: r,
		},
	}
}

func makeLimits(maxRows int, maxBytes int64) gpp.Limits {
	return gpp.Limits{
		MaxRows:          maxRows,
		MaxLines:         1000,
		MaxResponseBytes: maxBytes,
		MaxCellChars:     8192,
	}
}

func TestSmallTableShapingAndPadding(t *testing.T) {
	r := Limit(makeTable(3, 6), makeLimits(1000, kb512), 38)
	if r.Truncated {
		t.Fatal("small table should not be truncated")
	}
	wantText := "3 rows · 38 ms\nid  status\n0   xxxxxx\n1   xxxxxx\n2   xxxxxx"
	if len(r.Content) != 1 || *r.Content[0].Text != wantText {
		t.Fatalf("table text:\ngot:\n%s\nwant:\n%s", *r.Content[0].Text, wantText)
	}
	var s map[string]any
	if err := json.Unmarshal(r.StructuredContent, &s); err != nil {
		t.Fatal(err)
	}
	if int(s["rowCount"].(float64)) != 3 || int(s["elapsedMs"].(float64)) != 38 || s["truncated"].(bool) {
		t.Fatalf("unexpected structuredContent: %v", s)
	}
	if _, has := s["truncatedReason"]; has {
		t.Fatal("untruncated table should not have truncatedReason")
	}
}

func TestRowLimitAndBinarySearchSizeLimit(t *testing.T) {
	r := Limit(makeTable(150, 10), makeLimits(100, kb512), 5)
	if !r.Truncated || r.TruncatedReason != "row_limit" || len(r.Table.Rows) != 100 {
		t.Fatalf("row limit failed: truncated=%v reason=%q rows=%d", r.Truncated, r.TruncatedReason, len(r.Table.Rows))
	}
	if !strings.HasPrefix(*r.Content[0].Text, "100 rows of 150, cut by the row limit · 5 ms") {
		t.Fatalf("unexpected header: %q", *r.Content[0].Text)
	}

	// Size-limited table trimmed via binary search.
	big := Limit(makeTable(5000, 400), makeLimits(10000, kb512), 12)
	sz := Size(big)
	if sz > kb512 || sz < kb512-2000 {
		t.Fatalf("binary search cut size = %d (want close to %d)", sz, kb512)
	}
	if big.TruncatedReason != "size_limit" || len(big.Table.Rows) < 1 || len(big.Table.Rows) >= 5000 {
		t.Fatalf("unexpected size-limited table: reason=%q rows=%d", big.TruncatedReason, len(big.Table.Rows))
	}

	// Long cells truncated in text at 200 chars, preserved in structured rows.
	long := Limit(makeTable(1, 500), makeLimits(10, kb512), 1)
	lines := strings.Split(*long.Content[0].Text, "\n")
	if !strings.HasSuffix(lines[2], "…") || utf8.RuneCountInString(lines[2]) >= 220 {
		t.Fatalf("cell not truncated in text: len=%d", utf8.RuneCountInString(lines[2]))
	}
	if len(long.Table.Rows[0].([]any)[1].(string)) != 500 {
		t.Fatal("structured row cell should remain 500 chars")
	}
}

func TestLargestArrayBinarySearchAndUTF8TextCut(t *testing.T) {
	items := make([]map[string]any, 4000)
	for i := range items {
		items[i] = map[string]any{"name": fmt.Sprintf("pod-%d", i), "spec": strings.Repeat("y", 200)}
	}
	raw, _ := json.Marshal(map[string]any{
		"kind":     "pods",
		"warnings": []string{"w1"},
		"items":    items,
	})
	res := gpp.ToolResult{
		Content:           []gpp.Content{gpp.TextContent("4000 pods")},
		StructuredContent: raw,
	}
	cut := Limit(res, makeLimits(1000, kb512), 0)
	if Size(cut) > kb512 || !cut.Truncated || cut.TruncatedReason != "size_limit" {
		t.Fatalf("array cut failed: size=%d truncated=%v", Size(cut), cut.Truncated)
	}
	var out map[string]any
	_ = json.Unmarshal(cut.StructuredContent, &out)
	keptItems := out["items"].([]any)
	if len(keptItems) == 0 || len(keptItems) >= 4000 {
		t.Fatalf("unexpected kept items count: %d", len(keptItems))
	}

	// UTF-8 code-point boundary truncation.
	bigText := strings.Repeat("é🙂", 200000)
	tcut := Limit(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent(bigText)}}, makeLimits(1000, kb512), 0)
	if Size(tcut) > kb512 || !utf8.ValidString(*tcut.Content[0].Text) || !strings.HasSuffix(*tcut.Content[0].Text, cutTextNote) {
		t.Fatalf("UTF-8 text cut invalid: size=%d valid=%v", Size(tcut), utf8.ValidString(*tcut.Content[0].Text))
	}

	// Prefix UTF-8 helper checks.
	if UTF8Prefix("aé🙂b", 1) != "a" || UTF8Prefix("aé🙂b", 2) != "a" ||
		UTF8Prefix("aé🙂b", 3) != "aé" || UTF8Prefix("aé🙂b", 6) != "aé" ||
		UTF8Prefix("aé🙂b", 7) != "aé🙂" {
		t.Fatal("UTF8Prefix byte boundary failed")
	}
}

func TestLargestBinaryDroppedFirstAndHashPreview(t *testing.T) {
	small := base64.StdEncoding.EncodeToString(make([]byte, 600))
	large := base64.StdEncoding.EncodeToString(make([]byte, 3000))
	r := gpp.ToolResult{
		Content: []gpp.Content{
			gpp.TextContent("caption"),
			gpp.ImageContent(large, "image/png"),
			gpp.ImageContent(small, "image/png"),
		},
	}
	cut := Limit(r, makeLimits(1000, 2000), 1)
	if Size(cut) > 2000 {
		t.Fatalf("expected size <= 2000, got %d", Size(cut))
	}
	if cut.Content[1].Data != nil || *cut.Content[1].Text != "[image image/png, 2 KB, left out: larger than the size limit]" {
		t.Fatalf("large image not dropped properly: %+v", cut.Content[1])
	}
	if cut.Content[2].Data == nil || *cut.Content[2].Data != small {
		t.Fatal("small image should be kept")
	}
	if !strings.Contains(Preview(cut, 200), "[image image/png, 600 bytes]") {
		t.Fatalf("preview missing small image note: %q", Preview(cut, 200))
	}

	h := SHA256(gpp.ToolResult{Content: []gpp.Content{gpp.TextContent("hello")}})
	if len(h) != 64 {
		t.Fatalf("unexpected sha256: %q", h)
	}
}
