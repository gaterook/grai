package limit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

func BenchmarkLimitWideDecimals(b *testing.B) {
	const item = "1.2345678901234567e-300"
	raw := []byte(`{"items":[` + strings.Repeat(item+",", 12000) + item + `]}`)
	r := gpp.ToolResult{StructuredContent: raw}
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := Limit(r, makeLimits(1000, 64<<10), 0)
		if !got.Truncated || len(got.StructuredContent) > 64<<10 {
			b.Fatal("invalid limit")
		}
	}
}

func TestLargestArrayKeepsExactFittingPrefix(t *testing.T) {
	// Include a second array and the cost of replacing a previous marker.
	const value = `{"a":"λ\\\n","b":-1.2345678901234567e-300}`
	raw := []byte(`{"warnings":["keep me"],"items":[` + strings.Repeat(value+",", 50) + value + `],"truncated":false}`)
	r := gpp.ToolResult{StructuredContent: raw, Content: []gpp.Content{gpp.TextContent("caption")}}
	decoded, err := canonical.DecodeValue(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := decoded.(map[string]any)
	all := want["items"].([]any)
	want["truncated"] = true
	want["items"] = all[:6]
	exact, err := canonical.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []int64{-1, 0, 1} {
		budget := int64(len(exact)+len("caption")) + delta
		got := Limit(r, makeLimits(10, budget), 0)
		var result struct {
			Items     []any
			Warnings  []string
			Truncated bool
		}
		n := 6
		if delta < 0 {
			n--
		}
		if err := json.Unmarshal(got.StructuredContent, &result); err != nil || len(result.Items) != n || len(result.Warnings) != 1 || !result.Truncated || Size(got) > budget {
			t.Fatalf("delta %d: size %d, kept %d: %v", delta, Size(got), len(result.Items), err)
		}
	}
}

func TestSizeLimitIncludesOmissionNotesAndTableHeaders(t *testing.T) {
	// The content block will not fit alongside this structured value.
	r := gpp.ToolResult{StructuredContent: []byte(`"` + strings.Repeat("x", 1000) + `"`), Content: []gpp.Content{gpp.TextContent(strings.Repeat("y", 200))}}
	table := makeTable(1, 5)
	table.Table.Columns[0].Name = strings.Repeat("z", 2050)
	for name, result := range map[string]gpp.ToolResult{"note": r, "columns": table} {
		t.Run(name, func(t *testing.T) {
			got := Limit(result, makeLimits(1, 1024), 0)
			if !got.Truncated || got.TruncatedReason != "size_limit" || Size(got) > 1024 || len(got.Content) == 0 {
				t.Fatalf("result: truncated=%v bytes=%d blocks=%d", got.Truncated, Size(got), len(got.Content))
			}
		})
	}
}
