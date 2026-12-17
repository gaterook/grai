package limit

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestConformanceResultLimiter(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "result-limiter.json"))
	if err != nil {
		t.Fatalf("read result-limiter.json: %v", err)
	}
	var corpus struct {
		TableCases []struct {
			Name               string `json:"name"`
			Rows               int    `json:"rows"`
			CellChars          int    `json:"cellChars"`
			MaxRows            int    `json:"maxRows"`
			MaxResponseBytes   int64  `json:"maxResponseBytes"`
			ElapsedMs          int64  `json:"elapsedMs"`
			ExpectedRowCount   int    `json:"expectedRowCount"`
			ExpectedTruncated  bool   `json:"expectedTruncated"`
			ExpectedReason     string `json:"expectedReason"`
			ExpectedTextPrefix string `json:"expectedTextPrefix"`
			EnforceMaxBytes    bool   `json:"enforceMaxBytes"`
		} `json:"tableCases"`
		UTF8PrefixCases []struct {
			Input    string `json:"input"`
			MaxBytes int64  `json:"maxBytes"`
			Expected string `json:"expected"`
		} `json:"utf8PrefixCases"`
		BinaryDropCase struct {
			SmallBytes               int    `json:"smallBytes"`
			LargeBytes               int    `json:"largeBytes"`
			MaxResponseBytes         int64  `json:"maxResponseBytes"`
			ExpectedLargeDroppedNote string `json:"expectedLargeDroppedNote"`
			ExpectedSmallKept        bool   `json:"expectedSmallKept"`
		} `json:"binaryDropCase"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse result-limiter.json: %v", err)
	}

	for _, tc := range corpus.TableCases {
		t.Run("table/"+tc.Name, func(t *testing.T) {
			r := Limit(makeTable(tc.Rows, tc.CellChars), makeLimits(tc.MaxRows, tc.MaxResponseBytes), tc.ElapsedMs)
			if r.Truncated != tc.ExpectedTruncated {
				t.Fatalf("truncated = %v, want %v", r.Truncated, tc.ExpectedTruncated)
			}
			if r.TruncatedReason != tc.ExpectedReason {
				t.Fatalf("reason = %q, want %q", r.TruncatedReason, tc.ExpectedReason)
			}
			if tc.ExpectedRowCount > 0 && len(r.Table.Rows) != tc.ExpectedRowCount {
				t.Fatalf("rowCount = %d, want %d", len(r.Table.Rows), tc.ExpectedRowCount)
			}
			if tc.ExpectedTextPrefix != "" && !strings.HasPrefix(*r.Content[0].Text, tc.ExpectedTextPrefix) {
				t.Fatalf("text %q missing prefix %q", *r.Content[0].Text, tc.ExpectedTextPrefix)
			}
			if tc.EnforceMaxBytes && Size(r) > tc.MaxResponseBytes {
				t.Fatalf("size %d exceeds maxResponseBytes %d", Size(r), tc.MaxResponseBytes)
			}
		})
	}

	for _, uc := range corpus.UTF8PrefixCases {
		if got := UTF8Prefix(uc.Input, uc.MaxBytes); got != uc.Expected {
			t.Errorf("UTF8Prefix(%q, %d) = %q, want %q", uc.Input, uc.MaxBytes, got, uc.Expected)
		}
	}

	bc := corpus.BinaryDropCase
	small := base64.StdEncoding.EncodeToString(make([]byte, bc.SmallBytes))
	large := base64.StdEncoding.EncodeToString(make([]byte, bc.LargeBytes))
	cut := Limit(gpp.ToolResult{
		Content: []gpp.Content{
			gpp.TextContent("caption"),
			gpp.ImageContent(large, "image/png"),
			gpp.ImageContent(small, "image/png"),
		},
	}, makeLimits(1000, bc.MaxResponseBytes), 1)
	if cut.Content[1].Text == nil || *cut.Content[1].Text != bc.ExpectedLargeDroppedNote {
		t.Fatalf("large binary drop note = %+v, want %q", cut.Content[1], bc.ExpectedLargeDroppedNote)
	}
	if bc.ExpectedSmallKept && (cut.Content[2].Data == nil || *cut.Content[2].Data != small) {
		t.Fatal("small binary should have been kept")
	}
}
