package inspect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestConformanceActionInspector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "action-inspector.json"))
	if err != nil {
		t.Fatalf("read action-inspector.json: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Name                string `json:"name"`
			Language            string `json:"language"`
			Text                string `json:"text"`
			ExpectedHidden      int    `json:"expectedHidden"`
			ExpectedConfusables int    `json:"expectedConfusables"`
			ExpectedClean       bool   `json:"expectedClean"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse action-inspector.json: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("empty action-inspector.json")
	}

	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := Inspect(tc.Text, tc.Language)
			if got.HiddenChars != tc.ExpectedHidden {
				t.Fatalf("hiddenChars = %d, want %d (segments=%+v)", got.HiddenChars, tc.ExpectedHidden, got.Segments)
			}
			if got.Confusables != tc.ExpectedConfusables {
				t.Fatalf("confusables = %d, want %d (segments=%+v)", got.Confusables, tc.ExpectedConfusables, got.Segments)
			}
			if got.Clean() != tc.ExpectedClean {
				t.Fatalf("clean = %v, want %v", got.Clean(), tc.ExpectedClean)
			}
		})
	}
}
