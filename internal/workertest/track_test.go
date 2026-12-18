package workertest

import (
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestSuccessful(t *testing.T) {
	for _, result := range []gpp.ToolResult{
		{},
		{StructuredContent: []byte(" null "), Content: []gpp.Content{{Text: new("null")}}},
		{StructuredContent: []byte("{")},
		{IsError: true, Content: []gpp.Content{{Text: new("denied")}}},
	} {
		if successful(result) {
			t.Errorf("counted unsuccessful result: %+v", result)
		}
	}
	for _, result := range []gpp.ToolResult{
		{Table: &gpp.Table{}},
		{Content: []gpp.Content{{Text: new("done")}}},
		{StructuredContent: []byte("[]")},
	} {
		if !successful(result) {
			t.Errorf("skipped successful result: %+v", result)
		}
	}
}
