package worker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestWorkerContract(t *testing.T) {
	d := Driver{Tools: []string{"read", "write"}, Classify: func(gpp.ClassifyParams) gpp.Classification { return gpp.Classification{} }, Preview: func(gpp.DescribeActionParams) gpp.ActionPreview { return gpp.ActionPreview{} }, Execute: func(context.Context, Session, gpp.ExecuteParams) (gpp.ToolResult, error) {
		return gpp.ToolResult{}, nil
	}, Test: func(context.Context, Session, gpp.TestParams) gpp.TestResult { return gpp.TestResult{} }}
	manifest := `[{"id":"a","tools":[{"name":"read"},{"name":"write"}]}]`
	for _, tc := range []struct {
		from, to string
		valid    bool
	}{
		{"", "", true}, {"write", "read", false}, {"write", "missing", false}, {"\"id\"", "\"wrong\"", false}, {"\"tools\"", "\"capabilities\":[\"prepare\"],\"tools\"", false},
	} {
		_, err := newHost([]byte(strings.Replace(manifest, tc.from, tc.to, 1)), map[string]Driver{"a": d})
		if (err == nil) != tc.valid {
			t.Errorf("replace %q with %q: %v", tc.from, tc.to, err)
		}
	}
	h, err := newHost([]byte(manifest), map[string]Driver{"a": d})
	if err != nil {
		t.Fatal(err)
	}
	p := gpp.HelloParams{Protocol: gpp.ProtocolVersion}
	p.Core.ConnectorAPI = gpp.ConnectorAPIVersion
	call := func(method string, p any, ok bool) any {
		raw, _ := json.Marshal(p)
		v, err := h.HandleRequest(t.Context(), method, raw)
		if (err == nil) != ok {
			t.Fatalf("%s: %v", method, err)
		}
		return v
	}
	load := gpp.LoadParams{Generation: "one", DataDir: t.TempDir()}
	call(gpp.MethodPluginLoad, load, false)
	call(gpp.MethodHostHello, p, true)
	call(gpp.MethodHostHello, p, false)
	raw, _ := json.Marshal(call(gpp.MethodPluginLoad, load, true))
	var loaded gpp.LoadedResult
	if json.Unmarshal(raw, &loaded) != nil || loaded.Type != "a" || len(loaded.Tools) != 2 {
		t.Fatal(string(raw))
	}
	call(gpp.MethodConnectorTools, gpp.ToolsParams{Generation: "other", Type: "a"}, false)
	call(gpp.MethodConnectorTools, gpp.ToolsParams{Generation: "one", Type: "a"}, true)
	call(gpp.MethodConnectorExecute, gpp.ExecuteParams{Generation: "one", Connection: gpp.ConnectionConfig{Type: "a"}, CallToken: "ok", Tool: "no"}, false)
}
