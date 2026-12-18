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

	template := gpp.TemplateParams{Generation: "one", RunsOn: gpp.ConnectionConfig{Type: "a"}, Kind: "openapi", Definition: json.RawMessage("{}")}
	call(gpp.MethodTemplateCompile, template, false)
	d.TemplateCompile = func(v gpp.TemplateParams) gpp.CompileResult { return gpp.CompileResult{Digest: v.Kind} }
	d.TemplatePreview = func(v gpp.TemplateParams) gpp.ActionPreview { return gpp.ActionPreview{Target: v.RunsOn.Type} }
	h.drivers["a"] = d
	if call(gpp.MethodTemplateCompile, template, true).(gpp.CompileResult).Digest != "openapi" {
		t.Fatal("wrong compiler")
	}
	if call(gpp.MethodTemplatePreview, template, true).(gpp.ActionPreview).Target != "a" {
		t.Fatal("wrong preview")
	}
	b := &gpp.TemplateBinding{TemplateID: "sample", Version: 1, Binding: json.RawMessage("{}")}
	x := gpp.ExecuteParams{Generation: "one", CallToken: "ok", Connection: template.RunsOn, Tool: "dynamic", Template: b}
	call(gpp.MethodConnectorExecute, x, true)
	x.Tool = "write"
	call(gpp.MethodConnectorExecute, x, false)
	template.RunsOn.Type = "b"
	call(gpp.MethodTemplateCompile, template, false)
}
