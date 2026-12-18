// Command sql runs the test-only, read-only SQL worker. Protocol messages go
// exclusively through GPP. Never expose driver errors or credentials.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// The read-only subset of the SQL module manifest. Keep definition hashes
// identical so existing endpoint rules continue to refer to these tools.
//
//go:embed tools.json
var manifest []byte

type worker struct {
	peer       *gpp.JsonRpcPeer
	mu         sync.Mutex
	hello      bool
	generation string
	home       string
	types      []gpp.TypeTools
}

func main() {
	w := &worker{}
	w.peer = gpp.NewPeer(os.Stdin, os.Stdout, w, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16})
	<-w.peer.Start().Closed()
}

func (w *worker) HandleNotification(string, json.RawMessage) {
	// No pooled credentials or connections. The GPP peer handles cancellation.
}

var badParams = &gpp.RPCError{Code: gpp.ErrCodeInvalidParams, Message: "Invalid SQL worker request."}
var notLoaded = &gpp.RPCError{Code: gpp.ErrCodePluginNotLoaded, Message: "SQL worker generation is not loaded."}

func (w *worker) handshake(method string, raw json.RawMessage) (any, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if method == gpp.MethodHostHello {
		var p gpp.HelloParams
		if json.Unmarshal(raw, &p) != nil || w.hello || p.Protocol != gpp.ProtocolVersion {
			return nil, badParams
		}
		major, err := gpp.ParseMajorSemver(p.Core.ConnectorAPI)
		if err != nil || major != gpp.ConnectorAPIMajor {
			return nil, badParams
		}
		w.hello = true
		return gpp.HelloResult{Protocol: gpp.ProtocolVersion, Host: gpp.HelloHost{Version: "0.1.0", ConnectorAPI: gpp.ConnectorAPIVersion}, PID: int64(os.Getpid()), Capabilities: []string{"health"}}, nil
	}
	var p gpp.LoadParams
	if json.Unmarshal(raw, &p) != nil || !w.hello || p.Generation == "" || w.generation != "" || !filepath.IsAbs(p.DataDir) {
		return nil, badParams
	}
	if json.Unmarshal(manifest, &w.types) != nil {
		return nil, badParams
	}
	w.generation = p.Generation
	w.home = filepath.Dir(filepath.Dir(p.DataDir))
	return gpp.LoadedResult{ConnectorAPI: gpp.ConnectorAPIVersion, Generation: p.Generation, Types: w.types}, nil
}

func (w *worker) tools(kind string) []gpp.ToolDefinition {
	for _, m := range w.types {
		if m.Type == kind {
			return m.Tools
		}
	}
	return nil
}

func (w *worker) HandleRequest(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case gpp.MethodHostHello, gpp.MethodPluginLoad:
		return w.handshake(method, raw)
	case gpp.MethodHostPing, gpp.MethodHostShutdown:
		// The parent closes stdin after receiving the shutdown response.
		return struct{}{}, nil
	}
	var envelope struct{ Generation string }
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, badParams
	}
	w.mu.Lock()
	ready := w.generation != "" && w.generation == envelope.Generation
	w.mu.Unlock()
	if !ready {
		return nil, notLoaded
	}
	switch method {
	case gpp.MethodConnectorTools:
		var p gpp.ToolsParams
		if json.Unmarshal(raw, &p) != nil || w.tools(p.Type) == nil {
			return nil, badParams
		}
		return gpp.ToolsResult{Tools: w.tools(p.Type)}, nil
	case gpp.MethodConnectorSupportsTool:
		var p gpp.SupportsToolParams
		if json.Unmarshal(raw, &p) != nil {
			return nil, badParams
		}
		out := gpp.SupportsToolResult{Supported: []string{}}
		for _, tool := range w.tools(p.Connection.Type) {
			if slices.Contains(p.Tools, tool.Name) {
				out.Supported = append(out.Supported, tool.Name)
			}
		}
		return out, nil
	case gpp.MethodConnectorClassify, gpp.MethodConnectorDescribeAction:
		var p gpp.ClassifyParams
		if json.Unmarshal(raw, &p) != nil {
			return nil, badParams
		}
		q, err := plan(p.Connection, p.Call.Tool, p.Call.Arguments, p.Policy.Section)
		if err != nil || p.Call.Template != nil {
			if method == gpp.MethodConnectorDescribeAction {
				return nil, badParams
			}
			reason := "SQL templates are not supported in the read-only pilot."
			if err != nil {
				reason = err.Error()
			}
			return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: "sql.go.read_only", Reason: reason}, nil
		}
		if method == gpp.MethodConnectorDescribeAction {
			return gpp.ActionPreview{Kind: "sql", Language: "sql", Text: string(p.Call.Arguments), Target: p.Connection.Name, Summary: "Read with " + q.tool}, nil
		}
		return gpp.Classification{Kind: gpp.ClassificationRead, RuleID: "sql.go.read_only"}, nil
	case gpp.MethodConnectorTest, gpp.MethodConnectorHealth:
		var p gpp.TestParams
		if json.Unmarshal(raw, &p) != nil || p.CallToken == "" {
			return nil, badParams
		}
		res := w.test(ctx, p)
		if method == gpp.MethodConnectorHealth {
			h := gpp.HealthResult{State: "healthy", LatencyMs: res.LatencyMs}
			if !res.OK {
				h.State = "unhealthy"
				h.Message = res.Error.Message
			}
			return h, nil
		}
		return res, nil
	case gpp.MethodConnectorExecute:
		var p gpp.ExecuteParams
		if json.Unmarshal(raw, &p) != nil || p.CallToken == "" || p.Template != nil {
			return nil, badParams
		}
		// Rebuild the exact safe statement at execution, including approved reads.
		q, err := plan(p.Connection, p.Tool, p.Arguments, nil)
		if err != nil {
			return nil, &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: err.Error()}
		}
		result, err := w.perform(ctx, p, q)
		if err != nil {
			return nil, &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: publicError(err)}
		}
		return result, nil
	default:
		return nil, &gpp.RPCError{Code: gpp.ErrCodeMethodNotFound, Message: "Unsupported SQL worker method."}
	}
}

func publicError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "SQL operation timed out."
	case errors.Is(err, context.Canceled):
		return "SQL operation was cancelled."
	case errors.Is(err, errFile):
		return errFile.Error()
	case errors.Is(err, errDestination):
		return errDestination.Error()
	case errors.Is(err, errCredentials):
		return errCredentials.Error()
	case errors.Is(err, errObject):
		return errObject.Error()
	default:
		return "Read-only SQL operation failed. Check the connection, permissions and query."
	}
}

func (w *worker) test(ctx context.Context, p gpp.TestParams) gpp.TestResult {
	start := time.Now()
	q, err := newQuery(p.Connection, "")
	q.tool = "test"
	if err == nil {
		_, err = w.perform(ctx, gpp.ExecuteParams{Connection: p.Connection, CallToken: p.CallToken, Limits: p.Limits, TimeoutMs: p.TimeoutMs, Egress: p.Egress}, q)
	}
	res := gpp.TestResult{OK: err == nil, LatencyMs: time.Since(start).Milliseconds()}
	if err != nil {
		res.Error = &gpp.TestError{Code: "SQL_TEST_FAILED", Message: publicError(err)}
	} else {
		res.Permissions = &gpp.TestPermissions{Level: "READ_ONLY", Read: "Read-only SQL pilot"}
		res.Checks = []gpp.TestCheck{{Name: "Read-only transaction", OK: true, Ms: res.LatencyMs}}
	}
	return res
}
