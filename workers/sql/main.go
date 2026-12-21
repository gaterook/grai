// Command sql runs the native SQL worker. Protocol messages go
// exclusively through GPP. Never expose driver errors or credentials.
package main

import (
	"context"

	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

// Release archives may limit registration to the migrated dialects.
var enabledTypes string

type worker struct {
	reads      map[string]*active
	history    []sample
	peer       *gpp.JsonRpcPeer
	mu         sync.Mutex
	hello      bool
	generation string
	// files is set when the plugin loads.
	files files
	types []gpp.TypeTools
}

func main() {
	shared.LimitMemory()
	w := &worker{}
	// The frames own standard output. A driver that prints, as go-ora does
	// with each query's ID, writes to standard error instead.
	frames := os.Stdout
	os.Stdout = os.Stderr
	w.peer = gpp.NewPeer(os.Stdin, frames, w, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16})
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
		return gpp.HelloResult{Protocol: gpp.ProtocolVersion, Host: gpp.HelloHost{Version: "0.1.0", ConnectorAPI: gpp.ConnectorAPIVersion}, PID: int64(os.Getpid()), Capabilities: []string{"health", "prepare", "describe", "suggest", "discoverDatabases"}}, nil
	}
	var p gpp.LoadParams
	if json.Unmarshal(raw, &p) != nil || !w.hello || p.Generation == "" || w.generation != "" || !filepath.IsAbs(p.DataDir) {
		return nil, badParams
	}
	if json.Unmarshal(manifest, &w.types) != nil {
		return nil, badParams
	}
	if enabledTypes != "" {
		enabled := strings.Split(enabledTypes, ",")
		w.types = slices.DeleteFunc(w.types, func(m gpp.TypeTools) bool { return !slices.Contains(enabled, m.Type) })
		if len(w.types) == 0 {
			return nil, badParams
		}
	}
	w.generation = p.Generation
	w.files = newFiles(shared.UserHome(), filepath.Dir(filepath.Dir(p.DataDir)))
	return gpp.LoadedResult{Type: w.types[0].Type, Tools: w.types[0].Tools, ConnectorAPI: gpp.ConnectorAPIVersion, Generation: p.Generation, Types: w.types}, nil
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
	case gpp.MethodConnectorClassify, gpp.MethodConnectorDescribeAction, gpp.MethodConnectorPrepare:
		return w.classify(ctx, method, raw)
	case gpp.MethodConnectorDescribe:
		var p gpp.DescribeConnectionParams
		if json.Unmarshal(raw, &p) != nil || w.tools(p.Connection.Type) == nil {
			return nil, badParams
		}
		q, err := newQuery(p.Connection, "")
		if err != nil {
			return nil, badParams
		}
		return gpp.DescribeConnectionResult{Value: encode(object{"server": q.kind, "database": q.database, "defaultSchema": q.schema, "reads": "Read-only transaction with rollback", "changes": "Approval required for sql_execute", "objects": "Use sql_list_objects and sql_describe_object to inspect database objects."})}, nil
	case gpp.MethodConnectorSuggest:
		var p gpp.SuggestParams
		if json.Unmarshal(raw, &p) != nil || w.tools(p.Connection.Type) == nil {
			return nil, badParams
		}
		if p.Connection.Type == "sqlite" {
			return w.sqliteSuggest(ctx, p), nil
		}
		return w.remoteSuggest(ctx, p), nil
	case gpp.MethodConnectorDiscoverDatabases, gpp.MethodConnectorTest, gpp.MethodConnectorHealth:
		var p gpp.TestParams
		if json.Unmarshal(raw, &p) != nil || p.CallToken == "" || w.tools(p.Connection.Type) == nil {
			return nil, badParams
		}
		if method == gpp.MethodConnectorDiscoverDatabases && p.Connection.Type == "sqlite" {
			return gpp.TestResult{Error: &gpp.TestError{Code: "sql.database", Message: "A SQLite connection is one database file: choose it."}}, nil
		}
		if method == gpp.MethodConnectorDiscoverDatabases {
			return w.remoteProbe(ctx, p, true), nil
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
		if json.Unmarshal(raw, &p) != nil || p.CallToken == "" || p.Template != nil || w.tools(p.Connection.Type) == nil {
			return nil, badParams
		}
		result, err := w.execute(ctx, p)
		if err != nil {
			return nil, &gpp.RPCError{Code: gpp.ErrCodeConnectorError, Message: publicError(err)}
		}
		return result, nil
	default:
		return nil, &gpp.RPCError{Code: gpp.ErrCodeMethodNotFound, Message: "Unsupported SQL worker method."}
	}
}

// failedMessage is what publicError says of an error without a message of
// its own.
const failedMessage = "SQL operation failed. Check the connection, permissions and query."

func publicError(err error) string {
	var refused *shared.PathError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "SQL operation timed out."
	case errors.Is(err, context.Canceled):
		return "SQL operation was cancelled."
	case errors.As(err, &refused):
		// A refused local path says why and what to choose instead.
		return refused.Error()
	case errors.Is(err, errFile):
		return errFile.Error()
	case errors.Is(err, errDestination):
		return errDestination.Error()
	case errors.Is(err, errCredentials):
		return errCredentials.Error()
	case errors.Is(err, errObject):
		return errObject.Error()
	default:
		for _, safe := range []error{errStatement, errConfig, errKeyRetrieval, errPolicy, errApproval, errScope, errBatch, errPartialBatch, errRehearse, errTooLarge, errLongSetting, errTypedValue, errServerLimit, errDriverFailed, errCommitUnknown, jsonbudget.ErrTooLarge, jsonbudget.ErrTooDeep} {
			if errors.Is(err, safe) {
				return safe.Error()
			}
		}
		return failedMessage
	}
}

func (w *worker) test(ctx context.Context, p gpp.TestParams) gpp.TestResult {
	if p.Connection.Type != "sqlite" {
		return w.remoteProbe(ctx, p, false)
	}
	q, err := newQuery(p.Connection, "")
	if err != nil {
		return gpp.TestResult{Error: &gpp.TestError{Code: "SQL_TEST_FAILED", Message: publicError(err)}}
	}
	return w.sqliteProbe(ctx, q)
}
