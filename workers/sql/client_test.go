package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
)

const generation = "go-sql@0.1.0"

func js(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// allocated returns the bytes the process allocates while f runs.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// names returns rows of the given names followed by n short ones.
func names(column string, n int, first ...string) *sqlmock.Rows {
	rows := sqlmock.NewRows([]string{column})
	for _, name := range first {
		rows.AddRow(name)
	}
	for i := range n {
		rows.AddRow(fmt.Sprintf("n%05d", i))
	}
	return rows
}

// exceeded returns a read budget that a read has already exhausted.
func exceeded(t *testing.T) *shared.ReadBudget {
	t.Helper()
	budget := shared.NewReadBudget(0)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := budget.Conn(client).Read(make([]byte, 1)); !errors.Is(err, shared.ErrReadBudget) {
		t.Fatalf("want the budget to refuse the read, got %v", err)
	}
	return budget
}

type testSecrets string

func (secret testSecrets) HandleNotification(string, json.RawMessage) {}
func (secret testSecrets) HandleRequest(_ context.Context, method string, raw json.RawMessage) (any, error) {
	var p gpp.SecretFieldParams
	if method == gpp.MethodCallerScope && json.Unmarshal(raw, &p) == nil {
		return object{"scope": p.CallToken}, nil
	}
	if json.Unmarshal(raw, &p) == nil && p.CallToken == "test-token" && (p.Field == "/credentials/password" || method == gpp.MethodCallerScope) {
		switch method {
		case gpp.MethodSecretsMeta:
			return gpp.SecretMetaResult{Set: true, Source: "local"}, nil
		case gpp.MethodSecretsGet:
			return gpp.SecretResult{Encoding: "utf8", Value: string(secret)}, nil
		}
	}
	return nil, errors.New("secret denied")
}

type client struct {
	peer   *gpp.JsonRpcPeer
	conn   gpp.ConnectionConfig
	token  string
	policy object
	grant  gpp.EgressGrant
}

// view is the policy the core sends with every classify, prepare and execute
// on a native worker: the connection's section, at least {}.
func (c client) view() gpp.PolicyView {
	if c.policy == nil {
		return gpp.PolicyView{Section: json.RawMessage(`{}`)}
	}
	return gpp.PolicyView{Section: js(c.policy)}
}

func (c client) call(ctx context.Context, id, tool string, args object, approve bool) (gpp.ToolResult, error) {
	var out gpp.ToolResult
	call := gpp.ToolCall{CallID: id, Tool: tool, Arguments: js(args)}
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: c.conn, Call: call, Policy: c.view()})
	var cls gpp.Classification
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &cls) != nil || cls.Kind == gpp.ClassificationDeny {
		return out, errors.New("denied: " + string(raw))
	}
	p := gpp.ExecuteParams{Policy: c.view(), Generation: generation, Connection: c.conn, CallToken: c.token, CallID: id, Tool: tool, Arguments: call.Arguments, Egress: c.grant, Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 1 << 20, MaxCellChars: 512}}
	if approve {
		if cls.Kind != gpp.ClassificationMutation {
			return out, errors.New("not classified as mutation")
		}
		raw, err = c.peer.Call(ctx, gpp.MethodConnectorPrepare, gpp.PrepareParams{Policy: c.view(), Generation: generation, Connection: c.conn, CallToken: c.token, Call: call, Egress: c.grant, Limits: p.Limits})
		var prep gpp.PreparedAction
		if err != nil {
			return out, err
		}
		if json.Unmarshal(raw, &prep) != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview == nil {
			return out, errors.New("missing preview")
		}
		p.Approved = true
		p.ApprovalID = "approval"
		p.CallID = "approval"
		p.PreparedState = prep.PreparedState
		p.ApprovedPayload = prep.Preview.Payload
	}
	raw, err = c.peer.Call(ctx, gpp.MethodConnectorExecute, p)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}

func (c client) check(t *testing.T, tool string, args object, contains ...string) gpp.ToolResult {
	t.Helper()
	data, err := c.call(t.Context(), "check", tool, args, tool == "sql_execute" || tool == "sql_cancel_query")
	if err != nil || data.IsError {
		t.Fatalf("%s failed: %v", tool, err)
	}
	raw := string(js(data))
	for _, v := range contains {
		if !strings.Contains(raw, v) {
			t.Fatalf("%s missing %s in %s", tool, v, raw)
		}
	}
	// Check each tool's result shape too. A matching string in an error,
	// metadata or the echoed query alone is not execution evidence.
	var result struct {
		Name                     string
		Schemas, Tables, Columns []struct{ Name string }
		Objects                  []struct{ Name, Kind, Definition string }
		Committed                *bool
		Statements               []struct {
			Type         string
			RowsAffected *int64
		}
		Plan     []string
		Analyzed *bool
		Summary  struct{ Operators []object }
	}
	if tool != "sql_query" {
		if err := json.Unmarshal(data.StructuredContent, &result); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
	}
	switch tool {
	case "sql_query":
		if data.Table == nil || len(data.Table.Columns) == 0 || len(data.Table.Rows) == 0 {
			t.Fatal("no result rows")
		}
		for _, row := range data.Table.Rows {
			cells, ok := row.([]any)
			if !ok || len(cells) != len(data.Table.Columns) {
				t.Fatal("malformed result row")
			}
		}
	case "sql_execute":
		if result.Committed == nil || *result.Committed == (args["rehearse"] == true) || len(result.Statements) == 0 {
			t.Fatal("missing or incorrect transaction result")
		}
		for _, stmt := range result.Statements {
			if stmt.Type == "" || stmt.RowsAffected == nil {
				t.Fatal("missing statement result")
			}
		}
	case "sql_list_schemas":
		if len(result.Schemas) == 0 || len(result.Tables) == 0 || result.Tables[0].Name == "" {
			t.Fatal("empty catalog")
		}
	case "sql_describe_table":
		if result.Name == "" || len(result.Columns) == 0 || result.Columns[0].Name == "" {
			t.Fatal("empty table description")
		}
	case "sql_list_objects", "sql_describe_object":
		if len(result.Objects) == 0 || result.Objects[0].Name == "" || result.Objects[0].Kind == "" || tool == "sql_describe_object" && result.Objects[0].Definition == "" {
			t.Fatal("missing object or definition")
		}
	case "sql_explain":
		if result.Analyzed == nil || *result.Analyzed != (args["analyze"] == true) || len(result.Plan) == 0 || len(result.Summary.Operators) == 0 {
			t.Fatal("missing plan or incorrect analysis mode")
		}
	case "sql_activity", "sql_top_queries", "sql_cancel_query":
		// These three postconditions depend on the same running query.
		// Emit them together only after checking cancellation and isolation.
		return data
	default:
		t.Fatalf("missing execution assertions for %s", tool)
	}
	c.verified(tool)
	return data
}

func (c client) verified(tool string) {
	if testing.Verbose() {
		fmt.Printf("GRAI_EXEC_OK %s %s\n", c.conn.Type, tool)
	}
}

func (c client) checkCancellation(t *testing.T, sql string) {
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	go func() { _, err := c.call(ctx, "slow", "sql_query", object{"sql": sql}, false); done <- err }()
	var result struct {
		Queries []struct{ QueryHandle, CallID string }
	}
	for {
		select {
		case err := <-done:
			t.Fatalf("query exited before cancellation: %v", err)
		default:
		}
		data, err := c.call(ctx, "list", "sql_activity", object{}, false)
		if err != nil || data.IsError || json.Unmarshal(data.StructuredContent, &result) != nil {
			t.Fatalf("activity %v", err)
		}
		if len(result.Queries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(result.Queries) != 1 || result.Queries[0].CallID != "slow" || result.Queries[0].QueryHandle == "" {
		t.Fatal("missing active query handle")
	}
	other := c
	other.token = "client-two"
	other.check(t, "sql_activity", object{}, "\"queries\":[]")
	args := object{"queryHandle": result.Queries[0].QueryHandle}
	if _, err := other.call(ctx, "other", "sql_cancel_query", args, true); err == nil {
		t.Fatal("cross-client cancel")
	}
	c.check(t, "sql_cancel_query", args, "\"cancellationRequested\":true")
	if err := <-done; err == nil || ctx.Err() != nil {
		t.Fatalf("cancel %v", err)
	}
	c.check(t, "sql_activity", object{}, "\"queries\":[]")
	c.check(t, "sql_top_queries", object{}, "\"callId\":\"slow\"", "elapsedMs")
	other.check(t, "sql_top_queries", object{}, "\"queries\":[]")
	c.verified("sql_activity")
	c.verified("sql_cancel_query")
	c.verified("sql_top_queries")
}
