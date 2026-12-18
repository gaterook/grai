package main

import (
	"context"

	"encoding/json"
	"errors"
	"github.com/gaterook/grai/internal/gpp"
	"strings"
	"testing"
	"time"
)

const generation = "go-sql@0.1.0"

func js(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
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

func (c client) call(ctx context.Context, id, tool string, args object, approve bool) (gpp.ToolResult, error) {
	var out gpp.ToolResult
	call := gpp.ToolCall{CallID: id, Tool: tool, Arguments: js(args)}
	raw, err := c.peer.Call(ctx, gpp.MethodConnectorClassify, gpp.ClassifyParams{Generation: generation, Connection: c.conn, Call: call, Policy: gpp.PolicyView{Section: js(c.policy)}})
	var cls gpp.Classification
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &cls) != nil || cls.Kind == gpp.ClassificationDeny {
		return out, errors.New("denied: " + string(raw))
	}
	p := gpp.ExecuteParams{Generation: generation, Connection: c.conn, CallToken: c.token, CallID: id, Tool: tool, Arguments: call.Arguments, Egress: c.grant, Limits: gpp.Limits{MaxRows: 100, MaxResponseBytes: 1 << 20, MaxCellChars: 512}}
	if approve {
		if cls.Kind != gpp.ClassificationMutation {
			return out, errors.New("not classified as mutation")
		}
		raw, err = c.peer.Call(ctx, gpp.MethodConnectorPrepare, gpp.PrepareParams{Generation: generation, Connection: c.conn, CallToken: c.token, Call: call, Egress: c.grant, Limits: p.Limits})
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
	return data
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
		if err != nil || json.Unmarshal(data.StructuredContent, &result) != nil {
			t.Fatalf("activity %v", err)
		}
		if len(result.Queries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	other := c
	other.token = "client-two"
	other.check(t, "sql_activity", object{}, "\"queries\":[]")
	args := object{"queryHandle": result.Queries[0].QueryHandle}
	if _, err := other.call(ctx, "other", "sql_cancel_query", args, true); err == nil {
		t.Fatal("cross-client cancel")
	}
	c.check(t, "sql_cancel_query", args, "cancellationRequested")
	if err := <-done; err == nil || ctx.Err() != nil {
		t.Fatalf("cancel %v", err)
	}
	c.check(t, "sql_top_queries", object{}, "slow", "elapsedMs")
	other.check(t, "sql_top_queries", object{}, "\"queries\":[]")
}
