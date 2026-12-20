package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
	"github.com/gaterook/grai/internal/store"
)

// The received row of an approval holds the action hash, and every other field
// of it reaches the model: list_activity and list_clients show them, and the
// model masks its own arguments as GRAI does. An unkeyed action hash and the
// row's hash let the model test guesses offline: whether a file already holds
// the text it sent, and which short secret was masked in the file. So the action
// hash is keyed by the vault, and no model tool shows an audit hash. Even with
// the right guess and the person's hashes, the model can't rebuild the row's
// hash; the person's views keep the hashes.
func TestModelToolsGiveNoAuditHashToTestGuessesWith(t *testing.T) {
	s := discoverySession(t)
	ctx := context.Background()
	grant, ep, err := s.engine.EnsureClientGrant(ctx, s.clientName, s.endpointSlug)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	lines := func(prefix, body string) string {
		return prefix + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n"+prefix) + "\n"
	}
	// An SSH write that replaces a file holding a secret, as workers/ssh prepares
	// it and the core stores it: the diff the person reviews masks the secret, and
	// the payload holds the file's digest, which the model never sees.
	const path, content = "/etc/app.conf", "listen 9090\n"
	old := "listen 8080\ndb_password=Summer2026!\n"
	shown := mask.Standard().Text(old, nil, mask.SecretsOnly).Text
	head := "--- " + path + "\n+++ " + path + "\n"
	text := head + lines("-", shown) + lines("+", content)
	payload := map[string]any{"tool": "ssh_write_file", "mode": "replace", "path": path, "sha256": digest(content), "bytes": len(content), "sha256Before": digest(old)}
	args, _ := json.Marshal(map[string]any{"connection": "box", "path": path, "mode": "replace", "content": content, "note": "tidy"})
	maskedArgs, _, err := mask.Standard().TreeJSON(args, nil, mask.SecretsOnly)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := s.engine.Approvals().RequestOrReuse(ctx, approval.NewRequest{
		Kind: store.ApprovalKindToolCall, EndpointID: ep.ID, EndpointSlug: ep.Slug, ClientID: grant.ID, ClientLabel: grant.ClientName,
		Connection: "box", Env: gpp.EnvDev, CallID: "call-write", ToolName: "ssh_write_file", ToolKey: "ssh_write_file",
		Arguments: args, ArgumentsMasked: maskedArgs, RuleID: "connector.approval",
		Preview: gpp.ActionPreview{Kind: "TEXT", Language: "diff", Text: text, Payload: mustJSON(t, payload), ModelHidden: []string{"sha256Before"},
			ModelText: head + fmt.Sprintf("The current file (%d bytes) is shown to the person only.\n", len(old)) + lines("+", content)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.engine.Store().UpdateAuditHeadAnchor(ctx); err != nil {
		t.Fatal(err)
	}

	// The person's views keep every hash.
	person, err := s.engine.ListActivity(ctx, 100, true)
	if err != nil || person.Chain == nil || !person.Chain.Valid || person.Chain.HeadHash == "" {
		t.Fatalf("the person's activity: %+v %v", person.Chain, err)
	}
	hashes := []string{person.Chain.HeadHash}
	var row int64
	for _, it := range person.Items {
		if it.Hash == "" {
			t.Fatalf("the person's row %d has no hash", it.ID)
		}
		hashes = append(hashes, it.Hash)
		if it.Kind == "tool_call" && it.ApprovalID == ticket.Approval.ID {
			row = it.ID
		}
	}
	det, err := s.engine.GetActivityDetail(ctx, "tool_call", row)
	if err != nil || det.RowSHA256 == "" || det.PrevSHA256 == "" {
		t.Fatalf("the person's detail: %q %q %v", det.RowSHA256, det.PrevSHA256, err)
	}
	if snap, err := s.engine.ConsoleSnapshot(ctx); err != nil || snap.AuditChain.HeadHash == "" || len(snap.Activity) == 0 || snap.Activity[0].Hash == "" {
		t.Fatalf("the person's console: %+v %v", snap.AuditChain, err)
	}
	hashes = append(hashes, det.RowSHA256, det.PrevSHA256)

	// No model tool shows one.
	s.supportsUI = true
	for name, args := range map[string]map[string]any{
		"list_activity":         {"verify_chain": true},
		"verify_audit_chain":    {},
		"grai_console_snapshot": {},
		"activity_detail":       {"id": row, "kind": "tool_call"},
	} {
		res := discoveryRPC(t, s, name, args)
		b, _ := json.Marshal(res)
		if res["isError"] == true {
			t.Fatalf("%s: %s", name, b)
		}
		for _, key := range []string{`"hash":`, `\"hash\":`, "rowSha256", "prevSha256", "headHash"} {
			if strings.Contains(string(b), key) {
				t.Errorf("%s shows the model %s: %s", name, key, b)
			}
		}
		for _, h := range hashes {
			if h != audit.Genesis && strings.Contains(string(b), h) {
				t.Errorf("%s shows the model the audit hash %s", name, h)
			}
		}
	}
	if chain := discoveryRPC(t, s, "verify_audit_chain", map[string]any{})["structuredContent"].(map[string]any); chain["valid"] != true || chain["entries"] != float64(len(person.Items)) {
		t.Fatalf("the model's chain check: %v", chain)
	}
	s.supportsUI = false

	// What the model reads of the received row, with the right guess of the
	// person's text and of the old file, doesn't give the row's hash: the action
	// hash it would compute is not the one the row keeps. With the kept one, the
	// same fields give the row's hash, so nothing else is missing.
	var grantID string
	for _, c := range discoveryRPC(t, s, "list_clients", map[string]any{})["structuredContent"].(map[string]any)["clients"].([]any) {
		if m := c.(map[string]any); m["name"] == s.clientName {
			grantID, _ = m["id"].(string)
		}
	}
	var seen map[string]any
	for _, it := range discoveryRPC(t, s, "list_activity", map[string]any{})["structuredContent"].(map[string]any)["items"].([]any) {
		if m := it.(map[string]any); m["approvalId"] == ticket.Approval.ID && m["decision"] == "pending" {
			seen = m
		}
	}
	if seen == nil || grantID == "" {
		t.Fatalf("the model's activity: %v, grant %q", seen, grantID)
	}
	rebuild := func(actionSHA string) string {
		t.Helper()
		h, err := audit.HashToolCall(det.PrevSHA256, audit.ToolCallRow{
			CallID: seen["callId"].(string), Phase: "received", CreatedAtMs: int64(seen["createdAt"].(float64)), EndpointSlug: s.endpointSlug,
			ToolName: seen["tool"].(string), ToolKey: seen["tool"].(string), ConnectionName: seen["connection"].(string), Env: seen["env"].(string),
			Client: grantID, TokenLabel: seen["client"].(string), ArgsMaskedJSON: maskedArgs, Decision: "pending",
			RuleID: seen["ruleId"].(string), ApprovalID: ticket.Approval.ID, ActionSHA256: actionSHA,
		})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	guess, err := canonical.SHA256Hex(map[string]any{"text": text, "payload": decodedJSON(t, mustJSON(t, payload))})
	if err != nil {
		t.Fatal(err)
	}
	if rebuild(guess) == det.RowSHA256 {
		t.Fatal("the model rebuilt the received row's hash from a guess of the action")
	}
	if rebuild(ticket.Approval.ActionSHA256) != det.RowSHA256 {
		t.Fatal("the rebuilt row lacks a field the model reads")
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodedJSON(t *testing.T, b []byte) any {
	t.Helper()
	v, err := canonical.DecodeValue(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
