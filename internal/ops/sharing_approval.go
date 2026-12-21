package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/teams"
)

const sharedToolChange = "shared_tool_call"

// askForward is the recipient's approval to send one call to the host. The host
// still checks its own policy. Only the signed-in review shows the host's
// address and the exact arguments that would leave this device.
func (e *Engine) askForward(ctx context.Context, t teams.ReceivedTool, arguments json.RawMessage, readOnly bool, clientName string) (json.RawMessage, error) {
	grant, ep, err := e.clientGrant(ctx, clientName, store.DefaultEndpointSlug, clientSeenEvery)
	if err != nil {
		return nil, err
	}
	if ep.ReadOnly || readOnly || t.Mode != "APPROVAL" || t.Endpoint == "" || t.Connection == "" || t.Tool == "" {
		return nil, ErrAccessDenied
	}
	args, err := checkToolArguments(arguments)
	if err != nil {
		return nil, err
	}
	// Keep the original bytes, including key order and large numbers, inside
	// the verified change request. The expected definition binds the request
	// to the reviewed share, host, environment, schema and mode.
	definition, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	request, err := canonical.Marshal(map[string]any{
		"changeType":    sharedToolChange,
		"type":          "shared", // A local connection with the same name is unrelated.
		"share":         t.Endpoint,
		"connection":    t.Connection,
		"tool":          t.Tool,
		"definition":    canonical.SHA256Bytes(definition),
		"argumentsText": string(args),
	})
	if err != nil {
		return nil, err
	}
	summary := fmt.Sprintf("Send one call to %q on %q (%s) through the shared endpoint %q", t.Tool, t.Connection, strings.ToUpper(t.Env), t.Title)
	preview := fmt.Sprintf("%s\nHost account: %q\nShare ID: %q\nArguments to send:\n%s", summary, t.Host, t.Endpoint, args)
	if len(preview) > approvalReviewBytes {
		return nil, fmt.Errorf("%w: shared call is too large to review", ErrInvalidInput)
	}
	ticket, err := e.approvals.RequestOrReuse(ctx, approval.NewRequest{
		Kind:          store.ApprovalKindChangeRequest,
		EndpointID:    ep.ID,
		EndpointSlug:  ep.Slug,
		ClientID:      grant.ID,
		ClientLabel:   grant.ClientName,
		Connection:    t.Connection,
		Env:           gpp.ParseEnv(t.Env),
		ToolName:      t.Tool,
		ToolKey:       sharedToolChange,
		ChangeRequest: request,
		Preview: gpp.ActionPreview{
			Kind: "change_request", Language: "text", Target: t.Connection,
			Text: preview, ModelText: summary, Summary: summary,
		},
		RuleID: "core.change-request." + sharedToolChange,
	})
	if err != nil {
		return nil, err
	}
	card := e.BuildApprovalCard(ctx, ticket.Approval)
	if card.Tampered {
		return nil, approval.ErrTampered
	}
	details, err := json.Marshal(map[string]any{
		"status": "pending_approval", "actionRequired": true,
		"handle": card.Handle, "approvalHandle": card.ApprovalHandle,
		"userInstructions": card.UserInstructions, "reused": ticket.Reused,
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(gpp.ToolResult{
		Content:           []gpp.Content{gpp.TextContent(card.UserInstructions)},
		StructuredContent: details,
	})
}

// forwardApproved only receives requests whose digest, client and endpoint
// passed VerifyBeforeExecute. A revoked or changed share invalidates the request.
func (e *Engine) forwardApproved(ctx context.Context, ap store.Approval, cr map[string]any) (json.RawMessage, error) {
	grant, ep, err := e.clientGrant(ctx, ap.ClientLabel, ap.EndpointSlug, clientSeenEvery)
	if err != nil || ep.ReadOnly || ep.ID != ap.EndpointID || grant.ID != ap.ClientID {
		return nil, ErrAccessDenied
	}
	tools, err := e.SharedTools(ctx)
	if err != nil {
		return nil, errors.New("Cannot verify the shared tool. Nothing was forwarded.")
	}
	for _, t := range tools {
		if t.Endpoint != cr["share"] || t.Connection != cr["connection"] || t.Tool != cr["tool"] {
			continue
		}
		definition, err := json.Marshal(t)
		if err != nil || t.Mode != "APPROVAL" || canonical.SHA256Bytes(definition) != cr["definition"] {
			break
		}
		args, _ := cr["argumentsText"].(string)
		if args == "" {
			return nil, approval.ErrTampered
		}
		result, err := e.callSharedTool(ctx, t.Endpoint, t.Connection, t.Tool, json.RawMessage(args), ep.ReadOnly, grant.ClientName, true)
		if err != nil || !json.Valid(result) {
			return nil, errors.New("The shared call could not be confirmed. Its outcome is unknown. Do not repeat the call.")
		}
		return result, nil
	}
	return nil, errors.New("The shared tool changed or is unavailable. Nothing was forwarded.")
}
