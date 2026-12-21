package daemon

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/web"
)

const needsPersonCode = "needs_person"

const trustNeedsPerson = "GRAI did not trust a new host key. Only the person can confirm a changed host key in GRAI's page."

func (d *Daemon) testDraft(ctx context.Context, id string, trust bool) (any, error) {
	if trust {
		return nil, ops.NeedsPersonf(trustNeedsPerson)
	}
	return d.engine.TestDraftWithOptions(ctx, id, ops.DraftTestOptions{UsesThisComputer: true})
}

// Any program that can reach the local socket can speak CLI. It can ask to
// show a request in the person's browser, but it cannot approve one.
func (d *Daemon) needsPerson(ctx context.Context, screen, id, what string) error {
	_, err := d.webSrv.OpenInBrowser(ctx, screen, id, "")
	if err != nil {
		return ops.NeedsPersonf("%s GRAI could not open a browser. Run grai open %s on this computer.", what, fallbackScreen(screen))
	}
	return ops.NeedsPersonf("%s GRAI opened the page in your browser.", what)
}

func fallbackScreen(screen string) string {
	if screen == web.ScreenApproval {
		return web.ScreenApprovals
	}
	return web.ScreenConsole
}

func (d *Daemon) reviewApproval(ctx context.Context, id string) error {
	ap, err := d.engine.GetApproval(ctx, id)
	if err != nil {
		return err
	}
	if ap.Status != store.ApprovalStatusPending {
		return fmt.Errorf("%w: current status is %s", approval.ErrConflict, ap.Status)
	}
	if time.Now().UnixMilli() >= ap.ExpiresAt {
		return approval.ErrExpired
	}
	return d.needsPerson(ctx, web.ScreenApproval, ap.ID, fmt.Sprintf("GRAI did not approve %s. Only the person can approve it in GRAI's page.", ap.ID))
}

// OpenPageResult carries a plain page address. Only Linux's headless
// fallback can include sign-in material, after a failed browser launch.
type OpenPageResult struct {
	URL             string `json:"url"`
	Opened          bool   `json:"opened"`
	AlreadyOpen     bool   `json:"alreadyOpen,omitempty"`
	TerminalMessage string `json:"terminalMessage,omitempty"`
}

func (d *Daemon) openPage(ctx context.Context, screen string, noBrowser bool) (OpenPageResult, error) {
	var res OpenPageResult
	var err error
	switch strings.ToLower(strings.TrimSpace(screen)) {
	case "connect", "connection", "connection-form":
		screen = web.ScreenConnect
		res.URL, err = d.webSrv.ConnectURL()
	case "approvals", "approval":
		screen = web.ScreenApprovals
		res.URL, err = d.webSrv.ApprovalsURL()
	case web.ScreenSharing:
		screen = web.ScreenSharing
		res.URL, err = d.webSrv.SharingURL()
	default:
		screen = web.ScreenConsole
		res.URL, err = d.webSrv.ConsoleURL()
	}
	if err != nil {
		return res, err
	}
	if noBrowser && runtime.GOOS != "linux" {
		return res, nil
	}
	opened, err := d.webSrv.OpenInBrowser(ctx, screen, "", "")
	if err == nil {
		res.Opened = true
		res.AlreadyOpen = opened.AlreadyOpen
		return res, nil
	}
	if runtime.GOOS == "linux" {
		if fallback, err := d.webSrv.SignInLinkForTerminal(ctx, screen, "", ""); err == nil {
			res.TerminalMessage = fallback.Message()
			return res, nil
		}
	}
	// A launcher error can quote its argument, which is the sign-in link.
	return res, errors.New("GRAI could not open a browser from its background service. Restart it from this terminal with grai stop and then grai open")
}

// CLI callers may choose a draft and endpoint. The actor, client label
// and permission to commit directly never come from their JSON.
func (d *Daemon) requestDraft(ctx context.Context, draftID, endpoint string) (map[string]any, error) {
	result, err := d.engine.CommitDraft(ctx, ops.CommitDraftRequest{DraftID: draftID, EndpointSlug: endpoint, ClientName: "cli"})
	if err != nil {
		return nil, err
	}
	id := result.ChangeRequestHandle
	_, openErr := d.webSrv.OpenInBrowser(ctx, web.ScreenApproval, id, "")
	// Return the model's card and identifiers only. The underlying
	// approval record can hold the full preview and an action digest.
	return map[string]any{
		"status": result.Status, "handle": id, "changeRequestHandle": id,
		"approvalHandle": result.ApprovalHandle, "approvalCard": result.ApprovalCard,
		"actionRequired": true, "opened": openErr == nil,
	}, nil
}
