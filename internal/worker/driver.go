// Package worker implements the GPP host for standalone Go connectors.
package worker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
)

// PublicError contains a diagnostic safe to return to the caller. Driver
// errors of any other type may contain credentials or query text.
type PublicError string

func (e PublicError) Error() string { return string(e) }

// Session is scoped to a single call token and egress grant.
type Session struct {
	confirmTunnel func(gpp.TestConfirmation)
	SignSSH       func(context.Context, gpp.SecretSSHCertParams) (gpp.SecretSSHCertResult, error)
	Dial          func(context.Context, string) (net.Conn, error)
	Acquire       func(context.Context, string, int) (bool, error)
	UserHome      string
	DoAWS         func(*http.Request) (*http.Response, error)
	CallerScope   func(context.Context) (string, error)
	Seal          func(context.Context, string, json.RawMessage, int64) (string, error)
	Open          func(context.Context, string, string) (json.RawMessage, error)
	Mask          func(context.Context, json.RawMessage) (json.RawMessage, error)
	Secret        func(context.Context, string) (string, error)
	// Login resolves the configured database user and /credentials/password together.
	Login func(ctx context.Context, username string) (string, string, error)
	Do    func(*http.Request) (*http.Response, error)
	Home  string
	Taint func(string) error
	// Protected holds the sensitive roots that database files and data
	// folders must stay out of: the core's list and the roots inside
	// UserHome, with GRAI's home among them. Its zero value refuses every
	// check.
	Protected localpath.Roots
}

type Driver struct {
	TemplateCompile   func(gpp.TemplateParams) gpp.CompileResult
	TemplatePreview   func(gpp.TemplateParams) gpp.ActionPreview
	BrowseFiles       func(context.Context, Session, gpp.BrowseFilesParams) gpp.TestResult
	Resources         func(context.Context, Session, gpp.TestParams) (json.RawMessage, error)
	ReadResource      func(context.Context, Session, gpp.ReadResourceParams) (json.RawMessage, error)
	Quota             bool
	EndpointTools     func(gpp.ToolsParams, []gpp.ToolDefinition) ([]gpp.ToolDefinition, error)
	DiscoverDatabases func(context.Context, Session, gpp.TestParams) gpp.TestResult
	Masked            bool
	Supports          func(gpp.SupportsToolParams) gpp.SupportsToolResult
	DiscoverProjects  func(context.Context, Session, gpp.TestParams) gpp.TestResult
	Tools             []string
	Classify          func(gpp.ClassifyParams) gpp.Classification
	Preview           func(gpp.DescribeActionParams) gpp.ActionPreview
	Execute           func(context.Context, Session, gpp.ExecuteParams) (gpp.ToolResult, error)
	Test              func(context.Context, Session, gpp.TestParams) gpp.TestResult
	Suggest           func(context.Context, Session, gpp.SuggestParams) gpp.Suggestions
	Prepare           func(context.Context, Session, gpp.PrepareParams) (gpp.PreparedAction, error)
	Describe          func(context.Context, Session, gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error)
	Health            func(context.Context, Session, gpp.TestParams) gpp.HealthResult
}
