package extmcp

import (
	"context"
	"encoding/json"
	"fmt"
)

// RPCError represents a JSON-RPC 2.0 error returned by an external MCP server.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("extmcp rpc error %d: %s", e.Code, e.Message)
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// ServerInfo describes the connected external MCP server from initialize.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Title   string `json:"title,omitempty"`
}

// InitializeResult is returned by an upstream MCP server on initialize.
type InitializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities,omitempty"`
	ServerInfo      ServerInfo      `json:"serverInfo"`
	Instructions    string          `json:"instructions,omitempty"`
}

// UpstreamToolAnnotations mirrors MCP tool annotations declared by an upstream server.
type UpstreamToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// UpstreamTool is a raw tool object returned by upstream tools/list.
type UpstreamTool struct {
	Name         string                   `json:"name"`
	Title        string                   `json:"title,omitempty"`
	Description  string                   `json:"description,omitempty"`
	InputSchema  json.RawMessage          `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage          `json:"outputSchema,omitempty"`
	Annotations  *UpstreamToolAnnotations `json:"annotations,omitempty"`
	Meta         json.RawMessage          `json:"_meta,omitempty"`
}

// Resource describes an MCP resource listed by resources/list.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
	Size        *int64 `json:"size,omitempty"`
}

// ResourceContent is one content entry returned by resources/read.
type ResourceContent struct {
	URI      string          `json:"uri"`
	MimeType string          `json:"mimeType,omitempty"`
	Text     string          `json:"text,omitempty"`
	Blob     string          `json:"blob,omitempty"`
	Meta     json.RawMessage `json:"_meta,omitempty"`
}

// ResourceReadResult is returned by ReadResource.
type ResourceReadResult struct {
	Contents []ResourceContent `json:"contents"`
}

// PromptArgument describes a prompt argument from prompts/list.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt describes an MCP prompt from prompts/list.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// PromptMessage is a message returned by prompts/get.
type PromptMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// PromptGetResult is returned by GetPrompt.
type PromptGetResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

type transport interface {
	Request(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(ctx context.Context, method string, params any) error
	SetProtocolVersion(version string)
	// Alive reports whether requests can still succeed: false once a stdio server exited
	// or an HTTP server ended the session, so the client starts a new one.
	Alive() bool
	Close() error
}
