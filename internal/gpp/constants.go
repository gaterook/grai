// Package gpp implements GPP/1 (GateRook Plugin Protocol v1) over NDJSON
// JSON-RPC 2.0, including wire types, bidirectional JsonRpcPeer, per-call
// SecretCallbackRegistry, JVM runtime discovery, macOS sandbox-exec profiles,
// and lazy HostProcess / HostManager lifecycle management.
package gpp

const (
	// ProtocolVersion is the GPP wire protocol version negotiated in host/hello.
	ProtocolVersion = 1

	// ConnectorAPIVersion is the connector-api semver spoken by this core.
	ConnectorAPIVersion = "2.1.0"

	// ConnectorAPIMajor is the required major version of connector-api in host/hello.
	ConnectorAPIMajor = 2

	// MaxFrameBytes is the maximum frame payload size (8 MiB, excluding trailing '\n').
	MaxFrameBytes = 8 * 1024 * 1024
)

// Core -> Host JSON-RPC methods.
const (
	MethodHostHello                  = "host/hello"
	MethodHostPing                   = "host/ping"
	MethodHostShutdown               = "host/shutdown"
	MethodPluginLoad                 = "plugin/load"
	MethodPluginUnload               = "plugin/unload"
	MethodConnectorTools             = "connector/tools"
	MethodConnectorTest              = "connector/test"
	MethodConnectorDiscoverDatabases = "connector/discoverDatabases"
	MethodConnectorSuggest           = "connector/suggest"
	MethodConnectorClassify          = "connector/classify"
	MethodConnectorDescribeAction    = "connector/describeAction"
	MethodConnectorExecute           = "connector/execute"
	MethodConnectorPrepare           = "connector/prepare"
	MethodConnectorDescribe          = "connector/describe"
	MethodConnectorSupportsTool      = "connector/supportsTool"
	MethodTemplateCompile            = "template/compile"
	MethodTemplatePreview            = "template/preview"

	// Optional GRAI / connector extension methods (hosts returning -32601 are treated as unsupported).
	MethodConnectorHealth           = "connector/health"
	MethodConnectorDiscoverProjects = "connector/discoverProjects"
	MethodConnectorBrowseFiles      = "connector/browseFiles"
	MethodConnectorResources        = "connector/resources"
	MethodConnectorReadResource     = "connector/readResource"

	// Core -> Host notifications.
	MethodCancel               = "$/cancel"
	MethodConnectionInvalidate = "connection/invalidate"
)

// Host -> Core JSON-RPC methods and notifications.
const (
	MethodSecretsGet            = "secrets/get"
	MethodSecretsLogin          = "secrets/login"
	MethodSecretsMeta           = "secrets/meta"
	MethodSecretsSSHCertificate = "secrets/sshCertificate"
	MethodTaintAdd              = "taint/add"
	MethodHandlesSeal           = "handles/seal"
	MethodHandlesOpen           = "handles/open"
	MethodLog                   = "log"
	MethodToolsChanged          = "connector/toolsChanged"
	MethodQuotaAcquire          = "quota/acquire"
	MethodCallerScope           = "context/callerScope"
	MethodMaskPreview           = "mask/preview"
	MethodProgress              = "call/progress"
	MethodClientLog             = "call/clientLog"
)

// GPP/1 JSON-RPC error codes.
const (
	ErrCodeInvalidRequest    = -32600
	ErrCodeMethodNotFound    = -32601
	ErrCodeInvalidParams     = -32602
	ErrCodeInternalError     = -32603
	ErrCodePluginNotLoaded   = -32010
	ErrCodePluginLoadFailed  = -32011
	ErrCodeHostBusy          = -32012
	ErrCodeCancelled         = -32013
	ErrCodeDeadlineExceeded  = -32014
	ErrCodeSecretDenied      = -32020
	ErrCodeSecretUnavailable = -32021
	ErrCodeConnectorError    = -32030
)
