// Package gpp implements GPP/1 (GateRook Plugin Protocol v1) over NDJSON
// JSON-RPC 2.0, including wire types, bidirectional JsonRpcPeer, per-call
// SecretCallbackRegistry, JVM runtime discovery, macOS sandbox-exec profiles,
// and lazy HostProcess / HostManager lifecycle management.
package gpp

import "errors"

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

// Memory caps, shared by the core and the Go workers.
const (
	// EnvWorkerMemoryCap names the environment variable that gives a Go
	// worker its memory cap in MiB. A worker started without it keeps its
	// soft memory limit and has no cap.
	EnvWorkerMemoryCap = "GRAI_WORKER_MEMORY_CAP_MB"

	// WorkerMemoryCapExitCode is the exit code of a Go worker that stopped
	// itself because it held more memory than its cap.
	WorkerMemoryCapExitCode = 86

	// WorkerMemoryCapLine starts the one line a Go worker writes to its
	// standard error before it stops at its memory cap.
	WorkerMemoryCapLine = "grai worker memory cap:"

	// DisposableMemoryCapMB caps a disposable worker, which serves one call
	// on a configuration nobody has saved yet. It stays well above the
	// largest answer a worker accepts in one call.
	DisposableMemoryCapMB = 512

	// SharedMemoryCapMB caps a module's shared worker, which serves the
	// saved connections. It only turns a memory storm into a restart.
	SharedMemoryCapMB = 4096

	// EnvWorkerHardMemoryLimit names the environment variable that asks a
	// Go worker for a hard memory limit from the operating system: the
	// worker may hold this many MiB more than it held when it started.
	// Linux enforces it with RLIMIT_DATA and Windows with a job object;
	// elsewhere the watchdog is the only stop. Unlike the watchdog, the
	// limit also counts memory that C code allocates. The core asks for it
	// only for disposable workers: the C code of a saved connection, such
	// as DuckDB's, may need more memory than the shared worker's cap.
	EnvWorkerHardMemoryLimit = "GRAI_WORKER_HARD_MEMORY_LIMIT_MB"
)

// EnvWorkerUserHome names the environment variable in which the core gives
// every native worker the user's home folder: "~" in a local path means it,
// and the sensitive roots inside it are refused. It is a path, not a
// credential. The core's list of sensitive roots travels beside it in
// localpath.ProtectedPathsEnv.
const EnvWorkerUserHome = "GRAI_WORKER_USER_HOME"

// ErrDisposableBusy reports that every slot for disposable hosts stayed
// taken until the caller's context ended.
var ErrDisposableBusy = errors.New("gpp: too many disposable hosts are running")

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
