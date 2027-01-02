package gpp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/localpath"
)

const (
	// MinJavaMajor is the minimum JVM major version required to run plugin-host.jar.
	MinJavaMajor = 25

	// DefaultIdleTimeout is the default inactivity period before a HostManager stops an idle JVM host.
	DefaultIdleTimeout = 5 * time.Minute

	// DefaultMaxDisposable is how many disposable hosts may run at once.
	DefaultMaxDisposable = 4

	// DefaultMaxModelDisposable is how many of those calls a model started may hold.
	DefaultMaxModelDisposable = 2

	// DefaultDisposableLifetime is how long a disposable host may live before it is killed.
	DefaultDisposableLifetime = 60 * time.Second

	// outputDrainTimeout bounds how long the core waits, after a host process
	// exited, for the end of its standard error and output. A process the host
	// started can keep them open after the host is gone.
	outputDrainTimeout = time.Second
)

// SandboxProfileMode chooses between strict third-party plugin confinement and
// trusted first-party connector module confinement. BOTH ALWAYS deny <graiHome>/vault.
type SandboxProfileMode string

const (
	SandboxStandard          SandboxProfileMode = "standard"
	SandboxTrustedFirstParty SandboxProfileMode = "trusted-first-party"
)

// HostSpec identifies one verified Go worker or a module loaded by the JVM host.
type HostSpec struct {
	Native         bool
	Prepare        func(context.Context, *HostSpec) error `json:"-"`
	ID             string
	Version        string
	JarPath        string
	SHA256         string // hex SHA-256; verified before launch when non-empty
	DataDir        string // defaults to <graiHome>/plugin-data/<ID>
	MaxHeapMB      int    // clamped to [64, 1024], default 256
	MaxMetaspaceMB int    // clamped to [64, 512], default 128
	MaxInFlight    int    // default 16
	// MemoryCapMB caps the process's memory in MiB. A Go worker gets it as
	// EnvWorkerMemoryCap and stops itself above it; a JVM host's heap is
	// lowered to it. Zero leaves the process uncapped.
	MemoryCapMB    int
	SandboxMode    SandboxProfileMode
	ReadOnlyPaths  []string
	ReadWritePaths []string
	// ReadWriteFiles grants only these exact file names, never their folders.
	ReadWriteFiles []string
	// CommittedFiles supplies the complete current set of writable files
	// for this module. GetOrStart checks it before reuse and again after a
	// download. It replaces both write lists. Disposable hosts ignore all
	// three settings.
	CommittedFiles func(context.Context) ([]string, error) `json:"-"`
	ExpectedHashes map[string]string                       // optional tool -> definitionHash check
	TypeToolHashes map[string]map[string]string            // optional type -> tool -> published definition hash
}

func (s HostSpec) Generation() string {
	if s.Version == "" {
		return s.ID
	}
	return s.ID + "@" + s.Version
}

// HostManagerConfig configures JVM runtime discovery and host process spawning.
type HostManagerConfig struct {
	GraiHome string // e.g. ~/.grai
	JavaPath string // optional explicit path for Java discovery
	// JavaResolver selects a compatible Java executable before each JVM
	// launch. When nil, LocateJavaFor uses JavaPath and GraiHome.
	JavaResolver   func(ctx context.Context, module string) (string, int, error)
	PluginHostJar  string        // path to plugin-host.jar
	CoreVersion    string        // reported in host/hello (e.g. "0.1.0")
	LogLevel       string        // default "info"
	IdleTimeout    time.Duration // default 5m; <= 0 disables automatic idle shutdown
	CorePorts      func() []int  // dynamic list of GRAI core TCP listener ports to deny
	DisableSandbox bool          // for tests or platforms without sandbox-exec
	OnHostLog      func(specID string, lp LogParams)
	OnStderrLine   func(specID, line string)
	OnToolsChanged func(specID string)

	// MaxDisposable is how many disposable hosts may run at once, default 4.
	MaxDisposable int
	// MaxModelDisposable is how many of those slots calls a model started may
	// hold at once, default 2, so a model never takes every slot from the person.
	MaxModelDisposable int
	// DisposableLifetime is how long a disposable host may live before it is
	// killed, whatever it is doing, default 60 s.
	DisposableLifetime time.Duration
}

var nextHostInstance atomic.Int64

// HostProcess wraps one live JVM plugin-host subprocess speaking GPP/1.
type HostProcess struct {
	Instance  int64
	Spec      HostSpec
	Hello     HelloResult
	Loaded    LoadedResult
	StartedAt time.Time
	Sandbox   string
	cmd       *exec.Cmd
	peer      *JsonRpcPeer

	// memoryCapMB is the cap the process runs under: a Go worker's cap, or
	// a JVM host's heap.
	memoryCapMB int
	// disposable is set for a host StartDisposable started.
	disposable bool
	// exited closes once the process has ended and its standard error was
	// read to the end; exit is final from then on.
	exited  chan struct{}
	exit    HostExit
	killed  atomic.Bool
	expired atomic.Bool

	mu         sync.Mutex
	active     int
	lastUsedAt time.Time
	stopped    bool
}

// HostExit says how a host process ended.
type HostExit struct {
	// Code is the exit code, or -1 when a signal ended the process.
	Code int
	// OutOfMemory is set when the process stopped for lack of memory: a Go
	// worker reached its memory cap, or the Go runtime or the JVM said on
	// standard error that it ran out of memory.
	OutOfMemory bool
	// MemoryCapMB is the cap the process ran under: a Go worker's cap or a
	// JVM host's heap, zero for none.
	MemoryCapMB int
	// Killed is set when the core killed the process because it did not stop
	// when asked or, for a disposable host, outlived its lifetime.
	Killed bool
	// Expired is set when the core killed a disposable host that outlived
	// its lifetime.
	Expired bool
}

// MemoryCapError fails a call whose host process stopped for lack of memory.
// It never quotes what the process wrote.
type MemoryCapError struct {
	// CapMB is the cap the process ran under, zero for none.
	CapMB int
	// Disposable is set when the process was a disposable host, which is
	// not started again.
	Disposable bool
}

func (e *MemoryCapError) Error() string {
	what := "ran out of memory"
	if e.CapMB > 0 {
		what = "used more than " + sizeMiB(e.CapMB) + " of memory"
	}
	then := "was restarted"
	if e.Disposable {
		then = "was stopped"
	}
	return "The connector " + what + " and " + then + ". The server probably sent an oversized or malformed answer."
}

// Unwrap keeps the error a closed peer for callers that check for one.
func (e *MemoryCapError) Unwrap() error { return ErrPeerClosed }

// sizeMiB writes a size given in MiB, in GiB when it is a whole number of them.
func sizeMiB(mib int) string {
	if mib >= 1024 && mib%1024 == 0 {
		return strconv.Itoa(mib/1024) + " GiB"
	}
	return strconv.Itoa(mib) + " MiB"
}

// Peer returns the underlying JsonRpcPeer.
func (h *HostProcess) Peer() *JsonRpcPeer { return h.peer }

// Exited returns a channel that closes once the process has ended and its
// standard error was read to the end, or nil for a host without a process.
func (h *HostProcess) Exited() <-chan struct{} { return h.exited }

// Exit reports how the process ended. ok is false while it still runs.
func (h *HostProcess) Exit() (exit HostExit, ok bool) {
	if h.exited == nil {
		return HostExit{}, false
	}
	select {
	case <-h.exited:
		return h.exit, true
	default:
		return HostExit{}, false
	}
}

// WaitExit waits up to d for the process to end and reports how it ended.
// ok is false while it still runs.
func (h *HostProcess) WaitExit(d time.Duration) (exit HostExit, ok bool) {
	if h.exited == nil {
		return HostExit{}, false
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-h.exited:
		return h.exit, true
	case <-timer.C:
		return HostExit{}, false
	}
}

// kill ends the process at once.
func (h *HostProcess) kill() {
	h.killed.Store(true)
	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Kill()
	}
}

// Alive reports whether the host process and its peer are still running.
func (h *HostProcess) Alive() bool {
	select {
	case <-h.peer.Closed():
		return false
	default:
		h.mu.Lock()
		defer h.mu.Unlock()
		return !h.stopped
	}
}

func (h *HostProcess) acquire() {
	h.mu.Lock()
	h.active++
	h.lastUsedAt = time.Now()
	h.mu.Unlock()
}

func (h *HostProcess) release() {
	h.mu.Lock()
	if h.active > 0 {
		h.active--
	}
	h.lastUsedAt = time.Now()
	h.mu.Unlock()
}

// Stop sends host/shutdown gracefully and kills the subprocess if it does not exit before ctx ends.
// It returns once the process has ended, also when another Stop already asked it to.
func (h *HostProcess) Stop(ctx context.Context) error {
	h.mu.Lock()
	first := !h.stopped
	h.stopped = true
	h.mu.Unlock()

	if first {
		shutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = h.peer.Call(shutCtx, MethodHostShutdown, nil)
		cancel()
		h.peer.Close()
	}

	if h.exited == nil {
		return nil
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-h.exited:
		return nil
	case <-ctx.Done():
		h.kill()
		<-h.exited
		return ctx.Err()
	case <-timer.C:
		h.kill()
		<-h.exited
		return nil
	}
}

// awaitExit reaps the process, waits for the end of its standard error and
// records how it ended. pumped yields whether a line of standard error
// reported running out of memory, once the reader reached the end.
func (h *HostProcess) awaitExit(stderr io.Closer, pumped <-chan bool) {
	_ = h.cmd.Wait()
	var outOfMemory bool
	drain := time.NewTimer(outputDrainTimeout)
	select {
	case outOfMemory = <-pumped:
	case <-drain.C:
		// A process the host started still holds its standard error.
		_ = stderr.Close()
		outOfMemory = <-pumped
	}
	drain.Stop()
	code := -1
	if st := h.cmd.ProcessState; st != nil {
		code = st.ExitCode()
	}
	h.exit = HostExit{
		Code:        code,
		OutOfMemory: outOfMemory || code == WorkerMemoryCapExitCode,
		MemoryCapMB: h.memoryCapMB,
		Killed:      h.killed.Load(),
		Expired:     h.expired.Load(),
	}
	close(h.exited)

	// The peer reads what is left of standard output by itself. Close it if
	// a process the host started still holds that open.
	drain.Reset(outputDrainTimeout)
	select {
	case <-h.peer.Closed():
	case <-drain.C:
	}
	drain.Stop()
	h.peer.Close()
}

// ── Typed GPP/1 RPC Wrappers ────────────────────────────────────────────────────────────────────

func (h *HostProcess) callJSON(ctx context.Context, method string, params any, out any) error {
	h.acquire()
	defer h.release()
	raw, err := h.peer.Call(ctx, method, params)
	if err != nil {
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) && ctx.Err() == nil {
			// Say so when the process ended for lack of memory, without
			// quoting anything it wrote.
			if exit, ok := h.WaitExit(2 * outputDrainTimeout); ok && exit.OutOfMemory {
				return &MemoryCapError{CapMB: exit.MemoryCapMB, Disposable: h.disposable}
			}
		}
		return err
	}
	if out == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (h *HostProcess) Ping(ctx context.Context) error {
	return h.callJSON(ctx, MethodHostPing, nil, nil)
}

func (h *HostProcess) Tools(ctx context.Context, p ToolsParams) (ToolsResult, error) {
	var out ToolsResult
	err := h.callJSON(ctx, MethodConnectorTools, p, &out)
	return out, err
}

func (h *HostProcess) Test(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorTest, p, &out)
	return out, err
}

func (h *HostProcess) DiscoverDatabases(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorDiscoverDatabases, p, &out)
	return out, err
}

func (h *HostProcess) Suggest(ctx context.Context, p SuggestParams) (Suggestions, error) {
	var out Suggestions
	err := h.callJSON(ctx, MethodConnectorSuggest, p, &out)
	return out, err
}

func (h *HostProcess) Classify(ctx context.Context, p ClassifyParams) (Classification, error) {
	var out Classification
	err := h.callJSON(ctx, MethodConnectorClassify, p, &out)
	return out, err
}

func (h *HostProcess) DescribeAction(ctx context.Context, p DescribeActionParams) (ActionPreview, error) {
	var out ActionPreview
	err := h.callJSON(ctx, MethodConnectorDescribeAction, p, &out)
	return out, err
}

func (h *HostProcess) Prepare(ctx context.Context, p PrepareParams) (PreparedAction, error) {
	var out PreparedAction
	err := h.callJSON(ctx, MethodConnectorPrepare, p, &out)
	return out, err
}

func (h *HostProcess) Execute(ctx context.Context, p ExecuteParams) (ToolResult, error) {
	var out ToolResult
	err := h.callJSON(ctx, MethodConnectorExecute, p, &out)
	return out, err
}

func (h *HostProcess) DescribeConnection(ctx context.Context, p DescribeConnectionParams) (DescribeConnectionResult, error) {
	var out DescribeConnectionResult
	err := h.callJSON(ctx, MethodConnectorDescribe, p, &out)
	return out, err
}

func (h *HostProcess) SupportsTool(ctx context.Context, p SupportsToolParams) (SupportsToolResult, error) {
	var out SupportsToolResult
	err := h.callJSON(ctx, MethodConnectorSupportsTool, p, &out)
	return out, err
}

func (h *HostProcess) TemplateCompile(ctx context.Context, p TemplateParams) (CompileResult, error) {
	var out CompileResult
	err := h.callJSON(ctx, MethodTemplateCompile, p, &out)
	return out, err
}

func (h *HostProcess) TemplatePreview(ctx context.Context, p TemplateParams) (ActionPreview, error) {
	var out ActionPreview
	err := h.callJSON(ctx, MethodTemplatePreview, p, &out)
	return out, err
}

// Optional extension methods.
func (h *HostProcess) Health(ctx context.Context, p TestParams) (HealthResult, error) {
	var out HealthResult
	err := h.callJSON(ctx, MethodConnectorHealth, p, &out)
	return out, err
}

func (h *HostProcess) DiscoverProjects(ctx context.Context, p TestParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorDiscoverProjects, p, &out)
	return out, err
}

func (h *HostProcess) BrowseFiles(ctx context.Context, p BrowseFilesParams) (TestResult, error) {
	var out TestResult
	err := h.callJSON(ctx, MethodConnectorBrowseFiles, p, &out)
	return out, err
}

func (h *HostProcess) Resources(ctx context.Context, p TestParams) (json.RawMessage, error) {
	var out json.RawMessage
	err := h.callJSON(ctx, MethodConnectorResources, p, &out)
	return out, err
}

func (h *HostProcess) ReadResource(ctx context.Context, p ReadResourceParams) (json.RawMessage, error) {
	var out json.RawMessage
	err := h.callJSON(ctx, MethodConnectorReadResource, p, &out)
	return out, err
}

func (h *HostProcess) InvalidateConnection(connectionID string) error {
	return h.peer.Notify(MethodConnectionInvalidate, InvalidateParams{ConnectionID: connectionID})
}

// ── Java 25+ Runtime Locator ────────────────────────────────────────────────────────────────────

// LocateJava searches for a Java 25+ executable in priority order:
//  1. explicitPath (if non-empty)
//  2. <graiHome>/runtime (e.g. ~/.grai/runtime)
//  3. /usr/libexec/java_home -v 25 (macOS)
//  4. ~/.gaterook/runtimes/java
//  5. JAVA_HOME
//  6. PATH
func LocateJava(explicitPath, graiHome string) (string, int, error) {
	return LocateJavaFor("", explicitPath, graiHome)
}

func javaHomeBinaries(dir string) []string {
	bin := "java"
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	return []string{filepath.Join(dir, "bin", bin), filepath.Join(dir, "Contents", "Home", "bin", bin)}
}

type javaCandidate struct {
	path    string
	timeout time.Duration
}

// A private Windows JRE may cold-start twice under x64 emulation, once
// during staging and again after the move to its final installation path.
// Keep explicit and system Java probes short even when DuckDB needs x64.
func javaProbeTimeout(goos string, private bool) time.Duration {
	if private && goos == "windows" {
		return 30 * time.Second
	}
	return 5 * time.Second
}

// LocatePrivateJava probes only the supplied JRE so an installed Java cannot
// mask a failed package installation.
func LocatePrivateJava(dir string, needX64 bool) (string, int, error) {
	if dir == "" {
		return "", 0, errors.New("gpp: private Java directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", 0, err
	}
	if fi, err := os.Lstat(abs); err != nil || !fi.IsDir() {
		return "", 0, fmt.Errorf("gpp: missing or invalid private Java directory %s", abs)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return "", 0, fmt.Errorf("gpp: open private Java directory: %w", err)
	}
	defer root.Close()
	// Stat inside the root so neither the launcher nor a parent directory
	// can be a link to an unrelated Java installation.
	var candidates []javaCandidate
	for _, rel := range javaHomeBinaries(".") {
		if fi, err := root.Stat(rel); err == nil && fi.Mode().IsRegular() {
			candidates = append(candidates, javaCandidate{filepath.Join(abs, rel), javaProbeTimeout(runtime.GOOS, true)})
		}
	}
	return locateJavaCandidates(candidates, needX64)
}

// LocateJavaFor checks the JVM architecture when a JDBC driver needs it.
// Windows on Arm can run the x64 JVM supplied for DuckDB alongside an
// existing Arm JVM used by the other modules.
func LocateJavaFor(module, explicitPath, graiHome string) (string, int, error) {
	needX64 := runtime.GOOS == "windows" && module == "duckdb"
	userHome, _ := os.UserHomeDir()
	var candidates []javaCandidate

	addHome := func(dir string, private bool) {
		if dir != "" {
			for _, path := range javaHomeBinaries(dir) {
				candidates = append(candidates, javaCandidate{path, javaProbeTimeout(runtime.GOOS, private)})
			}
		}
	}

	if explicitPath != "" {
		if fi, err := os.Stat(explicitPath); err == nil && fi.IsDir() {
			addHome(explicitPath, false)
		} else {
			candidates = append(candidates, javaCandidate{explicitPath, javaProbeTimeout(runtime.GOOS, false)})
		}
	}
	if graiHome != "" {
		addHome(filepath.Join(graiHome, "runtime"), false)
		addHome(filepath.Join(graiHome, "runtime", "jre"), true)
		if runtime.GOOS == "windows" {
			addHome(filepath.Join(graiHome, "runtime", "jre-x64"), true)
		}
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/usr/libexec/java_home", "-v", "25+").Output(); err == nil {
			addHome(strings.TrimSpace(string(out)), false)
		}
		if out, err := exec.Command("/usr/libexec/java_home", "-v", "25").Output(); err == nil {
			addHome(strings.TrimSpace(string(out)), false)
		}
	}
	if userHome != "" {
		gaterookJava := filepath.Join(userHome, ".gaterook", "runtimes", "java")
		addHome(gaterookJava, false)
		if entries, err := os.ReadDir(gaterookJava); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addHome(filepath.Join(gaterookJava, e.Name()), false)
				}
			}
		}
	}
	if jh := os.Getenv("JAVA_HOME"); jh != "" {
		addHome(jh, false)
	}
	if p, err := exec.LookPath("java"); err == nil {
		candidates = append(candidates, javaCandidate{p, javaProbeTimeout(runtime.GOOS, false)})
	}

	return locateJavaCandidates(candidates, needX64)
}

func locateJavaCandidates(candidates []javaCandidate, needX64 bool) (string, int, error) {
	seen := make(map[string]struct{})
	var lastErr error
	for _, cand := range candidates {
		if cand.path == "" {
			continue
		}
		abs, err := filepath.Abs(cand.path)
		if err != nil {
			continue
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		seen[abs] = struct{}{}
		fi, err := os.Stat(abs)
		if err != nil || fi.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode()&0o111 == 0 {
			continue
		}
		if runtime.GOOS == "darwin" {
			if stub, err := os.Stat("/usr/bin/java"); err == nil && os.SameFile(fi, stub) {
				continue
			}
		}
		major, err := probeJavaMajor(abs, needX64, cand.timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if major >= MinJavaMajor {
			return abs, major, nil
		}
		lastErr = fmt.Errorf("%s is Java %d (need Java %d+)", abs, major, MinJavaMajor)
	}
	if lastErr != nil {
		return "", 0, fmt.Errorf("gpp: no Java %d+ runtime found (%w)", MinJavaMajor, lastErr)
	}
	return "", 0, fmt.Errorf("gpp: no Java %d+ runtime found", MinJavaMajor)
}

var x64JavaArch = regexp.MustCompile(`(?mi)^[ \t]*os\.arch[ \t]*=[ \t]*(amd64|x86_64)[ \t]*\r?$`)
var javaVersionRe = regexp.MustCompile(`version "(\d+)(?:\.(\d+))?`)

func probeJavaMajor(javaExe string, needX64 bool, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{"-version"}
	if needX64 {
		args = []string{"-XshowSettings:properties", "-version"}
	}
	// A version probe runs the JVM too. Never inherit options such as
	// JAVA_TOOL_OPTIONS or JDK_JAVA_OPTIONS that could load an agent.
	cmd := exec.CommandContext(ctx, javaExe, args...)
	cmd.Env = minimalHostEnv(os.TempDir(), "")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	if needX64 && !x64JavaArch.Match(out) {
		return 0, fmt.Errorf("a Windows x64 JVM is required, cannot use %s", javaExe)
	}
	m := javaVersionRe.FindSubmatch(out)
	if m == nil {
		return 0, fmt.Errorf("unrecognized java -version output: %s", strings.TrimSpace(string(out)))
	}
	major, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return 0, err
	}
	if major == 1 && len(m) > 2 && len(m[2]) > 0 {
		return strconv.Atoi(string(m[2]))
	}
	return major, nil
}

// ── macOS sandbox-exec SBPL Profiles ────────────────────────────────────────────────────────────

var macStandardDeniedRel = []string{
	".gaterook", ".mcp-gateway", "Library/Application Support/GateRook", ".config/GateRook",
	".ssh", ".aws", ".config/gcloud", ".kube", "Library/Keychains", ".docker", ".netrc",
	".gnupg", ".config/gh", ".config/op", ".vault-token", ".pgpass", ".my.cnf", ".mylogin.cnf",
	".azure", ".oci", ".password-store", ".npmrc", ".pypirc", ".git-credentials",
	".config/git/credentials", ".cargo/credentials", ".cargo/credentials.toml", ".gem/credentials",
	".m2/settings.xml", ".m2/settings-security.xml", ".gradle/gradle.properties",
	".terraform.d/credentials.tfrc.json", ".cloudflared", ".config/ngrok", ".ngrok2",
	"Library/Application Support/ngrok", ".codex", ".cursor", ".gemini", ".claude", ".claude.json",
	".config/github-copilot", "Library/Application Support/Claude", ".config/Claude",
	"Library/Application Support/Cursor", ".config/Cursor", "Library/Application Support/Antigravity",
	".config/Antigravity", "Library/Application Support/Code", ".config/Code",
}

// BuildMacSandboxProfile builds a macOS sandbox-exec SBPL profile.
// Both standard and trusted-first-party profiles ALWAYS deny <graiHome>/vault,
// writes outside dataDir, /dev and explicit grants, pasteboard, Launch Services, Apple events,
// preference writes, signals to outside processes, and GRAI core TCP ports.
func BuildMacSandboxProfile(graiHome, userHome, dataDir string, spec HostSpec, corePorts []int) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny file-write* (subpath \"/\"))\n")
	b.WriteString("(allow file-write* (subpath \"/dev\"))\n")

	// Denied paths: ALWAYS deny <graiHome>/vault (even in trusted-first-party mode!).
	var denied []string
	vaultDir := filepath.Join(graiHome, "vault")
	if spec.SandboxMode == SandboxTrustedFirstParty {
		denied = append(denied, vaultDir)
		// Also deny GRAI database and client configs while letting first-party
		// connectors read explicit cloud/kube/ssh configs if needed.
		denied = append(denied, filepath.Join(graiHome, "grai.db"))
		if userHome != "" {
			for _, rel := range []string{
				"Library/Keychains", ".gnupg", ".password-store",
				".codex", ".cursor", ".gemini", ".claude", ".claude.json",
				"Library/Application Support/Claude", "Library/Application Support/Cursor",
				"Library/Application Support/Antigravity",
			} {
				denied = append(denied, filepath.Join(userHome, rel))
			}
		}
	} else {
		denied = append(denied, graiHome, vaultDir, filepath.Join(graiHome, "mcp"))
		if userHome != "" {
			for _, rel := range macStandardDeniedRel {
				denied = append(denied, filepath.Join(userHome, rel))
			}
		}
	}

	dbDenied := databaseDeniedRoots(spec.ID, userHome)
	denied = append(denied, dbDenied...)
	b.WriteString("(deny file-read* file-write*\n")
	for _, p := range denied {
		for _, form := range pathForms(p) {
			b.WriteString("  (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString(")\n")
		}
	}
	b.WriteString(")\n")

	// Allow plugin's own dataDir (rw) and jar parent + explicit readOnlyPaths (ro),
	// EXCEPT never allow reading or writing vaultDir.
	for _, form := range pathForms(dataDir) {
		b.WriteString("(allow file-read* file-write* (subpath ")
		b.WriteString(sbplQuote(form))
		b.WriteString("))\n")
	}
	if spec.JarPath != "" {
		for _, form := range pathForms(filepath.Dir(spec.JarPath)) {
			b.WriteString("(allow file-read* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}
	for _, ro := range spec.ReadOnlyPaths {
		for _, form := range pathForms(ro) {
			b.WriteString("(allow file-read* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}
	for _, rw := range spec.ReadWritePaths {
		for _, form := range pathForms(rw) {
			b.WriteString("(allow file-read* file-write* (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString("))\n")
		}
	}

	// Resolve the folder (e.g. /var on macOS), never a link that has
	// replaced a validated file or a missing journal since the check.
	for _, file := range spec.ReadWriteFiles {
		for _, dir := range pathForms(filepath.Dir(file)) {
			b.WriteString("(allow file-read* file-write* (literal ")
			b.WriteString(sbplQuote(filepath.Join(dir, filepath.Base(file))))
			b.WriteString("))\n")
		}
	}
	if len(spec.ReadWriteFiles) > 0 {
		// A journal may be created, but a link or FIFO left in its place
		// could redirect or block the next unsandboxed database writer.
		b.WriteString("(deny file-write-create (vnode-type SYMLINK))\n")
		b.WriteString("(deny file-write-create (vnode-type FIFO))\n")
	}

	// Re-assert vault and core SQLite DB denial AFTER all allows so later-wins SBPL rules ALWAYS keep GRAI internals closed!
	b.WriteString("(deny file-read* file-write*\n")
	for _, protected := range append([]string{
		vaultDir,
		filepath.Join(graiHome, "grai.db"),
		filepath.Join(graiHome, "grai.db-wal"),
		filepath.Join(graiHome, "grai.db-shm"),
		filepath.Join(graiHome, "grai.db-journal"),
	}, dbDenied...) {
		for _, form := range pathForms(protected) {
			b.WriteString("  (subpath ")
			b.WriteString(sbplQuote(form))
			b.WriteString(")\n")
		}
	}
	b.WriteString(")\n")

	// Deny side-channel escapes.
	b.WriteString("(deny lsopen appleevent-send user-preference-write)\n")
	b.WriteString("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n")
	b.WriteString("(deny signal)\n(allow signal (target same-sandbox))\n")
	b.WriteString("(deny network-outbound (remote unix-socket))\n")
	b.WriteString("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\"))")
	for _, form := range pathForms(dataDir) {
		b.WriteString(" (remote unix-socket (subpath ")
		b.WriteString(sbplQuote(form))
		b.WriteString("))")
	}
	b.WriteString(")\n")

	// Deny core TCP ports.
	ports := normalizePorts(corePorts)
	if len(ports) > 0 {
		b.WriteString("(deny network-outbound")
		for _, port := range ports {
			b.WriteString(fmt.Sprintf(" (remote ip \"*:%d\")", port))
		}
		b.WriteString(")\n(deny network-bind")
		for _, port := range ports {
			b.WriteString(fmt.Sprintf(" (local ip \"*:%d\")", port))
		}
		b.WriteString(")\n")
	}

	return b.String()
}

// databaseDeniedRoots reuses the worker's sensitive roots. SQL tunnels and
// cloud drivers still need their credential folders. DuckDB needs none.
func databaseDeniedRoots(id, userHome string) []string {
	if id != "duckdb" && id != "go-sql" {
		return nil
	}
	roots := localpath.SensitiveRoots(localpath.Env{GOOS: "darwin", UserHome: userHome}).Paths()
	if id == "go-sql" {
		roots = slices.DeleteFunc(roots, func(root string) bool {
			switch strings.TrimPrefix(root, strings.TrimRight(userHome, "/")+"/") {
			case ".ssh", ".aws", ".azure", ".config/gcloud", ".oci", ".pgpass":
				return true
			}
			return false
		})
	}
	return roots
}

func pathForms(p string) []string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	out := []string{abs}
	if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
		out = append(out, real)
	} else if err != nil {
		// Resolve deepest existing ancestor (e.g. /var -> /private/var on macOS).
		cur := abs
		var missing []string
		for cur != "/" && cur != "." {
			if real, rerr := filepath.EvalSymlinks(cur); rerr == nil {
				for i := len(missing) - 1; i >= 0; i-- {
					real = filepath.Join(real, missing[i])
				}
				if real != abs {
					out = append(out, real)
				}
				break
			}
			missing = append(missing, filepath.Base(cur))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return out
}

func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func normalizePorts(ports []int) []int {
	seen := make(map[int]struct{})
	var out []int
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// ── HostManager ─────────────────────────────────────────────────────────────────────────────────

// HostManager lazily launches, caches, and idle-reaps JVM plugin-host subprocesses.
// It also starts disposable hosts, which serve one caller and are never shared.
type HostManager struct {
	cfg      HostManagerConfig
	registry *SecretCallbackRegistry

	// Slots for disposable hosts: every disposable host holds one of
	// disposableSlots, and one a model started also one of modelSlots.
	disposableSlots chan struct{}
	modelSlots      chan struct{}

	mu            sync.Mutex
	hosts         map[string]*HostProcess
	starting      map[string]chan struct{}
	stopCh        chan struct{}
	stopped       bool
	lastJavaExe   string
	lastJavaMajor int
	// disposables are the disposable hosts not released yet, and
	// disposableUsed when a disposable host of each module last ran.
	disposables    map[*HostProcess]struct{}
	disposableUsed map[string]time.Time
}

// NewHostManager creates a HostManager with an optional idle shutdown reaper.
func NewHostManager(cfg HostManagerConfig, registry *SecretCallbackRegistry) *HostManager {
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.CoreVersion == "" {
		cfg.CoreVersion = "0.1.0"
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.MaxDisposable <= 0 {
		cfg.MaxDisposable = DefaultMaxDisposable
	}
	if cfg.MaxModelDisposable <= 0 {
		cfg.MaxModelDisposable = DefaultMaxModelDisposable
	}
	cfg.MaxModelDisposable = min(cfg.MaxModelDisposable, cfg.MaxDisposable)
	if cfg.DisposableLifetime <= 0 {
		cfg.DisposableLifetime = DefaultDisposableLifetime
	}
	if registry == nil {
		registry = NewSecretCallbackRegistry()
	}
	m := &HostManager{
		cfg:             cfg,
		registry:        registry,
		disposableSlots: make(chan struct{}, cfg.MaxDisposable),
		modelSlots:      make(chan struct{}, cfg.MaxModelDisposable),
		hosts:           make(map[string]*HostProcess),
		starting:        make(map[string]chan struct{}),
		stopCh:          make(chan struct{}),
		disposables:     make(map[*HostProcess]struct{}),
		disposableUsed:  make(map[string]time.Time),
	}
	if cfg.IdleTimeout > 0 {
		go m.reapLoop()
	}
	return m
}

// LastJava reports the JVM used by the last successfully loaded Java
// host. It returns an empty path and zero before the first such launch.
func (m *HostManager) LastJava() (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastJavaExe, m.lastJavaMajor
}

// Registry returns the SecretCallbackRegistry shared by all managed hosts.
func (m *HostManager) Registry() *SecretCallbackRegistry { return m.registry }

// RunningHostIDs returns the IDs of currently alive JVM host subprocesses.
func (m *HostManager) RunningHostIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for id, h := range m.hosts {
		if h.Alive() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// Started reports whether module id is in use: its shared host is alive, or
// one of its disposable hosts ran within the idle timeout, the time a shared
// host it had started would have lived.
func (m *HostManager) Started(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.hosts[id]; ok && h.Alive() {
		return true
	}
	used, ok := m.disposableUsed[id]
	return ok && (m.cfg.IdleTimeout <= 0 || time.Since(used) < m.cfg.IdleTimeout)
}

// InvalidateConnection sends connection/invalidate notifications to all currently alive
// JVM hosts without starting any idle host.
func (m *HostManager) InvalidateConnection(connectionID string) {
	if m == nil || strings.TrimSpace(connectionID) == "" {
		return
	}
	m.mu.Lock()
	alive := make([]*HostProcess, 0, len(m.hosts))
	for _, h := range m.hosts {
		if h.Alive() {
			alive = append(alive, h)
		}
	}
	m.mu.Unlock()
	for _, h := range alive {
		_ = h.InvalidateConnection(connectionID)
	}
}

// GetOrStart returns a running HostProcess for spec, lazily launching it if needed.
// Concurrent callers targeting the same module spec.ID share one startup instead of racing.
func (m *HostManager) GetOrStart(ctx context.Context, spec HostSpec) (*HostProcess, error) {
	for {
		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return nil, errors.New("gpp: host manager stopped")
		}
		if waitCh, busy := m.starting[spec.ID]; busy {
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		waitCh := make(chan struct{})
		m.starting[spec.ID] = waitCh
		m.mu.Unlock()

		// Serialize the snapshot and start for this ID. A waiter reads a
		// fresh set after the previous caller finishes, outside m.mu.
		host, err := m.sharedHost(ctx, spec)

		m.mu.Lock()
		delete(m.starting, spec.ID)
		close(waitCh)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if m.stopped {
			m.mu.Unlock()
			_ = host.Stop(context.Background())
			return nil, errors.New("gpp: host manager stopped")
		}
		if prev, ok := m.hosts[spec.ID]; ok && prev != host {
			go func(old *HostProcess) { _ = old.Stop(context.Background()) }(prev)
		}
		m.hosts[spec.ID] = host
		m.mu.Unlock()
		return host, nil
	}
}

// sharedHost returns the current host only for the exact same grants. A
// revoked grant matters as much as a new one, including after a crash.
func (m *HostManager) sharedHost(ctx context.Context, spec HostSpec) (*HostProcess, error) {
	if err := spec.refreshFiles(ctx); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, errManagerStopped
	}
	existing := m.hosts[spec.ID]
	if existing != nil && existing.Alive() && sameHostGrants(existing.Spec, spec) {
		existing.mu.Lock()
		existing.lastUsedAt = time.Now()
		existing.mu.Unlock()
		m.mu.Unlock()
		return existing, nil
	}
	m.mu.Unlock()
	return m.startHost(ctx, spec, false)
}

func sameHostGrants(old, next HostSpec) bool {
	return old.Generation() == next.Generation() &&
		slices.Equal(old.ReadWriteFiles, next.ReadWriteFiles) &&
		slices.Equal(old.ReadWritePaths, next.ReadWritePaths)
}

func (spec *HostSpec) refreshFiles(ctx context.Context) error {
	files := spec.ReadWriteFiles
	if spec.CommittedFiles != nil {
		var err error
		files, err = spec.CommittedFiles(ctx)
		if err != nil {
			return err
		}
		spec.ReadWritePaths = nil
	}
	// Own the snapshot, keep whitespace in names, and compare sets rather
	// than the order in which the store returned its rows.
	files = slices.Clone(files)
	for i, file := range files {
		if err := localpath.CheckLocal(file); err != nil {
			return err
		}
		files[i] = filepath.Clean(file)
	}
	slices.Sort(files)
	spec.ReadWriteFiles = slices.Compact(files)
	return nil
}

// StartDisposable starts a host process for one caller, such as a test of a
// configuration nobody has saved yet. It is started and verified as
// GetOrStart starts a shared host, but it is never shared, reused, reaped or
// listed by RunningHostIDs. It gets no file or folder grants from the caller.
//
// At most MaxDisposable run at once, and at most MaxModelDisposable of them
// for calls a model started (byModel). A caller waits for a slot until ctx
// ends and then gets ErrDisposableBusy. The process is killed once it
// outlives DisposableLifetime, which also frees its slots. The caller must
// call release when done: it stops the process, waits for it to end and
// returns how it ended.
func (m *HostManager) StartDisposable(ctx context.Context, spec HostSpec, byModel bool) (hp *HostProcess, release func() HostExit, err error) {
	if m.isStopped() {
		return nil, nil, errManagerStopped
	}
	// Preparing can take a download: do it before holding a slot.
	if spec.Prepare != nil {
		if err := spec.Prepare(ctx, &spec); err != nil {
			return nil, nil, fmt.Errorf("prepare %s: %w", spec.ID, err)
		}
		spec.Prepare = nil
	}
	if byModel {
		select {
		case m.modelSlots <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, ErrDisposableBusy
		}
	}
	freeSlots := func() {
		if byModel {
			<-m.modelSlots
		}
	}
	select {
	case m.disposableSlots <- struct{}{}:
		freeSlots = func() {
			<-m.disposableSlots
			if byModel {
				<-m.modelSlots
			}
		}
	case <-ctx.Done():
		freeSlots()
		return nil, nil, ErrDisposableBusy
	}

	hp, err = m.startHost(ctx, spec, true)
	if err != nil {
		freeSlots()
		return nil, nil, err
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		_ = hp.Stop(context.Background())
		freeSlots()
		return nil, nil, errManagerStopped
	}
	m.disposables[hp] = struct{}{}
	m.disposableUsed[spec.ID] = time.Now()
	m.mu.Unlock()

	// unregister frees the slots once the process ended, at release or at
	// the end of the lifetime, whichever comes first: a caller that never
	// releases the host, as one that panicked, must not keep them.
	var unregisterOnce sync.Once
	unregister := func() {
		unregisterOnce.Do(func() {
			m.mu.Lock()
			delete(m.disposables, hp)
			m.disposableUsed[spec.ID] = time.Now()
			m.mu.Unlock()
			freeSlots()
		})
	}
	lifetime := time.AfterFunc(m.cfg.DisposableLifetime, func() {
		hp.expired.Store(true)
		over, cancel := context.WithCancel(context.Background())
		cancel()
		_ = hp.Stop(over)
		unregister()
	})
	var once sync.Once
	var exit HostExit
	release = func() HostExit {
		once.Do(func() {
			lifetime.Stop()
			stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = hp.Stop(stopCtx)
			cancel()
			exit, _ = hp.Exit()
			unregister()
		})
		return exit
	}
	return hp, release, nil
}

var errManagerStopped = errors.New("gpp: host manager stopped")

func (m *HostManager) isStopped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopped
}

// ShutdownAll gracefully shuts down all running plugin hosts and stops the idle reaper.
// Disposable hosts are stopped too; their callers still release them.
func (m *HostManager) ShutdownAll(ctx context.Context) {
	m.mu.Lock()
	if !m.stopped {
		m.stopped = true
		close(m.stopCh)
	}
	all := make([]*HostProcess, 0, len(m.hosts)+len(m.disposables))
	for k, h := range m.hosts {
		all = append(all, h)
		delete(m.hosts, k)
	}
	for h := range m.disposables {
		all = append(all, h)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, h := range all {
		wg.Add(1)
		go func(hp *HostProcess) {
			defer wg.Done()
			_ = hp.Stop(ctx)
		}(h)
	}
	wg.Wait()
}

func (m *HostManager) reapLoop() {
	interval := m.cfg.IdleTimeout / 4
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapIdle(time.Now())
		}
	}
}

func (m *HostManager) reapIdle(now time.Time) {
	m.mu.Lock()
	var idle []*HostProcess
	for id, h := range m.hosts {
		if !h.Alive() {
			delete(m.hosts, id)
			continue
		}
		h.mu.Lock()
		isIdle := h.active == 0 && now.Sub(h.lastUsedAt) >= m.cfg.IdleTimeout
		h.mu.Unlock()
		if isIdle {
			idle = append(idle, h)
			delete(m.hosts, id)
		}
	}
	m.mu.Unlock()
	for _, h := range idle {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = h.Stop(ctx)
		cancel()
	}
}

func (m *HostManager) startHost(ctx context.Context, spec HostSpec, disposable bool) (*HostProcess, error) {
	if spec.ID == "" || spec.JarPath == "" {
		return nil, errors.New("gpp: HostSpec requires ID and JarPath")
	}
	if spec.Prepare != nil {
		if err := spec.Prepare(ctx, &spec); err != nil {
			return nil, fmt.Errorf("prepare %s: %w", spec.ID, err)
		}
		spec.Prepare = nil
		if !disposable {
			// Preparation may have waited for a download.
			if err := spec.refreshFiles(ctx); err != nil {
				return nil, err
			}
		}
	}
	spec.CommittedFiles = nil
	if disposable {
		spec.ReadWritePaths, spec.ReadWriteFiles = nil, nil
	}
	if !spec.Native {
		if m.cfg.PluginHostJar == "" {
			return nil, errors.New("gpp: PluginHostJar is not configured")
		}
		if _, err := os.Stat(m.cfg.PluginHostJar); err != nil {
			return nil, fmt.Errorf("gpp: plugin-host.jar missing: %w", err)
		}
	}
	// Verify the payload once more at launch, regardless of where it came from.
	actualSHA, err := sha256File(spec.JarPath)
	if err != nil {
		return nil, fmt.Errorf("gpp: read plugin jar %s: %w", spec.JarPath, err)
	}
	if spec.SHA256 != "" && !strings.EqualFold(actualSHA, spec.SHA256) {
		return nil, fmt.Errorf("gpp: plugin jar sha256 mismatch: got %s, want %s", actualSHA, spec.SHA256)
	}
	if spec.SHA256 == "" {
		spec.SHA256 = actualSHA
	}

	executable := spec.JarPath
	var javaMajor int
	if !spec.Native {
		if m.cfg.JavaResolver != nil {
			executable, javaMajor, err = m.cfg.JavaResolver(ctx, spec.ID)
		} else {
			executable, javaMajor, err = LocateJavaFor(spec.ID, m.cfg.JavaPath, m.cfg.GraiHome)
		}
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(executable) || javaMajor < MinJavaMajor {
			return nil, errors.New("gpp: expected an absolute path to a compatible Java executable")
		}
	}

	dataDir := spec.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(m.cfg.GraiHome, "plugin-data", spec.ID)
	}
	tmpDir := filepath.Join(dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("gpp: create plugin data dir: %w", err)
	}

	heap := clampInt(spec.MaxHeapMB, 64, 1024, 256)
	if spec.MemoryCapMB > 0 {
		heap = max(min(heap, spec.MemoryCapMB), 64)
	}
	memoryCap := spec.MemoryCapMB
	if !spec.Native {
		memoryCap = heap
	}
	meta := clampInt(spec.MaxMetaspaceMB, 64, 512, 128)
	maxInFlight := spec.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = 16
	}

	userHome, _ := os.UserHomeDir()
	jvmArgs := []string{
		"-Xlog:disable",
		"-Xlog:all=warning:stderr",
		"-XX:+UseSerialGC",
		"-XX:TieredStopAtLevel=1",
		"-Xms8m",
		fmt.Sprintf("-Xmx%dm", heap),
		"-Xss512k",
		"-XX:ReservedCodeCacheSize=32m",
		fmt.Sprintf("-XX:MaxMetaspaceSize=%dm", meta),
		"-XX:-UsePerfData",
		"-XX:+DisableAttachMechanism",
		"-XX:+ExitOnOutOfMemoryError",
		// The JVM's own messages, such as the one it writes when it ends for
		// lack of memory, belong on standard error, not among the frames.
		"-XX:+DisplayVMOutputToStderr",
		"-XX:ErrorFile=" + filepath.Join(dataDir, "hs_err_%p.log"),
		"--enable-native-access=ALL-UNNAMED",
		"-Dfile.encoding=UTF-8",
		"-Dstdout.encoding=UTF-8",
		"-Djava.io.tmpdir=" + tmpDir,
		"-cp", m.cfg.PluginHostJar,
		"com.gaterook.pluginhost.Main",
		"--protocol", strconv.Itoa(ProtocolVersion),
	}

	if spec.Native {
		jvmArgs = nil
	} else if spec.ID == "duckdb" {
		// Expand ~/ against the same home that the core validated. The
		// worker receives an empty protected list if home is unavailable.
		jvmArgs = append([]string{"-Duser.home=" + userHome}, jvmArgs...)
	}
	sandboxKind := ""
	var cmdName string
	var cmdArgs []string
	if !m.cfg.DisableSandbox && runtime.GOOS == "darwin" {
		if fi, err := os.Stat("/usr/bin/sandbox-exec"); err == nil && !fi.IsDir() {
			sandboxKind = "sandbox-exec"
			var ports []int
			if m.cfg.CorePorts != nil {
				ports = m.cfg.CorePorts()
			}
			profile := BuildMacSandboxProfile(m.cfg.GraiHome, userHome, dataDir, spec, ports)
			cmdName = "/usr/bin/sandbox-exec"
			cmdArgs = append([]string{"-p", profile, executable}, jvmArgs...)
		}
	}
	if cmdName == "" {
		cmdName = executable
		cmdArgs = jvmArgs
	}

	cmd := exec.Command(cmdName, cmdArgs...)
	cmd.Dir = dataDir
	// Minimal cleared environment (preserving required Windows system vars so JVM/Winsock work).
	cmd.Env = minimalHostEnv(tmpDir, sandboxKind)
	if spec.Native || spec.ID == "duckdb" {
		roots := localpath.SensitiveRoots(localpath.EnvFromOS(m.cfg.GraiHome))
		cmd.Env = append(cmd.Env, workerPathEnv(spec.Native, userHome, roots)...)
	}
	google := spec.ID == "go-gcp" || spec.ID == "go-logs"
	if spec.Native && (google || spec.ID == "go-firebase-rtdb") {
		// Pass only the ADC filename to verified Google workers. Do not
		// forward the parent environment or any credential contents.
		name := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
		if name == "" {
			if runtime.GOOS == "windows" && os.Getenv("APPDATA") != "" {
				name = filepath.Join(os.Getenv("APPDATA"), "gcloud", "application_default_credentials.json")
			} else if home, err := os.UserHomeDir(); err == nil {
				name = filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
			}
		}
		if filepath.IsAbs(name) {
			cmd.Env = append(cmd.Env, "GOOGLE_APPLICATION_CREDENTIALS="+name)
		}
	}

	if spec.Native && spec.MemoryCapMB > 0 {
		cmd.Env = append(cmd.Env, EnvWorkerMemoryCap+"="+strconv.Itoa(spec.MemoryCapMB))
		if disposable {
			cmd.Env = append(cmd.Env, EnvWorkerHardMemoryLimit+"="+strconv.Itoa(hardMemoryLimitMB(spec.MemoryCapMB)))
		}
	}

	// The core owns the read ends of standard output and error, so that
	// reaping the process never closes them before they were read to the end:
	// the last lines may tell why the process ended.
	stdout, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stderr, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdout.Close()
		_ = stdoutW.Close()
		return nil, err
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	stdin, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		if stdin != nil {
			_ = stdin.Close()
		}
		return nil, fmt.Errorf("gpp: spawn host process: %w", err)
	}

	instance := nextHostInstance.Add(1)
	pumped := make(chan bool, 1)
	go func() { pumped <- pumpStderr(spec.ID, stderr, m.cfg.OnStderrLine) }()

	handler := m.registry.HandlerForHost(instance,
		func(lp LogParams) {
			if m.cfg.OnHostLog != nil {
				m.cfg.OnHostLog(spec.ID, lp)
			}
		},
		func() {
			if m.cfg.OnToolsChanged != nil {
				m.cfg.OnToolsChanged(spec.ID)
			}
		},
	)

	peer := NewPeer(stdout, stdin, handler, PeerOptions{
		HostIDs:       false,
		MaxFrameBytes: MaxFrameBytes,
		MaxIncoming:   64,
		WriteTimeout:  10 * time.Second,
		OnStrayLine: func(line string) {
			if m.cfg.OnStderrLine != nil {
				m.cfg.OnStderrLine(spec.ID, "[stray stdout] "+line)
			}
		},
	}).Start()

	hp := &HostProcess{
		Instance:    instance,
		Spec:        spec,
		StartedAt:   time.Now(),
		Sandbox:     sandboxKind,
		cmd:         cmd,
		peer:        peer,
		memoryCapMB: memoryCap,
		disposable:  disposable,
		exited:      make(chan struct{}),
		lastUsedAt:  time.Now(),
	}
	go hp.awaitExit(stderr, pumped)

	// Step 1: host/hello
	helloCtx, cancelHello := context.WithTimeout(ctx, 30*time.Second)
	defer cancelHello()
	var helloRes HelloResult
	err = hp.callJSON(helloCtx, MethodHostHello, HelloParams{
		Protocol: ProtocolVersion,
		Core: HelloCore{
			Version:      m.cfg.CoreVersion,
			ConnectorAPI: ConnectorAPIVersion,
			Native:       true,
		},
		Limits: HelloLimits{
			MaxFrameBytes: MaxFrameBytes,
			MaxInFlight:   maxInFlight,
		},
		LogLevel: m.cfg.LogLevel,
	}, &helloRes)
	if err != nil {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: host/hello failed: %w", err)
	}
	if helloRes.Protocol != ProtocolVersion {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin runtime mismatch: protocol %d != %d", helloRes.Protocol, ProtocolVersion)
	}
	major, err := ParseMajorSemver(helloRes.Host.ConnectorAPI)
	if err != nil || major != ConnectorAPIMajor {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin runtime mismatch: connectorApi %q (need major %d)", helloRes.Host.ConnectorAPI, ConnectorAPIMajor)
	}
	hp.Hello = helloRes

	// Step 2: plugin/load
	loadCtx, cancelLoad := context.WithTimeout(ctx, 30*time.Second)
	defer cancelLoad()
	var loaded LoadedResult
	roPaths := append([]string(nil), spec.ReadOnlyPaths...)
	rwPaths := unionPaths([]string{dataDir}, spec.ReadWritePaths)
	if !spec.Native {
		// Older JVM hosts read only readWrite when applying the Windows
		// integrity level. Include the files there as well.
		rwPaths = append(rwPaths, spec.ReadWriteFiles...)
	}
	err = hp.callJSON(loadCtx, MethodPluginLoad, LoadParams{
		Generation: spec.Generation(),
		Instance:   int(instance),
		Jar:        spec.JarPath,
		SHA256:     spec.SHA256,
		DataDir:    dataDir,
		Sandbox: SandboxSpec{
			Enabled:        sandboxKind != "",
			ReadOnly:       roPaths,
			ReadWrite:      rwPaths,
			ReadWriteFiles: spec.ReadWriteFiles,
		},
	}, &loaded)
	if err != nil {
		_ = hp.Stop(context.Background())
		return nil, fmt.Errorf("gpp: plugin/load failed: %w", err)
	}
	if err := verifyLoadedTools(loaded, spec); err != nil {
		_ = hp.Stop(context.Background())
		return nil, err
	}
	hp.Loaded = loaded
	if !spec.Native {
		m.mu.Lock()
		m.lastJavaExe, m.lastJavaMajor = executable, javaMajor
		m.mu.Unlock()
	}
	return hp, nil
}

func verifyLoadedTools(loaded LoadedResult, spec HostSpec) error {
	if len(spec.TypeToolHashes) > 0 {
		types := loaded.Types
		if len(types) == 0 && loaded.Type != "" {
			types = []TypeTools{{Type: loaded.Type, Tools: loaded.Tools}}
		}
		seen := make(map[string]struct{}, len(types))
		for _, tt := range types {
			declared, ok := spec.TypeToolHashes[tt.Type]
			if !ok {
				return fmt.Errorf("gpp: unexpected connector type %q", tt.Type)
			}
			if _, dup := seen[tt.Type]; dup {
				return fmt.Errorf("gpp: duplicate connector type %q", tt.Type)
			}
			seen[tt.Type] = struct{}{}
			if err := verifyToolList(tt.Tools, declared, PublishedDefinitionHash); err != nil {
				return err
			}
		}
		if len(seen) != len(spec.TypeToolHashes) {
			return fmt.Errorf("gpp: module reported %d connector types, manifest declares %d", len(seen), len(spec.TypeToolHashes))
		}
		return nil
	}
	if len(spec.ExpectedHashes) > 0 {
		return verifyToolList(loaded.Tools, spec.ExpectedHashes, DefinitionHash)
	}
	return nil
}

func verifyToolList(reported []ToolDefinition, declared map[string]string, hash func(ToolDefinition) (string, error)) error {
	if len(reported) != len(declared) {
		return fmt.Errorf("gpp: module reported %d tools, manifest declares %d", len(reported), len(declared))
	}
	seen := make(map[string]bool, len(reported))
	for _, t := range reported {
		if seen[t.Name] {
			return fmt.Errorf("gpp: duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
		want, ok := declared[t.Name]
		if !ok {
			return fmt.Errorf("gpp: tool %q not declared in manifest", t.Name)
		}
		got, err := hash(t)
		if err != nil || got != want {
			return fmt.Errorf("gpp: tool %q definition hash mismatch", t.Name)
		}
	}
	return nil
}

// maxStderrLine bounds the lines of a host's standard error that reach
// OnStderrLine: a line of this many bytes or more reaches it as its first
// maxStderrLine bytes followed by stderrCutMark.
const maxStderrLine = 64 << 10

const stderrCutMark = " [cut]"

// hardMemoryLimitMB is how much more memory than at its start a disposable Go
// worker may hold before the operating system refuses it more: twice its cap,
// so that the watchdog normally stops the worker first with its own line, and
// 512 MiB for the stacks of threads, which Linux counts as data too.
func hardMemoryLimitMB(capMB int) int {
	return 2*capMB + 512
}

// outOfMemoryLines start the lines with which a process says it ends for lack
// of memory: a Go worker's memory cap, the Go runtime on Unix and on Windows
// (also when the operating system's hard limit refuses it memory), and the
// JVM run with -XX:+ExitOnOutOfMemoryError.
var outOfMemoryLines = [][]byte{
	[]byte(WorkerMemoryCapLine),
	[]byte("fatal error: runtime: out of memory"),
	[]byte("fatal error: runtime: cannot allocate memory"),
	[]byte("fatal error: out of memory"),
	[]byte("runtime: out of memory: cannot allocate"),
	[]byte("runtime: VirtualAlloc of"),
	[]byte("Terminating due to java.lang.OutOfMemoryError"),
}

func outOfMemoryLine(line []byte) bool {
	line = bytes.TrimLeft(line, " \t")
	for _, start := range outOfMemoryLines {
		if bytes.HasPrefix(line, start) {
			return true
		}
	}
	return false
}

// pumpStderr reads a host's standard error until it ends. It never stops
// earlier: the host writes to a pipe, and once nobody reads the pipe, the
// host's next write blocks, and with it the call that wrote, such as a driver
// logging what a server sent. A line of any length is read to its end.
//
// It reports whether a line said the process ends for lack of memory. The Go
// runtime writes that line first and then every goroutine's stack, so the
// answer is only known once the stream ended.
func pumpStderr(specID string, r io.Reader, cb func(specID, line string)) (outOfMemory bool) {
	br := bufio.NewReaderSize(r, maxStderrLine)
	cut := false
	for {
		line, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !cut {
				outOfMemory = outOfMemory || outOfMemoryLine(line)
				if cb != nil {
					cb(specID, string(line)+stderrCutMark)
				}
				cut = true
			}
			continue
		case cut:
			// The end of a line that was passed on cut.
			cut = false
		case len(line) > 0:
			line = bytes.TrimSuffix(line, []byte{'\n'})
			line = bytes.TrimSuffix(line, []byte{'\r'})
			outOfMemory = outOfMemory || outOfMemoryLine(line)
			if cb != nil {
				cb(specID, string(line))
			}
		}
		if err != nil {
			return outOfMemory
		}
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func clampInt(val, minV, maxV, def int) int {
	if val == 0 {
		return def
	}
	if val < minV {
		return minV
	}
	if val > maxV {
		return maxV
	}
	return val
}

func minimalHostEnv(tmpDir, sandboxKind string) []string {
	if runtime.GOOS == "windows" {
		env := []string{
			"TEMP=" + tmpDir,
			"TMP=" + tmpDir,
		}
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		if sysRoot := os.Getenv("SYSTEMROOT"); sysRoot != "" {
			env = append(env, "PATH="+filepath.Join(sysRoot, "System32")+";"+sysRoot)
		}
		if sandboxKind != "" {
			env = append(env, "MCP_GATEWAY_SANDBOX="+sandboxKind)
		}
		return env
	}
	env := []string{
		"LANG=C.UTF-8",
		"PATH=/usr/bin:/bin",
		"TMPDIR=" + tmpDir,
	}
	if sandboxKind != "" {
		env = append(env, "MCP_GATEWAY_SANDBOX="+sandboxKind)
	}
	return env
}

// Go workers receive a private variable for ~ expansion. The DuckDB JVM
// uses user.home. Both validate paths against the core's protected roots.
func workerPathEnv(native bool, userHome string, roots localpath.Roots) []string {
	var env []string
	if native && filepath.IsAbs(userHome) {
		env = append(env, EnvWorkerUserHome+"="+userHome)
	}
	return append(env, localpath.ProtectedPathsEnv+"="+roots.Encode())
}

func unionPaths(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, p := range list {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			c := filepath.Clean(p)
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}
