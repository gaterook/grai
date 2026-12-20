package ops

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// A call on a configuration nobody has saved yet, such as a draft test or a
// form helper, runs on a disposable worker of its own: a hostile server the
// draft points at can then crash or exhaust only that worker, never the
// module's shared worker that serves the saved connections.

// testCaller says whose configuration a connection test serves.
type testCaller int

const (
	// savedConnection tests a saved connection on the module's shared worker.
	savedConnection testCaller = iota
	// draftByPerson tests unsaved settings a person entered, on a disposable worker.
	draftByPerson
	// draftByModel tests a draft for a model, on a disposable worker from the
	// model's share of the slots.
	draftByModel
)

// Variables for tests.
var (
	// connectorTestTimeout is the time a worker has for connector/test.
	connectorTestTimeout = 15 * time.Second
	// draftCallGrace is how much longer the core waits for a disposable
	// worker than the worker's own deadline before it stops the worker.
	draftCallGrace = 5 * time.Second
)

// draftExitWait bounds how long the core waits, after a call failed, to
// learn whether the disposable worker ended.
const draftExitWait = 2 * time.Second

// draftBusyMessage answers a call that found every slot for disposable
// workers taken until it gave up.
const draftBusyMessage = "Too many draft tests and form lookups are running at once. Try again in a moment."

// hostSpecFor returns the module and the host spec for a connector type.
func (e *Engine) hostSpecFor(connType string, rwPaths []string) (ModuleInfo, gpp.HostSpec, error) {
	mod, ok := e.runtime.ByType[strings.ToLower(strings.TrimSpace(connType))]
	if !ok {
		return ModuleInfo{}, gpp.HostSpec{}, fmt.Errorf("no JVM module JAR discovered for connector type %q", connType)
	}
	spec := mod.HostSpec(e.homeDir)
	if err := e.configurePackagedHost(&spec, mod); err != nil {
		return ModuleInfo{}, gpp.HostSpec{}, err
	}
	if len(rwPaths) > 0 {
		spec.ReadWritePaths = append(spec.ReadWritePaths, rwPaths...)
	}
	return mod, spec, nil
}

// draftHost starts a disposable worker for one call on unsaved settings.
// Only rwPaths, the paths of the call's own configuration, are writable. The
// caller must call release once the call is over and its failure, if any,
// was read with draftWorkerFailure.
func (e *Engine) draftHost(ctx context.Context, connType string, byModel bool, rwPaths ...string) (mod ModuleInfo, hp *gpp.HostProcess, release func() gpp.HostExit, err error) {
	mod, spec, err := e.hostSpecFor(connType, rwPaths)
	if err != nil {
		return ModuleInfo{}, nil, nil, err
	}
	spec.MemoryCapMB = gpp.DisposableMemoryCapMB
	hp, release, err = e.hosts.StartDisposable(ctx, spec, byModel)
	if err != nil {
		return ModuleInfo{}, nil, nil, err
	}
	return mod, hp, release, nil
}

// draftStartFailure maps a disposable worker that could not start.
func draftStartFailure(err error) *gpp.TestError {
	if errors.Is(err, gpp.ErrDisposableBusy) {
		return &gpp.TestError{Code: "DRAFT_TESTS_BUSY", Message: draftBusyMessage}
	}
	return &gpp.TestError{Code: "RUNTIME_UNAVAILABLE", Message: err.Error()}
}

// draftWorkerFailure maps a call on a disposable worker that failed because
// the worker ended or stopped answering. It returns nil for any other
// failure: an error the worker answered, or a caller that went away. The
// result never holds what the worker wrote. while names the work, such as
// "testing this draft".
func draftWorkerFailure(ctx, callCtx context.Context, hp *gpp.HostProcess, err error, while string) *gpp.TestError {
	var rpcErr *gpp.RPCError
	if err == nil || errors.As(err, &rpcErr) || ctx.Err() != nil {
		return nil
	}
	timeout := &gpp.TestError{
		Code:    "WORKER_TIMEOUT",
		Message: "The connector did not finish " + while + " in time and was stopped. Saved connections were not affected.",
	}
	if errors.Is(err, context.DeadlineExceeded) && callCtx.Err() != nil {
		return timeout
	}
	exit, ended := hp.WaitExit(draftExitWait)
	switch {
	case !ended:
		return nil
	case exit.OutOfMemory:
		used := "ran out of memory"
		if exit.MemoryCapMB > 0 {
			used = "used more than " + memorySize(exit.MemoryCapMB)
		}
		return &gpp.TestError{
			Code:    "WORKER_MEMORY_CAP",
			Message: "The connector " + used + " while " + while + " and was stopped. The server probably sent an oversized or malformed answer. Saved connections were not affected.",
		}
	case exit.Expired:
		return timeout
	default:
		return &gpp.TestError{
			Code:    "WORKER_STOPPED",
			Message: "The connector stopped while " + while + ", probably on a malformed answer from the server. Saved connections were not affected.",
		}
	}
}

// memorySize writes a size in MiB, in GiB when it is a whole number of them.
func memorySize(mib int) string {
	if mib >= 1024 && mib%1024 == 0 {
		return strconv.Itoa(mib/1024) + " GiB"
	}
	return strconv.Itoa(mib) + " MiB"
}
