package worker

import (
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// MemoryLimit is the soft heap target of a worker process, far above its normal
// heap of a few dozen MiB. Near it the garbage collector works harder, with at
// most about half the CPU. It never fails an allocation and cannot bound live
// data: the byte caps of each reader and the JSON budget in
// workers/internal/jsonbudget are what refuse a hostile answer. The limit keeps
// the garbage of concurrent calls close to their live heap.
const MemoryLimit = 1 << 30

// memoryCheckInterval is how often the watchdog reads the worker's memory.
const memoryCheckInterval = 10 * time.Millisecond

// LimitMemory applies MemoryLimit unless the environment sets GOMEMLIMIT. The
// runtime applied that value at start and it wins, "off" included; an empty
// GOMEMLIMIT counts as unset, as the runtime reads it. It returns the limit in
// force. The core starts workers with a minimal environment, so the variable
// matters only for a worker started by hand.
//
// When the core gives the worker a memory cap in gpp.EnvWorkerMemoryCap, the
// soft limit drops to three quarters of the cap if that is lower, and a
// watchdog stops the worker with gpp.WorkerMemoryCapExitCode once it holds
// more memory than the cap. A worker started without the variable has no cap.
func LimitMemory() int64 {
	limit := int64(MemoryLimit)
	capBytes := memoryCap()
	if capBytes > 0 {
		limit = min(limit, capBytes/4*3)
	}
	if os.Getenv("GOMEMLIMIT") != "" {
		limit = debug.SetMemoryLimit(-1)
	} else {
		debug.SetMemoryLimit(limit)
	}
	if capBytes > 0 {
		// A hard limit of the operating system, such as RLIMIT_DATA on Linux
		// or a Job object on Windows, would be set here. Until one is, the
		// watchdog is the only cap, and it only sees memory the Go runtime
		// manages: C code such as go-duckdb allocates outside it.
		go watchMemory(uint64(capBytes), memoryCheckInterval, stopAtMemoryCap)
	}
	return limit
}

// memoryCap returns the cap in bytes the core gave the worker, or zero.
func memoryCap() int64 {
	mib, err := strconv.ParseInt(os.Getenv(gpp.EnvWorkerMemoryCap), 10, 64)
	if err != nil || mib <= 0 || mib > 1<<40 {
		return 0
	}
	return mib << 20
}

// memoryInUse returns the memory the Go runtime holds from the operating
// system: everything it mapped, less the heap memory it gave back.
func memoryInUse(samples []metrics.Sample) uint64 {
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindUint64 || samples[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	total, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	if released > total {
		return 0
	}
	return total - released
}

// watchMemory calls stop once the worker holds more than capBytes.
func watchMemory(capBytes uint64, every time.Duration, stop func(capBytes uint64)) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for range ticker.C {
		if memoryInUse(samples) > capBytes {
			stop(capBytes)
			return
		}
	}
}

// stopAtMemoryCap ends the worker with one fixed line on standard error. The
// line tells the core why the worker ended; it holds nothing from a call.
func stopAtMemoryCap(capBytes uint64) {
	_, _ = os.Stderr.WriteString(gpp.WorkerMemoryCapLine + " the worker held more than " + strconv.FormatUint(capBytes>>20, 10) + " MiB and stopped.\n")
	os.Exit(gpp.WorkerMemoryCapExitCode)
}
