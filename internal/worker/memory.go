package worker

import (
	"os"
	"runtime/debug"
)

// MemoryLimit is the soft heap target of a worker process, far above its normal
// heap of a few dozen MiB. Near it the garbage collector works harder, with at
// most about half the CPU. It never fails an allocation and cannot bound live
// data: the byte caps of each reader and the JSON budget in
// workers/internal/jsonbudget are what refuse a hostile answer. The limit keeps
// the garbage of concurrent calls close to their live heap.
const MemoryLimit = 1 << 30

// LimitMemory applies MemoryLimit unless the environment sets GOMEMLIMIT. The
// runtime applied that value at start and it wins, "off" included; an empty
// GOMEMLIMIT counts as unset, as the runtime reads it. It returns the limit in
// force. The core starts workers with a minimal environment, so the variable
// matters only for a worker started by hand.
func LimitMemory() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1)
	}
	debug.SetMemoryLimit(MemoryLimit)
	return MemoryLimit
}
