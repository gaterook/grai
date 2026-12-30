//go:build grai_e2e

package autoupdate

import "time"

// testBuild is true only in builds with the grai_e2e tag, which the end-to-end
// tests use. See build_release.go.
const testBuild = true

// Timing is documented in build_release.go.
type Timing struct {
	Quiet, PageQuiet, Spread, Tick, Retry, Start, Watch, Silence, Probation time.Duration
}

// DefaultTiming lets an end-to-end test see an update within seconds.
func DefaultTiming() Timing {
	return Timing{
		Quiet: 2 * time.Second, PageQuiet: 3 * time.Second, Tick: 200 * time.Millisecond,
		Retry: time.Second, Start: 20 * time.Second, Watch: time.Second, Silence: 10 * time.Second,
		Probation: 3 * time.Second,
	}
}
