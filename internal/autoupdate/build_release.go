//go:build !grai_e2e

package autoupdate

import "time"

// testBuild lets a build with a test key and the feed of a test server update
// itself. It is false in every build without the grai_e2e tag. build_e2e.go
// declares it too, so that file without its tag stops the package from
// compiling instead of reaching a release.
const testBuild = false

// Timing is how patient automatic updates are.
type Timing struct {
	// Quiet is how long no AI app, terminal or shared call used GRAI. PageQuiet
	// is the same for GRAI's page. It is longer, because the page tells GRAI
	// nothing while a person fills in a form.
	Quiet, PageQuiet time.Duration
	// Spread is the longest random wait before the first try of a release, so
	// that not every GRAI downloads it in the same minute.
	Spread time.Duration
	// Tick is the time between two looks at whether GRAI is idle.
	Tick time.Duration
	// Retry is the wait after GRAI turned out to be in use.
	Retry time.Duration
	// Start is how long the new daemon may take to answer. Watch is how long it
	// then has to go on working before the previous executable is deleted.
	Start, Watch time.Duration
}

// DefaultTiming is the timing of every release.
func DefaultTiming() Timing {
	return Timing{
		Quiet: 10 * time.Minute, PageQuiet: 30 * time.Minute, Spread: 30 * time.Minute,
		Tick: time.Minute, Retry: 30 * time.Minute, Start: time.Minute, Watch: 10 * time.Second,
	}
}
