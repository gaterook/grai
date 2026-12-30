package daemon

import (
	"os"
	"testing"
)

// standIns turn a copy of this test executable into another program. Each one
// returns false when the arguments do not mean it.
var standIns []func() bool

func TestMain(m *testing.M) {
	for _, run := range standIns {
		if run() {
			return
		}
	}
	os.Exit(m.Run())
}
