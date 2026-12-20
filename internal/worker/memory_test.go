package worker

import (
	"context"
	"math"
	"os"
	"os/exec"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

func TestLimitMemory(t *testing.T) {
	saved := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(saved) })

	t.Setenv("GOMEMLIMIT", "")
	debug.SetMemoryLimit(math.MaxInt64)
	if got := LimitMemory(); got != MemoryLimit || debug.SetMemoryLimit(-1) != MemoryLimit {
		t.Fatalf("without GOMEMLIMIT: returned %d, in force %d", got, debug.SetMemoryLimit(-1))
	}
	for _, v := range []string{"off", "3GiB"} {
		t.Setenv("GOMEMLIMIT", v)
		// Stands in for what the runtime applied at start from the variable.
		debug.SetMemoryLimit(3 << 30)
		if got := LimitMemory(); got != 3<<30 || debug.SetMemoryLimit(-1) != 3<<30 {
			t.Fatalf("GOMEMLIMIT=%s: returned %d, in force %d", v, got, debug.SetMemoryLimit(-1))
		}
	}
}

// TestServeLimitsMemory runs Serve in a child process, as a worker binary does.
func TestServeLimitsMemory(t *testing.T) {
	if os.Getenv("GRAI_TEST_SERVE") == "1" {
		os.Stdin.Close()
		Serve(`[{"id":"a","tools":[{"name":"read"}]}]`, map[string]Driver{"a": serveTestDriver()})
		os.Stderr.WriteString(strconv.FormatInt(debug.SetMemoryLimit(-1), 10))
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeLimitsMemory$")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOMEMLIMIT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GRAI_TEST_SERVE=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v: %s", err, stderr.String())
	}
	if got := strings.TrimSpace(stderr.String()); !strings.HasSuffix(got, strconv.Itoa(MemoryLimit)) {
		t.Fatalf("the worker's memory limit is %q, want %d", got, MemoryLimit)
	}
}

func serveTestDriver() Driver {
	return Driver{Tools: []string{"read"}, Classify: func(gpp.ClassifyParams) gpp.Classification { return gpp.Classification{} }, Preview: func(gpp.DescribeActionParams) gpp.ActionPreview { return gpp.ActionPreview{} }, Execute: func(context.Context, Session, gpp.ExecuteParams) (gpp.ToolResult, error) {
		return gpp.ToolResult{}, nil
	}, Test: func(context.Context, Session, gpp.TestParams) gpp.TestResult { return gpp.TestResult{} }}
}
