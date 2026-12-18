// Package workertest records registered tool executions in verbose test runs.
// Only test files import it. The release checker also requires the underlying
// tests (including their service-specific assertions) to pass.
package workertest

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

// Track wraps a fresh registry. Ignore dynamic templates, negative tests and
// empty results. SQL and JDBC tests record successes at the protocol boundary.
func Track(drivers map[string]worker.Driver) map[string]worker.Driver {
	if !testing.Verbose() {
		return drivers
	}
	for kind, driver := range drivers {
		execute := driver.Execute
		driver.Execute = func(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
			r, err := execute(ctx, s, p)
			if err == nil && !r.IsError && slices.Contains(driver.Tools, p.Tool) && (len(r.Content) > 0 || r.Table != nil || len(r.StructuredContent) > 0) {
				fmt.Printf("GRAI_EXEC_OK %s %s\n", kind, p.Tool)
			}
			return r, err
		}
		drivers[kind] = driver
	}
	return drivers
}
