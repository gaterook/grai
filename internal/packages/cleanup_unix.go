//go:build !windows

package packages

import (
	"context"
	"os"
)

func removeWorker(_ context.Context, root *os.Root, path string) error {
	return root.Remove(path)
}
