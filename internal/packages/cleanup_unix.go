//go:build !windows

package packages

import (
	"context"
	"os"
)

func removeWorker(_ context.Context, root *os.Root, path string) error {
	return root.Remove(path)
}

func publishJava(_ context.Context, stage, dst string) error {
	return os.Rename(stage, dst)
}
