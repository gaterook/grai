//go:build unix

package kubernetes

import "syscall"

func init() { mkfifo = func(path string) error { return syscall.Mkfifo(path, 0o600) } }
