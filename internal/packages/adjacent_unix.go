//go:build !windows

package packages

import "golang.org/x/sys/unix"

// If a FIFO is swapped in after Lstat, reach the identity check without
// waiting for a writer.
const adjacentOpenFlags = unix.O_NONBLOCK
