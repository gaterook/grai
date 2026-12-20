//go:build !darwin && !linux && !windows

package platform

import "errors"

func processCommand(int) (string, []string, bool, error) {
	return "", nil, false, errors.ErrUnsupported
}

// processExited cannot tell on this system, so the process counts as running.
func processExited(int) bool { return false }
