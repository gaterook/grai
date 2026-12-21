//go:build !linux && !windows

package worker

// setHardMemoryLimit does nothing here. macOS lets no process limit its own
// memory: setrlimit refuses RLIMIT_DATA and RLIMIT_AS with EINVAL. There the
// watchdog is the only stop.
func setHardMemoryLimit(uint64) error { return nil }
