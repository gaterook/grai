//go:build !windows

package localpath

// checkDrive has nothing to check outside Windows: there are no drive letters
// that map to network locations.
func checkDrive(string) error { return nil }

// volumeIsLocal is only meaningful on Windows.
func volumeIsLocal(string) bool { return false }
