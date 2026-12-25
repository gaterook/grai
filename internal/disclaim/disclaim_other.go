//go:build !darwin || !cgo

package disclaim

import "runtime"

// Check lets every daemon start. Other systems give a program no permissions of the one
// that starts it, and a macOS build without cgo, as the tests use it, only warns.
func Check() error { return nil }

// Warning says what a macOS build without cgo cannot do.
func Warning() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	return "GRAI and its MCP servers have the macOS permissions of the app that started GRAI. A build with cgo does not take them."
}
