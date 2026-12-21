package daemon

import "github.com/gaterook/grai/internal/platform"

// The caller pins and rechecks the live peer around this inspection.
func isBridgeProcess(pid int) bool {
	exe, args, sameUser, err := platform.ProcessCommand(pid)
	return err == nil && sameUser && platform.IsGRAICommand(exe, args, "mcp")
}
