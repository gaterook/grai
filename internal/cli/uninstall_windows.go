//go:build windows

package cli

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

func removeExecutable(path string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	running, err := os.Stat(self)
	if err != nil {
		return err
	}
	target, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(running, target) {
		return windows.Unlink(path)
	}
	return stageExecutableRemoval(path, startExecutableCleanup)
}

// Windows keeps a running image mapped. Move it aside first so a reinstall
// cannot be removed by the cleanup process. MoveFile never replaces a file,
// including one installed concurrently while we try to roll back.
func stageExecutableRemoval(path string, start func(string) error) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	staged := filepath.Join(filepath.Dir(path), ".grai-uninstall-"+rand.Text()+".tmp")
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return err
	}
	if err := windows.MoveFile(from, to); err != nil {
		return fmt.Errorf("rename %q for removal: %w", path, err)
	}
	if err := start(staged); err != nil {
		if rollback := windows.MoveFile(to, from); rollback != nil {
			return fmt.Errorf("start cleanup: %w; cannot restore %q from %q: %w", err, path, staged, rollback)
		}
		return fmt.Errorf("start cleanup: %w (restored %q)", err, path)
	}
	return nil
}

func startExecutableCleanup(staged string) error {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	// Keep the command constant. File.Delete accepts a literal path, including
	// spaces, quotes, wildcard characters and PowerShell metacharacters.
	const cleanup = `
Wait-Process -Id $env:GRAI_UNINSTALL_PID -Timeout 30 -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 50; $i++) {
    try { [IO.File]::Delete($env:GRAI_UNINSTALL_PATH); exit 0 }
    catch { if ($i -eq 49) { throw }; Start-Sleep -Milliseconds 200 }
}`
	powershell := filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.Command(powershell, "-NoProfile", "-NonInteractive", "-Command", cleanup)
	cmd.Env = append(os.Environ(), "GRAI_UNINSTALL_PID="+strconv.Itoa(os.Getpid()), "GRAI_UNINSTALL_PATH="+staged)
	cmd.Dir = systemDir
	cmd.Stderr = os.Stderr
	// DETACHED_PROCESS can make Windows PowerShell exit successfully
	// without running the cleanup command. Hide the console window only.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
