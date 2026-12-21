package platform

import (
	"context"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// Run the native dialog on a single-threaded apartment. Write UTF-8 bytes
// directly to the pipe, independent of the Windows console code page.
const sshKeyPickerScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
try {
    $dialog.Title = 'Choose an SSH private key for GRAI'
    $dialog.Multiselect = $false
    $dialog.CheckFileExists = $true
    $dir = [IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.ssh')
    if ([IO.Directory]::Exists($dir)) { $dialog.InitialDirectory = $dir }
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($dialog.FileName)
        [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
    }
} finally { $dialog.Dispose() }`

func sshKeyPickerCommand(ctx context.Context) (*exec.Cmd, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	powershell := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, powershell, "-NoProfile", "-NonInteractive", "-STA", "-Command", sshKeyPickerScript)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd, nil
}
