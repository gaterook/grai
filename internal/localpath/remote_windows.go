//go:build windows

package localpath

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
)

// queryDosDevice returns the object-manager target of a drive such as "Z:".
// It touches no file on the drive. Tests replace it.
var queryDosDevice = func(drive string) (string, error) {
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 512)
	for {
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err == nil {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && len(buf) < 1<<15 {
			buf = make([]uint16, 2*len(buf))
			continue
		}
		return "", err
	}
}

// getDriveType returns GetDriveTypeW of a root such as `Z:\`. Tests replace it.
var getDriveType = func(root string) uint32 {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return windows.DRIVE_UNKNOWN
	}
	return windows.GetDriveType(p)
}

// maxSubstDepth bounds chains of subst drives.
const maxSubstDepth = 4

// checkDrive refuses a path whose drive letter maps to a network location.
// p has passed CheckSyntax, so it starts with a drive letter.
func checkDrive(p string) error {
	return checkDriveDepth(strings.ToUpper(p[:1])+":", 0)
}

func checkDriveDepth(drive string, depth int) error {
	target, err := queryDosDevice(drive)
	if err != nil {
		return ErrNetworkPath
	}
	kind, next := classifyDosTarget(target)
	switch kind {
	case dosLocal:
		return nil
	case dosRemote:
		return ErrNetworkPath
	case dosSubst:
		if depth >= maxSubstDepth {
			return ErrNetworkPath
		}
		return checkDriveDepth(next, depth+1)
	}
	if localDriveType(getDriveType(drive + `\`)) {
		return nil
	}
	return ErrNetworkPath
}

func localDriveType(t uint32) bool {
	switch t {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
		return true
	}
	return false
}

// volumeIsLocal reports whether a volume root such as `\\?\Volume{GUID}\` is
// a local drive.
func volumeIsLocal(root string) bool { return localDriveType(getDriveType(root)) }
