package localpath

import "strings"

// dosKind classifies what a Windows drive letter maps to.
type dosKind int

const (
	dosUnknown dosKind = iota
	dosLocal
	dosRemote
	dosSubst
)

// remoteDosPrefixes are object-manager targets of network redirectors.
var remoteDosPrefixes = []string{
	`\??\UNC\`,
	`\DosDevices\UNC\`,
	`\Device\Mup`,
	`\Device\LanmanRedirector`,
	`\Device\WebDavRedirector`,
	`\Device\RdpDr`,
	`\Device\P9Rdr`,
	`\Device\NfsRdr`,
	`\Device\VBoxMiniRdr`,
}

// localDosPrefixes are object-manager targets of local volumes.
var localDosPrefixes = []string{
	`\Device\HarddiskVolume`,
	`\Device\Harddisk`,
	`\Device\CdRom`,
	`\Device\Floppy`,
	`\Device\RamDisk`,
}

// classifyDosTarget classifies the target QueryDosDevice reports for a drive
// letter. For a subst drive it also returns the drive letter the target lies
// on ("C:" for `\??\C:\work`). It makes no system call.
func classifyDosTarget(target string) (dosKind, string) {
	for _, p := range remoteDosPrefixes {
		if hasPrefixFold(target, p) {
			return dosRemote, ""
		}
	}
	if hasPrefixFold(target, `\??\`) && len(target) >= 6 && isASCIILetter(target[4]) && target[5] == ':' &&
		(len(target) == 6 || target[6] == '\\') {
		return dosSubst, strings.ToUpper(target[4:5]) + ":"
	}
	for _, p := range localDosPrefixes {
		if hasPrefixFold(target, p) {
			return dosLocal, ""
		}
	}
	return dosUnknown, ""
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// volumeGUIDRoot splits `\\?\Volume{GUID}\rest` into its root (with the
// trailing backslash) and rest. Junctions to volumes without a drive letter
// report such targets.
func volumeGUIDRoot(p string) (root, rest string, ok bool) {
	const prefix = `\\?\Volume{`
	p = strings.ReplaceAll(p, "/", `\`)
	end := len(prefix) + 37
	if len(p) < end || !hasPrefixFold(p, prefix) || !isGUID(p[len(prefix):end-1]) || p[end-1] != '}' {
		return "", "", false
	}
	if len(p) == end {
		return p + `\`, "", true
	}
	if p[end] != '\\' {
		return "", "", false
	}
	return p[:end+1], p[end+1:], true
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}
