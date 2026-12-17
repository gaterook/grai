//go:build darwin && !cgo

package vault

type macOSNoCGOKeyProtector struct{}

// NewDefaultOSKeyProtector returns an unavailable stub when built on darwin with CGO_ENABLED=0
// so cross-compilation checks pass and new vaults automatically fall back to hardened file storage.
func NewDefaultOSKeyProtector(_ string) KeyProtector {
	return macOSNoCGOKeyProtector{}
}

// MacOSSigningInfo reports unavailable when compiled without CGO.
func MacOSSigningInfo() (teamID, signingID string, validDeveloperID bool, reason string) {
	return "", "", false, "built with CGO_ENABLED=0; macOS Security.framework requires CGO_ENABLED=1"
}

func (macOSNoCGOKeyProtector) Name() string {
	return ProtectionMacOSKeychain
}

func (macOSNoCGOKeyProtector) Available() (bool, string) {
	return false, "built with CGO_ENABLED=0; macOS Security.framework requires CGO_ENABLED=1"
}

func (macOSNoCGOKeyProtector) Store(_, _ string, _ []byte) error {
	return fmtErrDarwinNoCGO()
}

func (macOSNoCGOKeyProtector) Load(_, _ string) ([]byte, error) {
	return nil, fmtErrDarwinNoCGO()
}

func (macOSNoCGOKeyProtector) Delete(_, _ string) error {
	return nil
}

func fmtErrDarwinNoCGO() error {
	return ErrKeystoreUnavailable
}
