//go:build !windows && !darwin && !linux

package vault

import "runtime"

type unsupportedOSKeyProtector struct{}

// NewDefaultOSKeyProtector returns an unavailable stub on unsupported operating systems.
func NewDefaultOSKeyProtector(_ string) KeyProtector {
	return unsupportedOSKeyProtector{}
}

func (unsupportedOSKeyProtector) Name() string {
	return "unsupported"
}

func (unsupportedOSKeyProtector) Available() (bool, string) {
	return false, "no OS keystore backend for " + runtime.GOOS
}

func (unsupportedOSKeyProtector) Store(_, _ string, _ []byte) error {
	return ErrKeystoreUnavailable
}

func (unsupportedOSKeyProtector) Load(_, _ string) ([]byte, error) {
	return nil, ErrKeystoreUnavailable
}

func (unsupportedOSKeyProtector) Delete(_, _ string) error {
	return nil
}
