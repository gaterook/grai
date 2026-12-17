//go:build windows

package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	dpapiKeyFileName  = "master.key.dpapi"
	maxDPAPIBlobBytes = 64 * 1024
)

type windowsDPAPIKeyProtector struct {
	vaultDir string
}

// NewDefaultOSKeyProtector returns the zero-prompt Windows DPAPI KeyProtector
// (CryptProtectData / CryptUnprotectData with CRYPTPROTECT_UI_FORBIDDEN).
func NewDefaultOSKeyProtector(vaultDir string) KeyProtector {
	return &windowsDPAPIKeyProtector{vaultDir: vaultDir}
}

func (p *windowsDPAPIKeyProtector) Name() string {
	return ProtectionWindowsDPAPI
}

func (p *windowsDPAPIKeyProtector) blobPath() string {
	return filepath.Join(p.vaultDir, dpapiKeyFileName)
}

func dpapiEntropy(vaultID string) []byte {
	return []byte("grai-vault-v1:" + vaultID)
}

func (p *windowsDPAPIKeyProtector) Available() (bool, string) {
	// Probe DPAPI silently with CRYPTPROTECT_UI_FORBIDDEN to confirm the current
	// Windows user profile can protect and unprotect key material without prompts.
	probe := []byte("grai-dpapi-probe-v1")
	protected, err := dpapiProtect(probe, []byte("grai-dpapi-probe"))
	if err != nil {
		return false, fmt.Sprintf("Windows DPAPI unavailable: %v", err)
	}
	plain, err := dpapiUnprotect(protected, []byte("grai-dpapi-probe"))
	ZeroBytes(plain)
	if err != nil {
		return false, fmt.Sprintf("Windows DPAPI unprotect probe failed: %v", err)
	}
	return true, "Windows DPAPI (CurrentUser, no UI prompt)"
}

func (p *windowsDPAPIKeyProtector) Store(vaultID, _ string, key []byte) error {
	if len(key) != MasterKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(key), MasterKeyBytes)
	}
	blob, err := dpapiProtect(key, dpapiEntropy(vaultID))
	if err != nil {
		return fmt.Errorf("%w: DPAPI protect failed: %v", ErrKeystoreUnavailable, err)
	}
	return atomicWriteFile(p.blobPath(), blob, 0o600)
}

func (p *windowsDPAPIKeyProtector) Load(vaultID, _ string) ([]byte, error) {
	blob, err := readFileNoFollow(p.blobPath(), maxDPAPIBlobBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrKeystoreNotFound, p.blobPath())
		}
		return nil, fmt.Errorf("vault: read %s: %w", dpapiKeyFileName, err)
	}
	key, err := dpapiUnprotect(blob, dpapiEntropy(vaultID))
	if err != nil {
		return nil, fmt.Errorf("%w: DPAPI unprotect failed: %v", ErrKeystoreAccessDenied, err)
	}
	if len(key) != MasterKeyBytes {
		ZeroBytes(key)
		return nil, fmt.Errorf("%w: DPAPI blob decoded to %d bytes, want %d", ErrInvalidKey, len(key), MasterKeyBytes)
	}
	return key, nil
}

func (p *windowsDPAPIKeyProtector) Delete(_, _ string) error {
	return secureRemoveFile(p.blobPath())
}

func dpapiProtect(plaintext, entropy []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("empty plaintext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(plaintext)),
		Data: &plaintext[0],
	}
	var entropyBlob *windows.DataBlob
	if len(entropy) > 0 {
		entropyBlob = &windows.DataBlob{
			Size: uint32(len(entropy)),
			Data: &entropy[0],
		}
	}
	desc, _ := windows.UTF16PtrFromString("GRAI Vault Master Key")
	var outBlob windows.DataBlob
	if err := windows.CryptProtectData(&inBlob, desc, entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, err
	}
	defer func() {
		if outBlob.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return nil, errors.New("empty DPAPI output")
	}
	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

func dpapiUnprotect(ciphertext, entropy []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("empty ciphertext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(ciphertext)),
		Data: &ciphertext[0],
	}
	var entropyBlob *windows.DataBlob
	if len(entropy) > 0 {
		entropyBlob = &windows.DataBlob{
			Size: uint32(len(entropy)),
			Data: &entropy[0],
		}
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, err
	}
	defer func() {
		if outBlob.Data != nil {
			raw := unsafe.Slice(outBlob.Data, outBlob.Size)
			ZeroBytes(raw)
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return nil, errors.New("empty DPAPI plaintext")
	}
	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}
