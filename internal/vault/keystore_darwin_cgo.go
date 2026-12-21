//go:build darwin && cgo

package vault

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void grai_zero(void *buf, size_t n) {
    if (buf == NULL || n == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (n--) {
        *p++ = 0;
    }
}

static OSStatus grai_disable_ui(Boolean *was_allowed) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    OSStatus st = SecKeychainGetUserInteractionAllowed(was_allowed);
    if (st != errSecSuccess) {
        return st;
    }
    return SecKeychainSetUserInteractionAllowed(false);
#pragma clang diagnostic pop
}

static void grai_restore_ui(Boolean was_allowed) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    (void)SecKeychainSetUserInteractionAllowed(was_allowed);
#pragma clang diagnostic pop
}

// Inspects the current executable's Apple code signature without prompting.
// Returns 0 on success and fills is_adhoc, team_out, and id_out.
static OSStatus grai_signing_info(int *is_adhoc, char *team_out, size_t team_cap, char *id_out, size_t id_cap) {
    *is_adhoc = 1;
    if (team_cap > 0) team_out[0] = '\0';
    if (id_cap > 0) id_out[0] = '\0';

    SecCodeRef self_code = NULL;
    OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &self_code);
    if (st != errSecSuccess || self_code == NULL) {
        return st != errSecSuccess ? st : errSecInternalComponent;
    }

    st = SecCodeCheckValidity(self_code, kSecCSDefaultFlags, NULL);
    if (st != errSecSuccess) {
        CFRelease(self_code);
        return st;
    }

    CFDictionaryRef info = NULL;
    st = SecCodeCopySigningInformation(self_code, kSecCSSigningInformation | kSecCSDynamicInformation, &info);
    CFRelease(self_code);
    if (st != errSecSuccess || info == NULL) {
        return st != errSecSuccess ? st : errSecInternalComponent;
    }

    CFNumberRef flags_num = (CFNumberRef)CFDictionaryGetValue(info, kSecCodeInfoFlags);
    if (flags_num != NULL && CFGetTypeID(flags_num) == CFNumberGetTypeID()) {
        int64_t flags = 0;
        if (CFNumberGetValue(flags_num, kCFNumberSInt64Type, &flags)) {
            *is_adhoc = ((flags & (int64_t)kSecCodeSignatureAdhoc) != 0) ? 1 : 0;
        }
    }

    CFStringRef team_ref = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
    if (team_ref != NULL && CFGetTypeID(team_ref) == CFStringGetTypeID() && team_cap > 0) {
        (void)CFStringGetCString(team_ref, team_out, (CFIndex)team_cap, kCFStringEncodingUTF8);
    }

    CFStringRef id_ref = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
    if (id_ref != NULL && CFGetTypeID(id_ref) == CFStringGetTypeID() && id_cap > 0) {
        (void)CFStringGetCString(id_ref, id_out, (CFIndex)id_cap, kCFStringEncodingUTF8);
    }

    CFRelease(info);
    return errSecSuccess;
}

static CFMutableDictionaryRef grai_base_query(const char *service, const char *account) {
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        8,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (dict == NULL) {
        return NULL;
    }
    CFStringRef svc = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
    CFStringRef acct = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
    if (svc == NULL || acct == NULL) {
        if (svc != NULL) CFRelease(svc);
        if (acct != NULL) CFRelease(acct);
        CFRelease(dict);
        return NULL;
    }
    CFDictionarySetValue(dict, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(dict, kSecAttrService, svc);
    CFDictionarySetValue(dict, kSecAttrAccount, acct);
    // Explicitly use the file-based login keychain so standalone CLI binaries
    // signed with Developer ID do not require a provisioned .app keychain-access-group.
    CFDictionarySetValue(dict, kSecUseDataProtectionKeychain, kCFBooleanFalse);
    CFRelease(svc);
    CFRelease(acct);
    return dict;
}

static OSStatus grai_keychain_load_unlocked(const char *service, const char *account, unsigned char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

    CFMutableDictionaryRef query = grai_base_query(service, account);
    if (query == NULL) {
        return errSecAllocate;
    }
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef result = NULL;
    OSStatus st = SecItemCopyMatching(query, &result);
    CFRelease(query);
    if (st != errSecSuccess) {
        return st;
    }
    if (result == NULL || CFGetTypeID(result) != CFDataGetTypeID()) {
        if (result != NULL) CFRelease(result);
        return errSecDecode;
    }

    CFDataRef data = (CFDataRef)result;
    CFIndex len = CFDataGetLength(data);
    if (len <= 0 || len > 131072) {
        CFRelease(result);
        return errSecDecode;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)len);
    if (buf == NULL) {
        CFRelease(result);
        return errSecAllocate;
    }
    CFDataGetBytes(data, CFRangeMake(0, len), buf);
    CFRelease(result);
    *out_buf = buf;
    *out_len = (size_t)len;
    return errSecSuccess;
}

static OSStatus grai_keychain_load(const char *service, const char *account, unsigned char **out_buf, size_t *out_len) {
    Boolean was_allowed = true;
    OSStatus ui_st = grai_disable_ui(&was_allowed);
    if (ui_st != errSecSuccess) {
        return ui_st;
    }
    OSStatus st = grai_keychain_load_unlocked(service, account, out_buf, out_len);
    grai_restore_ui(was_allowed);
    return st;
}

static OSStatus grai_keychain_store(const char *service, const char *account, const char *label, const unsigned char *key, size_t key_len, int update) {
    Boolean was_allowed = true;
    OSStatus ui_st = grai_disable_ui(&was_allowed);
    if (ui_st != errSecSuccess) {
        return ui_st;
    }

    CFMutableDictionaryRef item = grai_base_query(service, account);
    if (item == NULL) {
        grai_restore_ui(was_allowed);
        return errSecAllocate;
    }
    CFStringRef lbl = CFStringCreateWithCString(kCFAllocatorDefault, label, kCFStringEncodingUTF8);
    CFDataRef val = CFDataCreate(kCFAllocatorDefault, key, (CFIndex)key_len);
    if (lbl == NULL || val == NULL) {
        if (lbl != NULL) CFRelease(lbl);
        if (val != NULL) CFRelease(val);
        CFRelease(item);
        grai_restore_ui(was_allowed);
        return errSecAllocate;
    }
    OSStatus st;
    if (update) {
        const void *keys[] = {kSecValueData};
        const void *values[] = {val};
        CFDictionaryRef patch = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
            &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        st = patch == NULL ? errSecAllocate : SecItemUpdate(item, patch);
        if (patch != NULL) CFRelease(patch);
    } else {
        CFDictionarySetValue(item, kSecAttrLabel, lbl);
        CFDictionarySetValue(item, kSecValueData, val);
        st = SecItemAdd(item, NULL);
    }
    CFRelease(lbl);
    CFRelease(val);
    CFRelease(item);
    grai_restore_ui(was_allowed);
    return st;
}

static OSStatus grai_keychain_delete(const char *service, const char *account) {
    Boolean was_allowed = true;
    OSStatus ui_st = grai_disable_ui(&was_allowed);
    if (ui_st != errSecSuccess) {
        return ui_st;
    }
    CFMutableDictionaryRef query = grai_base_query(service, account);
    if (query == NULL) {
        grai_restore_ui(was_allowed);
        return errSecAllocate;
    }
    OSStatus st = SecItemDelete(query);
    CFRelease(query);
    grai_restore_ui(was_allowed);
    if (st == errSecItemNotFound) {
        return errSecSuccess;
    }
    return st;
}
*/
import "C"

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unsafe"
)

const macOSKeychainLabel = "GRAI Vault Master Key"

var (
	darwinKeychainMu sync.Mutex
	appleTeamIDRe    = regexp.MustCompile(`^[A-Z0-9]{10}$`)
)

type macOSKeychainProtector struct {
	service string
	check   sync.Once
	enabled bool
	reason  string
}

// NewDefaultOSKeyProtector returns the macOS Security.framework KeyProtector.
// It activates automatically only for Developer-ID-signed GRAI builds with a stable
// Apple Team ID and signing identifier ("com.gaterook.grai"), guaranteeing prompt-free
// Keychain ACL persistence across updates and client copies.
func NewDefaultOSKeyProtector(_ string) KeyProtector {
	return &macOSKeychainProtector{service: KeychainService}
}

// MacOSSigningInfo inspects the running macOS binary's Apple code signature without prompting.
func MacOSSigningInfo() (teamID, signingID string, validDeveloperID bool, reason string) {
	var isAdhoc C.int
	var teamBuf [64]C.char
	var idBuf [256]C.char

	st := C.grai_signing_info(
		&isAdhoc,
		&teamBuf[0], C.size_t(len(teamBuf)),
		&idBuf[0], C.size_t(len(idBuf)),
	)
	if st != C.errSecSuccess {
		return "", "", false, fmt.Sprintf("unsigned macOS build (code signing status %d); Developer ID signature required for prompt-free Keychain ACL", int(st))
	}

	teamID = strings.TrimSpace(C.GoString(&teamBuf[0]))
	signingID = strings.TrimSpace(C.GoString(&idBuf[0]))

	if isAdhoc != 0 {
		return teamID, signingID, false, "ad-hoc signed macOS build; Developer ID signature required for prompt-free Keychain ACL"
	}
	if !appleTeamIDRe.MatchString(teamID) {
		return teamID, signingID, false, "macOS binary lacks a valid Apple Developer ID Team Identifier"
	}
	if signingID != ExpectedMacOSSigningID {
		return teamID, signingID, false, fmt.Sprintf("macOS signing identifier %q does not match %q", signingID, ExpectedMacOSSigningID)
	}
	return teamID, signingID, true, fmt.Sprintf("Developer ID (%s / %s)", teamID, signingID)
}

func (p *macOSKeychainProtector) Name() string {
	return ProtectionMacOSKeychain
}

func (p *macOSKeychainProtector) Available() (bool, string) {
	p.check.Do(func() { _, _, p.enabled, p.reason = MacOSSigningInfo() })
	return p.enabled, p.reason
}

func (p *macOSKeychainProtector) Store(_, account string, key []byte) error {
	if len(key) != MasterKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(key), MasterKeyBytes)
	}
	return p.write(p.service, account, macOSKeychainLabel, key, 0)
}

func (p *macOSKeychainProtector) AddItem(account, label string, data []byte) error {
	return p.write(itemService, account, label, data, 0)
}

func (p *macOSKeychainProtector) UpdateItem(account string, data []byte) error {
	return p.write(itemService, account, "", data, 1)
}

func (p *macOSKeychainProtector) write(service, account, label string, key []byte, update C.int) error {
	if !isValidKeyAccount(account) || len(key) == 0 || len(key) > maxItemBytes {
		return ErrInvalidKey
	}
	if ok, reason := p.Available(); !ok {
		return fmt.Errorf("%w: %s", ErrKeystoreUnavailable, reason)
	}

	cService := C.CString(service)
	defer C.free(unsafe.Pointer(cService))
	cAccount := C.CString(account)
	defer C.free(unsafe.Pointer(cAccount))
	cLabel := C.CString(label)
	defer C.free(unsafe.Pointer(cLabel))

	darwinKeychainMu.Lock()
	st := C.grai_keychain_store(
		cService,
		cAccount,
		cLabel,
		(*C.uchar)(unsafe.Pointer(&key[0])),
		C.size_t(len(key)), update,
	)
	darwinKeychainMu.Unlock()

	return mapMacOSStatus("store", st)
}

func (p *macOSKeychainProtector) Load(_, account string) ([]byte, error) {
	return p.load(p.service, account)
}

func (p *macOSKeychainProtector) LoadItem(account string) ([]byte, error) {
	return p.load(itemService, account)
}

func (p *macOSKeychainProtector) load(service, account string) ([]byte, error) {
	if !isValidKeyAccount(account) {
		return nil, ErrInvalidKey
	}
	if ok, reason := p.Available(); !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeystoreAccessDenied, reason)
	}

	cService := C.CString(service)
	defer C.free(unsafe.Pointer(cService))
	cAccount := C.CString(account)
	defer C.free(unsafe.Pointer(cAccount))

	var outPtr *C.uchar
	var outLen C.size_t

	darwinKeychainMu.Lock()
	st := C.grai_keychain_load(cService, cAccount, &outPtr, &outLen)
	darwinKeychainMu.Unlock()

	if st != C.errSecSuccess {
		return nil, mapMacOSStatus("load", st)
	}
	defer func() {
		if outPtr != nil {
			C.grai_zero(unsafe.Pointer(outPtr), outLen)
			C.free(unsafe.Pointer(outPtr))
		}
	}()

	if service == p.service && int(outLen) != MasterKeyBytes {
		return nil, fmt.Errorf("%w: macOS Keychain returned %d bytes, want %d", ErrInvalidKey, int(outLen), MasterKeyBytes)
	}
	out := make([]byte, int(outLen))
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(outPtr)), int(outLen)))
	return out, nil
}

func (p *macOSKeychainProtector) Delete(_, account string) error {
	return p.remove(p.service, account)
}

func (p *macOSKeychainProtector) DeleteItem(account string) error {
	return p.remove(itemService, account)
}

func (p *macOSKeychainProtector) remove(service, account string) error {
	if ok, _ := p.Available(); !ok {
		return ErrKeystoreUnavailable
	}
	if !isValidKeyAccount(account) {
		return nil
	}
	cService := C.CString(service)
	defer C.free(unsafe.Pointer(cService))
	cAccount := C.CString(account)
	defer C.free(unsafe.Pointer(cAccount))

	darwinKeychainMu.Lock()
	st := C.grai_keychain_delete(cService, cAccount)
	darwinKeychainMu.Unlock()

	return mapMacOSStatus("delete", st)
}

func mapMacOSStatus(op string, st C.OSStatus) error {
	switch st {
	case C.errSecSuccess:
		return nil
	case C.errSecDuplicateItem:
		return ErrDuplicateItem
	case C.errSecItemNotFound:
		return fmt.Errorf("%w: macOS Keychain %s (OSStatus %d)", ErrKeystoreNotFound, op, int(st))
	case C.errSecInteractionNotAllowed:
		return fmt.Errorf("%w: macOS login keychain is locked or requires authorization without UI (OSStatus %d)", ErrKeystoreLocked, int(st))
	case C.errSecAuthFailed, C.errSecUserCanceled:
		return fmt.Errorf("%w: macOS Keychain %s denied (OSStatus %d)", ErrKeystoreAccessDenied, op, int(st))
	case C.errSecNotAvailable, C.errSecNoSuchKeychain:
		return fmt.Errorf("%w: macOS Keychain %s unavailable (OSStatus %d)", ErrKeystoreUnavailable, op, int(st))
	default:
		return fmt.Errorf("vault: macOS Keychain %s failed (OSStatus %d)", op, int(st))
	}
}
