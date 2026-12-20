//go:build darwin && cgo

package platform

/*
#cgo LDFLAGS: -framework CoreFoundation -framework CoreServices

#include <CoreFoundation/CoreFoundation.h>
#include <CoreServices/CoreServices.h>

static CFURLRef grai_cfurl_from_bytes(const UInt8 *bytes, CFIndex len) {
    return CFURLCreateWithBytes(kCFAllocatorDefault, bytes, len, kCFStringEncodingUTF8, NULL);
}

static int grai_cfurl_string(CFURLRef url, char *buf, CFIndex size) {
    CFStringRef s = CFURLGetString(url);
    if (s == NULL) {
        return 0;
    }
    return CFStringGetCString(s, buf, size, kCFStringEncodingUTF8) ? 1 : 0;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// OpenerKind reports that links go to the browser through LaunchServices:
// as an Apple Event, never in any process's arguments, and without a PATH
// lookup.
func OpenerKind() OpenerInfo {
	return OpenerInfo{Kind: "launchservices"}
}

func systemOpenURL(safeURL string) error {
	u, err := newCFURL(safeURL)
	if err != nil {
		return err
	}
	defer C.CFRelease(C.CFTypeRef(u))
	if status := C.LSOpenCFURLRef(u, nil); status != 0 {
		return fmt.Errorf("platform: open browser: LaunchServices error %d", int(status))
	}
	return nil
}

// newCFURL builds a CFURL from the bytes of safeURL. The caller releases it.
func newCFURL(safeURL string) (C.CFURLRef, error) {
	if safeURL == "" {
		return 0, ErrInvalidBrowserURL
	}
	b := []byte(safeURL)
	u := C.grai_cfurl_from_bytes((*C.UInt8)(unsafe.Pointer(&b[0])), C.CFIndex(len(b)))
	if u == 0 {
		return 0, fmt.Errorf("%w: LaunchServices cannot read it", ErrInvalidBrowserURL)
	}
	return u, nil
}

// cfurlString returns the URL that a CFURL built from safeURL holds; tests use
// it to check what LaunchServices would receive.
func cfurlString(safeURL string) (string, error) {
	u, err := newCFURL(safeURL)
	if err != nil {
		return "", err
	}
	defer C.CFRelease(C.CFTypeRef(u))
	buf := make([]byte, 4*len(safeURL)+16)
	if C.grai_cfurl_string(u, (*C.char)(unsafe.Pointer(&buf[0])), C.CFIndex(len(buf))) == 0 {
		return "", errors.New("platform: cannot read the CFURL back")
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), nil
}
