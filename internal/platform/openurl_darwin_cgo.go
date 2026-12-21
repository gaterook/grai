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
	"time"
	"unsafe"
)

// OpenerKind reports that links go to the browser through LaunchServices:
// as an Apple Event, never in any process's arguments, and without a PATH
// lookup.
func OpenerKind() OpenerInfo {
	return OpenerInfo{Kind: "launchservices"}
}

// launchServicesWait is how long OpenBrowser waits for LaunchServices. A link
// normally opens within a second or two, but LaunchServices first waits for
// the person when it shows a dialog, such as on the first launch of a newly
// installed browser. OpenBrowser then reports the link as opened: it opens
// once the person answers, and the callers, which open pages one at a time,
// go on meanwhile.
var launchServicesWait = 10 * time.Second

// launchServicesOpen hands a URL to LaunchServices; tests replace it so that
// no browser starts.
var launchServicesOpen = lsOpenURL

func systemOpenURL(safeURL string) error {
	open := launchServicesOpen
	done := make(chan error, 1)
	go func() { done <- open(safeURL) }()
	wait := time.NewTimer(launchServicesWait)
	defer wait.Stop()
	select {
	case err := <-done:
		return err
	case <-wait.C:
		return nil
	}
}

// lsOpenURL opens safeURL with LaunchServices and returns when LaunchServices
// does.
func lsOpenURL(safeURL string) error {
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
