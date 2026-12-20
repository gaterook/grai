// Package netsafe holds the URL and redirect rules for what GRAI downloads for
// itself: connector packages, the Java runtime and GRAI updates.
//
// The rules: https to any host, or plain http only to a loopback address; no
// user name or password in a URL; a redirect chain that never moves from https
// to plain http, stays short, and sends no Referer to the next hop.
package netsafe

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// MaxRequests is the longest chain of requests that RedirectPolicy lets one
// call make: the first request and at most MaxRequests-1 redirects.
const MaxRequests = 8

// ErrUnsafeRedirect is wrapped by every redirect that RedirectPolicy refuses.
// Its texts never name the refused URL, which may carry a signed query.
var ErrUnsafeRedirect = errors.New("netsafe: unsafe redirect")

// AllowedURL reports whether GRAI may fetch u: https to any host, or plain
// http only to a loopback IP address or localhost. A URL with a user name or
// password, an opaque part, a fragment or no host is never allowed.
func AllowedURL(u *url.URL) bool {
	if u == nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

func isLoopbackHost(host string) bool {
	return net.ParseIP(host).IsLoopback() || strings.EqualFold(host, "localhost")
}

// RedirectPolicy returns an http.Client CheckRedirect function. It follows a
// redirect only when the chain stays within MaxRequests requests, the target
// passes AllowedURL and extra (when extra is not nil), and the previous hop was
// not https while the target is plain http. Because each hop is checked
// against the one before it, a chain never returns to plain http once it
// reached https. The policy removes the Referer header, which can carry the
// signed URL of the previous hop.
func RedirectPolicy(extra func(*url.URL) bool) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		switch {
		case len(via) >= MaxRequests:
			return fmt.Errorf("%w: more than %d redirects", ErrUnsafeRedirect, MaxRequests-1)
		case !AllowedURL(req.URL):
			return fmt.Errorf("%w: the target is neither https nor plain http on this computer, or it names a user", ErrUnsafeRedirect)
		case len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https":
			return fmt.Errorf("%w: from https to plain http", ErrUnsafeRedirect)
		case extra != nil && !extra(req.URL):
			return fmt.Errorf("%w: the target's host is not allowed", ErrUnsafeRedirect)
		}
		req.Header.Del("Referer")
		return nil
	}
}

// Origin returns "scheme://host" (with the port when u names one) for
// messages: never a user name, password, path, query or fragment.
func Origin(u *url.URL) string {
	if u == nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}
