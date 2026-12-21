package packages

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gaterook/grai/internal/netsafe"
)

// downloadTransport carries package downloads. Nil means http.DefaultTransport;
// tests replace it to trust a local TLS server or to watch every dial.
var downloadTransport http.RoundTripper

func download(ctx context.Context, base string, a Asset, path string) error {
	u, err := url.Parse(base)
	if err != nil || !netsafe.AllowedURL(u) || u.RawQuery != "" || u.ForceQuery {
		return errors.New("mirror must be an HTTPS base URL without credentials or query parameters (HTTP permitted on loopback)")
	}
	origin := netsafe.Origin(u)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.JoinPath(a.File).String(), nil)
	if err != nil {
		return errors.New("invalid package URL")
	}
	// Hash exactly the bytes listed in the release index, even for gzip assets.
	req.Header.Set("Accept-Encoding", "identity")
	client := &http.Client{
		Transport: downloadTransport,
		Timeout:   10 * time.Minute,
		// The same rule as GRAI's other downloads: https, plain http only on
		// loopback, never back to plain http, at most eight requests, and no
		// Referer for signed GitHub release URLs.
		CheckRedirect: netsafe.RedirectPolicy(nil),
	}
	resp, err := client.Do(req)
	if err != nil {
		// A refused redirect also returns the response, with its body closed.
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// net/url errors can contain the full redirect target or credentials.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		if errors.Is(err, netsafe.ErrUnsafeRedirect) {
			return fmt.Errorf("%s redirected the download to an unsafe location (plain http, credentials or too many hops)", origin)
		}
		return fmt.Errorf("download from %s failed, check connectivity or package mirror and retry", origin)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", origin, resp.StatusCode)
	}
	if resp.ContentLength > maxArchiveBytes || (a.Size > 0 && resp.ContentLength >= 0 && resp.ContentLength != a.Size) {
		return errIntegrity
	}
	return publish(ctx, path, resp.Body, a.SHA256, a.Size, 0o600)
}
