package packages

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func allowedMirror(u *url.URL) bool {
	if u.User != nil || u.Hostname() == "" || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" &&
		(net.ParseIP(u.Hostname()).IsLoopback() || strings.EqualFold(u.Hostname(), "localhost")))
}

func download(ctx context.Context, base string, a Asset, path string) error {
	u, err := url.Parse(base)
	if err != nil || !allowedMirror(u) || u.RawQuery != "" || u.ForceQuery {
		return errors.New("mirror must be an HTTPS base URL without credentials or query parameters (HTTP permitted on loopback)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.JoinPath(a.File).String(), nil)
	if err != nil {
		return errors.New("invalid package URL")
	}
	// Hash exactly the bytes listed in the release index, even for gzip assets.
	req.Header.Set("Accept-Encoding", "identity")
	client := &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 8 || !allowedMirror(r.URL) || (via[len(via)-1].URL.Scheme == "https" && r.URL.Scheme != "https") {
				return errors.New("unsafe package redirect")
			}
			// GitHub release downloads can include temporary signed URLs.
			r.Header.Del("Referer")
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// net/url errors can contain the full redirect target or credentials.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		return errors.New("download failed, check connectivity or package mirror and retry")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxArchiveBytes || (a.Size > 0 && resp.ContentLength >= 0 && resp.ContentLength != a.Size) {
		return errIntegrity
	}
	return publish(ctx, path, resp.Body, a.SHA256, a.Size, 0o600)
}
