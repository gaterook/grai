package updater

import (
	"context"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gaterook/grai/internal/netsafe"
)

// Transport limits. Metadata (a release manifest, checksums.txt and its
// signature) is small and gets one total deadline. An archive may take long
// on a slow link, so it gets a deadline for the response headers and a stall
// deadline that every received byte pushes back, never a total one.
const (
	metadataTimeout = 30 * time.Second
	headerTimeout   = 30 * time.Second
	stallTimeout    = 60 * time.Second
)

// defaultFeedPrefix covers the newest release and the release-by-tag URLs that
// `grai update --version` builds: both are GRAI's own releases on GitHub.
const defaultFeedPrefix = "https://api.github.com/repos/gaterook/grai/releases/"

// ErrRefusedURL is wrapped by every URL the updater refuses before it sends a
// request. Its texts name only the scheme and host, never a path or query.
var ErrRefusedURL = errors.New("updater: refused URL")

// StatusError reports a response other than 200 OK.
type StatusError struct {
	What   string
	Origin string
	Code   int
	header http.Header
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("updater: %s from %s answered HTTP %d", e.What, e.Origin, e.Code)
}

// TagFeedURL returns the default feed's URL for one release tag, such as
// "v0.8.0". The updater treats it as the default feed: every request and
// redirect must stay on GitHub's hosts.
func TagFeedURL(tag string) string {
	tag = strings.TrimSpace(tag)
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	return defaultFeedPrefix + "tags/" + url.PathEscape(tag)
}

// isDefaultFeed reports whether raw leads to GRAI's own releases: the file on
// GRAI's site, or the latest release or one by tag in GitHub's API.
func isDefaultFeed(raw string) bool {
	return raw == DefaultManifestURL || strings.HasPrefix(raw, defaultFeedPrefix)
}

// githubHost is the host rule of the default feed. GitHub serves release
// metadata from api.github.com, release pages from github.com and the
// archives from its CDN under githubusercontent.com. Suffix rules keep updates
// working when GitHub renames a CDN host.
func githubHost(host string) bool {
	h := strings.ToLower(host)
	return h == "github.com" || strings.HasSuffix(h, ".github.com") || strings.HasSuffix(h, ".githubusercontent.com")
}

// fetcher sends every request of one Updater. It applies netsafe's URL rule
// to each URL before the request, the host rule of the default feed, and
// netsafe's redirect rule to every hop, also on an injected HTTP client.
type fetcher struct {
	client    *http.Client
	userAgent string
	// hostAllowed is the default feed's host rule. It is nil for a custom
	// feed (a mirror chosen with --url or GRAI_UPDATE_URL), which gets the
	// scheme rules only.
	hostAllowed func(host string) bool
	// hosts names the allowed hosts in the refusal of another one.
	hosts string

	metadataTimeout time.Duration
	headerTimeout   time.Duration
	stallTimeout    time.Duration
}

func newFetcher(base *http.Client, userAgent string, hostAllowed func(string) bool) *fetcher {
	client := &http.Client{}
	if base != nil {
		cp := *base
		client = &cp
	}
	var extra func(*url.URL) bool
	if hostAllowed != nil {
		extra = func(u *url.URL) bool { return hostAllowed(u.Hostname()) }
	}
	// Replace whatever the caller set: no client may follow a redirect that
	// netsafe refuses.
	client.CheckRedirect = netsafe.RedirectPolicy(extra)
	return &fetcher{
		client:          client,
		userAgent:       userAgent,
		hostAllowed:     hostAllowed,
		hosts:           "github.com and githubusercontent.com",
		metadataTimeout: metadataTimeout,
		headerTimeout:   headerTimeout,
		stallTimeout:    stallTimeout,
	}
}

// checkURL applies the URL rules before any request.
func (f *fetcher) checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		// url.Parse errors quote the input, which may carry a signed query.
		return nil, fmt.Errorf("%w: GRAI could not parse an update URL", ErrRefusedURL)
	}
	if !netsafe.AllowedURL(u) {
		return nil, fmt.Errorf("%w: GRAI update URLs must use https:// (plain http only for 127.0.0.1, localhost or [::1]) and carry no user name, password or fragment; refused %s", ErrRefusedURL, describeOrigin(u))
	}
	if f.hostAllowed != nil && !f.hostAllowed(u.Hostname()) {
		return nil, fmt.Errorf("%w: GRAI's default update feed downloads only from %s; refused %s", ErrRefusedURL, f.hosts, describeOrigin(u))
	}
	return u, nil
}

func describeOrigin(u *url.URL) string {
	if o := netsafe.Origin(u); o != "" && u.Host != "" {
		return o
	}
	if u.Scheme != "" {
		return "a " + u.Scheme + ": URL"
	}
	return "a URL without a scheme"
}

// fetchMetadata fetches a small document with one total deadline. A body
// over limit bytes is refused.
func (f *fetcher) fetchMetadata(ctx context.Context, raw, what, accept string, limit int64) ([]byte, error) {
	doc, err := f.fetchIfChanged(ctx, raw, what, accept, limit, "")
	return doc.body, err
}

// document is a fetched body with its ETag. unchanged means that the server
// still has the version whose ETag the request named, and sent no body.
type document struct {
	body      []byte
	etag      string
	unchanged bool
}

// fetchIfChanged is fetchMetadata with an ETag of an earlier answer, or "".
func (f *fetcher) fetchIfChanged(ctx context.Context, raw, what, accept string, limit int64, etag string) (document, error) {
	u, err := f.checkURL(raw)
	if err != nil {
		return document{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, f.metadataTimeout)
	defer cancel()
	resp, err := f.send(ctx, u, accept, etag)
	if err != nil {
		return document{}, f.requestError(ctx, what, u, err, false)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return document{etag: etag, unchanged: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return document{}, &StatusError{What: what, Origin: netsafe.Origin(u), Code: resp.StatusCode, header: resp.Header}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return document{}, f.requestError(ctx, what, u, err, false)
	}
	if int64(len(body)) > limit {
		return document{}, fmt.Errorf("%w: %s from %s exceeds %d bytes", ErrInvalidManifest, what, netsafe.Origin(u), limit)
	}
	return document{body: body, etag: resp.Header.Get("ETag")}, nil
}

// download fetches an archive. Its response headers must arrive within the
// header deadline, and afterwards the body may pause for at most the stall
// deadline at a time; there is no total deadline besides ctx. Every byte read
// also goes to sum.
func (f *fetcher) download(ctx context.Context, raw, what string, limit int64, sum hash.Hash) ([]byte, error) {
	u, err := f.checkURL(raw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var expired atomic.Bool
	watchdog := time.AfterFunc(f.headerTimeout, func() {
		expired.Store(true)
		cancel()
	})
	defer watchdog.Stop()

	resp, err := f.send(ctx, u, "application/octet-stream", "")
	if err != nil {
		return nil, f.requestError(ctx, what, u, err, expired.Load())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{What: what, Origin: netsafe.Origin(u), Code: resp.StatusCode}
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("updater: %s from %s exceeds %d bytes", what, netsafe.Origin(u), limit)
	}
	// From now on the watchdog measures stalls: each received byte restarts it.
	watchdog.Reset(f.stallTimeout)
	body := &stallReader{r: io.LimitReader(resp.Body, limit+1), watchdog: watchdog, stall: f.stallTimeout}
	var dst io.Writer = io.Discard
	if sum != nil {
		dst = sum
	}
	data, err := io.ReadAll(io.TeeReader(body, dst))
	if err != nil {
		if expired.Load() {
			return nil, fmt.Errorf("updater: %s from %s stalled: no data for %s", what, netsafe.Origin(u), f.stallTimeout)
		}
		return nil, f.requestError(ctx, what, u, err, false)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("updater: %s from %s exceeds %d bytes", what, netsafe.Origin(u), limit)
	}
	return data, nil
}

// send builds and sends one GET request. Accept-Encoding: identity keeps
// Go's transport from decoding a body that a mirror labels with a content
// encoding: the updater hashes exactly the bytes the release lists.
func (f *fetcher) send(ctx context.Context, u *url.URL, accept, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", f.userAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		// A refused redirect returns the response too; its body is closed.
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	return resp, nil
}

// requestError reports a failed request without its URL. net/http wraps
// errors in *url.Error, whose text quotes the URL of the last hop with its
// query, which can carry a signed token.
func (f *fetcher) requestError(ctx context.Context, what string, u *url.URL, err error, headerExpired bool) error {
	if headerExpired {
		return fmt.Errorf("updater: %s from %s did not answer within %s", what, netsafe.Origin(u), f.headerTimeout)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, netsafe.ErrUnsafeRedirect) {
		return fmt.Errorf("%w: %s from %s: %w", ErrRefusedURL, what, netsafe.Origin(u), err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("updater: %s from %s did not finish in time: %w", what, netsafe.Origin(u), err)
	}
	return fmt.Errorf("updater: %s from %s failed: %w", what, netsafe.Origin(u), err)
}

// stallReader restarts the watchdog whenever data arrives.
type stallReader struct {
	r        io.Reader
	watchdog *time.Timer
	stall    time.Duration
}

func (s *stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.watchdog.Reset(s.stall)
	}
	return n, err
}
