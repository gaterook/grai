package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// GRAI's default feed is a static file on its site, DefaultManifestURL: a copy
// of the manifest.json of the newest release. GitHub's API knows the newest
// release too, but it answers only 60 requests per hour and address without a
// sign-in, and then 403 or 429. It stays the fallback, asked rarely.
//
// The site is only a hint. GRAI takes one thing from it: a version of the form
// X.Y.Z. It builds the addresses of the release's files itself, always in
// GRAI's own repository on github.com, and trusts them only after the usual
// check of the signature on checksums.txt. Whoever controls the site can hide
// an update, or name another published release that is newer than the running
// one. They cannot name another source, an older release or other contents.

// siteVersionPattern is the only form of version GRAI accepts from its site.
// GitHub's latest release is never a pre-release either.
var siteVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

const (
	siteHostName = "grai.gaterook.com"
	// githubLatestURL is the GitHub API's answer for the newest release.
	githubLatestURL = defaultFeedPrefix + "latest"
	// releaseDownloads and a version are the folder of a release's files.
	// Downloads from there are no API requests.
	releaseDownloads = "https://github.com/gaterook/grai/releases/download/v"

	// githubPause is the least time between two automatic requests to GitHub's
	// API. Each failure doubles it, up to maxGitHubPause.
	githubPause    = DefaultCheckInterval
	maxGitHubPause = 7 * 24 * time.Hour
	// maxETagBytes bounds what GRAI repeats to its site. GitHub Pages sends
	// about 20 bytes.
	maxETagBytes = 64
)

func siteHost(host string) bool { return strings.EqualFold(host, siteHostName) }

// ErrGitHubPaused means GRAI did not ask GitHub's API, because GitHub asked it
// to wait or because it asked a short time ago.
var ErrGitHubPaused = errors.New("updater: GRAI is not asking GitHub now")

// siteVersion reads the version that GRAI's site names. The request repeats
// the ETag of the last answer, so an unchanged file is not sent again.
func (u *Updater) siteVersion(ctx context.Context) (string, error) {
	st := u.state()
	etag := ""
	if siteVersionPattern.MatchString(st.SiteVersion) {
		etag = st.SiteETag
	}
	doc, err := u.site.fetchIfChanged(ctx, DefaultManifestURL, "the newest version", "application/json", MaxManifestBytes, etag)
	if err != nil {
		return "", err
	}
	if doc.unchanged {
		return st.SiteVersion, nil
	}
	var m struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(doc.body, &m) != nil || !siteVersionPattern.MatchString(m.Version) {
		return "", fmt.Errorf("%w: the file on GRAI's site names no release", ErrInvalidManifest)
	}
	if len(doc.etag) > maxETagBytes {
		doc.etag = ""
	}
	_ = u.updateState(func(st *UpdateState) { st.SiteVersion, st.SiteETag = m.Version, doc.etag })
	return m.Version, nil
}

// officialRelease describes release v of GRAI's own repository for this
// platform. Its hash comes only from the signed checksums.txt.
func (u *Updater) officialRelease(v string) *ReleaseManifest {
	folder := releaseDownloads + v + "/"
	name := AssetName(v, u.opts.OS, u.opts.Arch)
	return &ReleaseManifest{
		Version:      v,
		ChecksumsURL: folder + "checksums.txt",
		SignatureURL: folder + "checksums.txt.sig",
		Assets:       []AssetInfo{{OS: u.opts.OS, Arch: u.opts.Arch, Name: name, URL: folder + name}},
	}
}

// latestRelease finds the newest release through GRAI's site, or through
// GitHub when the site is silent, broken or names a release that is not there.
// A site that names an older version than the running one is not an error. Only
// for a person who asked does GRAI then look at GitHub too.
func (u *Updater) latestRelease(ctx context.Context) (*ReleaseManifest, error) {
	var known *ReleaseManifest
	v, siteErr := u.siteVersion(ctx)
	if siteErr == nil {
		known = u.officialRelease(v)
		switch cmp := CompareSemver(v, u.opts.CurrentVersion); {
		case cmp > 0:
			_, err := u.releaseChecksums(ctx, known)
			var status *StatusError
			if err == nil || !errors.As(err, &status) || status.Code != http.StatusNotFound {
				return known, err
			}
			known, siteErr = nil, fmt.Errorf("%w: GRAI's site names v%s, which is not published", ErrInvalidManifest, v)
		case cmp == 0 || !u.opts.Person:
			return known, nil
		}
	}
	m, err := u.askGitHub(ctx)
	switch {
	case err == nil:
		return m, nil
	case known != nil:
		return known, nil
	default:
		return nil, fmt.Errorf("%w (GitHub: %w)", siteErr, err)
	}
}

// requestedManifest describes the release to install. A version that is already
// known needs neither the site nor GitHub's API. The request can come from a
// check that found it a moment ago.
func (u *Updater) requestedManifest(ctx context.Context, requested string) (*ReleaseManifest, error) {
	if u.site == nil || strings.TrimSpace(requested) == "" {
		return u.FetchManifest(ctx)
	}
	v, err := releaseVersion(requested)
	if err != nil {
		return nil, err
	}
	return u.officialRelease(v), nil
}

// askGitHub asks GitHub's API for the newest release. It never asks before
// GitHub's own Retry-After or rate limit reset. GRAI itself asks at most once
// in githubPause, and less often after failures. A person may ask sooner.
func (u *Updater) askGitHub(ctx context.Context) (*ReleaseManifest, error) {
	now := u.opts.Now()
	st := u.state()
	until := st.GitHubRefusedUntil
	if !u.opts.Person && st.GitHubPausedUntil.After(until) {
		until = st.GitHubPausedUntil
	}
	// A time further away than any pause comes from a clock that was wrong.
	if wait := until.Sub(now); wait > 0 && wait <= maxGitHubPause {
		return nil, fmt.Errorf("%w; it can ask again after %s", ErrGitHubPaused, until.UTC().Format("2006-01-02 15:04 UTC"))
	}
	body, err := u.f.fetchMetadata(ctx, githubLatestURL, "the newest release", "application/json", MaxManifestBytes)
	_ = u.updateState(func(st *UpdateState) {
		st.GitHubRefusedUntil = time.Time{}
		if err == nil {
			st.GitHubFailures = 0
		} else {
			st.GitHubFailures = min(max(st.GitHubFailures, 0)+1, 10)
			var status *StatusError
			if errors.As(err, &status) {
				st.GitHubRefusedUntil = status.retryAt(now)
			}
		}
		st.GitHubPausedUntil = now.Add(min(githubPause<<st.GitHubFailures, maxGitHubPause)).UTC()
	})
	if err != nil {
		return nil, err
	}
	return u.parseGitHubRelease(ctx, body)
}

// retryAt is when the server allows the next request, or the zero time when it
// set no limit. GitHub sends Retry-After, or the reset time of an exhausted
// limit, and asks for a minute of patience when it sends neither.
func (e *StatusError) retryAt(now time.Time) time.Time {
	limited := e.Code == http.StatusForbidden || e.Code == http.StatusTooManyRequests
	if !limited && e.Code != http.StatusServiceUnavailable {
		return time.Time{}
	}
	var at time.Time
	if raw := strings.TrimSpace(e.header.Get("Retry-After")); raw != "" {
		if s, err := strconv.ParseUint(raw, 10, 31); err == nil {
			at = now.Add(time.Duration(s) * time.Second)
		} else if t, err := http.ParseTime(raw); err == nil {
			at = t
		}
	} else if e.header.Get("X-RateLimit-Remaining") == "0" {
		if s, err := strconv.ParseInt(e.header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			at = time.Unix(s, 0)
		}
	}
	if limited && at.Before(now.Add(time.Minute)) {
		at = now.Add(time.Minute)
	}
	if latest := now.Add(maxGitHubPause); at.After(latest) {
		at = latest
	}
	return at.UTC()
}

// customSource reports whether the environment chooses another source for
// GRAI's releases. The site describes only GRAI's own ones.
func customSource() bool {
	return strings.TrimSpace(os.Getenv("GRAI_REPO")) != "" || strings.TrimSpace(os.Getenv("GRAI_BASE_URL")) != ""
}
