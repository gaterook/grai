// Package updater implements GRAI's self-updater. It reads direct GRAI
// manifest.json feeds and the GitHub Releases API, installs only the exact
// archive AssetName names, checks it against a strict checksums.txt (signed
// by a release key once the build trusts one), takes the binary from the
// archive root, caches check state, and replaces the binary atomically.
// Every request follows internal/netsafe's rules.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/version"
)

const (
	// DefaultManifestURL is the default GitHub Releases latest endpoint for GRAI.
	DefaultManifestURL = "https://api.github.com/repos/gaterook/grai/releases/latest"

	// DefaultCheckInterval is the default background check cache TTL (6 hours).
	DefaultCheckInterval = 6 * time.Hour

	// MaxDownloadBytes caps downloaded update archives/binaries (256 MiB).
	MaxDownloadBytes = 256 * 1024 * 1024

	// MaxManifestBytes caps manifest & checksums HTTP responses (4 MiB).
	MaxManifestBytes = 4 * 1024 * 1024
)

var (
	ErrNoUpdateAvailable  = errors.New("updater: already on latest version")
	ErrAssetNotFound      = errors.New("updater: no release asset for target os/arch")
	ErrMissingChecksum    = errors.New("updater: release asset missing valid SHA-256 checksum")
	ErrChecksumMismatch   = errors.New("updater: downloaded asset SHA-256 mismatch")
	ErrSignatureMissing   = errors.New("updater: checksums.txt is not signed")
	ErrSignatureInvalid   = errors.New("updater: release signature does not verify")
	ErrArchiveUnsafePath  = errors.New("updater: unsafe archive entry path (zip-slip rejected)")
	ErrBinaryNotInArchive = errors.New("updater: target binary not found in archive")
	ErrInvalidManifest    = errors.New("updater: invalid release manifest")
)

// ReleaseManifest describes one published GRAI release and its platform assets.
type ReleaseManifest struct {
	Version    string      `json:"version"`
	ReleasedAt string      `json:"releasedAt,omitempty"`
	Notes      string      `json:"notes,omitempty"`
	Assets     []AssetInfo `json:"assets"`
	// ChecksumsURL and SignatureURL locate the release's checksums.txt and
	// checksums.txt.sig. A direct manifest may name them; otherwise they are
	// read next to the manifest. GitHub releases list them as assets.
	ChecksumsURL string `json:"checksumsUrl,omitempty"`
	SignatureURL string `json:"signatureUrl,omitempty"`

	github    bool   // read from the GitHub Releases API
	checksums []byte // checksums.txt as fetched, once fetched
}

// AssetInfo describes one downloadable OS/arch release artifact.
type AssetInfo struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
	Name   string `json:"name,omitempty"`
}

// UpdateState is persisted at <home>/run/update-state.json to cache update checks.
type UpdateState struct {
	LastCheckedAt   time.Time  `json:"lastCheckedAt"`
	CurrentVersion  string     `json:"currentVersion"`
	LatestVersion   string     `json:"latestVersion"`
	UpdateAvailable bool       `json:"updateAvailable"`
	Asset           *AssetInfo `json:"asset,omitempty"`
}

// CheckResult reports the result of an update check.
type CheckResult struct {
	CurrentVersion  string           `json:"currentVersion"`
	LatestVersion   string           `json:"latestVersion"`
	UpdateAvailable bool             `json:"updateAvailable"`
	Skipped         bool             `json:"skipped,omitempty"`
	Cached          bool             `json:"cached,omitempty"`
	Manifest        *ReleaseManifest `json:"manifest,omitempty"`
	Asset           *AssetInfo       `json:"asset,omitempty"`
}

// ApplyResult reports the result of downloading, verifying, and installing an update.
type ApplyResult struct {
	PreviousVersion   string `json:"previousVersion"`
	NewVersion        string `json:"newVersion"`
	TargetPath        string `json:"targetPath"`
	AssetURL          string `json:"assetUrl"`
	SHA256            string `json:"sha256"`
	SignatureVerified bool   `json:"signatureVerified"`
	RestartRequired   bool   `json:"restartRequired"`
	// Downgrade is set when an older release was installed on purpose.
	Downgrade bool `json:"downgrade,omitempty"`
	// Notices are sentences for the person, such as how the update was
	// verified.
	Notices []string `json:"notices,omitempty"`
}

// Options configures an Updater instance.
type Options struct {
	CurrentVersion string
	GraiHome       string
	ManifestURL    string
	CheckInterval  time.Duration
	HTTPClient     *http.Client
	OS             string
	Arch           string
	BinaryName     string
	// ExtraKeys are trusted besides GRAI's release keys. Tests inject
	// generated keys here; a release build passes none.
	ExtraKeys []ReleaseKey
	Now       func() time.Time
}

// Updater checks for and atomically applies signed/hashed GRAI binary updates.
type Updater struct {
	opts Options
	f    *fetcher
	// keys are the trusted release keys. When there are any, or keyErr is
	// set, every release must carry a valid checksums.txt.sig.
	keys   []trustedKey
	keyErr error
}

// New creates an Updater with sensible cross-platform defaults.
//
// Every request the Updater sends follows netsafe's rules: https (plain http
// only to a loopback address), no credentials in URLs, and redirects that
// never downgrade to plain http. The rules apply to an injected HTTPClient
// too: New copies it and replaces its CheckRedirect. GRAI's default feed
// (DefaultManifestURL and the release-by-tag URLs) must also stay on
// GitHub's hosts for every request and redirect.
func New(opts Options) *Updater {
	opts = withDefaults(opts)
	var hostRule func(string) bool
	if isDefaultFeed(strings.TrimSpace(opts.ManifestURL)) {
		hostRule = githubHost
	}
	return newUpdater(opts, hostRule)
}

func newUpdater(opts Options, hostRule func(string) bool) *Updater {
	keys, keyErr := loadTrustedKeys(opts.ExtraKeys, version.ExtraUpdateKey())
	return &Updater{opts: opts, f: newFetcher(opts.HTTPClient, "grai-updater/"+opts.CurrentVersion, hostRule), keys: keys, keyErr: keyErr}
}

func withDefaults(opts Options) Options {
	if opts.ManifestURL == "" {
		if env := strings.TrimSpace(os.Getenv("GRAI_UPDATE_URL")); env != "" {
			opts.ManifestURL = env
		} else {
			opts.ManifestURL = DefaultManifestURL
		}
	}
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = DefaultCheckInterval
	}
	if opts.OS == "" {
		opts.OS = runtime.GOOS
	}
	if opts.Arch == "" {
		opts.Arch = runtime.GOARCH
	}
	if opts.BinaryName == "" {
		if opts.OS == "windows" {
			opts.BinaryName = "grai.exe"
		} else {
			opts.BinaryName = "grai"
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts
}

// AutoUpdateDisabled reports whether GRAI_NO_AUTO_UPDATE disables automatic checks.
func AutoUpdateDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("GRAI_NO_AUTO_UPDATE")))
	return v == "1" || v == "true" || v == "yes"
}

// StatePath returns <home>/run/update-state.json (or "" if GraiHome is empty).
func (u *Updater) StatePath() string {
	if strings.TrimSpace(u.opts.GraiHome) == "" {
		return ""
	}
	return filepath.Join(u.opts.GraiHome, "run", "update-state.json")
}

// Check performs an automatic update check:
//   - returns Skipped=true when GRAI_NO_AUTO_UPDATE=1
//   - returns cached state from <home>/run/update-state.json if within CheckInterval
//   - otherwise fetches the release manifest, compares semver, and updates state on disk
func (u *Updater) Check(ctx context.Context) (CheckResult, error) {
	if AutoUpdateDisabled() {
		return CheckResult{
			CurrentVersion: u.opts.CurrentVersion,
			LatestVersion:  u.opts.CurrentVersion,
			Skipped:        true,
		}, nil
	}

	if st, err := u.loadState(); err == nil && st != nil {
		if !st.LastCheckedAt.IsZero() && u.opts.Now().Sub(st.LastCheckedAt) < u.opts.CheckInterval && st.CurrentVersion == u.opts.CurrentVersion {
			return CheckResult{
				CurrentVersion:  u.opts.CurrentVersion,
				LatestVersion:   st.LatestVersion,
				UpdateAvailable: CompareSemver(st.LatestVersion, u.opts.CurrentVersion) > 0 && st.Asset != nil,
				Cached:          true,
				Asset:           st.Asset,
			}, nil
		}
	}
	return u.ForceCheck(ctx)
}

// ForceCheck fetches the latest release manifest immediately, bypassing both
// GRAI_NO_AUTO_UPDATE and the cached state TTL. When this build trusts
// release keys, a newer release is reported only if its signature verifies,
// so a check never offers a release that ApplyRelease would refuse; a
// refused release is recorded as no update.
func (u *Updater) ForceCheck(ctx context.Context) (CheckResult, error) {
	manifest, err := u.FetchManifest(ctx)
	if err != nil {
		return CheckResult{}, err
	}
	asset := findMatchingAsset(manifest, u.opts.OS, u.opts.Arch)
	available := CompareSemver(manifest.Version, u.opts.CurrentVersion) > 0 && asset != nil
	if available && u.requiresSignature() {
		v, err := releaseVersion(manifest.Version)
		if err == nil {
			_, err = u.resolveRelease(ctx, manifest, v)
		}
		if err != nil {
			var r *refusal
			if errors.As(err, &r) {
				_ = u.saveState(UpdateState{
					LastCheckedAt:  u.opts.Now().UTC(),
					CurrentVersion: u.opts.CurrentVersion,
					LatestVersion:  manifest.Version,
				})
			}
			return CheckResult{}, asCheck(err)
		}
	}

	res := CheckResult{
		CurrentVersion:  u.opts.CurrentVersion,
		LatestVersion:   manifest.Version,
		UpdateAvailable: available,
		Manifest:        manifest,
		Asset:           asset,
	}

	_ = u.saveState(UpdateState{
		LastCheckedAt:   u.opts.Now().UTC(),
		CurrentVersion:  u.opts.CurrentVersion,
		LatestVersion:   manifest.Version,
		UpdateAvailable: available,
		Asset:           asset,
	})
	return res, nil
}

// Apply checks for an available update, downloads the matching asset, strictly verifies
// its SHA-256, safely extracts the binary, and atomically replaces targetBinaryPath.
//
// Deprecated: Apply goes through ApplyAsset; use ApplyRelease.
func (u *Updater) Apply(ctx context.Context, targetBinaryPath string) (ApplyResult, error) {
	check, err := u.ForceCheck(ctx)
	if err != nil {
		return ApplyResult{}, err
	}
	if !check.UpdateAvailable {
		return ApplyResult{}, ErrNoUpdateAvailable
	}
	if check.Asset == nil {
		return ApplyResult{}, fmt.Errorf("%w: %s/%s", ErrAssetNotFound, u.opts.OS, u.opts.Arch)
	}
	return u.ApplyAsset(ctx, check.LatestVersion, *check.Asset, targetBinaryPath)
}

// ApplyAsset downloads, verifies, extracts, and atomically installs a specific AssetInfo.
//
// Deprecated: ApplyAsset trusts the hash and file name the caller passes,
// and for a direct manifest it still installs a non-archive asset as the
// binary itself. Use ApplyRelease, which installs only the exact AssetName
// archive checked against checksums.txt. ApplyAsset stays until the CLI and
// its tests call ApplyRelease. It cannot check release signatures, so it
// refuses to install anything once this build trusts a release key.
func (u *Updater) ApplyAsset(ctx context.Context, newVersion string, asset AssetInfo, targetBinaryPath string) (ApplyResult, error) {
	if strings.TrimSpace(targetBinaryPath) == "" {
		return ApplyResult{}, errors.New("updater: targetBinaryPath is required")
	}
	if u.requiresSignature() {
		return ApplyResult{}, refuseRelease(ErrSignatureMissing, strings.TrimPrefix(newVersion, "v"), "this GRAI build checks release signatures, and only ApplyRelease can")
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(asset.SHA256))
	if len(expectedSHA) != 64 || !isHexString(expectedSHA) {
		return ApplyResult{}, fmt.Errorf("%w: got %q", ErrMissingChecksum, asset.SHA256)
	}

	archiveBytes, actualSHA, err := u.downloadAndHash(ctx, asset.URL)
	if err != nil {
		return ApplyResult{}, err
	}
	if actualSHA != expectedSHA {
		return ApplyResult{}, fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, actualSHA, expectedSHA)
	}

	binaryBytes, err := extractBinaryFromArtifact(asset, archiveBytes, u.opts.BinaryName, u.opts.OS == "windows")
	if err != nil {
		return ApplyResult{}, err
	}
	targetAbs, err := installBinary(binaryBytes, targetBinaryPath)
	if err != nil {
		return ApplyResult{}, err
	}
	return ApplyResult{
		PreviousVersion:   u.opts.CurrentVersion,
		NewVersion:        newVersion,
		TargetPath:        targetAbs,
		AssetURL:          asset.URL,
		SHA256:            actualSHA,
		SignatureVerified: false,
		RestartRequired:   true,
	}, nil
}

// FetchManifest fetches and normalizes either a direct GRAI manifest.json
// or a GitHub Releases API response (automatically resolving checksums.txt).
func (u *Updater) FetchManifest(ctx context.Context) (*ReleaseManifest, error) {
	body, err := u.f.fetchMetadata(ctx, u.opts.ManifestURL, "the release manifest", "application/json", MaxManifestBytes)
	if err != nil {
		return nil, err
	}

	// Probe whether this is GitHub Releases JSON (has tag_name) or direct GRAI manifest.json.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if _, hasTag := probe["tag_name"]; hasTag {
		return u.parseGitHubRelease(ctx, body)
	}

	var m ReleaseManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	m.Version = strings.TrimSpace(m.Version)
	if m.Version == "" {
		return nil, fmt.Errorf("%w: missing version", ErrInvalidManifest)
	}
	return &m, nil
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
		Digest             string `json:"digest"`
	} `json:"assets"`
}

// githubPlatforms are the platforms GRAI publishes CLI archives for.
var githubPlatforms = [][2]string{
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// parseGitHubRelease reads a release of the GitHub Releases API. Only assets
// whose names are exactly AssetName(version, os, arch) count as CLI archives;
// runtime archives, drivers, signatures and other files never do. When the
// release has checksums.txt it is fetched and parsed strictly, and it alone
// supplies the hashes; GitHub's own digest must then agree with it.
func (u *Updater) parseGitHubRelease(ctx context.Context, raw []byte) (*ReleaseManifest, error) {
	var gh githubRelease
	if err := json.Unmarshal(raw, &gh); err != nil {
		return nil, fmt.Errorf("%w: parse github release: %v", ErrInvalidManifest, err)
	}
	ver := strings.TrimPrefix(strings.TrimSpace(gh.TagName), "v")
	if ver == "" {
		return nil, fmt.Errorf("%w: github release missing tag_name", ErrInvalidManifest)
	}
	m := &ReleaseManifest{Version: ver, ReleasedAt: gh.PublishedAt, Notes: gh.Body, github: true}

	type ghAsset = struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
		Digest             string `json:"digest"`
	}
	byName := make(map[string]ghAsset, len(gh.Assets))
	for _, a := range gh.Assets {
		if _, dup := byName[a.Name]; dup {
			return nil, fmt.Errorf("%w: the release lists an asset name twice", ErrInvalidManifest)
		}
		byName[a.Name] = a
	}
	var table map[string]string
	if a, ok := byName["checksums.txt"]; ok {
		m.ChecksumsURL = a.BrowserDownloadURL
		b, err := u.f.fetchMetadata(ctx, a.BrowserDownloadURL, "checksums.txt", "text/plain, */*", MaxChecksumsBytes)
		if err != nil {
			return nil, err
		}
		if table, err = ParseChecksums(b); err != nil {
			return nil, err
		}
		m.checksums = b
	}
	if a, ok := byName["checksums.txt.sig"]; ok {
		m.SignatureURL = a.BrowserDownloadURL
	}
	for _, p := range githubPlatforms {
		name := AssetName(ver, p[0], p[1])
		a, ok := byName[name]
		if !ok {
			continue
		}
		digest := ""
		if d := strings.ToLower(strings.TrimSpace(a.Digest)); strings.HasPrefix(d, "sha256:") {
			digest = strings.TrimPrefix(d, "sha256:")
		}
		sha := digest
		if table != nil {
			sha = table[name]
			if sha != "" && digest != "" && sha != digest {
				return nil, fmt.Errorf("%w: GitHub's digest of %s differs from checksums.txt", ErrChecksumConflict, name)
			}
		}
		m.Assets = append(m.Assets, AssetInfo{
			OS: p[0], Arch: p[1], URL: a.BrowserDownloadURL, SHA256: sha,
			Size: a.Size, Name: name,
		})
	}
	return m, nil
}

// findMatchingAsset returns the asset for a platform: the one named exactly
// AssetName(version, os, arch). A direct manifest may still describe its
// asset by os and arch fields under another name; that older form is kept
// for ApplyAsset only, and ApplyRelease never uses it.
func findMatchingAsset(m *ReleaseManifest, targetOS, targetArch string) *AssetInfo {
	if v, err := releaseVersion(m.Version); err == nil {
		name := AssetName(v, targetOS, targetArch)
		for i := range m.Assets {
			if m.Assets[i].Name == name {
				cp := m.Assets[i]
				return &cp
			}
		}
	}
	if m.github {
		return nil
	}
	for i := range m.Assets {
		if strings.EqualFold(m.Assets[i].OS, targetOS) && strings.EqualFold(m.Assets[i].Arch, targetArch) {
			cp := m.Assets[i]
			return &cp
		}
	}
	return nil
}

func (u *Updater) downloadAndHash(ctx context.Context, assetURL string) ([]byte, string, error) {
	h := sha256.New()
	data, err := u.f.download(ctx, assetURL, "the update archive", MaxDownloadBytes, h)
	if err != nil {
		return nil, "", err
	}
	return data, hex.EncodeToString(h.Sum(nil)), nil
}

// extractBinaryFromArtifact takes the binary from an archive by the rules of
// extractRootBinary. A direct manifest's asset that is no archive is still
// installed as the binary itself; ApplyRelease never does this.
func extractBinaryFromArtifact(asset AssetInfo, data []byte, binaryName string, foldCase bool) ([]byte, error) {
	hint := strings.ToLower(asset.Name)
	if hint == "" {
		if u, err := url.Parse(asset.URL); err == nil {
			hint = strings.ToLower(path.Base(u.Path))
		}
	}
	switch {
	case strings.HasSuffix(hint, ".tar.gz"), strings.HasSuffix(hint, ".tgz"), strings.HasSuffix(hint, ".zip"):
		return extractRootBinary(data, hint, binaryName, foldCase)
	default:
		return data, nil
	}
}

func validateArchiveEntryPath(name string) error {
	if name == "" || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: %q", ErrArchiveUnsafePath, name)
	}
	normalized := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(normalized, "/") || (len(normalized) >= 2 && normalized[1] == ':') {
		return fmt.Errorf("%w: absolute path %q", ErrArchiveUnsafePath, name)
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal %q", ErrArchiveUnsafePath, name)
		}
	}
	return nil
}

func (u *Updater) loadState() (*UpdateState, error) {
	p := u.StatePath()
	if p == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var st UpdateState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (u *Updater) saveState(st UpdateState) error {
	p := u.StatePath()
	if p == "" {
		return nil
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".update-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	ok = true
	return nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// CompareSemver compares two SemVer 2.0.0 version strings (with optional leading "v").
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareSemver(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa.core[i] < pb.core[i] {
			return -1
		}
		if pa.core[i] > pb.core[i] {
			return 1
		}
	}
	// Release > prerelease.
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}
	minLen := len(pa.pre)
	if len(pb.pre) < minLen {
		minLen = len(pb.pre)
	}
	for i := 0; i < minLen; i++ {
		if pa.pre[i] == pb.pre[i] {
			continue
		}
		na, erra := strconv.Atoi(pa.pre[i])
		nb, errb := strconv.Atoi(pb.pre[i])
		switch {
		case erra == nil && errb == nil:
			if na < nb {
				return -1
			}
			return 1
		case erra == nil && errb != nil:
			return -1 // numeric identifiers always have lower precedence than non-numeric
		case erra != nil && errb == nil:
			return 1
		default:
			if pa.pre[i] < pb.pre[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1
	}
	if len(pa.pre) > len(pb.pre) {
		return 1
	}
	return 0
}

type semver struct {
	core [3]int
	pre  []string
}

func parseSemver(raw string) semver {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus] // ignore build metadata per SemVer 2.0.0
	}
	s = stripGitDescribeSuffix(s)
	var pre []string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		preStr := s[dash+1:]
		s = s[:dash]
		if preStr != "" {
			pre = strings.Split(preStr, ".")
		}
	}
	var core [3]int
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 {
			core[i] = n
		}
	}
	return semver{core: core, pre: pre}
}

// stripGitDescribeSuffix removes git-describe post-tag build suffixes such as
// "-2-gf3c5cca", "-2-gf3c5cca-dirty", or "-dirty" so commits built ahead of a
// release tag are never misinterpreted as pre-releases older than that tag.
func stripGitDescribeSuffix(s string) string {
	trimmed := strings.TrimSuffix(s, "-dirty")
	if trimmed != s && !strings.Contains(trimmed, "-") {
		return trimmed
	}
	// Check for trailing "-<commits>-g<hex>" (with optional "-dirty" already stripped above).
	gIdx := strings.LastIndex(trimmed, "-g")
	if gIdx > 0 {
		hash := trimmed[gIdx+2:]
		if len(hash) >= 4 && isHexString(strings.ToLower(hash)) {
			beforeG := trimmed[:gIdx]
			if dash := strings.LastIndexByte(beforeG, '-'); dash > 0 {
				numStr := beforeG[dash+1:]
				if n, err := strconv.Atoi(numStr); err == nil && n > 0 {
					return beforeG[:dash]
				}
			}
		}
	}
	return s
}
