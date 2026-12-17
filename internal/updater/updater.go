// Package updater implements GRAI's cross-platform self-updater supporting both
// direct GRAI manifest.json feeds and GitHub Releases API (+ checksums.txt),
// strict SHA-256 integrity checks, optional Ed25519 signature verification,
// zip-slip-safe archive extraction, cached check state, and atomic binary replacement.
package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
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
	ErrNoUpdateAvailable   = errors.New("updater: already on latest version")
	ErrAssetNotFound       = errors.New("updater: no release asset for target os/arch")
	ErrMissingChecksum     = errors.New("updater: release asset missing valid SHA-256 checksum")
	ErrChecksumMismatch    = errors.New("updater: downloaded asset SHA-256 mismatch")
	ErrSignatureMissing    = errors.New("updater: release asset missing required Ed25519 signature")
	ErrSignatureInvalid    = errors.New("updater: Ed25519 signature verification failed")
	ErrArchiveUnsafePath   = errors.New("updater: unsafe archive entry path (zip-slip rejected)")
	ErrBinaryNotInArchive  = errors.New("updater: target binary not found in archive")
	ErrInvalidManifest     = errors.New("updater: invalid release manifest")
)

// ReleaseManifest describes one published GRAI release and its platform assets.
type ReleaseManifest struct {
	Version    string      `json:"version"`
	ReleasedAt string      `json:"releasedAt,omitempty"`
	Notes      string      `json:"notes,omitempty"`
	Assets     []AssetInfo `json:"assets"`
}

// AssetInfo describes one downloadable OS/arch release artifact.
type AssetInfo struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size,omitempty"`
	Signature string `json:"signature,omitempty"` // optional hex or base64 Ed25519 signature over archive bytes
	Name      string `json:"name,omitempty"`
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
	PublicKey      ed25519.PublicKey
	Now            func() time.Time
}

// Updater checks for and atomically applies signed/hashed GRAI binary updates.
type Updater struct {
	opts Options
}

// New creates an Updater with sensible cross-platform defaults.
func New(opts Options) *Updater {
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
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 30 * time.Second}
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
	return &Updater{opts: opts}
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
// GRAI_NO_AUTO_UPDATE and the cached state TTL.
func (u *Updater) ForceCheck(ctx context.Context) (CheckResult, error) {
	manifest, err := u.FetchManifest(ctx)
	if err != nil {
		return CheckResult{}, err
	}
	asset := findMatchingAsset(manifest.Assets, u.opts.OS, u.opts.Arch)
	available := CompareSemver(manifest.Version, u.opts.CurrentVersion) > 0 && asset != nil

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
// SHA-256 (and Ed25519 signature if PublicKey is configured), safely extracts the binary,
// and atomically replaces targetBinaryPath.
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
func (u *Updater) ApplyAsset(ctx context.Context, newVersion string, asset AssetInfo, targetBinaryPath string) (ApplyResult, error) {
	if strings.TrimSpace(targetBinaryPath) == "" {
		return ApplyResult{}, errors.New("updater: targetBinaryPath is required")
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

	sigVerified := false
	if len(u.opts.PublicKey) > 0 {
		if strings.TrimSpace(asset.Signature) == "" {
			return ApplyResult{}, ErrSignatureMissing
		}
		sigBytes, err := decodeSignature(asset.Signature)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return ApplyResult{}, fmt.Errorf("%w: malformed signature encoding", ErrSignatureInvalid)
		}
		if !ed25519.Verify(u.opts.PublicKey, archiveBytes, sigBytes) {
			return ApplyResult{}, ErrSignatureInvalid
		}
		sigVerified = true
	}

	binaryBytes, err := extractBinaryFromArtifact(asset, archiveBytes, u.opts.BinaryName)
	if err != nil {
		return ApplyResult{}, err
	}

	targetAbs, err := filepath.Abs(targetBinaryPath)
	if err != nil {
		targetAbs = filepath.Clean(targetBinaryPath)
	}
	targetDir := filepath.Dir(targetAbs)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return ApplyResult{}, fmt.Errorf("updater: ensure target dir: %w", err)
	}

	tmp, err := os.CreateTemp(targetDir, ".grai-update-*")
	if err != nil {
		return ApplyResult{}, fmt.Errorf("updater: create staging binary: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(binaryBytes); err != nil {
		return ApplyResult{}, fmt.Errorf("updater: write staging binary: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o755); err != nil {
			return ApplyResult{}, fmt.Errorf("updater: chmod staging binary: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		return ApplyResult{}, fmt.Errorf("updater: sync staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return ApplyResult{}, fmt.Errorf("updater: close staging binary: %w", err)
	}

	if err := replaceBinary(tmpPath, targetAbs); err != nil {
		return ApplyResult{}, fmt.Errorf("updater: replace binary %s: %w", targetAbs, err)
	}
	committed = true

	return ApplyResult{
		PreviousVersion:   u.opts.CurrentVersion,
		NewVersion:        newVersion,
		TargetPath:        targetAbs,
		AssetURL:          asset.URL,
		SHA256:            actualSHA,
		SignatureVerified: sigVerified,
		RestartRequired:   true,
	}, nil
}

// FetchManifest fetches and normalizes either a direct GRAI manifest.json
// or a GitHub Releases API response (automatically resolving checksums.txt).
func (u *Updater) FetchManifest(ctx context.Context) (*ReleaseManifest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.opts.ManifestURL, nil)
	if err != nil {
		return nil, fmt.Errorf("updater: build manifest request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "grai-updater/"+u.opts.CurrentVersion)

	resp, err := u.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("updater: fetch manifest: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updater: manifest server returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("updater: read manifest: %w", err)
	}
	if len(body) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: manifest exceeds %d bytes", ErrInvalidManifest, MaxManifestBytes)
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

func (u *Updater) parseGitHubRelease(ctx context.Context, raw []byte) (*ReleaseManifest, error) {
	var gh githubRelease
	if err := json.Unmarshal(raw, &gh); err != nil {
		return nil, fmt.Errorf("%w: parse github release: %v", ErrInvalidManifest, err)
	}
	ver := strings.TrimPrefix(strings.TrimSpace(gh.TagName), "v")
	if ver == "" {
		return nil, fmt.Errorf("%w: github release missing tag_name", ErrInvalidManifest)
	}

	checksums := make(map[string]string)
	sigURLs := make(map[string]string)

	for _, a := range gh.Assets {
		lower := strings.ToLower(a.Name)
		if lower == "checksums.txt" || lower == "sha256sums" || lower == "sha256sums.txt" {
			if body, err := u.fetchSmallText(ctx, a.BrowserDownloadURL); err == nil {
				parseChecksumsTxt(body, checksums)
			}
		}
		if strings.HasSuffix(lower, ".sig") {
			sigURLs[strings.TrimSuffix(a.Name, ".sig")] = a.BrowserDownloadURL
		}
	}

	assets := make([]AssetInfo, 0, len(gh.Assets))
	for _, a := range gh.Assets {
		osName, archName, ok := inferOSArchFromFilename(a.Name)
		if !ok {
			continue
		}
		sha := checksums[a.Name]
		if sha == "" && strings.HasPrefix(strings.ToLower(a.Digest), "sha256:") {
			sha = strings.TrimSpace(a.Digest[len("sha256:"):])
		}
		var sig string
		if sigURL, hasSig := sigURLs[a.Name]; hasSig {
			if s, err := u.fetchSmallText(ctx, sigURL); err == nil {
				sig = strings.TrimSpace(s)
			}
		}
		assets = append(assets, AssetInfo{
			OS:        osName,
			Arch:      archName,
			URL:       a.BrowserDownloadURL,
			SHA256:    strings.ToLower(sha),
			Size:      a.Size,
			Signature: sig,
			Name:      a.Name,
		})
	}

	return &ReleaseManifest{
		Version:    ver,
		ReleasedAt: gh.PublishedAt,
		Notes:      gh.Body,
		Assets:     assets,
	}, nil
}

func (u *Updater) fetchSmallText(ctx context.Context, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "grai-updater/"+u.opts.CurrentVersion)
	resp, err := u.opts.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func parseChecksumsTxt(text string, out map[string]string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		name = path.Base(strings.ReplaceAll(name, `\`, "/"))
		if len(hash) == 64 && isHexString(hash) && name != "" {
			out[name] = hash
		}
	}
}

func inferOSArchFromFilename(name string) (osName, archName string, ok bool) {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".sig") || strings.HasSuffix(lower, ".sha256") ||
		strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".mcpb") ||
		strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".ps1") || strings.HasSuffix(lower, ".md") ||
		strings.Contains(lower, "runtime") {
		return "", "", false
	}
	switch {
	case strings.Contains(lower, "darwin") || strings.Contains(lower, "macos") || strings.Contains(lower, "osx"):
		osName = "darwin"
	case strings.Contains(lower, "linux"):
		osName = "linux"
	case strings.Contains(lower, "windows") || strings.Contains(lower, "win64") || strings.HasSuffix(lower, ".exe"):
		osName = "windows"
	default:
		return "", "", false
	}

	switch {
	case strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64"):
		archName = "arm64"
	case strings.Contains(lower, "amd64") || strings.Contains(lower, "x86_64") || strings.Contains(lower, "x64"):
		archName = "amd64"
	default:
		return "", "", false
	}
	return osName, archName, true
}

func findMatchingAsset(assets []AssetInfo, targetOS, targetArch string) *AssetInfo {
	for i := range assets {
		if strings.EqualFold(assets[i].OS, targetOS) && strings.EqualFold(assets[i].Arch, targetArch) {
			cp := assets[i]
			return &cp
		}
	}
	return nil
}

func (u *Updater) downloadAndHash(ctx context.Context, assetURL string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("updater: build download request: %w", err)
	}
	req.Header.Set("User-Agent", "grai-updater/"+u.opts.CurrentVersion)
	resp, err := u.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("updater: download asset: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("updater: download asset returned HTTP %d", resp.StatusCode)
	}
	h := sha256.New()
	limited := io.LimitReader(resp.Body, MaxDownloadBytes+1)
	data, err := io.ReadAll(io.TeeReader(limited, h))
	if err != nil {
		return nil, "", fmt.Errorf("updater: read asset body: %w", err)
	}
	if len(data) > MaxDownloadBytes {
		return nil, "", fmt.Errorf("updater: asset exceeds max size %d bytes", MaxDownloadBytes)
	}
	return data, hex.EncodeToString(h.Sum(nil)), nil
}

func extractBinaryFromArtifact(asset AssetInfo, data []byte, binaryName string) ([]byte, error) {
	hint := strings.ToLower(asset.Name)
	if hint == "" {
		if u, err := url.Parse(asset.URL); err == nil {
			hint = strings.ToLower(path.Base(u.Path))
		}
	}
	switch {
	case strings.HasSuffix(hint, ".tar.gz") || strings.HasSuffix(hint, ".tgz"):
		return extractFromTarGz(data, binaryName)
	case strings.HasSuffix(hint, ".zip"):
		return extractFromZip(data, binaryName)
	default:
		return data, nil
	}
}

func extractFromTarGz(data []byte, binaryName string) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("updater: open gzip: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("updater: read tar: %w", err)
		}
		if err := validateArchiveEntryPath(hdr.Name); err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("%w: symlink/hardlink entry %q", ErrArchiveUnsafePath, hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if matchesBinaryEntry(hdr.Name, binaryName) {
			b, err := io.ReadAll(io.LimitReader(tr, MaxDownloadBytes+1))
			if err != nil {
				return nil, fmt.Errorf("updater: read tar entry %q: %w", hdr.Name, err)
			}
			if len(b) > MaxDownloadBytes {
				return nil, fmt.Errorf("updater: extracted binary exceeds max size")
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrBinaryNotInArchive, binaryName)
}

func extractFromZip(data []byte, binaryName string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("updater: open zip: %w", err)
	}
	for _, f := range zr.File {
		if err := validateArchiveEntryPath(f.Name); err != nil {
			return nil, err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink entry %q", ErrArchiveUnsafePath, f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if matchesBinaryEntry(f.Name, binaryName) {
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("updater: open zip entry %q: %w", f.Name, err)
			}
			b, rerr := io.ReadAll(io.LimitReader(rc, MaxDownloadBytes+1))
			_ = rc.Close()
			if rerr != nil {
				return nil, fmt.Errorf("updater: read zip entry %q: %w", f.Name, rerr)
			}
			if len(b) > MaxDownloadBytes {
				return nil, fmt.Errorf("updater: extracted binary exceeds max size")
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrBinaryNotInArchive, binaryName)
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

func matchesBinaryEntry(entryName, binaryName string) bool {
	base := path.Base(strings.ReplaceAll(entryName, `\`, "/"))
	if strings.EqualFold(base, binaryName) {
		return true
	}
	// Also match binary without/with .exe if OS aligns.
	if strings.EqualFold(base, binaryName+".exe") {
		return true
	}
	return false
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

func decodeSignature(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 128 && isHexString(strings.ToLower(s)) {
		return hex.DecodeString(s)
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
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
