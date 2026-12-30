package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

const (
	// MaxChecksumsBytes caps checksums.txt.
	MaxChecksumsBytes = 1 << 20
	// MaxBinaryBytes caps the binary extracted from an update archive.
	MaxBinaryBytes = 512 << 20
)

var (
	// ErrInvalidChecksums means checksums.txt is not a strict sha256sum list.
	ErrInvalidChecksums = errors.New("updater: malformed checksums.txt")
	// ErrChecksumConflict means two sources of the same release disagree
	// about an archive's SHA-256.
	ErrChecksumConflict = errors.New("updater: release metadata disagrees with checksums.txt")
	// ErrVersionMismatch means the feed answered another version than the
	// one requested.
	ErrVersionMismatch = errors.New("updater: release version differs from the requested one")
	// ErrDowngradeRefused means an older version was requested without
	// permission to downgrade.
	ErrDowngradeRefused = errors.New("updater: downgrade not allowed")
	// ErrDuplicateBinary means an archive holds more than one root binary.
	ErrDuplicateBinary = errors.New("updater: archive has more than one GRAI binary")
)

// refusal is an error with a sentence for the person and a sentinel for code.
type refusal struct {
	kind error
	msg  string
	// checkMsg is the sentence an update check reports instead, if any.
	checkMsg string
	// version and reason name the refused release and why, without a sentence
	// around them. They are empty for other refusals.
	version, reason string
}

func (r *refusal) Error() string { return r.msg }
func (r *refusal) Unwrap() error { return r.kind }

func refuse(kind error, format string, args ...any) error {
	return &refusal{kind: kind, msg: fmt.Sprintf(format, args...)}
}

// refuseRelease refuses one release. Installing it says "GRAI did not
// install v<v>: <reason>. Nothing was changed."; an update check says "GRAI
// will not install v<v>: <reason>."
func refuseRelease(kind error, v, format string, args ...any) error {
	reason := fmt.Sprintf(format, args...)
	return &refusal{
		kind:     kind,
		msg:      fmt.Sprintf("GRAI did not install v%s: %s. Nothing was changed.", v, reason),
		checkMsg: fmt.Sprintf("GRAI will not install v%s: %s.", v, reason),
		version:  v,
		reason:   reason,
	}
}

// RefusedRelease returns the version and the reason when err means that GRAI
// refused one release, for example because of its signature. It is false for a
// failed request and other errors that say nothing about a release.
func RefusedRelease(err error) (version, reason string, ok bool) {
	var r *refusal
	if errors.As(err, &r) && r.version != "" {
		return r.version, r.reason, true
	}
	return "", "", false
}

// asCheck returns err as an update check reports it.
func asCheck(err error) error {
	var r *refusal
	if errors.As(err, &r) && r.checkMsg != "" {
		return &refusal{kind: r.kind, msg: r.checkMsg, version: r.version, reason: r.reason}
	}
	return err
}

// AssetName returns the exact file name of GRAI's CLI archive for a release
// version (without a leading "v") and platform: grai-<v>-<os>-<arch>.tar.gz,
// or .zip for Windows. scripts/package-cli names archives with it, and the
// updater installs nothing else.
func AssetName(version, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return "grai-" + strings.TrimPrefix(version, "v") + "-" + goos + "-" + goarch + ext
}

var releaseVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// releaseVersion validates a manifest version and strips a leading "v".
func releaseVersion(raw string) (string, error) {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if !releaseVersionPattern.MatchString(v) || len(v) > 64 {
		return "", fmt.Errorf("%w: unusable version %q", ErrInvalidManifest, truncate(raw, 64))
	}
	return v, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ParseChecksums parses checksums.txt strictly. Every non-empty line is
// "<64 hex>  <name>" or "<64 hex> *<name>", as sha256sum writes them. Names
// carry no directory part, no control characters and no surrounding spaces,
// and each name appears once. Anything else refuses the whole file: a
// lenient parser would let a crafted file choose which line counts.
func ParseChecksums(data []byte) (map[string]string, error) {
	if len(data) > MaxChecksumsBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalidChecksums, MaxChecksumsBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: not UTF-8 text", ErrInvalidChecksums)
	}
	out := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		n := i + 1
		if len(line) < 67 || !isHexString(strings.ToLower(line[:64])) || (line[64:66] != "  " && line[64:66] != " *") {
			return nil, fmt.Errorf("%w: line %d is not \"<sha256>  <name>\"", ErrInvalidChecksums, n)
		}
		name := line[66:]
		if !validChecksumName(name) {
			return nil, fmt.Errorf("%w: line %d names an unusable file", ErrInvalidChecksums, n)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%w: %s is listed twice", ErrInvalidChecksums, name)
		}
		out[name] = strings.ToLower(line[:64])
	}
	return out, nil
}

func validChecksumName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.TrimSpace(name) != name || strings.ContainsAny(name, `/\`) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ReleaseRequest selects what ApplyRelease installs.
type ReleaseRequest struct {
	// Target is the binary to replace.
	Target string
	// Version is the release asked for ("v0.8.0" or "0.8.0"). Empty means
	// the feed's newest release, which must then be newer than the running
	// version.
	Version string
	// AllowDowngrade permits a requested Version older than the running one.
	AllowDowngrade bool
	// Reinstall permits the version that is already running.
	Reinstall bool
}

// resolved is a release after its metadata passed every check.
type resolved struct {
	asset   AssetInfo
	notices []string
	signed  bool
}

// ApplyRelease installs one release strictly: the exact archive
// AssetName(version, OS, Arch) and nothing else, its SHA-256 from a strict
// checksums.txt (when the release publishes one, a manifest hash must agree
// with it), the version the person asked for, and a binary that is the one
// root entry grai or grai.exe of the archive. Nothing changes on any refusal.
func (u *Updater) ApplyRelease(ctx context.Context, req ReleaseRequest) (ApplyResult, error) {
	p, err := u.PrepareRelease(ctx, req)
	if err != nil {
		return ApplyResult{}, err
	}
	if p.Result.TargetPath, err = installBinary(p.bin, req.Target); err != nil {
		return ApplyResult{}, err
	}
	return p.Result, nil
}

// Prepared is a release that passed every check of ApplyRelease and is not
// installed yet.
type Prepared struct {
	Result ApplyResult
	bin    []byte
}

// PrepareRelease downloads and checks a release as ApplyRelease does, and
// changes nothing. An automatic update installs it later (see StagedBinary).
func (u *Updater) PrepareRelease(ctx context.Context, req ReleaseRequest) (*Prepared, error) {
	if strings.TrimSpace(req.Target) == "" {
		return nil, errors.New("updater: the binary to replace is required")
	}
	manifest, err := u.requestedManifest(ctx, req.Version)
	if err != nil {
		return nil, err
	}
	v, err := releaseVersion(manifest.Version)
	if err != nil {
		return nil, err
	}
	downgrade, err := u.checkVersion(v, req)
	if err != nil {
		return nil, err
	}
	rel, err := u.resolveRelease(ctx, manifest, v)
	if err != nil {
		return nil, err
	}
	data, sum, err := u.downloadAndHash(ctx, rel.asset.URL)
	if err != nil {
		return nil, err
	}
	if sum != rel.asset.SHA256 {
		return nil, refuseRelease(ErrChecksumMismatch, v, "%s does not match its SHA-256 (got %s, want %s)", rel.asset.Name, sum, rel.asset.SHA256)
	}
	bin, err := extractRootBinary(data, rel.asset.Name, u.opts.BinaryName, u.opts.OS == "windows")
	if err != nil {
		return nil, fmt.Errorf("GRAI did not install v%s: %w", v, err)
	}
	return &Prepared{bin: bin, Result: ApplyResult{
		PreviousVersion:   u.opts.CurrentVersion,
		NewVersion:        v,
		TargetPath:        req.Target,
		AssetURL:          rel.asset.URL,
		SHA256:            sum,
		SignatureVerified: rel.signed,
		RestartRequired:   true,
		Downgrade:         downgrade,
		Notices:           rel.notices,
	}}, nil
}

// checkVersion applies the version rules: without a requested version only
// a newer release installs; a requested version must be the one the feed
// answered, the running version needs Reinstall and an older one
// AllowDowngrade.
func (u *Updater) checkVersion(v string, req ReleaseRequest) (downgrade bool, err error) {
	want := strings.TrimPrefix(strings.TrimSpace(req.Version), "v")
	if want != "" && want != v {
		return false, refuse(ErrVersionMismatch, "The update feed answered v%s for a request for v%s; nothing was changed.", v, want)
	}
	switch cmp := CompareSemver(v, u.opts.CurrentVersion); {
	case cmp > 0:
		return false, nil
	case cmp == 0:
		if req.Reinstall {
			return false, nil
		}
		return false, refuse(ErrNoUpdateAvailable, "GRAI v%s is already up to date.", u.opts.CurrentVersion)
	case want == "":
		return false, refuse(ErrNoUpdateAvailable, "GRAI v%s is already up to date (the feed's newest release is v%s).", u.opts.CurrentVersion, v)
	case !req.AllowDowngrade:
		return false, refuse(ErrDowngradeRefused, "v%s is older than the running GRAI v%s. Pass --allow-downgrade to install it on purpose; nothing was changed.", v, u.opts.CurrentVersion)
	default:
		return true, nil
	}
}

// resolveRelease finds the exact archive and its expected SHA-256.
func (u *Updater) resolveRelease(ctx context.Context, m *ReleaseManifest, v string) (resolved, error) {
	name := AssetName(v, u.opts.OS, u.opts.Arch)
	var asset *AssetInfo
	for i := range m.Assets {
		if m.Assets[i].Name == name {
			if asset != nil {
				return resolved{}, refuseRelease(ErrInvalidManifest, v, "the release lists %s twice", name)
			}
			asset = &m.Assets[i]
		}
	}
	if asset == nil || strings.TrimSpace(asset.URL) == "" {
		return resolved{}, &refusal{
			kind:     ErrAssetNotFound,
			msg:      fmt.Sprintf("Release v%s has no %s; nothing was changed.", v, name),
			checkMsg: fmt.Sprintf("GRAI will not install v%s: the release has no %s.", v, name),
			version:  v,
			reason:   "the release has no " + name,
		}
	}
	rel := resolved{asset: *asset}

	sums, err := u.releaseChecksums(ctx, m)
	if err != nil {
		return resolved{}, err
	}
	signedBy := ""
	if u.requiresSignature() {
		// Verified before anything else reads checksums.txt.
		if signedBy, err = u.verifyRelease(ctx, m, v, sums); err != nil {
			return resolved{}, err
		}
		rel.signed = true
	}
	var listed string
	if sums != nil {
		table, err := ParseChecksums(sums)
		if err != nil {
			return resolved{}, refuseRelease(ErrInvalidChecksums, v, "checksums.txt is malformed (%s)", strings.TrimPrefix(err.Error(), ErrInvalidChecksums.Error()+": "))
		}
		if listed = table[name]; listed == "" {
			return resolved{}, refuseRelease(ErrMissingChecksum, v, "checksums.txt has no line for %s", name)
		}
	}
	stated := strings.ToLower(strings.TrimSpace(asset.SHA256))
	if stated != "" && (len(stated) != 64 || !isHexString(stated)) {
		return resolved{}, refuseRelease(ErrInvalidManifest, v, "the release manifest states an unusable SHA-256 for %s", name)
	}
	switch {
	case listed != "" && stated != "" && listed != stated && rel.signed:
		return resolved{}, refuseRelease(ErrChecksumConflict, v, "the release manifest disagrees with the signed checksums.txt about %s", name)
	case listed != "" && stated != "" && listed != stated:
		return resolved{}, refuseRelease(ErrChecksumConflict, v, "the release manifest disagrees with checksums.txt about %s", name)
	case rel.signed:
		rel.asset.SHA256 = listed
		rel.notices = append(rel.notices, fmt.Sprintf("checksums.txt of v%s is signed by GRAI release key %s.", v, signedBy))
	case listed != "":
		rel.asset.SHA256 = listed
		rel.notices = append(rel.notices, "This GRAI build has no release signing key; the update was checked against checksums.txt from the same source only.")
	case stated != "":
		rel.asset.SHA256 = stated
		rel.notices = append(rel.notices, "This GRAI build has no release signing key, and the release publishes no checksums.txt; the update was checked against the SHA-256 in the release manifest only.")
	default:
		return resolved{}, refuseRelease(ErrMissingChecksum, v, "the release states no SHA-256 for %s", name)
	}
	return rel, nil
}

// releaseChecksums returns the release's checksums.txt, or nil when the
// release publishes none. A GitHub release lists it as an asset (fetched
// with the manifest); a direct manifest names it in checksumsUrl or keeps it
// next to the manifest. A missing sibling file counts as none; every other
// failure is an error.
func (u *Updater) releaseChecksums(ctx context.Context, m *ReleaseManifest) ([]byte, error) {
	if m.checksums != nil {
		return m.checksums, nil
	}
	if m.github {
		return nil, nil
	}
	explicit := strings.TrimSpace(m.ChecksumsURL)
	raw := explicit
	if raw == "" {
		sibling, err := siblingURL(u.opts.ManifestURL, "checksums.txt")
		if err != nil {
			return nil, err
		}
		raw = sibling
	}
	b, err := u.f.fetchMetadata(ctx, raw, "checksums.txt", "text/plain, */*", MaxChecksumsBytes)
	var status *StatusError
	if explicit == "" && errors.As(err, &status) && status.Code == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.checksums = b
	return b, nil
}

// siblingURL replaces the last path element of base with name and drops
// its query.
func siblingURL(base, name string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", fmt.Errorf("%w: GRAI could not parse the update feed URL", ErrRefusedURL)
	}
	u.Path = path.Join(path.Dir(u.Path), name)
	u.RawPath, u.RawQuery, u.ForceQuery, u.Fragment = "", "", false, ""
	return u.String(), nil
}

// extractRootBinary returns the update's binary: the one entry at the
// archive root named binaryName (case-insensitive when foldCase is set, as
// Windows names are), a regular file within MaxBinaryBytes. Other entries
// are ignored (a release may add a licence file), but an archive with an
// absolute or ".." path, or with the binary twice, is refused.
func extractRootBinary(data []byte, archiveName, binaryName string, foldCase bool) ([]byte, error) {
	same := func(a, b string) bool { return a == b }
	if foldCase {
		same = strings.EqualFold
	}
	isBinary := func(name string) bool {
		return same(strings.TrimSuffix(strings.TrimPrefix(name, "./"), "/"), binaryName)
	}
	var (
		found []byte
		count int
	)
	take := func(name string, regular bool, size int64, open func() (io.ReadCloser, error)) error {
		if err := validateArchiveEntryPath(name); err != nil {
			return err
		}
		if !isBinary(name) {
			return nil
		}
		if count++; count > 1 {
			return fmt.Errorf("%w: %s", ErrDuplicateBinary, binaryName)
		}
		if !regular {
			return fmt.Errorf("%w: %s in the archive is not a regular file", ErrArchiveUnsafePath, binaryName)
		}
		if size > MaxBinaryBytes {
			return fmt.Errorf("updater: %s in the archive exceeds %d bytes", binaryName, MaxBinaryBytes)
		}
		rc, err := open()
		if err != nil {
			return fmt.Errorf("updater: open %s in the archive: %w", binaryName, err)
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, MaxBinaryBytes+1))
		if err != nil {
			return fmt.Errorf("updater: read %s in the archive: %w", binaryName, err)
		}
		if len(b) > MaxBinaryBytes {
			return fmt.Errorf("updater: %s in the archive exceeds %d bytes", binaryName, MaxBinaryBytes)
		}
		found = b
		return nil
	}

	switch {
	case strings.HasSuffix(archiveName, ".tar.gz") || strings.HasSuffix(archiveName, ".tgz"):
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
			open := func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }
			if err := take(hdr.Name, hdr.Typeflag == tar.TypeReg, hdr.Size, open); err != nil {
				return nil, err
			}
		}
	case strings.HasSuffix(archiveName, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("updater: open zip: %w", err)
		}
		for _, f := range zr.File {
			size := int64(f.UncompressedSize64)
			if f.UncompressedSize64 > MaxBinaryBytes {
				size = MaxBinaryBytes + 1
			}
			if err := take(f.Name, f.Mode().IsRegular(), size, f.Open); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("%w: %s is neither .tar.gz nor .zip", ErrBinaryNotInArchive, archiveName)
	}
	if count == 0 {
		return nil, fmt.Errorf("%w: no %s at the archive root", ErrBinaryNotInArchive, binaryName)
	}
	return found, nil
}

// installBinary writes bin next to target and moves it into place.
func installBinary(bin []byte, target string) (string, error) {
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		targetAbs = filepath.Clean(target)
	}
	targetDir := filepath.Dir(targetAbs)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", fmt.Errorf("updater: ensure target dir: %w", err)
	}
	_ = CleanupOldBinaries(targetAbs) // best effort: files still in use stay

	staged, err := writeBeside(targetAbs, stagedPrefix, bin)
	if err != nil {
		return "", err
	}
	if err := replaceBinary(staged, targetAbs); err != nil {
		_ = os.Remove(staged)
		return "", fmt.Errorf("updater: replace binary %s: %w", targetAbs, err)
	}
	return targetAbs, nil
}

const (
	stagedPrefix   = ".grai-update-"
	previousPrefix = ".grai-previous-"
)

// writeBeside writes an executable with a name of its own next to target, so
// that a rename can put it there.
func writeBeside(target, prefix string, bin []byte) (string, error) {
	pattern := prefix + "*"
	if runtime.GOOS == "windows" {
		pattern += ".exe" // Windows runs nothing without it.
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), pattern)
	if err != nil {
		return "", fmt.Errorf("updater: create staging binary: %w", err)
	}
	path := tmp.Name()
	written := false
	defer func() {
		if !written {
			_ = tmp.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err := tmp.Write(bin); err != nil {
		return "", fmt.Errorf("updater: write staging binary: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o755); err != nil {
			return "", fmt.Errorf("updater: chmod staging binary: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("updater: sync staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("updater: close staging binary: %w", err)
	}
	written = true
	return path, nil
}
