package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/version"
)

// The installation record, run/installed.json, names the GRAI CLI the person
// installed: its version, path and SHA-256. Its version is a floor. A copy of
// an older release, such as the one inside Claude Desktop's extension, does
// not start its daemon while a newer GRAI is installed (CheckFloor), so it
// cannot bring an old daemon back after an update.
//
// The record stops accidental reversion only. Any program that can write
// GRAI's home can rewrite it, so GRAI never runs a binary on its word alone.
// Claude Desktop's extension starts the recorded CLI only after CheckInstalled.

// Sources of an installation record.
const (
	SourceUpdate    = "update"    // grai update --apply
	SourceInstall   = "install"   // an installer, or the .mcpb installing its CLI
	SourceDowngrade = "downgrade" // grai update --apply --allow-downgrade
)

const maxInstallRecordBytes = 64 << 10

// InstallRecord is the content of run/installed.json.
type InstallRecord struct {
	Version   string    `json:"version"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	AppliedAt time.Time `json:"appliedAt"`
	Source    string    `json:"source"`
}

// since is the day the record was written, for messages.
func (r InstallRecord) since() string {
	if r.AppliedAt.IsZero() {
		return ""
	}
	return " (since " + r.AppliedAt.UTC().Format("2006-01-02") + ")"
}

// InstallRecordPath returns the path of the installation record.
func InstallRecordPath(home string) string {
	return filepath.Join(platform.RunDir(home), "installed.json")
}

// ErrNotRelease means a version is not a published release, so it neither
// writes nor enforces the floor.
var ErrNotRelease = errors.New("updater: not a release version")

// SemVer 2.0.0 without build metadata.
var floorVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// ReleaseVersion reports whether v has the form of a published release:
// SemVer without a leading "v", build metadata or a git-describe suffix.
func ReleaseVersion(v string) bool {
	return len(v) <= 64 && floorVersionPattern.MatchString(v) && stripGitDescribeSuffix(v) == v
}

// ReleaseBuild reports whether a build takes part in the floor. Unversioned
// source builds (commit "dev") and local builds ahead of a tag, whose
// version carries build metadata (scripts/build.sh), neither write nor
// enforce it: published releases never carry build metadata.
func ReleaseBuild(ver, commit string) bool {
	return commit != "dev" && ReleaseVersion(ver)
}

// Build identifies a GRAI binary.
type Build struct {
	Version string
	Commit  string
	Path    string // its executable, or "" when unknown
	// TestKey means that the build trusts an update key besides GRAI's own.
	TestKey bool
}

// CurrentBuild describes the running binary.
func CurrentBuild() Build {
	exe, _ := os.Executable()
	return Build{Version: version.Version, Commit: version.Commit, Path: exe, TestKey: version.ExtraUpdateKey() != ""}
}

// InvalidRecordError means run/installed.json exists but GRAI cannot use it.
// GRAI then ignores the record.
type InvalidRecordError struct {
	Path   string
	Reason string
}

func (e *InvalidRecordError) Error() string {
	return e.Path + " " + e.Reason
}

// ReadInstallRecord reads the installation record. A missing record returns
// an error matching os.ErrNotExist, one GRAI cannot use an
// *InvalidRecordError. Fields added by later versions are ignored, so an
// older copy still reads a newer record and its floor.
func ReadInstallRecord(home string) (InstallRecord, error) {
	path := InstallRecordPath(home)
	invalid := func(format string, args ...any) error {
		return &InvalidRecordError{Path: path, Reason: fmt.Sprintf(format, args...)}
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return InstallRecord{}, err
		}
		return InstallRecord{}, invalid("cannot be read: %v", err)
	}
	if !info.Mode().IsRegular() {
		return InstallRecord{}, invalid("is not a regular file")
	}
	if runtime.GOOS != "windows" {
		if err := platform.CheckOwnerOnly(path, false); err != nil {
			return InstallRecord{}, invalid("is not private to this user: %v", err)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return InstallRecord{}, invalid("cannot be read: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInstallRecordBytes+1))
	if err != nil {
		return InstallRecord{}, invalid("cannot be read: %v", err)
	}
	if len(data) > maxInstallRecordBytes {
		return InstallRecord{}, invalid("is larger than %d bytes", maxInstallRecordBytes)
	}
	var rec InstallRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return InstallRecord{}, invalid("is not valid JSON: %v", err)
	}
	switch {
	case !ReleaseVersion(rec.Version):
		return InstallRecord{}, invalid("names version %q, which is not a release version", rec.Version)
	case !filepath.IsAbs(rec.Path) || filepath.Clean(rec.Path) != rec.Path:
		return InstallRecord{}, invalid("names %q, which is not a clean absolute path", rec.Path)
	case !isSHA256Hex(rec.SHA256):
		return InstallRecord{}, invalid("has no valid sha256")
	}
	return rec, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// fileSHA256 hashes a regular file, following links.
func fileSHA256(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxBinaryBytes+1))
	if err != nil {
		return "", err
	}
	if n > MaxBinaryBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", path, int64(MaxBinaryBytes))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// recordInPlace reports why a record no longer describes an installation:
// its file is missing or has other bytes. self, when set, is the binary that
// asks: a record naming that very file with a newer version cannot be true.
func recordInPlace(rec InstallRecord, self Build) error {
	sum, err := fileSHA256(rec.Path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is missing", rec.Path)
	}
	if err != nil {
		return fmt.Errorf("%s cannot be checked: %v", rec.Path, err)
	}
	if sum != rec.SHA256 {
		return fmt.Errorf("%s has changed since GRAI %s was recorded there", rec.Path, rec.Version)
	}
	if self.Path != "" {
		a, errA := os.Stat(self.Path)
		b, errB := os.Stat(rec.Path)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			return fmt.Errorf("%s is this GRAI, which is %s, not %s", rec.Path, self.Version, rec.Version)
		}
	}
	return nil
}

// RecordRequest describes an installation to record.
type RecordRequest struct {
	Path    string // absolute path of the installed CLI
	Version string // its release version, without "v"
	Source  string // SourceUpdate, SourceInstall or SourceDowngrade
	// Lower lets the record go below a newer installation that is still in
	// place: a downgrade the person asked for, or an installer, which
	// installs the version it was given (S-7). Without it GRAI refuses.
	Lower bool
}

// LowerFloorError means recording a version would lower the floor while
// the newer installation is still in place.
type LowerFloorError struct {
	Installed InstallRecord
	Version   string
}

func (e *LowerFloorError) Error() string {
	return fmt.Sprintf("GRAI %s is installed at %s%s, so GRAI did not record %s as the installed version. Run %s clients refresh, or go back on purpose with grai update --apply --version v%s --allow-downgrade.",
		e.Installed.Version, e.Installed.Path, e.Installed.since(), e.Version, e.Installed.Path, e.Version)
}

// RecordInstallation writes run/installed.json for the CLI at req.Path,
// owner-only and atomically. It refuses a version that is not a release
// (ErrNotRelease) and, without req.Lower, a version below a record whose
// CLI is still in place (*LowerFloorError).
func RecordInstallation(home string, req RecordRequest) (InstallRecord, error) {
	if !ReleaseVersion(req.Version) {
		return InstallRecord{}, fmt.Errorf("%w: %q", ErrNotRelease, req.Version)
	}
	switch req.Source {
	case SourceUpdate, SourceInstall, SourceDowngrade:
	default:
		return InstallRecord{}, fmt.Errorf("updater: unknown installation source %q", req.Source)
	}
	if !filepath.IsAbs(req.Path) {
		return InstallRecord{}, fmt.Errorf("updater: installed CLI path %q is not absolute", req.Path)
	}
	path := filepath.Clean(req.Path)
	sum, err := fileSHA256(path)
	if err != nil {
		return InstallRecord{}, fmt.Errorf("updater: record %s: %w", path, err)
	}
	if !req.Lower {
		if old, err := ReadInstallRecord(home); err == nil && CompareSemver(old.Version, req.Version) > 0 && recordInPlace(old, Build{}) == nil {
			return InstallRecord{}, &LowerFloorError{Installed: old, Version: req.Version}
		}
	}
	rec := InstallRecord{
		Version:   req.Version,
		Path:      path,
		SHA256:    sum,
		AppliedAt: time.Now().UTC().Truncate(time.Second),
		Source:    req.Source,
	}
	return rec, writeInstallRecord(home, rec)
}

// RestoreInstallation writes back the record of an installation that is in
// place again, with its source and date. The next update builds on it.
func RestoreInstallation(home string, rec InstallRecord) error {
	if err := recordInPlace(rec, Build{}); err != nil {
		return err
	}
	return writeInstallRecord(home, rec)
}

func writeInstallRecord(home string, rec InstallRecord) error {
	dir := platform.RunDir(home)
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".installed-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := platform.SetOwnerOnlyACL(tmpPath, false); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, InstallRecordPath(home)); err != nil {
		return err
	}
	ok = true
	return nil
}

// FloorError is the refusal of an older release to start its daemon while a
// newer GRAI is installed.
type FloorError struct {
	Self      string // this binary's version
	Installed InstallRecord
}

func (e *FloorError) Error() string {
	return fmt.Sprintf("GRAI %s will not start its daemon: GRAI %s is installed at %s%s. Update this copy with grai clients refresh, or go back on purpose with grai update --apply --version v%s --allow-downgrade.",
		e.Self, e.Installed.Version, e.Installed.Path, e.Installed.since(), e.Self)
}

// FloorCheck is what CheckFloor found.
type FloorCheck struct {
	// Record is the installation record, when GRAI could read one.
	Record *InstallRecord
	// Refusal is a *FloorError when this binary is an older release than
	// the installed one: it must not start its daemon.
	Refusal error
	// Warning says why GRAI ignored the record (S-7): it cannot be read, or
	// its CLI is missing or has changed. It is for the person (status,
	// doctor), never for the model.
	Warning string
}

// CheckFloor decides whether self may start its daemon. Builds outside the
// floor (ReleaseBuild) always may. A record that does not describe a CLI
// that is still in place fails open with a warning.
func CheckFloor(home string, self Build) FloorCheck {
	if !ReleaseBuild(self.Version, self.Commit) {
		return FloorCheck{}
	}
	rec, err := ReadInstallRecord(home)
	if errors.Is(err, os.ErrNotExist) {
		return FloorCheck{}
	}
	if err != nil {
		return FloorCheck{Warning: "GRAI ignores its installation record: " + err.Error() + "."}
	}
	check := FloorCheck{Record: &rec}
	if CompareSemver(self.Version, rec.Version) >= 0 {
		return check
	}
	if err := recordInPlace(rec, self); err != nil {
		check.Warning = staleRecordWarning(rec, err)
		return check
	}
	check.Refusal = &FloorError{Self: self.Version, Installed: rec}
	return check
}

func staleRecordWarning(rec InstallRecord, why error) string {
	return fmt.Sprintf("GRAI ignores its installation record, which names GRAI %s: %v. Run grai clients refresh with the GRAI you use to record it again.", rec.Version, why)
}

// InstallStatus describes the installation record for grai status and
// grai doctor.
type InstallStatus struct {
	Record *InstallRecord `json:"record,omitempty"`
	// InPlace means the recorded CLI still has the recorded bytes.
	InPlace bool `json:"inPlace"`
	// Problem says why GRAI ignores the record, when it does.
	Problem string `json:"problem,omitempty"`
}

// InspectInstallation reads the record and checks its CLI, for status and
// doctor. A missing record has no problem.
func InspectInstallation(home string) InstallStatus {
	rec, err := ReadInstallRecord(home)
	if errors.Is(err, os.ErrNotExist) {
		return InstallStatus{}
	}
	if err != nil {
		return InstallStatus{Problem: "GRAI ignores its installation record: " + err.Error() + "."}
	}
	st := InstallStatus{Record: &rec}
	if err := recordInPlace(rec, Build{}); err != nil {
		st.Problem = staleRecordWarning(rec, err)
		return st
	}
	st.InPlace = true
	return st
}
