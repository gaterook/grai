package packages

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/platform"
)

// Keep these Azul Zulu Community JRE names and pins together with the legacy
// installer pins. No network lookup is needed to authenticate a cached JRE.
const javaPrefix = "zulu25.38.201-ca-jre25.0.5.1-"

var javaPins = map[string]string{
	"macosx_x64":         "f108d12af15002038c45b892a3615580b946deba911f57346fa66e15160e7f18",
	"macosx_aarch64":     "fd5472b22068508afa656ac46da8ea984e180500882dfab8f9fe6253a2acd70e",
	"linux_x64":          "12277af4957cd249dc7aa50017ddde967a826fa48971b2411752fefe48e5ca8b",
	"linux_aarch64":      "164c7293bc17dcd21e56f84778cacfe57501a66c7ad3265b7f9f36c4cd9ec1e0",
	"linux_musl_x64":     "866e7af83b5cd6d0441ff48bb160c64737c05ef993743ab70d1bc185092fe5f9",
	"linux_musl_aarch64": "35fd9fa64d06c069a4a6bc5991a08db6fed0b738d3068ddaed5adaf26e2bf56f",
	"win_x64":            "6c2c84c1541ea2db58bf15387454b21911505ede8d02cfcb7afba2de680ae379",
	"win_aarch64":        "deab7c8838b0d50b82b5cafebcc53e41f55c2efea200c26f508a6c21a3c422d1",
}

func javaAsset(ctx context.Context) (Asset, error) {
	cpu := map[string]string{"amd64": "x64", "arm64": "aarch64"}[runtime.GOARCH]
	target, ext := runtime.GOOS, ".tar.gz"
	switch runtime.GOOS {
	case "windows":
		// A single prefetched JRE must also run DuckDB's x64 JNI library.
		target, ext, cpu = "win", ".zip", "x64"
	case "darwin":
		target = "macosx"
	case "linux":
		loader := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
		if _, err := os.Stat("/lib/ld-musl-" + loader + ".so.1"); err == nil && exec.CommandContext(ctx, "getconf", "GNU_LIBC_VERSION").Run() != nil {
			target = "linux_musl"
		}
	}
	key := target + "_" + cpu
	digest, ok := javaPins[key]
	if !ok {
		return Asset{}, fmt.Errorf("packages: no private JRE for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	return Asset{ID: "java-25", File: javaPrefix + key + ext, SHA256: digest}, nil
}

// PrefetchJava caches the pinned archive without extracting or starting it.
func PrefetchJava(ctx context.Context, home, javaBase string) error {
	return provisionJava(ctx, home, javaBase, "", "", false)
}

// EnsureJava makes a working Java 25+ available to gpp.LocateJava.
func EnsureJava(ctx context.Context, home, javaBase string) error {
	return provisionJava(ctx, home, javaBase, "", "", true)
}

func provisionJava(ctx context.Context, home, javaBase, module, explicitJava string, activate bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, _, err := gpp.LocateJavaFor(module, explicitJava, home); err == nil {
		return nil
	}
	a, err := javaAsset(ctx)
	if err != nil {
		return err
	}
	if javaBase == "" {
		javaBase = "https://cdn.azul.com/zulu/bin"
	}
	if !activate {
		return Prefetch(ctx, home, javaBase, a)
	}
	return activateJava(ctx, home, javaBase, a)
}

// Keep the Windows x64 runtime separate from a working Arm installation.
// It may still be in use by another module when DuckDB starts.
func privateJavaDir(a Asset) string {
	if a.File == javaPrefix+"win_x64.zip" && runtime.GOARCH == "arm64" {
		return "jre-x64"
	}
	return "jre"
}

func activateJava(ctx context.Context, home, javaBase string, a Asset) error {
	// Different CLI versions may pin different archives but install to the
	// same Java home. Serialize publishing that directory across processes.
	lock := Asset{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("grai/runtime/jre")))}
	return WithAssetLock(ctx, home, lock, func() error {
		// Remove what interrupted or earlier activations and installers left
		// behind; a failure here must not block Java.
		if root, err := os.OpenRoot(home); err == nil {
			_ = cleanupJavaLeftovers(root, staleJavaAge)
			root.Close()
		}
		if privateJavaReady(filepath.Join(platform.RuntimeDir(home), privateJavaDir(a)), a) {
			return nil
		}
		if err := Prefetch(ctx, home, javaBase, a); err != nil {
			return err
		}
		return installJava(ctx, home, a)
	})
}

// The locator also checks system installations. Only accept a usable
// launcher in this directory, even if a system Java just became available.
func privateJavaReady(dir string, a Asset) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	module := ""
	if a.File == javaPrefix+"win_x64.zip" {
		module = "duckdb"
	}
	bin, _, err := gpp.LocateJavaFor(module, abs, "")
	return err == nil && strings.HasPrefix(bin, abs+string(os.PathSeparator))
}

func installJava(ctx context.Context, home string, a Asset) error {
	dir := platform.RuntimeDir(home)
	if err := platform.EnsureOwnerDir(dir); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".jre-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := extractJava(ctx, ArchivePath(home, a), a.File, stage); err != nil {
		return fmt.Errorf("packages: unpack private JRE: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !privateJavaReady(stage, a) {
		return errors.New("packages: private JRE did not pass its Java 25+ version check")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(stage, jreMarker), nil, 0600); err != nil {
		return err
	}
	dst := filepath.Join(dir, privateJavaDir(a))
	backup := stage + ".backup"
	_, err = os.Lstat(dst)
	hadPrevious := err == nil
	if hadPrevious {
		if err := os.Rename(dst, backup); err != nil {
			return fmt.Errorf("packages: preserve existing JRE: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := publishJava(ctx, stage, dst); err != nil {
		if hadPrevious {
			err = errors.Join(err, os.Rename(backup, dst))
		}
		return fmt.Errorf("packages: activate private JRE: %w", err)
	}
	if hadPrevious {
		// GRAI's own earlier runtime is of no further use. One GRAI cannot
		// attribute to itself stays; KeptJavaRuntimes reports it.
		if err := removeGRAIJavaBackup(home, backup); err != nil {
			return fmt.Errorf("packages: remove the replaced private JRE: %w", err)
		}
	}
	return nil
}
