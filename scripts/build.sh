#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
if (( $# > 1 )) || [[ -n "${1:-}" && "$1" != --mcpb ]]; then
  echo "Usage: bash scripts/build.sh [--mcpb]" >&2
  exit 2
fi
VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo "0.6.0")}"
VERSION="${VERSION#v}"
# Convert git-describe post-tag suffixes (e.g. 0.6.0-2-gf3c5cca[-dirty] or 0.6.0-dirty)
# into valid SemVer 2.0.0 build metadata (+2.gf3c5cca) so builds ahead of a tag are never
# treated as pre-releases older than that tag.
if [[ "$VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-([0-9]+)-g([0-9a-f]+)(-dirty)?$ ]]; then
  base="${BASH_REMATCH[1]}"
  ahead="${BASH_REMATCH[3]}"
  hash="${BASH_REMATCH[4]}"
  dirty="${BASH_REMATCH[5]}"
  if [[ -n "$dirty" ]]; then
    VERSION="${base}+${ahead}.g${hash}.dirty"
  else
    VERSION="${base}+${ahead}.g${hash}"
  fi
elif [[ "$VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-dirty$ ]]; then
  VERSION="${BASH_REMATCH[1]}+dirty"
fi
COMMIT="${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo "dev")}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

GO_BIN="${GO_BIN:-$(command -v go || echo /opt/homebrew/bin/go)}"

if [[ -z "${CGO_ENABLED:-}" ]]; then
  if [[ "$(uname -s)" == "Darwin" ]] && command -v clang >/dev/null 2>&1; then
    CGO_ENABLED=1
  else
    CGO_ENABLED=0
  fi
fi

cd "$ROOT"
OS="$("$GO_BIN" env GOHOSTOS)"
ARCH="${GRAI_TARGET_ARCH:-$("$GO_BIN" env GOHOSTARCH)}"
EXE=grai
[[ "$OS" == windows ]] && EXE=grai.exe
if [[ ! "$VERSION" =~ ^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$ || ! "$ARCH" =~ ^(amd64|arm64)$ ]]; then
  echo "Invalid CLI version or target architecture" >&2
  exit 1
fi
# An Intel build on Apple silicon runs the Go build tools under Rosetta 2, so
# the cgo DuckDB worker is compiled and validated as on an Intel Mac.
if [[ "$OS" == darwin && "$ARCH" == amd64 && "$("$GO_BIN" env GOHOSTARCH)" == arm64 ]]; then
  if ! /usr/bin/arch -x86_64 /usr/bin/true 2>/dev/null; then
    echo "An amd64 build on Apple silicon needs Rosetta 2: softwareupdate --install-rosetta" >&2
    exit 1
  fi
  export GOARCH=amd64
  echo "==> Running the Go build tools under Rosetta 2 for darwin/amd64..."
fi
if [[ "${GRAI_CONNECTOR_BUILD:-go}" != go ]]; then
  echo "Only the Go distribution is supported. Use scripts/check-go-connectors.sh for the JVM comparison." >&2
  exit 1
fi
# A local extension edit can reuse the last matching release index. The
# embedded hashes still refer to the original connector build and version.
if [[ "${1:-}" == --mcpb && -f "$DIST/packages/overlay.json" ]] &&
   cached="$("$GO_BIN" run -overlay "$DIST/packages/overlay.json" ./scripts/package-cli -arch "$ARCH" -index-version)"; then
  VERSION="$cached"
  echo "==> Reusing connector packages for $OS/$ARCH ($VERSION)..."
else
  if [[ "${SKIP_JVM:-0}" != 1 ]]; then
    source "$ROOT/scripts/jvm-tools.sh"
    echo "==> Building plugin-host, H2 and Microsoft Access..."
    (cd "$ROOT/jvm" && "$MVN_BIN" -q -pl plugin-host,modules/h2,modules/msaccess -am -DskipTests package)
    mkdir -p "$DIST/runtime/modules"
    cp "$ROOT/jvm/plugin-host/target/plugin-host.jar" "$DIST/runtime/plugin-host.jar"
    # Clear modules from earlier builds, including the former all-JVM layout.
    rm -f "$DIST/runtime/modules/"*.jar
    for module in h2 msaccess; do
      cp "$ROOT/jvm/modules/$module/target/$module-"*.jar "$DIST/runtime/modules/"
    done
  fi

  echo "==> Preparing the CLI connector index for $OS/$ARCH..."
  "$GO_BIN" run ./cmd/grai-pack -runtime "$DIST/runtime" -out "$DIST/packages" -version "$VERSION" -target "$OS-$ARCH"
fi

echo "==> Building GRAI CLI (CGO_ENABLED=${CGO_ENABLED})..."
LDFLAGS="-s -w -X github.com/gaterook/grai/internal/version.Version=$VERSION -X github.com/gaterook/grai/internal/version.Commit=$COMMIT -X github.com/gaterook/grai/internal/version.BuildDate=$BUILD_DATE"
GOARCH="$ARCH" CGO_ENABLED="$CGO_ENABLED" "$GO_BIN" build \
  -overlay "$DIST/packages/overlay.json" -trimpath -ldflags "$LDFLAGS" \
  -o "$DIST/$EXE" ./cmd/grai

echo "==> Packaging the CLI installer archive and Claude Desktop extension..."
"$GO_BIN" run -overlay "$DIST/packages/overlay.json" -ldflags "$LDFLAGS" ./scripts/package-cli -arch "$ARCH"
ls -lh "$DIST/cli/"* "$DIST/grai.mcpb"
