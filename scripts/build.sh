#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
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
if [[ "${GRAI_CONNECTOR_BUILD:-go}" != go ]]; then
  echo "Only the Go distribution is supported. Use scripts/check-go-connectors.sh for the JVM comparison." >&2
  exit 1
fi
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

echo "==> Building Go connectors and packaging the two JDBC drivers..."
"$GO_BIN" run ./cmd/grai-pack -runtime "$DIST/runtime" -out "$DIST/packages" -version "$VERSION"

echo "==> Building GRAI binary (CGO_ENABLED=${CGO_ENABLED})..."
CGO_ENABLED="$CGO_ENABLED" "$GO_BIN" build \
  -overlay "$DIST/packages/overlay.json" -trimpath \
  -ldflags "-s -w -X github.com/gaterook/grai/internal/version.Version=$VERSION -X github.com/gaterook/grai/internal/version.Commit=$COMMIT -X github.com/gaterook/grai/internal/version.BuildDate=$BUILD_DATE" \
  -o "$DIST/grai" \
  "$ROOT/cmd/grai"
# Client bundle creation must not write a full runtime into the builder's home.
stage_home="$(mktemp -d)"
trap 'rm -rf "$stage_home"' EXIT
export GRAI_HOME="$stage_home"

echo "==> Staging Codex, Claude Code, and Claude Desktop (.mcpb) packages..."
"$DIST/grai" clients connect codex --output "$DIST/codex" --no-cli --no-open >/dev/null
"$DIST/grai" clients connect claude-code --output "$DIST/claude-code" --no-cli --no-open >/dev/null
"$DIST/grai" clients connect claude-desktop --output "$DIST/grai.mcpb" --no-open >/dev/null

echo "==> Done! Artifacts in $DIST:"
ls -lh "$DIST/grai" "$DIST/grai.mcpb"
echo "    Runtime JARs: $(ls -1 "$DIST/runtime/modules"/*.jar 2>/dev/null | wc -l | tr -d ' ') modules"
