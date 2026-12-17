#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo "1.0.0")}"
VERSION="${VERSION#v}"
COMMIT="${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo "dev")}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

GO_BIN="${GO_BIN:-$(command -v go || echo /opt/homebrew/bin/go)}"
if [[ -z "${MVN_BIN:-}" ]]; then
  if command -v mvn >/dev/null 2>&1; then
    MVN_BIN="$(command -v mvn)"
  elif [[ -x "$HOME/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn" ]]; then
    MVN_BIN="$HOME/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
  elif [[ -x "/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn" ]]; then
    MVN_BIN="/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
  else
    MVN_BIN="mvn"
  fi
fi

mkdir -p "$DIST/runtime/modules"

echo "==> Building pure-Go GRAI binary (CGO_ENABLED=0)..."
CGO_ENABLED=0 "$GO_BIN" build \
  -trimpath \
  -ldflags "-s -w -X github.com/gaterook/grai/internal/version.Version=$VERSION -X github.com/gaterook/grai/internal/version.Commit=$COMMIT -X github.com/gaterook/grai/internal/version.BuildDate=$BUILD_DATE" \
  -o "$DIST/grai" \
  "$ROOT/cmd/grai"

if [[ "${SKIP_JVM:-0}" != "1" ]]; then
  echo "==> Building JVM plugin-host and connector module JARs..."
  (cd "$ROOT/jvm" && "$MVN_BIN" -q -DskipTests package)
fi

if [[ -f "$ROOT/jvm/plugin-host/target/plugin-host.jar" ]]; then
  cp "$ROOT/jvm/plugin-host/target/plugin-host.jar" "$DIST/runtime/plugin-host.jar"
fi
for jar in "$ROOT"/jvm/modules/*/target/*.jar; do
  [[ -f "$jar" ]] || continue
  base="$(basename "$jar")"
  [[ "$base" == original-* ]] && continue
  cp "$jar" "$DIST/runtime/modules/$base"
done

echo "==> Staging Codex, Claude Code, and Claude Desktop (.mcpb) packages..."
"$DIST/grai" clients connect codex --output "$DIST/codex" --no-cli --no-open >/dev/null
"$DIST/grai" clients connect claude-code --output "$DIST/claude-code" --no-cli --no-open >/dev/null
"$DIST/grai" clients connect claude-desktop --output "$DIST/grai.mcpb" --no-open >/dev/null

echo "==> Done! Artifacts in $DIST:"
ls -lh "$DIST/grai" "$DIST/grai.mcpb"
echo "    Runtime JARs: $(ls -1 "$DIST/runtime/modules"/*.jar 2>/dev/null | wc -l | tr -d ' ') modules"
