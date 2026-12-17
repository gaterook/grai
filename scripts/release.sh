#!/usr/bin/env bash
set -euo pipefail

export COPYFILE_DISABLE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist/release"
VERSION="${VERSION:-0.6.0}"
VERSION="${VERSION#v}"
COMMIT="${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo "dev")}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
BASE_URL="${RELEASE_BASE_URL:-https://github.com/gaterook/grai/releases/download/v${VERSION}}"

GO_BIN="${GO_BIN:-$(command -v go || echo /opt/homebrew/bin/go)}"

rm -rf "$OUT"
mkdir -p "$OUT/stage"

TARGETS=(
  "darwin arm64"
  "darwin amd64"
  "linux amd64"
  "linux arm64"
  "windows amd64"
  "windows arm64"
)

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

echo "==> Cross-compiling GRAI v${VERSION} for all 6 platforms (CGO_ENABLED=0)..."
ASSETS_JSON=""

for entry in "${TARGETS[@]}"; do
  read -r GOOS GOARCH <<<"$entry"
  EXT=""
  [[ "$GOOS" == "windows" ]] && EXT=".exe"
  BIN_NAME="grai${EXT}"
  STAGE_DIR="$OUT/stage/${GOOS}_${GOARCH}"
  mkdir -p "$STAGE_DIR"

  echo "  -> ${GOOS}/${GOARCH}"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" "$GO_BIN" build \
    -trimpath \
    -ldflags "-s -w -X github.com/gaterook/grai/internal/version.Version=$VERSION -X github.com/gaterook/grai/internal/version.Commit=$COMMIT -X github.com/gaterook/grai/internal/version.BuildDate=$BUILD_DATE" \
    -o "$STAGE_DIR/$BIN_NAME" \
    "$ROOT/cmd/grai"

  if [[ "$GOOS" == "windows" ]]; then
    ARCHIVE="grai-${VERSION}-${GOOS}-${GOARCH}.zip"
    (cd "$STAGE_DIR" && zip -q -X "$OUT/$ARCHIVE" "$BIN_NAME")
  else
    chmod 0755 "$STAGE_DIR/$BIN_NAME"
    ARCHIVE="grai-${VERSION}-${GOOS}-${GOARCH}.tar.gz"
    tar -C "$STAGE_DIR" -czf "$OUT/$ARCHIVE" "$BIN_NAME"
  fi

  # Also build per-platform Claude Desktop .mcpb bundle
  MCPB="grai-${VERSION}-${GOOS}-${GOARCH}.mcpb"
  MCPB_DIR="$STAGE_DIR/mcpb"
  mkdir -p "$MCPB_DIR/server"
  cp "$STAGE_DIR/$BIN_NAME" "$MCPB_DIR/server/$BIN_NAME"
  [[ "$GOOS" != "windows" ]] && chmod 0755 "$MCPB_DIR/server/$BIN_NAME"
  python3 - "$ROOT/packaging/claude-desktop/manifest.json" "$MCPB_DIR/manifest.json" "$VERSION" "$BIN_NAME" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    doc = json.load(f)
doc["version"] = sys.argv[3]
doc["compatibility"] = {"platforms": ["darwin", "linux", "win32"]}
doc["server"] = {
    "type": "binary",
    "entry_point": "server/" + sys.argv[4],
    "mcp_config": {
        "command": "${__dirname}/server/" + sys.argv[4],
        "args": ["mcp", "--client", "claude-desktop"],
    },
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
  (cd "$MCPB_DIR" && zip -q -r -X "$OUT/$MCPB" manifest.json "server/$BIN_NAME")

  SHA="$(sha256_of "$OUT/$ARCHIVE")"
  SIZE="$(wc -c < "$OUT/$ARCHIVE" | tr -d ' ')"
  echo "${SHA}  ${ARCHIVE}" >> "$OUT/checksums.txt"
  MCPB_SHA="$(sha256_of "$OUT/$MCPB")"
  echo "${MCPB_SHA}  ${MCPB}" >> "$OUT/checksums.txt"

  [[ -n "$ASSETS_JSON" ]] && ASSETS_JSON+=","
  ASSETS_JSON+=$(cat <<JSON
    {
      "os": "${GOOS}",
      "arch": "${GOARCH}",
      "name": "${ARCHIVE}",
      "url": "${BASE_URL}/${ARCHIVE}",
      "sha256": "${SHA}",
      "size": ${SIZE}
    }
JSON
)
done

RUNTIME_JSON=""
PLUGIN_HOST_JAR="$ROOT/jvm/plugin-host/target/plugin-host.jar"
if [[ -f "$PLUGIN_HOST_JAR" ]]; then
  echo "==> Packaging portable JVM connector runtime archives..."
  RT_STAGE="$OUT/stage/runtime-pkg"
  mkdir -p "$RT_STAGE/runtime/modules"
  cp "$PLUGIN_HOST_JAR" "$RT_STAGE/runtime/plugin-host.jar"

  MOD_COUNT=0
  for jar in "$ROOT"/jvm/modules/*/target/*.jar; do
    [[ -f "$jar" ]] || continue
    base="$(basename "$jar")"
    [[ "$base" == original-* ]] && continue
    cp "$jar" "$RT_STAGE/runtime/modules/$base"
    MOD_COUNT=$((MOD_COUNT + 1))
  done
  echo "  -> plugin-host.jar + ${MOD_COUNT} connector module JARs"

  RT_TAR="grai-runtime-${VERSION}.tar.gz"
  RT_ZIP="grai-runtime-${VERSION}.zip"
  tar -C "$RT_STAGE" -czf "$OUT/$RT_TAR" runtime
  (cd "$RT_STAGE" && zip -q -r -X "$OUT/$RT_ZIP" runtime)

  RT_TAR_SHA="$(sha256_of "$OUT/$RT_TAR")"
  RT_TAR_SIZE="$(wc -c < "$OUT/$RT_TAR" | tr -d ' ')"
  RT_ZIP_SHA="$(sha256_of "$OUT/$RT_ZIP")"
  RT_ZIP_SIZE="$(wc -c < "$OUT/$RT_ZIP" | tr -d ' ')"
  echo "${RT_TAR_SHA}  ${RT_TAR}" >> "$OUT/checksums.txt"
  echo "${RT_ZIP_SHA}  ${RT_ZIP}" >> "$OUT/checksums.txt"

  RUNTIME_JSON=$(cat <<JSON
,
  "runtime": {
    "modules": ${MOD_COUNT},
    "tarGz": {
      "name": "${RT_TAR}",
      "url": "${BASE_URL}/${RT_TAR}",
      "sha256": "${RT_TAR_SHA}",
      "size": ${RT_TAR_SIZE}
    },
    "zip": {
      "name": "${RT_ZIP}",
      "url": "${BASE_URL}/${RT_ZIP}",
      "sha256": "${RT_ZIP_SHA}",
      "size": ${RT_ZIP_SIZE}
    }
  }
JSON
)
else
  echo "==> Note: $PLUGIN_HOST_JAR not found; skipping grai-runtime archives."
fi

cat > "$OUT/manifest.json" <<JSON
{
  "version": "${VERSION}",
  "releasedAt": "${BUILD_DATE}",
  "assets": [
${ASSETS_JSON}
  ]${RUNTIME_JSON}
}
JSON

rm -rf "$OUT/stage"
echo "==> Release artifacts ready in $OUT:"
ls -lh "$OUT"
