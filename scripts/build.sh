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

java_major() {
  local java_bin="$1"
  [[ -x "$java_bin" ]] || return 1
  local raw
  raw="$("$java_bin" -version 2>&1 | awk -F'"' '/version/{print $2; exit}')"
  [[ -n "$raw" ]] || return 1
  if [[ "$raw" == 1.* ]]; then
    echo "${raw#1.}" | cut -d. -f1
  else
    echo "$raw" | cut -d. -f1 | cut -d- -f1
  fi
}

mvn_is_39_plus() {
  local bin="$1"
  [[ -x "$bin" ]] || return 1
  local ver major minor
  ver="$("$bin" -v 2>/dev/null | awk '/Apache Maven/{print $3; exit}')"
  [[ -n "$ver" ]] || return 1
  IFS='.' read -r major minor _ <<<"$ver"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  (( major > 3 || (major == 3 && minor >= 9) ))
}

if [[ "${SKIP_JVM:-0}" != "1" ]]; then
  CURRENT_JAVA_MAJOR=""
  if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
    CURRENT_JAVA_MAJOR="$(java_major "$JAVA_HOME/bin/java" || true)"
  fi
  if [[ -z "$CURRENT_JAVA_MAJOR" || ! "$CURRENT_JAVA_MAJOR" =~ ^[0-9]+$ || "$CURRENT_JAVA_MAJOR" -lt 25 ]]; then
    if [[ -x /usr/libexec/java_home ]]; then
      DETECTED_JAVA_HOME="$(/usr/libexec/java_home -v 25 2>/dev/null || /usr/libexec/java_home -v 25+ 2>/dev/null || true)"
      if [[ -n "$DETECTED_JAVA_HOME" ]]; then
        export JAVA_HOME="$DETECTED_JAVA_HOME"
        export PATH="$JAVA_HOME/bin:$PATH"
      fi
    fi
  fi

  if [[ -z "${MVN_BIN:-}" ]]; then
    CANDIDATES=()
    if PATH_MVN="$(command -v mvn 2>/dev/null)"; then
      CANDIDATES+=("$PATH_MVN")
    fi
    CANDIDATES+=(
      "$HOME/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
      "/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
    )
    if [[ -d "$HOME/.m2/wrapper/dists" ]]; then
      while IFS= read -r wrapper_mvn; do
        [[ -n "$wrapper_mvn" ]] && CANDIDATES+=("$wrapper_mvn")
      done < <(find "$HOME/.m2/wrapper/dists" -maxdepth 5 -path "*apache-maven-3.9*" -name mvn -type f 2>/dev/null | sort -r)
    fi

    for cand in "${CANDIDATES[@]}"; do
      if mvn_is_39_plus "$cand"; then
        MVN_BIN="$cand"
        break
      fi
    done

    if [[ -z "${MVN_BIN:-}" ]]; then
      echo "ERROR: Maven >= 3.9 is required to build JVM connector modules (set MVN_BIN or install Maven 3.9+)." >&2
      exit 1
    fi
  fi
fi

mkdir -p "$DIST/runtime/modules"

if [[ -z "${CGO_ENABLED:-}" ]]; then
  if [[ "$(uname -s)" == "Darwin" ]] && command -v clang >/dev/null 2>&1; then
    CGO_ENABLED=1
  else
    CGO_ENABLED=0
  fi
fi

cd "$ROOT"
overlay=()
if [[ "${SKIP_JVM:-0}" == "1" && "${GRAI_CONNECTOR_BUILD:-jvm}" == "go" ]]; then
  echo "The Go profile needs the original contracts and the H2 and Access JARs." >&2
  exit 1
fi
if [[ "${SKIP_JVM:-0}" != "1" ]]; then
  echo "==> Building JVM plugin-host and connector module JARs..."
  (cd "$ROOT/jvm" && "$MVN_BIN" -q -DskipTests package)
  cp "$ROOT/jvm/plugin-host/target/plugin-host.jar" "$DIST/runtime/plugin-host.jar"
  # Only ship artifacts from the current build.
  rm -f "$DIST/runtime/modules/"*.jar
  for jar in "$ROOT"/jvm/modules/*/target/*.jar; do
    [[ -f "$jar" ]] || continue
    base="$(basename "$jar")"
    [[ "$base" == original-* ]] && continue
    cp "$jar" "$DIST/runtime/modules/$base"
  done

  rm -f "$DIST/packages/"grai-runtime-*.gz
  case "${GRAI_CONNECTOR_BUILD:-jvm}" in
    go)
      echo "==> Building the Go migration candidate for the current platform..."
      "$GO_BIN" run ./cmd/grai-pack -runtime "$DIST/runtime" -out "$DIST/packages" \
        -candidate-types all -version "$VERSION"
      ;;
    jvm)
      echo "==> Building the separate read-only Go SQL pilot..."
      ext=""
      if [[ "$("$GO_BIN" env GOOS)" == windows ]]; then ext=".exe"; fi
      (cd workers/sql && CGO_ENABLED=0 GOWORK=off "$GO_BIN" build -trimpath -ldflags "-s -w" -o "$DIST/grai-sql$ext" .)
      "$GO_BIN" run ./cmd/grai-pack -runtime "$DIST/runtime" -out "$DIST/packages" \
        -worker "$DIST/grai-sql$ext" -version "$VERSION"
      ;;
    *) echo "GRAI_CONNECTOR_BUILD must be jvm or go." >&2; exit 1 ;;
  esac
  overlay=(-overlay "$DIST/packages/overlay.json")
fi

echo "==> Building GRAI binary (CGO_ENABLED=${CGO_ENABLED})..."
CGO_ENABLED="$CGO_ENABLED" "$GO_BIN" build \
  ${overlay[@]+"${overlay[@]}"} -trimpath \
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
