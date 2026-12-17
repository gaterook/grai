#!/bin/sh
# GRAI installer for macOS and Linux (POSIX sh).
# Downloads the GRAI binary archive and portable JVM connector runtime from
# GitHub Releases, verifies SHA-256 checksums against checksums.txt, installs
# `grai` into ~/.local/bin/grai and runtime JARs into ~/.grai/runtime/.
set -eu

GRAI_REPO="${GRAI_REPO:-gaterook/grai}"
GRAI_VERSION="${GRAI_VERSION:-}"
GRAI_BIN_DIR="${GRAI_BIN_DIR:-$HOME/.local/bin}"
GRAI_HOME="${GRAI_HOME:-$HOME/.grai}"
GRAI_SKIP_RUNTIME="${GRAI_SKIP_RUNTIME:-0}"

usage() {
  cat <<'EOF'
Install GRAI (GateRook AI Development Kit) on macOS or Linux.

Usage:
  install.sh [options]

Options:
  --version <ver>   Release version to install (e.g. v0.6.0 or 0.6.0). Defaults to latest release.
  --bin-dir <dir>   Target directory for the `grai` binary (default: ~/.local/bin).
  --home <dir>      Target GRAI home for runtime JARs (default: $GRAI_HOME or ~/.grai).
  --no-runtime      Skip downloading JVM connector runtime JARs (~/.grai/runtime/).
  --repo <o/r>      GitHub repository slug (default: gaterook/grai).
  -h, --help        Show this help text.

Environment variables:
  GRAI_VERSION, GRAI_BIN_DIR, GRAI_HOME, GRAI_SKIP_RUNTIME=1, GRAI_REPO
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a value" >&2; exit 1; }
      GRAI_VERSION="$2"
      shift 2
      ;;
    --bin-dir)
      [ "$#" -ge 2 ] || { echo "ERROR: --bin-dir requires a value" >&2; exit 1; }
      GRAI_BIN_DIR="$2"
      shift 2
      ;;
    --home)
      [ "$#" -ge 2 ] || { echo "ERROR: --home requires a value" >&2; exit 1; }
      GRAI_HOME="$2"
      shift 2
      ;;
    --no-runtime)
      GRAI_SKIP_RUNTIME=1
      shift
      ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "ERROR: --repo requires a value" >&2; exit 1; }
      GRAI_REPO="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --retry-delay 1 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    fail "Either curl or wget is required to download GRAI."
  fi
}

resolve_latest_version() {
  latest_url="https://github.com/${GRAI_REPO}/releases/latest"
  tag=""
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
    case "$final_url" in
      */releases/tag/*)
        tag="${final_url##*/releases/tag/}"
        ;;
    esac
    if [ -z "$tag" ]; then
      tag="$(curl -fsSL "https://api.github.com/repos/${GRAI_REPO}/releases/latest" 2>/dev/null \
        | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    fi
  elif command -v wget >/dev/null 2>&1; then
    tag="$(wget -qO- "https://api.github.com/repos/${GRAI_REPO}/releases/latest" 2>/dev/null \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  else
    fail "Either curl or wget is required to resolve the latest GRAI release."
  fi
  [ -n "$tag" ] || fail "Could not determine latest release version for ${GRAI_REPO}. Pass --version v0.6.0 explicitly."
  printf '%s' "$tag"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
  else
    fail "No SHA-256 tool found (need sha256sum, shasum, or openssl)."
  fi
}

verify_checksum() {
  checksums_file="$1"
  archive_path="$2"
  archive_name="$3"

  expected="$(awk -v name="$archive_name" '
    NF >= 2 {
      f = $2
      sub(/^\*/, "", f)
      if (f == name) {
        print tolower($1)
        exit
      }
    }
  ' "$checksums_file")"

  [ -n "$expected" ] || fail "Missing SHA-256 entry for ${archive_name} in checksums.txt"
  actual="$(sha256_file "$archive_path")"
  if [ "$actual" != "$expected" ]; then
    fail "SHA-256 mismatch for ${archive_name}: got ${actual}, expected ${expected}"
  fi
  echo "  ✓ Verified SHA-256 for ${archive_name}"
}

need_cmd tar
need_cmd awk
need_cmd uname

OS_RAW="$(uname -s)"
case "$OS_RAW" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  *)      fail "Unsupported OS '${OS_RAW}'. For Windows, use scripts/install.ps1." ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)             fail "Unsupported CPU architecture '${ARCH_RAW}' (supported: amd64, arm64)." ;;
esac

if [ -z "$GRAI_VERSION" ]; then
  GRAI_VERSION="$(resolve_latest_version)"
fi
VER="${GRAI_VERSION#v}"
TAG="v${VER}"
BASE_URL="${GRAI_BASE_URL:-https://github.com/${GRAI_REPO}/releases/download/${TAG}}"

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/grai-install.XXXXXX")"
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM

BIN_ARCHIVE="grai-${VER}-${OS}-${ARCH}.tar.gz"
RUNTIME_ARCHIVE="grai-runtime-${VER}.tar.gz"

echo "==> Installing GRAI ${TAG} (${OS}/${ARCH}) from ${GRAI_REPO}"
echo "  -> Downloading checksums.txt..."
download_file "${BASE_URL}/checksums.txt" "${TMPDIR_WORK}/checksums.txt"

echo "  -> Downloading ${BIN_ARCHIVE}..."
download_file "${BASE_URL}/${BIN_ARCHIVE}" "${TMPDIR_WORK}/${BIN_ARCHIVE}"
verify_checksum "${TMPDIR_WORK}/checksums.txt" "${TMPDIR_WORK}/${BIN_ARCHIVE}" "${BIN_ARCHIVE}"

mkdir -p "$GRAI_BIN_DIR"
mkdir -p "${TMPDIR_WORK}/bin-extract"
tar -xzf "${TMPDIR_WORK}/${BIN_ARCHIVE}" -C "${TMPDIR_WORK}/bin-extract"
[ -f "${TMPDIR_WORK}/bin-extract/grai" ] || fail "Archive ${BIN_ARCHIVE} did not contain expected 'grai' binary."

TMP_BIN="${GRAI_BIN_DIR}/.grai.tmp.$$"
cp "${TMPDIR_WORK}/bin-extract/grai" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "${GRAI_BIN_DIR}/grai"
echo "  ✓ Installed binary: ${GRAI_BIN_DIR}/grai"

if [ "$GRAI_SKIP_RUNTIME" != "1" ]; then
  echo "  -> Downloading ${RUNTIME_ARCHIVE}..."
  download_file "${BASE_URL}/${RUNTIME_ARCHIVE}" "${TMPDIR_WORK}/${RUNTIME_ARCHIVE}"
  verify_checksum "${TMPDIR_WORK}/checksums.txt" "${TMPDIR_WORK}/${RUNTIME_ARCHIVE}" "${RUNTIME_ARCHIVE}"

  mkdir -p "$GRAI_HOME"
  chmod 0700 "$GRAI_HOME"
  mkdir -p "${TMPDIR_WORK}/rt-extract"
  tar -xzf "${TMPDIR_WORK}/${RUNTIME_ARCHIVE}" -C "${TMPDIR_WORK}/rt-extract"
  [ -f "${TMPDIR_WORK}/rt-extract/runtime/plugin-host.jar" ] || fail "Runtime archive missing runtime/plugin-host.jar."

  mkdir -p "${GRAI_HOME}/runtime/modules"
  chmod 0700 "${GRAI_HOME}/runtime" "${GRAI_HOME}/runtime/modules"

  cp "${TMPDIR_WORK}/rt-extract/runtime/plugin-host.jar" "${GRAI_HOME}/runtime/.plugin-host.jar.tmp.$$"
  chmod 0644 "${GRAI_HOME}/runtime/.plugin-host.jar.tmp.$$"
  mv -f "${GRAI_HOME}/runtime/.plugin-host.jar.tmp.$$" "${GRAI_HOME}/runtime/plugin-host.jar"

  # Replace connector module JARs cleanly so stale versions are removed.
  rm -f "${GRAI_HOME}/runtime/modules"/*.jar
  MOD_COUNT=0
  for jar in "${TMPDIR_WORK}/rt-extract/runtime/modules"/*.jar; do
    [ -f "$jar" ] || continue
    cp "$jar" "${GRAI_HOME}/runtime/modules/$(basename "$jar")"
    chmod 0644 "${GRAI_HOME}/runtime/modules/$(basename "$jar")"
    MOD_COUNT=$((MOD_COUNT + 1))
  done
  echo "  ✓ Installed JVM connector runtime: ${GRAI_HOME}/runtime/ (plugin-host.jar + ${MOD_COUNT} modules)"
fi

echo ""
"${GRAI_BIN_DIR}/grai" version

case ":${PATH}:" in
  *":${GRAI_BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "NOTE: ${GRAI_BIN_DIR} is not currently in your PATH. Add it to your shell profile:"
    echo "  export PATH=\"${GRAI_BIN_DIR}:\$PATH\""
    ;;
esac

if ! command -v java >/dev/null 2>&1; then
  echo ""
  echo "NOTE: Java 25+ was not detected on PATH. Native Go / MCP features work immediately;"
  echo "      install Java 25 (e.g. Amazon Corretto 25 or Temurin 25) to run JVM connectors."
fi

cat <<'EOF'

Next steps — connect your AI client(s):
  grai clients connect codex            # Codex plugin marketplace (or add --mode toml)
  grai clients connect claude-desktop   # Builds & opens grai.mcpb (or add --config-json)
  grai clients connect claude-code      # Claude Code local plugin marketplace
  grai clients connect cursor           # Merges into ~/.cursor/mcp.json
  grai doctor                           # Verify vault, permissions, Java 25+, and runtime JARs
EOF
