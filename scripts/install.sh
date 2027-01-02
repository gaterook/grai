#!/bin/sh
# GRAI installer for macOS and Linux (POSIX sh).
# Install the verified CLI first. Package-aware builds download connector archives
# and any required JRE in the background. Older builds use the full runtime below.
set -eu

# A repository named with --repo or GRAI_REPO is a custom source, even when
# it names GRAI's own repository.
GRAI_REPO_SET=0
[ -z "${GRAI_REPO:-}" ] || GRAI_REPO_SET=1
GRAI_REPO="${GRAI_REPO:-gaterook/grai}"
GRAI_VERSION="${GRAI_VERSION:-}"
GRAI_BIN_DIR="${GRAI_BIN_DIR:-$HOME/.local/bin}"
GRAI_HOME="${GRAI_HOME:-$HOME/.grai}"
GRAI_SKIP_RUNTIME="${GRAI_SKIP_RUNTIME:-0}"
# The file on GRAI's site that names the newest release, and the release this
# installer came with. The site may not name an older one.
GRAI_SITE_MANIFEST="https://grai.gaterook.com/update/manifest.json"
GRAI_LEAST_VERSION="0.7.7"

# >>> release-keys
# The keys GRAI trusts to sign checksums.txt: the same list as
# internal/updater/keys.go and install.ps1 (TestKeyListsMatch). Each key is a
# line "key <id>" followed by its PEM public key.
GRAI_RELEASE_KEYS='
key grai-2026
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAnxxgZzAR6vfpXAsjZOt9
aOARlFZufQI+9bHE23B35c2+ZtmdI4p05pu/QWwpzhGGz95ufCJLXCxxUwZOTS/Q
1r2FnCPJTb+QAiVX6LF1oxylijF+8yLxpHMmoPno//gXW+MOLMzxPnXTD5CVkuOB
h6q1ejQx9kUBnZwRyFV8eKDnV0q6DLOpfytF7HXzuGEtlVrzeEehYPCLHiHW1yL2
jVDMI71dj+p92wY/84xyxI16zNBVjjjp4knJtVAvmfzQ/hJR2HL5Ws09JG4syzMu
GhuNkAOl15F3V6M4YcM0dfqyy2NKIh2vAqasKNwLrwxFStpV2JseJKtdtOjA3r+z
dyYKqbtnjJHhCr1qhy+4Wwwe2VxH/i5OHvK51gc/Ix5lOufV8k3ozmeGiZtU6dCX
u1x5hrzXN4b8gon7iy0PnXvQhoAA3m6NAgx8uJsvgD6Po5o2fQuhi8eSPBhZjh8Z
I56nm6lAQqFvwfI4kdl9g5NskOlalAp2/KaS9jPn+lSpOAWEL2MMWW3Gu3UjJ9/E
WOjjwpDxKA9wFIMpomUsnKXrTLTZ/liorLqb0aK6d5COKQ1aUeHy39J8IQbw4VAH
l6dgo+8HToUAQA1hEdR2FU8nCknDFCd+I/hBTaANKmlZ+SweFUcBMPhduAf2dsA/
/5sJYnUB4uCQvstl4XTXWIUCAwEAAQ==
-----END PUBLIC KEY-----
'
# <<< release-keys

usage() {
  cat <<'EOF'
Install GRAI (GateRook AI Development Kit) on macOS or Linux.

Usage:
  install.sh [options]

Options:
  --version <ver>   Release version to install (e.g. v0.7.7 or 0.7.7). Defaults to latest release.
  --bin-dir <dir>   Target directory for the `grai` binary (default: ~/.local/bin).
  --home <dir>      Target GRAI home for packages and Java (default: $GRAI_HOME or ~/.grai).
  --no-runtime      Skip install-time connector downloads and Java setup.
  --repo <o/r>      GitHub repository slug (default: gaterook/grai).
  -h, --help        Show this help text.

Environment variables:
  GRAI_VERSION, GRAI_BIN_DIR, GRAI_HOME, GRAI_SKIP_RUNTIME=1, GRAI_REPO
  GRAI_BASE_URL, GRAI_JAVA_BASE_URL (optional release and JRE mirrors: https://,
  or http:// only for 127.0.0.1, localhost or [::1])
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
      GRAI_REPO_SET=1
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

CR="$(printf '\r')"
NL='
'

# loopback_authority HOST[:PORT] succeeds for 127.0.0.1, localhost or [::1]
# with an optional numeric port.
loopback_authority() {
  case "$1" in
    127.0.0.1|localhost|'[::1]') return 0 ;;
    127.0.0.1:*|localhost:*|'[::1]':*) ;;
    *) return 1 ;;
  esac
  case "${1##*:}" in
    ''|*[!0123456789]*) return 1 ;;
  esac
}

# url_authority URL prints the HOST[:PORT] part of an http(s) URL.
url_authority() {
  rest="${1#*://}"
  printf '%s' "${rest%%[/?#]*}"
}

is_loopback_http() {
  case "$1" in
    http://*) loopback_authority "$(url_authority "$1")" ;;
    *) return 1 ;;
  esac
}

# check_url NAME URL fails unless URL uses https, or http to a loopback
# host, and carries no user name, password or fragment.
check_url() {
  rule="$1 must use https:// (plain http is allowed only for 127.0.0.1, localhost or [::1])."
  case "$2" in
    https://*|http://*) ;;
    *) fail "$rule" ;;
  esac
  case "$2" in
    *[[:space:]]*|*'#'*) fail "$1 must be a URL without spaces or a #fragment." ;;
  esac
  authority="$(url_authority "$2")"
  case "$authority" in
    '') fail "$1 has no host." ;;
    *@*) fail "$1 must not include a user name or password." ;;
  esac
  case "$2" in
    http://*) loopback_authority "$authority" || fail "$rule" ;;
  esac
}

# check_repo OWNER/NAME: letters, digits, '_', '.' and '-' on each side.
check_repo() {
  rule="GRAI_REPO and --repo must be OWNER/NAME (letters, digits, '_', '.' and '-')."
  case "$1" in
    */*/*|/*|*/) fail "$rule" ;;
    */*) ;;
    *) fail "$rule" ;;
  esac
  case "$1" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-]*) fail "$rule" ;;
  esac
  case "/$1/" in
    */./*|*/../*) fail "$rule" ;;
  esac
}

# A release version: a digit, then letters, digits, '.', '+' or '-'.
check_version() {
  case "$1" in
    [0123456789]*) ;;
    *) fail "Invalid GRAI version '$2' (expected e.g. v0.7.7)." ;;
  esac
  case "$1" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.+-]*) fail "Invalid GRAI version '$2' (expected e.g. v0.7.7)." ;;
  esac
}

valid_key_id() {
  case "$1" in
    ''|[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) return 1 ;;
  esac
  [ "${#1}" -le 64 ]
}

# select_downloader picks curl, or GNU wget, which can refuse plain http.
# BusyBox wget may not check TLS certificates, so it is used only when the
# release signature is verified.
select_downloader() {
  if command -v curl >/dev/null 2>&1; then
    DOWNLOADER=curl
  elif command -v wget >/dev/null 2>&1; then
    if wget --version 2>/dev/null | grep -q 'GNU Wget'; then
      DOWNLOADER=wget
    else
      DOWNLOADER=busybox
    fi
  else
    fail "Either curl or wget is required to download GRAI."
  fi
}

# fetch URL DEST [SECONDS] downloads URL, once and within SECONDS when given.
# Only https is used, or http for a loopback URL, and a redirect may not leave https.
fetch() {
  case "$DOWNLOADER" in
    curl)
      proto='=https'
      if is_loopback_http "$1"; then proto='=http,https'; fi
      curl --proto "$proto" --proto-redir '=https' --tlsv1.2 --max-redirs 8 -fsSL --retry 3 --retry-delay 1 ${3:+--retry 0 --max-time "$3"} -o "$2" "$1"
      ;;
    wget)
      # --https-only covers recursive downloads only: check the redirects.
      if ! wget --https-only --secure-protocol=TLSv1_2 --max-redirect=8 -S -q ${3:+--tries=1 --timeout="$3"} -O "$2" "$1" 2>"$2.headers"; then
        rm -f "$2.headers"
        return 1
      fi
      if grep -qi '^[[:space:]]*location:[[:space:]]*http:' "$2.headers"; then
        rm -f "$2" "$2.headers"
        echo "ERROR: refused a redirect to plain http while downloading ${1%%\?*}" >&2
        return 1
      fi
      rm -f "$2.headers"
      ;;
    busybox)
      wget -q ${3:+-T "$3"} -O "$2" "$1"
      ;;
  esac
}

download_file() {
  fetch "$1" "$2" || fail "Could not download ${1%%\?*}."
}

# older_version A B succeeds when version A (X.Y.Z) is older than B.
older_version() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) {
      if (x[i] + 0 < y[i] + 0) exit 0
      if (x[i] + 0 > y[i] + 0) exit 1
    }
    exit 1
  }'
}

# site_version prints the version that GRAI's site names as the newest. It is
# only a hint: a published release X.Y.Z, not older than this installer or the
# installed GRAI. Its files come from GitHub, and the signature decides.
site_version() {
  if [ "$GRAI_REPO_SET" = 1 ] || [ -n "${GRAI_BASE_URL:-}" ]; then return 1; fi
  fetch "$GRAI_SITE_MANIFEST" "$TMPDIR_WORK/site.json" 30 2>/dev/null || return 1
  [ "$(($(wc -c < "$TMPDIR_WORK/site.json")))" -le 4194304 ] || return 1
  json_version='s/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
  found="$(sed -n "$json_version" "$TMPDIR_WORK/site.json" | head -n 1)"
  printf '%s\n' "$found" | grep -Eq '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$' || return 1
  if older_version "$found" "$GRAI_LEAST_VERSION"; then return 1; fi
  if [ -f "$GRAI_HOME/run/installed.json" ]; then
    installed="$(sed -n "$json_version" "$GRAI_HOME/run/installed.json" 2>/dev/null | head -n 1)"
    if older_version "$found" "${installed%%[-+]*}"; then return 1; fi
  fi
  fetch "https://github.com/gaterook/grai/releases/download/v${found}/checksums.txt" "$TMPDIR_WORK/site-checksums.txt" 30 2>/dev/null || return 1
  printf 'v%s' "$found"
}

# The site answers without a limit. GitHub's API allows 60 requests per hour
# and address, so it is only the fallback.
resolve_latest_version() {
  if site_version; then return; fi
  tag=""
  if [ "$DOWNLOADER" = curl ]; then
    final_url="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 8 -fsSL -o /dev/null -w '%{url_effective}' \
      "https://github.com/${GRAI_REPO}/releases/latest" 2>/dev/null || true)"
    case "$final_url" in
      */releases/tag/*)
        tag="${final_url##*/releases/tag/}"
        ;;
    esac
  fi
  if [ -z "$tag" ] && fetch "https://api.github.com/repos/${GRAI_REPO}/releases/latest" "$TMPDIR_WORK/latest.json" 2>/dev/null; then
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMPDIR_WORK/latest.json" | head -n 1)"
  fi
  [ -n "$tag" ] || fail "Could not determine latest release version for ${GRAI_REPO}. Pass --version v0.7.7 explicitly."
  printf '%s' "$tag"
}

check_size() {
  size=$(($(wc -c < "$1")))
  [ "$size" -le "$2" ] || fail "${1##*/} is larger than $2 bytes."
}

# verify_signature SUMS SIG succeeds when one line of SIG, from a key in
# GRAI_RELEASE_KEYS, verifies the exact bytes of SUMS. Lines of other keys or
# algorithms are skipped; a malformed file is refused.
verify_signature() {
  invalid="GRAI did not install ${TAG}: the signature of checksums.txt does not verify with any GRAI release key. Nothing was changed."
  keys="$TMPDIR_WORK/keys"
  mkdir -p "$keys"
  printf '%s\n' "$GRAI_RELEASE_KEYS" | awk -v dir="$keys" '
    /^key / {
      n++
      id = substr($0, 5)
      if (id !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || length(id) > 64) bad = 1
      print id, n > (dir "/index")
      file = dir "/" n ".pem"
      next
    }
    file != "" {
      print > file
      if ($0 == "-----END PUBLIC KEY-----") { close(file); file = "" }
    }
    END { exit bad || n == 0 }
  ' || fail "GRAI did not install ${TAG}: this installer's release key list is unusable. Nothing was changed."
  signer=""
  line_no=0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%"$CR"}"
    line_no=$((line_no + 1))
    if [ "$line_no" = 1 ]; then
      [ "$line" = "grai-signature v1" ] || fail "$invalid"
      continue
    fi
    # Exactly three fields, each separated by one space.
    case "$line" in
      *' '*' '*' '*|' '*|*' '|*'  '*) fail "$invalid" ;;
      *' '*' '*) ;;
      *) fail "$invalid" ;;
    esac
    id="${line%% *}"
    rest="${line#* }"
    alg="${rest%% *}"
    value="${rest#* }"
    valid_key_id "$id" || fail "$invalid"
    [ "$alg" = rsa-pkcs1v15-sha256 ] || continue
    for n in $(awk -v id="$id" '$1 == id { print $2 }' "$keys/index"); do
      printf '%s' "$value" | openssl base64 -d -A > "$keys/signature" 2>/dev/null || continue
      if openssl dgst -sha256 -verify "$keys/$n.pem" -signature "$keys/signature" "$1" >/dev/null 2>&1; then
        signer="$id"
        break 2
      fi
    done
  done < "$2"
  [ -n "$signer" ] || fail "$invalid"
  echo "  ✓ checksums.txt is signed by GRAI release key $signer"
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
        count++
        hash = tolower($1)
      }
    }
    END { if (count == 1) print hash; else if (count > 1) print "duplicate" }
  ' "$checksums_file")"

  [ "$expected" != duplicate ] || fail "checksums.txt lists ${archive_name} twice."
  [ -n "$expected" ] || fail "Missing SHA-256 entry for ${archive_name} in checksums.txt"
  verify_sha256 "$archive_path" "$expected"
}

verify_sha256() {
  actual="$(sha256_file "$1")"
  if [ "$actual" != "$2" ]; then
    fail "SHA-256 mismatch for ${1##*/}: got ${actual}, expected $2"
  fi
  echo "  ✓ Verified SHA-256 for ${1##*/}"
}

compatible_java() {
  [ -f "$1" ] && [ -x "$1" ] || return 1
  # macOS ships a launcher stub even without a JVM. Running it can open a dialog.
  if [ "$OS" = darwin ] && [ "$1" -ef /usr/bin/java ]; then
    return 1
  fi
  if command -v timeout >/dev/null 2>&1; then
    version_output="$(timeout -k 1 5 "$1" -version </dev/null 2>&1)" || return 1
  else
    # Older macOS versions do not ship timeout.
    version_output="$("$1" -version </dev/null 2>&1)" || return 1
  fi
  printf '%s\n' "$version_output" | awk -F'"' '
    /version "[0-9]+/ { found = ($2 + 0 >= 25); exit }
    END { exit !found }
  ' || return 1
  java_path="$1"
}

java_in_home() {
  [ -n "$1" ] || return 1
  compatible_java "$1/bin/java" || compatible_java "$1/Contents/Home/bin/java"
}

# Match the plugin host's search order in internal/gpp/host.go.
find_java() {
  java_in_home "$GRAI_HOME/runtime" && return 0
  java_in_home "$GRAI_HOME/runtime/jre" && return 0
  if [ "$OS" = darwin ]; then
    for v in '25+' 25; do
      java_in_home "$(/usr/libexec/java_home -v "$v" 2>/dev/null || true)" && return 0
    done
  fi
  java_in_home "$HOME/.gaterook/runtimes/java" && return 0
  for dir in "$HOME/.gaterook/runtimes/java"/*; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    java_in_home "$dir" && return 0
  done
  java_in_home "${JAVA_HOME:-}" && return 0
  path_java="$(command -v java || true)"
  case "$path_java" in
    /*) compatible_java "$path_java" ;;
    *) return 1 ;;
  esac
}

# >>> java-activation (tests run these functions on their own)
# The release file of the pinned Azul build below. Installers before the
# .grai-managed-jre marker existed left this runtime unmarked.
ZULU_IMPLEMENTOR_VERSION="Zulu25.38+201-CA"
ZULU_JAVA_VERSION="25.0.5.1"

# grai_java DIR succeeds when GRAI installed the runtime in DIR: it carries
# GRAI's empty marker file, or it is the pinned Azul build. Links are never
# followed.
grai_java() {
  dir="$1"
  { [ -d "$dir" ] && [ ! -L "$dir" ]; } || return 1
  marker="$dir/.grai-managed-jre"
  if [ -f "$marker" ] && [ ! -L "$marker" ] && [ ! -s "$marker" ]; then
    return 0
  fi
  for release in "$dir/release" "$dir/zulu-25.jre/Contents/Home/release"; do
    { [ -f "$release" ] && [ ! -L "$release" ]; } || continue
    case "$release" in
      */zulu-25.jre/*)
        if [ -L "$dir/zulu-25.jre" ] || [ -L "$dir/zulu-25.jre/Contents" ] || [ -L "$dir/zulu-25.jre/Contents/Home" ]; then
          continue
        fi
        ;;
    esac
    if grep -qxF 'IMPLEMENTOR="Azul Systems, Inc."' "$release" &&
      grep -qxF "IMPLEMENTOR_VERSION=\"$ZULU_IMPLEMENTOR_VERSION\"" "$release" &&
      grep -qxF "JAVA_VERSION=\"$ZULU_JAVA_VERSION\"" "$release"; then
      return 0
    fi
  done
  return 1
}

# activate_java_stage NEW SUFFIX marks the verified runtime NEW as GRAI's and
# moves it to $GRAI_HOME/runtime/jre. An earlier runtime that GRAI installed
# is removed; one it cannot attribute to itself is kept and reported.
activate_java_stage() {
  new="$1"
  jre="$GRAI_HOME/runtime/jre"
  backup="$jre.backup-$2"
  : > "$new/.grai-managed-jre" || fail "Cannot mark the Java runtime in $new."
  if [ -e "$jre" ] || [ -L "$jre" ]; then
    mv "$jre" "$backup" || fail "Cannot move the earlier Java runtime out of $jre."
  fi
  if ! mv "$new" "$jre"; then
    if [ -e "$backup" ] || [ -L "$backup" ]; then mv "$backup" "$jre"; fi
    fail "Cannot install Java in $jre."
  fi
  if [ -e "$backup" ] || [ -L "$backup" ]; then
    if grai_java "$backup"; then
      rm -rf "$backup"
      echo "  -> Removed the earlier Java runtime that GRAI had installed"
    else
      echo "  -> GRAI cannot tell whether it installed the Java runtime kept at $backup. Delete it when you no longer need it."
    fi
  fi
  echo "  ✓ Installed private Java 25: $jre"
}
# <<< java-activation

ensure_java() (
  if find_java; then
    echo "  ✓ Using Java 25+: $java_path"
    exit 0
  fi

  # Azul Zulu Community JRE. Update names and SHA-256 pins together from
  # https://api.azul.com/metadata/v1/zulu/packages/ (include_fields=sha256_hash).
  case "$ARCH" in
    amd64) cpu=x64; loader=x86_64 ;;
    arm64) cpu=aarch64; loader=aarch64 ;;
  esac
  platform=linux
  if [ "$OS" = darwin ]; then
    platform=macosx
  elif [ -e "/lib/ld-musl-$loader.so.1" ] && ! getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
    platform=linux_musl
  fi
  target="${platform}_${cpu}"
  case "$target" in
    macosx_x64)         hash=f108d12af15002038c45b892a3615580b946deba911f57346fa66e15160e7f18 ;;
    macosx_aarch64)     hash=fd5472b22068508afa656ac46da8ea984e180500882dfab8f9fe6253a2acd70e ;;
    linux_x64)          hash=12277af4957cd249dc7aa50017ddde967a826fa48971b2411752fefe48e5ca8b ;;
    linux_aarch64)      hash=164c7293bc17dcd21e56f84778cacfe57501a66c7ad3265b7f9f36c4cd9ec1e0 ;;
    linux_musl_x64)     hash=866e7af83b5cd6d0441ff48bb160c64737c05ef993743ab70d1bc185092fe5f9 ;;
    linux_musl_aarch64) hash=35fd9fa64d06c069a4a6bc5991a08db6fed0b738d3068ddaed5adaf26e2bf56f ;;
  esac
  package="zulu25.38.201-ca-jre25.0.5.1-$target"
  # GRAI_JAVA_BASE_URL was checked with check_url before any download.
  java_base="${GRAI_JAVA_BASE_URL:-https://cdn.azul.com/zulu/bin}"
  archive="$TMPDIR_WORK/$package.tar.gz"
  echo "  -> No working Java 25+ found. Downloading $package.tar.gz..."
  download_file "${java_base%/}/$package.tar.gz" "$archive"
  verify_sha256 "$archive" "$hash"

  # Validate on the destination filesystem before publishing or moving an old JRE.
  stage="$(mktemp -d "$GRAI_HOME/runtime/.jre.XXXXXX")"
  trap 'rm -rf "$stage"' EXIT
  tar -xzf "$archive" -C "$stage"
  java_in_home "$stage/$package" || fail "Downloaded Java runtime failed its version check on $target."
  activate_java_stage "$stage/$package" "${stage##*.}"
)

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

# Every URL and name is checked before the first download.
check_repo "$GRAI_REPO"
[ -z "${GRAI_BASE_URL:-}" ] || check_url GRAI_BASE_URL "$GRAI_BASE_URL"
[ -z "${GRAI_JAVA_BASE_URL:-}" ] || check_url GRAI_JAVA_BASE_URL "$GRAI_JAVA_BASE_URL"

case "$GRAI_RELEASE_KEYS" in
  "key "*|*"${NL}key "*) ;;
  *) fail "This installer has no trusted GRAI release key." ;;
esac
if ! command -v openssl >/dev/null 2>&1; then
  if [ -n "${GRAI_BASE_URL:-}" ]; then
    fail "openssl is required to verify releases from GRAI_BASE_URL."
  elif [ "$GRAI_REPO_SET" = 1 ]; then
    fail "openssl is required to verify releases from ${GRAI_REPO} (GRAI_REPO or --repo)."
  else
    fail "openssl is required to verify the GRAI release signature."
  fi
fi
select_downloader

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/grai-install.XXXXXX")"
TMP_BIN=""
trap 'rm -rf "$TMPDIR_WORK"; [ -z "$TMP_BIN" ] || rm -f "$TMP_BIN"' EXIT INT TERM

if [ -z "$GRAI_VERSION" ]; then
  GRAI_VERSION="$(resolve_latest_version)"
fi
VER="${GRAI_VERSION#v}"
check_version "$VER" "$GRAI_VERSION"
TAG="v${VER}"
BASE_URL="${GRAI_BASE_URL:-https://github.com/${GRAI_REPO}/releases/download/${TAG}}"
BASE_URL="${BASE_URL%/}"

BIN_ARCHIVE="grai-${VER}-${OS}-${ARCH}.tar.gz"
RUNTIME_ARCHIVE="grai-runtime-${VER}.tar.gz"

SOURCE="$GRAI_REPO"
[ -z "${GRAI_BASE_URL:-}" ] || SOURCE="${BASE_URL%%\?*}"
echo "==> Installing GRAI ${TAG} (${OS}/${ARCH}) from ${SOURCE}"
echo "  -> Downloading checksums.txt..."
download_file "${BASE_URL}/checksums.txt" "${TMPDIR_WORK}/checksums.txt"
check_size "${TMPDIR_WORK}/checksums.txt" 1048576
# Verified before the archive is downloaded or anything runs.
echo "  -> Downloading checksums.txt.sig..."
fetch "${BASE_URL}/checksums.txt.sig" "${TMPDIR_WORK}/checksums.txt.sig" ||
  fail "GRAI did not install ${TAG}: checksums.txt is not signed by a GRAI release key (checksums.txt.sig is missing). Nothing was changed."
check_size "${TMPDIR_WORK}/checksums.txt.sig" 65536
verify_signature "${TMPDIR_WORK}/checksums.txt" "${TMPDIR_WORK}/checksums.txt.sig"

echo "  -> Downloading ${BIN_ARCHIVE}..."
download_file "${BASE_URL}/${BIN_ARCHIVE}" "${TMPDIR_WORK}/${BIN_ARCHIVE}"
verify_checksum "${TMPDIR_WORK}/checksums.txt" "${TMPDIR_WORK}/${BIN_ARCHIVE}" "${BIN_ARCHIVE}"

mkdir -p "$GRAI_BIN_DIR"
mkdir -p "${TMPDIR_WORK}/bin-extract"
tar -xzf "${TMPDIR_WORK}/${BIN_ARCHIVE}" -C "${TMPDIR_WORK}/bin-extract"
[ -f "${TMPDIR_WORK}/bin-extract/grai" ] || fail "Archive ${BIN_ARCHIVE} did not contain expected 'grai' binary."

# Probe on the destination volume in case the temporary directory is noexec.
TMP_BIN="$(mktemp "${GRAI_BIN_DIR}/.grai.XXXXXX")"
cp "${TMPDIR_WORK}/bin-extract/grai" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
PACKAGE_CLI=0
if capability="$(GRAI_HOME="$GRAI_HOME" "$TMP_BIN" packages supported </dev/null 2>/dev/null)" &&
    [ "$capability" = "packages-v1" ]; then
  PACKAGE_CLI=1
fi

if [ "$GRAI_SKIP_RUNTIME" != "1" ] && [ "$PACKAGE_CLI" = 0 ]; then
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
  ensure_java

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

mv -f "$TMP_BIN" "${GRAI_BIN_DIR}/grai"
TMP_BIN=""
echo "  ✓ Installed binary: ${GRAI_BIN_DIR}/grai"

if [ "$PACKAGE_CLI" = 1 ]; then
  if [ "$GRAI_SKIP_RUNTIME" = 1 ]; then
    GRAI_HOME="$GRAI_HOME" "${GRAI_BIN_DIR}/grai" packages configure --base-url "$BASE_URL" </dev/null
  elif ! GRAI_HOME="$GRAI_HOME" "${GRAI_BIN_DIR}/grai" packages prefetch --background --base-url "$BASE_URL" </dev/null; then
    echo "WARNING: Could not start the background download. Retry with grai packages prefetch." >&2
  fi
fi

# Record this installation and point GRAI's AI client setups at it. Releases
# before clients refresh reject the command and have nothing to refresh.
if refresh_out="$(GRAI_HOME="$GRAI_HOME" "${GRAI_BIN_DIR}/grai" clients refresh --from-installer </dev/null 2>&1)"; then
  [ -z "$refresh_out" ] || printf '%s\n' "$refresh_out"
else
  case "$refresh_out" in
    *'unknown clients subcommand "refresh"'*|*'unknown command "clients"'*) ;;
    *)
      [ -z "$refresh_out" ] || printf '%s\n' "$refresh_out" >&2
      echo "WARNING: Could not refresh GRAI's AI client setups. Run grai clients refresh." >&2
      ;;
  esac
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

cat <<'EOF'

Next steps — connect your AI client(s):
  grai clients connect codex            # Codex plugin marketplace (or add --mode toml)
  grai clients connect claude-desktop   # Builds & opens grai.mcpb (or add --config-json)
  grai clients connect claude-code      # Claude Code local plugin marketplace
  grai clients connect antigravity      # Merges into ~/.gemini/config/mcp_config.json
  grai clients connect cursor           # Merges into ~/.cursor/mcp.json
  grai doctor                           # Check this installation
EOF
