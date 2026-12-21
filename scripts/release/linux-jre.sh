#!/usr/bin/env bash
# Stage a mirror for the Linux CLI test. The CLI checks the pinned digest.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$1" in
  arm64) cpu=aarch64 ;;
  amd64) cpu=x64 ;;
  *) echo "Unsupported Linux architecture: $1" >&2; exit 1 ;;
esac
prefix=$(awk '/^const javaPrefix = / {gsub(/"/,"",$4); print $4}' internal/packages/java.go)
[[ -n "$prefix" ]]
jre="${prefix}linux_$cpu.tar.gz"
if [[ -n "${GRAI_RELEASE_JRE_DIR:-}" ]]; then
  cp "$GRAI_RELEASE_JRE_DIR/$jre" "$2/$jre"
else
  curl -fsSL --proto '=https' --max-time 240 --retry 2 "https://cdn.azul.com/zulu/bin/$jre" -o "$2/$jre"
fi
echo "$2/$jre"
