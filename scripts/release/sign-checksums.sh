#!/usr/bin/env bash
# Use a signed, hardened helper with a stable Keychain identity across builds.
set -euo pipefail
umask 077
build="$(cd "$(dirname "$0")/../.." && pwd)/build"
mkdir -p "$build"
work=$(mktemp -d "$build/signer.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
identity=${GRAI_CODESIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk '/"Developer ID Application:/ {print $2}')}
[[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || { echo 'Select a Developer ID using GRAI_CODESIGN_IDENTITY' >&2; exit 1; }
xcrun swiftc -O "$(dirname "$0")/sign-checksums.swift" -o "$work/signer"
codesign --force --sign "$identity" --identifier com.gaterook.grai.release-signer --options runtime --timestamp=none "$work/signer"
codesign --verify --strict -R='anchor apple generic and certificate leaf[subject.OU] = "3TQQT549QW" and identifier "com.gaterook.grai.release-signer"' "$work/signer"
case "${1:-}" in
  create|public) "$work/signer" "$@" | openssl rsa -RSAPublicKey_in -inform DER -pubout ;;
  sign) "$work/signer" "$@" ;;
  *) echo 'Usage: bash sign-checksums.sh create|public|sign checksums.txt' >&2; exit 2 ;;
esac
