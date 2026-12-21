#!/usr/bin/env bash
# Compile the CLI and all Go workers without cgo. An index is specific to
# the distribution target and cannot be reused across platforms.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off CGO_ENABLED=0
if (( $# == 0 )); then set -- darwin linux windows; fi
for os in "$@"; do
  for arch in arm64 amd64; do
    echo "Building $os/$arch"
    export GOOS="$os" GOARCH="$arch"
    go build -trimpath -ldflags '-s -w' -o /dev/null ./cmd/grai
    go build -trimpath ./workers/...
    for mod in workers/*/go.mod; do
      case "$mod" in
        workers/sql/go.mod)
          for tag in '' sqlserver oracle; do
            (cd workers/sql && go build -trimpath -ldflags '-s -w' -tags "$tag" -o /dev/null .)
          done ;;
        *) (cd "$(dirname "$mod")" && go build -trimpath ./...) ;;
      esac
    done
  done
done
