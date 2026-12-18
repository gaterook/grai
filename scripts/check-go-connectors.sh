#!/usr/bin/env bash
# Exercise the target-platform worker binaries and the original contracts.
# Optional live tests use disposable local services, never saved connections.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off
runtime="$PWD/dist/runtime"
packages="$PWD/dist/go-candidate"
if [[ ! -f "$runtime/plugin-host.jar" ]]; then
  echo "Build the runtime with scripts/build.sh first." >&2
  exit 1
fi
rm -f "$packages/"grai-runtime-*.gz
go run ./cmd/grai-pack -candidate-types all -runtime "$runtime" -out "$packages" -version "${VERSION:-0.0.0-dev}"
export GRAI_TEST_PACKAGE_DIR="$packages" GRAI_TEST_GO_PROFILE=1
CGO_ENABLED=0 go test -count=1 -overlay "$packages/overlay.json" ./internal/ops \
  -run '^Test(PackagedConnectors.*|PackageParity|PackageAccess)$'
export GRAI_FIREBASE_JVM="$runtime" GRAI_LOGS_JVM="$runtime" GRAI_MONITORING_JVM="$runtime"
export GRAI_AWS_JVM="$runtime" GRAI_HTTP_JVM="$runtime" GRAI_SEARCH_JVM="$runtime"
export CGO_ENABLED=1
go vet ./workers/...
go test -count=1 -race ./workers/...
for mod in workers/*/go.mod; do
  (
    cd "$(dirname "$mod")"
    go vet ./...
    go test -count=1 -race ./...
  )
done
for engine in sqlserver oracle; do
  (
    cd workers/sql
    go vet -tags "$engine" ./...
    go test -count=1 -race -tags "$engine" ./...
  )
done
