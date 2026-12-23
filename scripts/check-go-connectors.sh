#!/usr/bin/env bash
# Check the actual release, never a second independently packaged Go build.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off
source scripts/jvm-tools.sh
export GRAI_TEST_PACKAGE_DIR="$PWD/dist/packages"
overlay="$GRAI_TEST_PACKAGE_DIR/overlay.json"
if [[ ! -f "$overlay" || ! -f dist/runtime/plugin-host.jar ]]; then
  echo "Run bash scripts/build.sh first." >&2
  exit 1
fi

# Only the comparison suite needs the original 22 JVM modules. Keep them
# outside dist and stage identical bytes for the host and three JDBC modules.
mkdir -p build
work="$(mktemp -d "$PWD/build/connectors.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
runtime="$work/runtime"
mkdir -p "$runtime/modules"
if [[ -n "${GRAI_TEST_REFERENCE_DIR:-}" ]]; then
  cp "$GRAI_TEST_REFERENCE_DIR/modules/"*.jar "$runtime/modules/"
else
  (cd jvm && "$MVN_BIN" -q -DskipTests package)
  for jar in jvm/modules/*/target/*.jar; do
    [[ "${jar##*/}" == original-* ]] || cp "$jar" "$runtime/modules/"
  done
fi
cp dist/runtime/plugin-host.jar "$runtime/"
cp dist/runtime/modules/*.jar "$runtime/modules/"
export GRAI_TEST_REFERENCE_DIR="$runtime"
export GRAI_FIREBASE_JVM="$runtime" GRAI_LOGS_JVM="$runtime" GRAI_MONITORING_JVM="$runtime"
export GRAI_AWS_JVM="$runtime" GRAI_HTTP_JVM="$runtime" GRAI_SEARCH_JVM="$runtime"

# Capture this run only. pipefail prevents partial or failed tests from
# contributing passing coverage, even when an earlier assertion succeeded.
verify() {
  go test -count=1 -v "$@" | tee -a "$work/tests.log" | awk '/^ok[[:space:]]|^FAIL|^--- FAIL:|^panic:/'
}
trap 'if [[ -f "$work/tests.log" ]]; then tail -60 "$work/tests.log" >&2; fi' ERR
CGO_ENABLED=0 verify -overlay "$overlay" ./internal/ops -run '^Test(PackagedConnectors.*|PackageParity|PackageAccess)$'
if [[ "${GRAI_TEST_ALL_TOOLS:-0}" == 1 ]]; then
  export GRAI_REDIS_DOCKER=1 GRAI_INFLUX_DOCKER=1 GRAI_CLICKHOUSE_DOCKER=1
fi
# Production workers and vet run without cgo. Only the race detector needs it.
export CGO_ENABLED=0
go vet ./workers/...
CGO_ENABLED=1 verify -race ./workers/...
for mod in workers/*/go.mod; do
  (
    cd "$(dirname "$mod")"
    if [[ "$mod" == workers/sql/go.mod && "${GRAI_TEST_ALL_TOOLS:-0}" == 1 ]]; then
      export GRAI_SQL_TEST_DOCKER=1
    fi
    go vet ./...
    CGO_ENABLED=1 verify -race ./...
  )
done
for engine in sqlserver oracle; do
  (
    cd workers/sql
    go vet -tags "$engine" ./...
    CGO_ENABLED=1 verify -race -tags "$engine" ./...
  )
done
if [[ "${GRAI_TEST_ALL_TOOLS:-0}" == 1 ]]; then
  go run ./scripts/check-tools <"$work/tests.log"
else
  echo "Docker integration and the 469-tool check require GRAI_TEST_ALL_TOOLS=1."
fi
