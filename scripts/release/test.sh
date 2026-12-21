#!/usr/bin/env bash
# Test the signed distribution in place and use disposable profiles on guests.
set -euo pipefail
cd "$(dirname "$0")/../.."
targets=${1:?absolute targets directory required}
host=$(go env GOHOSTARCH)
dist="$targets/darwin-$host"
work=$(mktemp -d "${TMPDIR:-/tmp}/grai-release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export GRAI_HOME="$work/home" GRAI_KEYSTORE=file GRAI_NO_AUTO_UPDATE=1
mkdir -m 700 "$GRAI_HOME"
python3 -B -m unittest discover -b -s scripts/release

# Keep each guest's startup, checks and shutdown together. Always wait for
# restoration of both guests, even when a host test fails.
(
  bash scripts/release/windows.sh "$targets"
  bash scripts/release/linux.sh "$targets"
) &
guests=$!
(
  # Keep ignored experiments and local build output out of go test ./...
  # while still checking distribution files directly in the signing tree.
  export GRAI_TEST_REFERENCE_DIR="$PWD/dist/releases/java-$(git rev-parse --short HEAD:jvm)/reference"
  test -s "$GRAI_TEST_REFERENCE_DIR/plugin-host.jar"
  mkdir "$work/source"
  git archive HEAD | tar -x -C "$work/source"
  (
    cd "$work/source"
    node --test ui/test/*.mjs
    CGO_ENABLED=0 go vet ./...
    CGO_ENABLED=1 go test -count=1 ./internal/vault/...
    # git archive excludes Maven targets. Use the matching full JVM catalog
    # only in the source suite, never when testing the packaged CLI.
    GRAI_RUNTIME_DIR="$GRAI_TEST_REFERENCE_DIR" CGO_ENABLED=0 go test -count=1 ./...
  )
  for arch in arm64 amd64; do
    GOARCH="$arch" CGO_ENABLED=1 GRAI_TEST_CLI_DIST="$targets/darwin-$arch" \
      go test -count=1 -v ./scripts -run '^TestCLI(Install|Artifacts)$' | tee "$work/$arch.log"
    for check in TestCLIInstall TestCLIArtifacts; do
      grep -q "^--- PASS: $check " "$work/$arch.log"
    done
  done
  export GRAI_TEST_PACKAGE_DIR="$dist/packages"
  CGO_ENABLED=0 go test -count=1 -v -overlay "$dist/packages/overlay.json" ./internal/ops \
    -run '^Test(PackagedConnectors.*|PackageParity|PackageAccess)$' | tee "$work/ops.log"
  test "$(grep -c '^GRAI_EXEC_OK ' "$work/ops.log")" = 12
) &
mac=$!
status=0
wait "$mac" || status=1
wait "$guests" || status=1
exit "$status"
