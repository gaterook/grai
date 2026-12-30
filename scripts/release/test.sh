#!/usr/bin/env bash
# Test the signed distribution in place and use disposable profiles on guests.
set -euo pipefail
cd "$(dirname "$0")/../.."
targets=${1:?absolute targets directory required}
host=$(go env GOHOSTARCH)
dist="$targets/darwin-$host"
mkdir -p build
work=$(mktemp -d "$PWD/build/release-test.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export GRAI_HOME="$work/home" GRAI_KEYSTORE=file GRAI_NO_AUTO_UPDATE=1
mkdir -m 700 "$GRAI_HOME"
python3 -B -m unittest discover -b -s scripts/release

# Set GRAI_RELEASE_SERIAL=1 to finish host tests before starting either VM.
# Always let each guest finish its checks and restore its previous state.
test_guests() {
  local failed=0
  bash scripts/release/windows.sh "$targets" || failed=1
  bash scripts/release/linux.sh "$targets" || failed=1
  return "$failed"
}
if [[ ${GRAI_RELEASE_SERIAL:-0} != 1 ]]; then
  test_guests &
  guests=$!
fi
(
  # A release tests the most important functions and all connectors. The
  # other source tests run after a change of the code that they cover (see
  # AGENTS.md). The checks of the signed distribution always run in full.
  go run ./scripts/test
  go run ./scripts/test connectors
  CGO_ENABLED=1 go test -count=1 -timeout=20m ./internal/vault/... ./internal/disclaim/...
  export GRAI_TEST_REFERENCE_DIR="$PWD/dist/releases/java-$(git rev-parse --short HEAD:jvm)/reference"
  test -s "$GRAI_TEST_REFERENCE_DIR/plugin-host.jar"
  for arch in arm64 amd64; do
    GOARCH="$arch" CGO_ENABLED=1 GRAI_TEST_CLI_DIST="$targets/darwin-$arch" \
      go test -count=1 -timeout=20m -v ./scripts -run '^TestCLI(Install|Artifacts)$' | tee "$work/$arch.log"
    for check in TestCLIInstall TestCLIArtifacts; do
      grep -q "^--- PASS: $check " "$work/$arch.log"
    done
  done
  # Claude Desktop's extension starts the installed GRAI only with this signature.
  for arch in arm64 amd64; do
    GRAI_TEST_SIGNED_CLI="$targets/darwin-$arch/grai" \
      go test -count=1 -v ./internal/updater -run '^TestReleaseIsSignedForTheExtension$' | tee "$work/signed.log"
    grep -q '^--- PASS: TestReleaseIsSignedForTheExtension ' "$work/signed.log"
  done
  export GRAI_TEST_PACKAGE_DIR="$dist/packages"
  CGO_ENABLED=0 go test -count=1 -timeout=20m -v -overlay "$dist/packages/overlay.json" ./internal/ops \
    -run '^Test(PackagedConnectors.*|PackageParity|PackageAccess)$' | tee "$work/ops.log"
  test "$(grep -c '^GRAI_EXEC_OK ' "$work/ops.log")" = 12
) &
mac=$!
status=0
wait "$mac" || status=1
if [[ ${GRAI_RELEASE_SERIAL:-0} == 1 ]]; then
  test_guests || status=1
else
  wait "$guests" || status=1
fi
exit "$status"
