#!/usr/bin/env bash
# Runs inside Linux. Keep writes on a native guest filesystem, including Java's extracted JNI library.
set -euo pipefail
umask 077
arch=$1
case "$arch/$(uname -m)" in
  arm64/aarch64|amd64/x86_64) ;;
  *) echo "Unexpected Linux architecture for $arch" >&2; exit 1 ;;
esac
input=$(cd "$(dirname "$0")" && pwd)
src="$input/$arch"
work=$(mktemp -d /var/tmp/grai-linux.XXXXXXXX)
trap 'cd /var/tmp; rm -rf "$work"' EXIT
cd "$work"
export HOME="$work/home" TMPDIR="$work/tmp" GRAI_HOME="$work/gh" GRAI_KEYSTORE=file GRAI_NO_AUTO_UPDATE=1
export JAVA_HOME="$work/jdk" PATH="$work/jdk/bin:/usr/bin:/bin" LANG=C.UTF-8 GOMAXPROCS=2
export HTTP_PROXY=http://127.0.0.1:1 HTTPS_PROXY=http://127.0.0.1:1 NO_PROXY=localhost,127.0.0.1
export GRAI_TEST_CLI_DIST="$work/dist" GRAI_TEST_PACKAGE_DIR="$work/dist/packages"
mkdir -p home tmp gh jdk dist scripts ops/testdata
(cd "$src"; sha256sum -c jdk.sha256)
tar -xzf "$src/jdk.tar.gz" --strip-components=1 -C jdk
javac -version
cp -R "$src"/{grai,grai.mcpb,cli,packages} "$input/runtime" dist/
cp "$input/install.sh" scripts/
cp "$input/JdbcFixtures.java" ops/testdata/
mkdir -p internal/ops/testdata
cp "$input/JdbcFixtures.java" internal/ops/testdata/
jre=("$src"/zulu*-jre*.tar.gz)
export GRAI_TEST_JRE_ARCHIVE="${jre[0]}"
cp "$src"/{ops.test,scripts.test} .
chmod 700 dist/grai ops.test scripts.test
dist/grai version --json
(cd dist/cli; sha256sum -c checksums.txt)
(cd scripts; ../scripts.test -test.v -test.run='^Test(CLIInstall|CLIArtifacts|CLIJavaFallback)$' -test.timeout=240s) | tee cli.log
grep -q '^--- PASS: TestCLIInstall ' cli.log
grep -q '^--- PASS: TestCLIJavaFallback ' cli.log
grep -q '^--- PASS: TestCLIArtifacts ' cli.log
(cd ops; ../ops.test -test.v -test.run='^TestPackagedConnectorsJDBC$/^duckdb$' -test.timeout=180s) | tee ops.log
for tool in list_tables describe_table query execute; do
  grep -qx "GRAI_EXEC_OK duckdb duckdb_$tool" ops.log
done
if [[ "$arch" = arm64 ]]; then
  cp "$src/worker.test" .
  chmod 700 worker.test
  ./worker.test -test.v -test.run='^TestWorkerMemoryCapHardLimitStopsHeap$' -test.count=10 -test.timeout=180s | tee worker.log
  test "$(grep -c '^--- PASS: TestWorkerMemoryCapHardLimitStopsHeap ' worker.log)" = 10
fi
echo "PASS linux-$arch"
