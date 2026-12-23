#!/usr/bin/env bash
# The published JDBC JAR omits the Intel macOS binary. Build just its JNI
# target from the corresponding upstream source with the vendored engine.
set -euo pipefail
cd "$(dirname "$0")/.."
version=2.0.1.0
revision=9def6924c6da0a41a193f4646878e7ac695e9476
lib=libduckdb_java.so_macos_amd64
grep -Fq "<duckdb-jdbc.version>$version</duckdb-jdbc.version>" jvm/pom.xml || {
  echo "Update the pinned Intel DuckDB source to match the JDBC dependency." >&2
  exit 1
}
mkdir -p build
work="$(mktemp -d "$PWD/build/duckdb.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
git clone --quiet --depth 1 --no-checkout --branch "v$version" https://github.com/duckdb/duckdb-java.git "$work/src"
[[ "$(git -C "$work/src" rev-parse HEAD)" == "$revision" ]] || {
  echo "Unexpected DuckDB JDBC revision" >&2
  exit 1
}
git -C "$work/src" checkout --quiet --detach "$revision"
cmake -S "$work/src" -B "$work/build" -DCMAKE_BUILD_TYPE=Release \
  -DOSX_BUILD_AMD64=ON -DCMAKE_OSX_ARCHITECTURES=x86_64
cmake --build "$work/build" --target duckdb_java --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"
lipo "$work/build/$lib" -verify_arch x86_64
strip -x "$work/build/$lib"
"${JAVA_HOME:+$JAVA_HOME/bin/}jar" uf "${1:-dist/runtime}"/modules/duckdb-*.jar -C "$work/build" "$lib"
