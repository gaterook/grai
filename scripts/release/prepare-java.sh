#!/usr/bin/env bash
# Prepare one JDBC payload for all targets. Reuse only the exact signed
# archives built locally from this JVM tree and these build scripts.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/jvm-tools.sh
dest="${1:?output directory required}"
identity="${GRAI_CODESIGN_IDENTITY:?set a Developer ID Application certificate}"
inputs=$( { git rev-parse HEAD:jvm; shasum -a 256 scripts/{duckdb-intel,release/prepare-java}.sh; printf '%s\n' "$identity"; } | shasum -a 256 | cut -d' ' -f1)
if [[ -f "$dest/inputs" && "$(cat "$dest/inputs")" == "$inputs" ]]; then
  (cd "$dest" && shasum -a 256 -c java.sha256)
  exit 0
fi
[[ ! -e "$dest" ]] || { echo "Choose a new JVM staging directory" >&2; exit 1; }
mkdir -p "$(dirname "$dest")"
work=$(mktemp -d "$dest.tmp.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
git archive HEAD jvm | tar -x -C "$work"
(cd "$work/jvm"; "$MVN_BIN" -q -DskipTests package)
out="$work/signed"
mkdir -p "$out"/{runtime,reference}/modules
cp "$work/jvm/plugin-host/target/plugin-host.jar" "$out/runtime/"
for jar in "$work"/jvm/modules/*/target/*.jar; do
  [[ "${jar##*/}" == original-* ]] || cp "$jar" "$out/reference/modules/"
done
for kind in duckdb h2 msaccess; do
  cp "$out/reference/modules/$kind"-*.jar "$out/runtime/modules/"
done
bash scripts/duckdb-intel.sh "$out/runtime"
jarpath=("$out/runtime/modules/duckdb-"*.jar)
for cpu in arm64 amd64; do
  lib=libduckdb_java.so_macos_$cpu
  unzip -p "${jarpath[0]}" "$lib" > "$work/$lib"
  codesign --force --sign "$identity" --identifier com.gaterook.grai.duckdb --options runtime --timestamp "$work/$lib"
  codesign --verify --strict "$work/$lib"
  "${JAVA_HOME:+$JAVA_HOME/bin/}jar" uf "${jarpath[0]}" -C "$work" "$lib"
done
cp "$out/runtime/plugin-host.jar" "$out/reference/"
cp "$out/runtime/modules/"*.jar "$out/reference/modules/"
(cd "$out"; shasum -a 256 runtime/*.jar runtime/modules/*.jar reference/*.jar reference/modules/*.jar > java.sha256)
echo "$inputs" > "$out/inputs"
mv "$out" "$dest"
