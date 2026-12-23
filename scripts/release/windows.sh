#!/usr/bin/env bash
# Run from the repository root on a Mac with Go, Java 25 and Parallels CLI.
# The Windows 11 ARM VM needs Parallels Tools and the Mac Home share.
# GRAI_WINDOWS_JRE_ZIP may point at an already downloaded pinned x64 JRE.
set -euo pipefail
umask 077
targets=$(cd "${1:?usage: bash scripts/release/windows.sh TARGETS_ROOT}" && pwd)
cd "$(dirname "$0")/../.."
vm=${GRAI_WINDOWS_VM:-Windows 11}
state=$(prlctl status "$vm" | awk '{print $NF}')
mkdir -p build
work=$(mktemp -d "$PWD/build/grai-windows.XXXXXXXX")
# Parallels may share only the Desktop, Documents and Downloads folders with
# the guest. Only the transfer file goes there, until this script ends.
transfer="$HOME/Downloads/${work##*/}"
restore=
cleanup() {
  local result=$?
  trap - EXIT
  rm -rf "$work" "$transfer" || result=1
  if [[ -n "$restore" ]]; then
    prlctl "$restore" "$vm" || result=1
  fi
  exit "$result"
}
trap cleanup EXIT

# Seed local fixtures without using a user database or installing a guest JDK.
stage="$work/input"
mkdir "$stage"
cp scripts/install.ps1 "$stage/"
for arch in arm64 amd64; do
  from="$targets/windows-$arch"
  to="$stage/$arch"
  mkdir -p "$to/cli" "$to/packages"
  cp "$from"/{grai.exe,grai.mcpb,ops.test.exe,scripts.test.exe,worker.test.exe} "$to/"
  cp "$from"/cli/{*.zip,checksums.txt} "$to/cli/"
  cp "$from"/packages/*.gz "$to/packages/"
done
sqlite3 "$stage/notes.db" 'CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT);'
java_home=$(/usr/libexec/java_home -F -v 25 2>/dev/null || echo "${JAVA_HOME:?Java 25 required}")
"$java_home/bin/java" "-Duser.home=$work" "-Djava.io.tmpdir=$work" --enable-native-access=ALL-UNNAMED \
  --class-path "$targets/../runtime/modules/*" internal/ops/testdata/JdbcFixtures.java duckdb "$stage/notes.duckdb"

# Mirror exactly the archive used by the packaged CLI over guest loopback.
pins=internal/packages/java.go
prefix=$(awk '/^const javaPrefix = / {gsub(/"/,"",$4); print $4}' "$pins")
digest=$(awk '/"win_x64":/ {gsub(/[",]/,"",$2); print $2}' "$pins")
[[ -n "$prefix" && "$digest" =~ ^[a-f0-9]{64}$ ]] || { echo 'Cannot find the Windows Java pin' >&2; exit 1; }
jre=${prefix}win_x64.zip
if [[ -n "${GRAI_WINDOWS_JRE_ZIP:-}" ]]; then
  cp "$GRAI_WINDOWS_JRE_ZIP" "$stage/$jre"
else
  curl -fsSL --max-time 240 --proto '=https' --retry 2 "https://cdn.azul.com/zulu/bin/$jre" -o "$stage/$jre"
fi
(cd "$stage" && echo "$digest  $jre" | shasum -a 256 -c -)
# Each target removes its own simulated system JDK while the daemon runs.
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$stage/amd64/host-jdk/bin/java.exe" ./scripts/release/windows
cp -R "$stage/amd64/host-jdk" "$stage/arm64/"
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go test -c -o "$stage/check.exe" ./scripts/release/windows
mkdir "$transfer"
COPYFILE_DISABLE=1 tar -C "$stage" -cf "$transfer/input.tar" .
hash=$(shasum -a 256 "$transfer/input.tar" | awk '{print $1}')

case "$state" in
  running) ;;
  stopped) prlctl start "$vm"; restore=stop ;;
  suspended) prlctl start "$vm"; restore=suspend ;;
  paused) prlctl resume "$vm"; restore=pause ;;
  *) echo "Unexpected Parallels VM state: $state" >&2; exit 1 ;;
esac
# Wait for PowerShell and the actual Home share to work on consecutive probes.
ready=0
for attempt in {1..90}; do
  if prlctl exec "$vm" powershell.exe -NoProfile -NonInteractive -Command \
    "if (!(Test-Path -LiteralPath '\\\\Mac\\Home\\Downloads\\${work##*/}\\input.tar' -PathType Leaf)) { exit 1 }" >/dev/null 2>&1; then
    ready=$((ready + 1))
    if ((ready == 2)); then break; fi
  else
    ready=0
  fi
  sleep 3
done
if ((ready < 2)); then
  echo "$vm failed to become ready after 90 probes. Check Parallels Tools, PowerShell and the Home share under Downloads." >&2
  exit 1
fi

# Run as the Tools service with disposable profiles. Verify the local copy
# before executing anything from the share. Keep policy changes process-local.
script=$(cat <<'POWERSHELL'
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) $name
$null = New-Item -ItemType Directory -Path $root
try {
  Set-Location $root
  Copy-Item ('\\Mac\Home\Downloads\' + $name + '\input.tar') .
  if ((Get-FileHash input.tar -Algorithm SHA256).Hash -ne $hash) { throw 'Transfer checksum mismatch' }
  & tar.exe -xf input.tar
  if ($LASTEXITCODE) { throw 'Cannot extract the Windows release' }
  $env:PSExecutionPolicyPreference = 'RemoteSigned'
  Remove-Item Env:PSModulePath -ErrorAction SilentlyContinue
  foreach ($key in 'HOME','USERPROFILE','LOCALAPPDATA','APPDATA','TMP','TEMP','TMPDIR','SystemTemp') {
    Set-Item ('Env:' + $key) $root
  }
  $env:GRAI_WINDOWS_CHECK = $root
  & .\check.exe '-test.v' '-test.timeout=20m'
  if ($LASTEXITCODE) { throw 'Windows release verification failed' }
} finally {
  Set-Location $env:SystemRoot
  # Windows may keep JVM libraries mapped briefly after the process exits.
  for ($i=0; $i -lt 90; $i++) {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    if (!(Test-Path -LiteralPath $root)) { break }
    Start-Sleep -Milliseconds 500
  }
  if (Test-Path -LiteralPath $root) { throw ('Could not clean ' + $root) }
}
POWERSHELL
)
prlctl exec "$vm" powershell.exe -NoProfile -NonInteractive -Command \
  "\$name='${work##*/}'; \$hash='$hash'; $script"
