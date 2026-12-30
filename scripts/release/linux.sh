#!/usr/bin/env bash
# Test the staged Linux releases on an ARM64 Ubuntu VM and in an AMD64 container.
set -euo pipefail
umask 077
targets=${1:?Usage: linux.sh /absolute/path/to/targets}
[[ "$targets" = /* && -d "$targets" ]] || { echo "Expected an absolute targets directory" >&2; exit 1; }
cd "$(dirname "$0")/../.."
vm=${GRAI_LINUX_VM:-Ubuntu 26.04 ARM64}
# All worktrees share the JDK cache of the main checkout.
main=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
cache=${GRAI_LINUX_JDK_CACHE:-$main/.cache/linux-jdk-25.0.5.1}
# Parallels shares the Mac home at /media/psf/Home. Only copy the files needed
# by the tests. With GRAI_GUEST_WORK the checkout can live on another volume.
share=${GRAI_GUEST_WORK:-$PWD/build}
[[ "$share" == "$HOME"/* ]] || { echo "Set GRAI_GUEST_WORK to a folder under $HOME, which the guest can read" >&2; exit 1; }
mkdir -p "$share" "$cache"
work=$(mktemp -d "$share/grai-linux.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cp scripts/release/linux-check.sh scripts/install.sh internal/ops/testdata/JdbcFixtures.java "$work/"
cp -R "$targets/../runtime" "$work/"
for arch in arm64 amd64; do
  src="$targets/linux-$arch"
  mkdir -p "$work/$arch/packages"
  cp -R "$src"/{grai,grai.mcpb,cli,ops.test,scripts.test} "$work/$arch/"
  cp "$src"/packages/*.gz "$work/$arch/packages/"
  if [[ "$arch" = arm64 ]]; then
    cp "$src/worker.test" "$work/$arch/"
    cpu=aarch64
    sha=7f0c356813de315dbac44d1a2a2d61a5cab9d6ac8f2cdff6e32c994be5c02da1
  else
    cpu=x64
    sha=fc7a3d9396b443134666b9cf7cd946b532dc1781f5350c725849ac50d16a7198
  fi
  bash scripts/release/linux-jre.sh "$arch" "$work/$arch" >/dev/null
  jdk="$cache/$arch-jdk.tar.gz"
  if [[ ! -f "$jdk" ]]; then
    curl -fsSL --max-time 240 --retry 2 "https://cdn.azul.com/zulu/bin/zulu25.38.201-ca-jdk25.0.5.1-linux_$cpu.tar.gz" -o "$work/jdk.download"
    echo "$sha  $work/jdk.download" | shasum -a 256 -c -
    mv "$work/jdk.download" "$jdk"
  fi
  cp "$jdk" "$work/$arch/jdk.tar.gz"
  echo "$sha  jdk.tar.gz" > "$work/$arch/jdk.sha256"
done

# Keep restoration local to the VM check, including a failed guest test.
(
  guest="/media/psf/Home/${work#"$HOME"/}"
  state=$(prlctl status "$vm")
  case "${state##* }" in
    running) ;;
    suspended) trap 'prlctl suspend "$vm"' EXIT; prlctl start "$vm" ;;
    stopped) trap 'prlctl stop "$vm"' EXIT; prlctl start "$vm" ;;
    paused) trap 'prlctl pause "$vm"' EXIT; prlctl resume "$vm" ;;
    *) echo "Unexpected VM status: $state" >&2; exit 1 ;;
  esac
  # After resume, Tools can answer once before the user's share is stable.
  guest_shell=(prlctl exec "$vm" /usr/sbin/runuser -u "${GRAI_LINUX_USER:-parallels}" --
    /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash)
  # Its clock is behind until Parallels sets it, about half a minute after the resume. A request that a
  # test made before that would have expired.
  same_clock() {
    local now
    now=$(prlctl exec "$vm" /usr/bin/date +%s 2>/dev/null | tr -d '\r')
    [[ "$now" =~ ^[0-9]+$ ]] && ((now - $(date +%s) <= 2 && now - $(date +%s) >= -2))
  }
  ready=0
  for attempt in {1..90}; do
    if "${guest_shell[@]}" -n "$guest/linux-check.sh" >/dev/null 2>&1 && same_clock; then
      ready=$((ready + 1))
      if ((ready == 2)); then break; fi
    else
      ready=0
    fi
    sleep 3
  done
  if ((ready < 2)); then
    echo "$vm failed to become ready after 90 probes. Check Parallels Tools, runuser, and the Home share." >&2
    exit 1
  fi
  "${guest_shell[@]}" "$guest/linux-check.sh" arm64
)
# Rosetta reserves a large address space. Exercise the heap limit only in the native ARM64 guest.
docker run --rm --network none --platform linux/amd64 --cpus=2 -v "$work:/input:ro" \
  golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e \
  /bin/bash /input/linux-check.sh amd64
