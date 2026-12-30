#!/usr/bin/env bash
# Run from a clean macOS checkout. Only publish modifies GitHub and GRAI's site.
set -euo pipefail
cd "$(dirname "$0")/.."
action=${1:-}
version=${2:-}
version=${version#v}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$action" != build && "$action" != test && "$action" != notarize && "$action" != publish ]]; then
  echo "Usage: bash scripts/release.sh {build|test|notarize|publish} X.Y.Z [release-notes.md]" >&2
  exit 2
fi
[[ $(uname -s) == Darwin ]] || { echo "Use the signing Mac" >&2; exit 1; }
source scripts/jvm-tools.sh
export GRAI_NO_AUTO_UPDATE=1 GOWORK=off
if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
unset LDFLAGS GOOS GOARCH GOFLAGS CGO_ENABLED GRAI_TARGET_ARCH GRAI_TEST_CLI_DIST GRAI_TEST_PACKAGE_DIR GRAI_BASE_URL GRAI_REPO GRAI_HOME GRAI_JAVA_BASE_URL GRAI_RUNTIME_DIR
sha=$(git rev-parse HEAD)
commit=$(git rev-parse --short HEAD)
base="$PWD/dist/releases"
out="$base/$version-$commit"
targets="$out/targets"
tag="v$version"
signature="$out/assets/checksums.txt.sig"
verify_signature() {
  GOPROXY=off GOTOOLCHAIN=local GOFLAGS= go run ./scripts/release-key verify \
    -sums "$out/assets/checksums.txt" -sig "$1"
}
check_source() {
  [[ $(git rev-parse HEAD) == "$sha" && -z $(git status --porcelain) ]] || {
    echo "Release sources changed or checkout is dirty" >&2; exit 1
  }
  [[ $(awk '$1=="Version" && $2=="=" {gsub(/"/,"",$3); print $3}' internal/version/version.go) == "$version" ]] || {
    echo "Set the version in the repository before building" >&2; exit 1
  }
}
check_source
case "$action" in
  build)
    if [[ -z "${GRAI_CODESIGN_IDENTITY:-}" ]]; then
      identities=$(security find-identity -v -p codesigning | awk '/"Developer ID Application:/ {print $2}')
      [[ "$identities" =~ ^[0-9A-Fa-f]{40}$ ]] || { echo 'Set GRAI_CODESIGN_IDENTITY to a Developer ID Application certificate hash' >&2; exit 1; }
      export GRAI_CODESIGN_IDENTITY="$identities"
    fi
    java="$base/java-$(git rev-parse --short HEAD:jvm)"
    bash scripts/release/prepare-java.sh "$java"
    mkdir -p "$base"
    # A previously built version remains available until explicitly moved.
    mkdir "$out"
    cp -R "$java/runtime" "$out/runtime"
    date_utc=$(date -u -r "$(git show -s --format=%ct HEAD)" +%Y-%m-%dT%H:%M:%SZ)
    pkg=github.com/gaterook/grai/internal/version
    ldflags="-s -w -X $pkg.Version=$version -X $pkg.Commit=$commit -X $pkg.BuildDate=$date_utc"
    export GOMAXPROCS="${GOMAXPROCS:-5}"
    for os in darwin windows linux; do
      for arch in arm64 amd64; do
        target="$targets/$os-$arch"
        echo "Building $version ($commit) for $os-$arch"
        go run ./cmd/grai-pack -runtime "$out/runtime" -out "$target/packages" -version "$version" -target "$os-$arch"
        overlay="$target/packages/overlay.json"
        suffix=""
        if [[ "$os" == windows ]]; then suffix=.exe; fi
        (
          export GOOS="$os" GOARCH="$arch" CGO_ENABLED=0
          if [[ "$os" == darwin ]]; then export CGO_ENABLED=1; fi
          go build -trimpath -overlay "$overlay" -ldflags "$ldflags" -o "$target/grai$suffix" ./cmd/grai
          if [[ "$os" == darwin ]]; then
            ln -s ../../runtime "$target/runtime"
            # Installed extensions expect this identifier and team (internal/updater/program.go).
            codesign --force --sign "$GRAI_CODESIGN_IDENTITY" --identifier com.gaterook.grai --options runtime --timestamp \
              --entitlements scripts/release/grai.entitlements "$target/grai"
            codesign --verify --strict "$target/grai"
          else
            go test -c -overlay "$overlay" -o "$target/ops.test$suffix" ./internal/ops
            go test -c -o "$target/scripts.test$suffix" ./scripts
            go test -c -o "$target/worker.test$suffix" ./internal/worker
          fi
        )
        go run -overlay "$overlay" -ldflags "$ldflags" ./scripts/package-cli -dist "$target" -os "$os" -arch "$arch"
      done
    done
    check_source
    python3 scripts/release/verify.py --targets "$targets" --out "$out/assets" --version "$version" --commit "$commit"
    echo "Local release files in $out/assets"
    ;;
  test)
    test -f "$out/assets/checksums.txt"
    rm -f "$out/tested"
    bash scripts/release/test.sh "$targets"
    check_source
    # Bind passing tests to the actual binaries that will be uploaded.
    scratch=$(mktemp -d "$out/recheck.XXXXXXXX")
    trap 'rm -rf "$scratch"' EXIT
    python3 scripts/release/verify.py --targets "$targets" --out "$scratch/assets" --version "$version" --commit "$commit"
    # A retry after notarization can already have a detached signature.
    if [[ -e "$signature" || -L "$signature" ]]; then
      [[ -f "$signature" && ! -L "$signature" ]]
      verify_signature "$signature"
      cp "$signature" "$scratch/assets/"
    fi
    diff -qr "$scratch/assets" "$out/assets"
    (cd "$out/assets"; shasum -a 256 checksums.txt) > "$out/tested"
    ;;
  notarize|publish)
    if [[ "$action" == publish ]]; then
      notes=${3:-"docs/releases/$tag.md"}
      test -s "$notes" || { echo "Missing release notes: $notes" >&2; exit 1; }
      [[ $(git branch --show-current) == main ]] || { echo "Publish from main" >&2; exit 1; }
    fi
    # Apple must accept the same code that passed the guest and host tests
    # before creating a tag or pushing anything to GitHub.
    (cd "$out/assets"; shasum -a 256 -c ../tested; shasum -a 256 -c checksums.txt)
    if [[ -e "$signature" || -L "$signature" ]]; then
      [[ -f "$signature" && ! -L "$signature" ]]
      verify_signature "$signature"
    else
      scratch=$(mktemp -d "$out/sign.XXXXXXXX")
      trap 'rm -rf "$scratch"' EXIT
      bash scripts/release/sign-checksums.sh sign "$out/assets/checksums.txt" > "$scratch/signature"
      verify_signature "$scratch/signature"
      ln "$scratch/signature" "$signature"
    fi
    check_source
    python3 -B scripts/release/notarize.py --assets "$out/assets" --version "$version"
    check_source
    [[ "$action" == publish ]] || exit 0
    # Check the tickets with macOS before creating a tag or writing to GitHub.
    python3 -B scripts/release/check_notarization.py --assets "$out/assets" --version "$version"
    check_source
    [[ $(gh repo view --json nameWithOwner -q .nameWithOwner) == gaterook/grai ]]
    git fetch origin main
    git merge-base --is-ancestor FETCH_HEAD "$sha"
    if git show-ref --verify --quiet "refs/tags/$tag"; then
      [[ $(git rev-parse "$tag^{commit}") == "$sha" ]] || { echo "Refusing to move $tag" >&2; exit 1; }
    else
      if [[ -n $(git ls-remote origin "refs/tags/$tag") ]]; then
        git fetch origin "refs/tags/$tag:refs/tags/$tag"
        [[ $(git rev-parse "$tag^{commit}") == "$sha" ]] || { echo "Remote tag conflict" >&2; exit 1; }
      else
        git tag -a "$tag" "$sha" -m "Release GRAI $version"
      fi
    fi
    check_source
    # The first signature-enforcing installer cannot install the previous
    # latest release. Keep main's installer usable while the draft uploads.
    if [[ "$version" == 0.7.3 ]]; then
      git push origin "refs/tags/$tag:refs/tags/$tag"
    else
      git push --atomic origin "$sha:refs/heads/main" "refs/tags/$tag:refs/tags/$tag"
    fi
    python3 scripts/release/publish.py --assets "$out/assets" --version "$version" --commit "$commit" --notes "$notes"
    if [[ "$version" == 0.7.3 ]]; then
      check_source
      git push origin "$sha:refs/heads/main"
    fi
    # Installed copies learn about the release only from this file. It names
    # the release after it is public and verified, never before.
    python3 -B scripts/release/site_manifest.py --assets "$out/assets" --version "$version"
    ;;
esac
