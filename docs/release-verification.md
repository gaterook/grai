# Verifying GRAI releases

Starting with 0.7.3, GRAI and its installers on macOS, Linux and Windows require a trusted signature on the exact bytes of `checksums.txt`. They check the CLI archive for the selected version, OS and CPU against its signed SHA-256 digest before installing it. A missing or invalid signature, a conflicting hash or a missing archive entry blocks the update. The signed list also covers the six Claude Desktop bundles, the connector files and the release manifest.

**Upgrading from 0.7.2 or earlier?** Those clients shipped without the public key. They can still show a checksum-only warning when updating to 0.7.3. To authenticate this first upgrade, use the [new installer](../README.md#quick-install) from a trusted source or verify the download manually. Subsequent updates use the embedded key. A test build with extra trust keys reports `extraUpdateKeys` in `grai version --json`.

The [public key for `grai-2026`](release-keys/grai-2026.pem) is RSA-4096. Its SHA-256 fingerprint (DER SubjectPublicKeyInfo) is `618c4ca853df48159c0c8c945734f978342a4e2fb9f86d4b434cd898a85a6451`. The signature uses RSA PKCS#1 v1.5 with SHA-256. Confirm the fingerprint independently of the release download.

## macOS release requirements

For every release, sign the CLI, each Go worker and the native DuckDB library on both Apple silicon and Intel with Developer ID Application, Hardened Runtime and a secure timestamp. Only the CLI has an entitlement, [`com.apple.security.automation.apple-events`](../scripts/release/grai.entitlements). It lets macOS ask the person before an MCP server controls another app. Without it macOS refuses that without a question. Verify the GateRook Team ID (`3TQQT549QW`) before submission and after publication. The CLI inside the Claude Desktop extension must match the executable in the CLI archive byte for byte. GitHub Actions build artifacts are for testing. Distribute the signed files from GitHub Releases.

After the local tests pass, `scripts/release.sh publish` sends Apple two ZIPs containing the exact signed code extracted from the tested assets. Each submission must have status `Accepted`, the expected archive SHA-256 and a ticket covering each code directory hash (CDHash). A failure blocks publication. The publisher checks the logs directly with Apple again before uploading to GitHub. Keep the private `notary/` directory next to `assets/` to resume after a timeout. Any change to the signed code requires a new submission.

Apple issues [online tickets for standalone binaries](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow). These files cannot carry stapled tickets. Keep network access available on first verification. On a Mac, check the installed CLI or substitute a path to an extracted executable.

```bash
codesign --verify --strict --check-notarization -R=notarized "$(command -v grai)"
```

After Apple accepts both submissions, `bash scripts/release.sh publish` runs `scripts/release/check_notarization.py` locally before creating the tag or pushing to GitHub. It verifies both architectures, checks the Developer ID team and requires a valid notarization ticket for each executable and native library. A failed check stops publication. The publisher also compares every uploaded asset's size and SHA-256 digest with the tested local files before and after making the release public.

For an independent check on a fresh Mac, open [Verify published macOS notarization](https://github.com/gaterook/grai/actions/workflows/notarization.yml), select **Run workflow** on `main` and enter the published tag, for example `v0.7.7`. Select the Intel option if Apple silicon runners are busy. This manual workflow downloads the published assets and runs the same verification on both architectures without executing the binaries. Publishing a release does not start it.

## Where the newest version comes from

GRAI and its installers read the newest version from `https://grai.gaterook.com/update/manifest.json`. It is a copy of the `manifest.json` of the newest release, a static file on GitHub Pages. GitHub's API would answer the same question, but only 60 times per hour and address.

The site is a hint and is not trusted. GRAI takes only the version from it, in the form `X.Y.Z`. It builds the addresses of the release files itself, always in `github.com/gaterook/grai`, and installs nothing without a valid signature on `checksums.txt`. A stale or broken site, an error page or someone else in control of it can at worst hide an update, or name another published release that is newer than the running one. An installer also refuses a version older than the installer itself or than the installed GRAI.

If the site does not answer, its file is not valid, or it names a release that does not exist, GRAI asks GitHub's API. It does so at most every six hours and waits twice as long after each failure, up to a week. It respects `Retry-After` and GitHub's rate limit. `grai update --check` and `--apply` may ask GitHub sooner, also when the site names no newer version.

Requests contain GRAI's version in `User-Agent` and, for the site, the `ETag` of its last answer. GRAI does not ask the site if `GRAI_REPO`, `GRAI_BASE_URL`, `GRAI_UPDATE_URL` or `--url` chooses another source.

Once a release is public and verified, `scripts/release.sh publish` puts its `manifest.json` on the site. It adds one commit to `gh-pages` that changes only this file, never replaces a newer version and never forces a push. Then it waits up to 20 minutes until the site serves the file.

## Automatic updates

An automatic update uses the same code as `grai update --apply` for the signature, the digests and the version, and it refuses more. It installs only a signed release that is newer than the running one, in place of the recorded executable with the recorded SHA-256. Another source turns it off. The [README](../README.md#updates) lists all conditions.

The idle daemon starts its own executable as a separate process. This process

1. downloads and checks the release while GRAI goes on working,
2. runs the new executable once as `grai update --trial`, which opens the vault and the database without changing them, so that a release for another system or a locked keystore stops nothing,
3. asks the daemon to stop, which refuses if somebody uses GRAI again,
4. keeps a copy of the previous executable next to the new one, writes the way back to `$GRAI_HOME/run/auto-update-undo.json` and starts the new daemon, and
5. watches whether the new daemon answers with its version, an open vault and an open database for 10 seconds.

If the new daemon does not, the process puts the previous executable back. The copy stays until the new daemon has worked for five minutes. If the update process was killed, or the new daemon stops three times before that, the next `grai` that needs a daemon goes back in the same way. It uses only a copy in the folder of the executable whose SHA-256 is the recorded one.

Before it goes back, GRAI compares the layout of the database and the vault with the state before the update. An earlier GRAI never opens data that a newer one has converted. In that case the new version stays installed and `grai status` says what happened. If neither version starts, for example because the keystore is locked, or if something else stopped the new daemon, GRAI does not hold it against the new one and tries again later. The result is in `$GRAI_HOME/run/auto-update.json` and the output in `$GRAI_HOME/run/auto-update.log`.

### Claude Desktop's extension

The extension contains a whole GRAI that only the person can update. On macOS it starts the installed GRAI instead, so that this one can update itself, if all of this is true:

- `$GRAI_HOME/run/installed.json` names GRAI 0.7.7 or later. It may be older than the extension, because it updates itself. The extension of 0.7.7 still requires one that is not older.
- It is not older than a daemon that the extension has just stopped.
- The file is in place with the recorded SHA-256.
- `codesign` confirms GateRook's Developer ID Application certificate, the identifier `com.gaterook.grai` and that debuggers may not attach.
- The program reports the recorded version and understands the extension. GRAI asks it only after the signature is confirmed.

Otherwise, and if an older installed GRAI ends at its start, the extension starts its own copy, which refuses to run a daemon while a newer GRAI is installed. After GRAI tried to go back from an update, the extension checks the executable again before it starts it. Windows and Linux programs carry no signature of their own, so the extension always starts its own copy there.

## Choosing a source

- For a mirror, use an HTTPS release directory in `GRAI_BASE_URL` and an HTTPS Java mirror in `GRAI_JAVA_BASE_URL`. For a GitHub repository, use `GRAI_REPO=OWNER/NAME`. For a custom update feed, pass an HTTPS manifest or GitHub Releases API URL to `grai update --url`.
- Plain HTTP is reserved for loopback tests, for example `http://127.0.0.1:8080`. Keep usernames, passwords and fragments out of URLs. Keep redirects on HTTPS.
- The macOS and Linux shell installer needs OpenSSL and curl or wget. Windows uses .NET. The CLI uses Go's built-in verifier on all three platforms. The same signature checks apply to mirrors.

## Signing a release

Run `bash scripts/release.sh build X.Y.Z`, then `bash scripts/release.sh test X.Y.Z` in the clean checkout on the signing Mac. The `notarize` and `publish` commands check the tested files and use the private key in macOS Keychain to sign the merged checksums. The signer never creates a key during publication. The updater's verifier checks the detached signature before Apple submission and again before publication. Keep `checksums.txt.sig` alongside the signed files and outside the checksum list.

`bash scripts/release/sign-checksums.sh public` prints the public key. Preserve access to the signing Mac. Plan rotation while the old key is available. Give a new key its own ID and Keychain tag before using the explicit `create` command. Generate the matching entries with `go run ./scripts/release-key snippets -id ID -pem public.pem` and update the CLI, both installers and the published public key together. Ship the new key in a release signed by the old key. During a transition the signature format accepts multiple signer lines under one header. If access to the only trusted key is lost, users need a separately authenticated installer to establish trust again.

## Manual verification

For a manual check of a **signed** release, obtain the trusted public key and its ID independently of the download. Save the PEM public key as `release.pem`. Download the archive, `checksums.txt` and `checksums.txt.sig` into a new directory, keeping their bytes unchanged. In that directory, set `archive` to the expected filename and run the following in a POSIX shell.

```sh
(
set -eu
key_id=grai-2026
openssl pkey -pubin -in release.pem -outform DER -out release.der
test "$(openssl dgst -sha256 release.der | awk '{print tolower($NF)}')" = 618c4ca853df48159c0c8c945734f978342a4e2fb9f86d4b434cd898a85a6451
: "${archive:?Set archive to the downloaded CLI archive name}"
sig=$(awk -v id="$key_id" '$1 == id && $2 == "rsa-pkcs1v15-sha256" {print $3; exit}' checksums.txt.sig)
test -n "$sig"
printf '%s' "$sig" | openssl base64 -d -A > signature.bin
openssl dgst -sha256 -verify release.pem -signature signature.bin checksums.txt
expected=$(awk -v name="$archive" 'substr($0, 67) == name {print tolower($1)}' checksums.txt)
actual=$(openssl dgst -sha256 "$archive" | awk '{print tolower($NF)}')
test "${#expected}" -eq 64 && test "$expected" = "$actual" || exit 1
echo "Archive verified"
)
```

Require both `Verified OK` for the signature and `Archive verified` for the matching archive checksum. Stop if either is missing. With the source checkout and an embedded release key, `go run ./scripts/release-key verify -sums checksums.txt -sig checksums.txt.sig` can also check the signature file.
