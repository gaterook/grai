# Verifying GRAI releases

The installers check the CLI archive against `checksums.txt`. The updater selects the archive for the exact version, operating system and CPU. It checks SHA-256 before replacing the executable. If a release omits `checksums.txt`, a build without a trusted key can use the hash in the release manifest. Conflicting hashes cause the update to fail.

**This source tree ships with an [empty release key list](../internal/updater/keys.go).** Checksums from the same source as the archive can detect corruption. A compromised source could change both files together. Only use release sources you trust. A build with extra update keys reports `extraUpdateKeys` in `grai version --json`.

## Choosing a source

- For a mirror, use an HTTPS release directory in `GRAI_BASE_URL` and an HTTPS Java mirror in `GRAI_JAVA_BASE_URL`. For a GitHub repository, use `GRAI_REPO=OWNER/NAME`. For a custom update feed, pass an HTTPS manifest or GitHub Releases API URL to `grai update --url`.
- Plain HTTP is reserved for loopback tests, for example `http://127.0.0.1:8080`. Keep usernames, passwords and fragments out of URLs. Keep redirects on HTTPS.
- The Unix installer needs curl or GNU wget until it can verify a signature. BusyBox wget alone is accepted only during signature verification.

## When a build trusts a release key

The updater checks `checksums.txt.sig` before accepting a release. At least one signature must verify against an embedded public key. Missing or invalid signatures block installation. The installers use the same key list. The Unix installer uses OpenSSL. Without it, that installer warns and continues with checksums alone only for the default official repository. An explicit repository or mirror requires OpenSSL once keys are embedded.

For a manual check of a **signed** release, obtain the trusted public key and its ID independently of the download. Save the PEM public key as `release.pem`. Download the archive, `checksums.txt` and `checksums.txt.sig` into a new directory, keeping their bytes unchanged. In that directory, set `key_id` and `archive` to the expected values and run the following in a POSIX shell.

```sh
(
set -eu
: "${key_id:?Set key_id to the trusted release key ID}"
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
