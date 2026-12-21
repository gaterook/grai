#!/usr/bin/env python3
"""Submit only the signed macOS code in the final release archives to Apple."""

import argparse
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import verify
from verify import require


def payloads(assets, version, arch):
    """Recover the CLI, all native workers and the matching DuckDB JNI library."""
    stem = f"grai-{version}-darwin-{arch}"
    mcpb = verify.read(assets / (stem + ".mcpb"))
    cli = verify.unzip(mcpb, {"manifest.json": 1 << 20, "server/grai": verify.LIMIT})["server/grai"]
    name = stem + ".tar.gz"
    verify.check_archives(name, verify.read(assets / name), mcpb, "grai", cli, version)
    yield "grai", cli

    index = verify.embedded(cli)
    entries = {a["ID"]: a for a in index["Assets"]}
    require(index["Version"] == version and len(index["Assets"]) == len(entries) == 27
            and verify.JAVA <= entries.keys(), f"invalid {arch} connector index")
    for key, entry in sorted(entries.items()):
        name, _, raw = verify.package_bytes(assets, key, entry)
        if key == "duckdb":
            lib = "libduckdb_java.so_macos_" + arch
            with zipfile.ZipFile(io.BytesIO(raw)) as jar:
                require(jar.namelist().count(lib) == 1 and jar.getinfo(lib).file_size <= verify.LIMIT, lib)
                yield lib, jar.read(lib)
        elif key not in verify.JAVA:
            require(entry["Platform"] == f"darwin-{arch}", name)
            yield key, raw


def extract(assets, version, arch, directory, teams):
    directory.mkdir()
    cpu = "x86_64" if arch == "amd64" else "arm64"
    hashes = {}
    for name, data in payloads(assets, version, arch):
        path = directory / name
        path.write_bytes(data)
        path.chmod(0o755)
        require(verify.output("/usr/bin/lipo", "-archs", path).strip() == cpu, path)
        hashes[name] = verify.check_signature(path, teams)
    require(teams == {"3TQQT549QW"}, "unexpected Developer ID team")
    require(len(set(hashes.values())) == len(hashes) == 25, f"incomplete {arch} notarization set")
    return hashes


def stage(assets, version, arch, work, teams):
    # Deterministic ZIPs let a retry find the exact same submission after interruption.
    directory = work / f"darwin-{arch}"
    hashes = extract(assets, version, arch, directory, teams)
    archive = work / f"grai-{version}-darwin-{arch}.zip"
    with zipfile.ZipFile(archive, "x") as bundle:
        for name in hashes:
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100755 << 16
            bundle.writestr(info, verify.read(directory / name), compress_type=zipfile.ZIP_DEFLATED)
    return archive, hashes


def credentials():
    profile = os.environ.get("GRAI_NOTARY_PROFILE") or "gaterook-notary"
    keychain = os.environ.get("GRAI_NOTARY_KEYCHAIN") or os.environ.get("GATEROOK_NOTARY_KEYCHAIN")
    if not keychain:
        result = subprocess.run(["git", "config", "--local", "--get", "grai.notaryKeychain"],
                                cwd=Path(__file__).resolve().parent, text=True, stdout=subprocess.PIPE)
        require(result.returncode in (0, 1), "cannot read the local notary Keychain setting")
        keychain = result.stdout.strip()
    args = ["--keychain-profile", profile]
    if keychain:
        args += ["--keychain", keychain]
    return args


def apple(auth, action, *args):
    # notarytool log already returns JSON. No credentials or logs go into assets.
    fmt = [] if action == "log" else ["--output-format", "json"]
    return verify.load(subprocess.check_output(
        ["/usr/bin/xcrun", "notarytool", action, *args, *auth, *fmt],
        stdin=subprocess.DEVNULL, timeout=2100))


def check_log(log, job, digest, hashes):
    require(log["jobId"] == job and log["status"] == "Accepted" and log["statusCode"] == 0,
            f"Apple did not accept submission {job}")
    require(log["sha256"] == digest, "Apple received a different archive")
    tickets = {item["cdhash"] for item in log["ticketContents"] if item["digestAlgorithm"] == "SHA-256"}
    missing = [name for name, cdhash in hashes.items() if cdhash not in tickets]
    require(not missing, f"missing Apple tickets for {missing}")


def submission(auth, archive, hashes, state, submit):
    digest = verify.sha(verify.read(archive, 1 << 30))
    record = state / f"{digest}.id"
    if not record.exists():
        require(submit, f"missing Apple submission for {archive.name}")
        print(f"Submitting {archive.name} to Apple", flush=True)
        response = apple(auth, "submit", archive, "--no-wait")
        # Save the ID before waiting. A network outage or timeout must not
        # cause the next publish to submit the same archive again.
        with record.open("x") as dest:
            dest.write(response["id"] + "\n")
    job = verify.read(record, 128).decode("ascii").strip()
    require(re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", job),
            f"invalid notary submission ID in {record}")
    print(f"Checking {archive.name} with Apple ({job})", flush=True)
    if submit:
        apple(auth, "wait", job, "--timeout", "30m")
    log = apple(auth, "log", job)
    report = state / f"{job}.json"
    report.write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
    if log.get("issues"):
        print(f"Review Apple's findings in {report}", flush=True)
    check_log(log, job, digest, hashes)


def notarize(assets, version, *, submit):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "invalid release version")
    sums = verify.sha(verify.read(assets / "checksums.txt"))
    require(verify.read(assets.parent / "tested") == f"{sums}  checksums.txt\n".encode(),
            "release files have not passed the local release tests")
    state = assets.parent / "notary"
    state.mkdir(mode=0o700, exist_ok=True)
    require(state.is_dir() and not state.is_symlink(), state)
    auth = credentials()
    teams = set()
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        work = Path(tmp)
        bundles = [stage(assets, version, arch, work, teams) for arch in ("arm64", "amd64")]
        for archive, hashes in bundles:
            submission(auth, archive, hashes, state, submit)
            print(f"Accepted {archive.name}, {len(hashes)} Apple tickets verified", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        notarize(args.assets, args.version, submit=True)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Apple notarization failed: {exc}") from exc
