#!/usr/bin/env python3
"""Upload a verified GRAI release to an existing tag. Never replace an asset."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from notarize import notarize

REPO = "gaterook/grai"
BATCH = 20
RETRIES = 4
SIGNATURE = "checksums.txt.sig"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def local_assets(folder, version, *, historical=False):
    require(folder.is_dir() and not folder.is_symlink(), "expected an asset directory")
    folder = folder.absolute()
    files = {}
    for path in folder.iterdir():
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", path.name),
                f"invalid local asset: {path.name!r}")
        if path.name == SIGNATURE:
            require(info.st_size <= 64 << 10, "oversized checksums.txt.sig")
        if path.name == "checksums.txt":
            require(info.st_size <= 1 << 20, "oversized checksums.txt")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
        files[path.name] = (info.st_size, "sha256:" + digest.hexdigest())

    # Only manual Apple checks of older releases may omit a signature.
    # Authenticate the final checksum file with the updater's embedded keys.
    expected = {"checksums.txt", "manifest.json"}
    require("checksums.txt" in files, "missing checksums.txt")
    if SIGNATURE in files:
        subprocess.run(["go", "run", "./scripts/release-key", "verify",
                        "-sums", str(folder / "checksums.txt"), "-sig", str(folder / SIGNATURE)],
                       cwd=Path(__file__).resolve().parents[2], check=True, timeout=300,
                       env=dict(os.environ, GOWORK="off", GOFLAGS="", GOPROXY="off", GOTOOLCHAIN="local"))
        expected.add(SIGNATURE)
    else:
        require(historical and tuple(map(int, version.split("."))) < (0, 7, 3),
                "missing checksums.txt.sig")

    sums = (folder / "checksums.txt").read_bytes()
    require(sums.endswith(b"\n"), "invalid checksums.txt")
    names = set()
    for line in sums.decode("ascii").split("\n")[:-1]:
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        require(match, "malformed checksums.txt line")
        digest, name = match.groups()
        require(name in files and name not in names and files[name][1] == "sha256:" + digest,
                f"missing, duplicate or changed asset: {name}")
        names.add(name)
    require(names == set(files) - {"checksums.txt", SIGNATURE}, "unexpected files or incomplete checksums")

    manifest = json.loads((folder / "manifest.json").read_bytes())
    require(manifest["version"] == version and len(manifest["assets"]) == 6, "wrong manifest")
    for system in ("darwin", "linux", "windows"):
        for arch in ("amd64", "arm64"):
            stem = f"grai-{version}-{system}-{arch}"
            name = stem + (".zip" if system == "windows" else ".tar.gz")
            expected.update((name, stem + ".mcpb"))
            size, digest = files[name]
            require({"os": system, "arch": arch, "name": name, "size": size,
                     "sha256": digest[7:],
                     "url": f"https://github.com/{REPO}/releases/download/v{version}/{name}"}
                    in manifest["assets"], f"invalid manifest entry for {name}")
    require(expected <= set(files), "missing release archives or extensions")
    groups = {}
    for name in set(files) - expected:
        match = re.fullmatch(r"grai-runtime-(go-[a-z0-9-]+|duckdb|h2|msaccess|plugin-host)-([a-f0-9]{20})\.gz", name)
        require(match and files[name][1][7:27] == match[2], f"unexpected release asset: {name}")
        groups[match[1]] = groups.get(match[1], 0) + 1
    require(len(groups) == 27 and {"duckdb", "h2", "msaccess", "plugin-host"} <= groups.keys()
            and all(count == (6 if key.startswith("go-") else 1) for key, count in groups.items()),
            "expected 23 Go packages per target and four shared JARs")
    return files


def gh(*args, **opts):
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1")
    return subprocess.run(["gh", *args], check=True, env=env, **opts)


def api(path):
    # Reads can be repeated. Never interpret a failed lookup as an absent release.
    for attempt in range(RETRIES):
        try:
            result = gh("api", "--hostname", "github.com", f"repos/{REPO}/{path}",
                        stdout=subprocess.PIPE, timeout=90)
            return json.loads(result.stdout)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == RETRIES - 1:
                raise
            time.sleep(2 ** attempt)


def pages(path):
    page = 1
    while True:
        values = api(f"{path}?per_page=100&page={page}")
        require(isinstance(values, list), f"invalid GitHub response for {path}")
        yield from values
        if len(values) < 100:
            return
        page += 1


def check_tag(tag, commit):
    ref = api(f"git/ref/tags/{tag}")
    require(ref["ref"] == "refs/tags/" + tag, f"expected exact remote tag {tag}")
    obj = ref["object"]
    # GitHub returns a tag object for an annotated tag and a commit for a lightweight tag.
    for _ in range(8):
        if obj["type"] != "tag":
            break
        require(re.fullmatch("[a-f0-9]{40}", obj["sha"]), "invalid annotated tag")
        obj = api("git/tags/" + obj["sha"])["object"]
    require(obj["type"] == "commit" and obj["sha"] == commit, f"remote {tag} does not point to {commit}")


def lookup(tag):
    # Drafts are visible in the authenticated list, but can be absent from /tags/{tag}.
    matches = [item for item in pages("releases") if item["tag_name"] == tag]
    require(len(matches) <= 1, f"ambiguous release for {tag}")
    return matches[0] if matches else None


def wait_for_visibility(read, message):
    # Successful writes can precede their appearance in GitHub's read APIs.
    # Only a missing result is transient. Never repeat the write or swallow
    # a failed identity, target, notes or digest check.
    for delay in (0, 1, 2, 4, 8, 16):
        if delay:
            time.sleep(delay)
        result = read()
        if result is not None:
            return result
    raise ValueError(message)


def check_release(item, tag, commit, release_id, draft, notes):
    require(item and item["id"] == release_id and item["tag_name"] == tag
            and item["draft"] is draft and item["prerelease"] is False
            and item["target_commitish"] == commit,
            f"expected {'draft' if draft else 'published release'} {tag} at {commit}")
    require((item["body"] or "").strip().replace("\r\n", "\n") == notes,
            "release has different notes")


def missing(release_id, expected):
    seen = set()
    for item in pages(f"releases/{release_id}/assets"):
        name = item["name"]
        require(name in expected and name not in seen, f"extra or duplicate remote asset: {name!r}")
        require(item["state"] == "uploaded" and (item["size"], item["digest"]) == expected[name],
                f"remote asset differs or is incomplete: {name}. No files were replaced")
        seen.add(name)
    print(f"Verified {len(seen)} of {len(expected)} remote assets", flush=True)
    return sorted(set(expected) - seen)


def publish(args):
    files = local_assets(args.assets, args.version)
    tag = "v" + args.version
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", args.commit + "^{commit}"],
        cwd=Path(__file__).resolve().parent, text=True, timeout=15).strip()
    require(re.fullmatch("[a-f0-9]{40}", commit) and commit.startswith(args.commit), "invalid commit")
    notes = args.notes.read_text(encoding="utf-8").strip()
    require(notes, "release notes cannot be empty")
    # Check Apple's current response even when invoked outside release.sh.
    # Only release.sh may submit new code for notarization.
    notarize(args.assets, args.version, submit=False)
    check_tag(tag, commit)
    release = lookup(tag)
    if release is None:
        gh("release", "create", tag, "--repo", REPO, "--verify-tag", "--draft",
           "--target", commit, "--title", tag, "--notes-file", args.notes.absolute(), timeout=120)
        release = wait_for_visibility(lambda: lookup(tag), f"created {tag} but the draft is not visible")
    require(release and type(release["draft"]) is bool, f"missing draft: {tag}")
    release_id = release["id"]
    require(type(release_id) is int and release_id > 0, "invalid release ID")

    def published():
        check_tag(tag, commit)
        if api("releases/latest")["id"] != release_id:
            return None
        item = api(f"releases/tags/{tag}")
        if item["draft"] is True:
            check_release(item, tag, commit, release_id, True, notes)
            return None
        check_release(item, tag, commit, release_id, False, notes)
        if missing(release_id, files):
            return None
        return item

    if release["draft"] is False:
        # An earlier run published it and a later step can still be missing.
        # Check everything again, and write nothing.
        wait_for_visibility(published, f"{tag} is public but is not the complete latest release")
        print(f"{tag} is already published and verified")
        return
    check_release(release, tag, commit, release_id, True, notes)

    # A failed batch may already have uploaded some files. Reconcile by
    # digest before retrying and only send names that are still missing.
    pending = missing(release_id, files)
    for attempt in range(RETRIES + 1):
        if not pending:
            break
        if attempt:
            time.sleep(2 ** attempt)
            check_tag(tag, commit)
        for start in range(0, len(pending), BATCH):
            check_release(api(f"releases/{release_id}"), tag, commit, release_id, True, notes)
            try:
                gh("release", "upload", tag, "--repo", REPO, *pending[start:start+BATCH],
                   cwd=args.assets, timeout=900)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                print("Batch interrupted. Checking the draft before retrying.", flush=True)
                break
        pending = missing(release_id, files)
    require(not pending, f"draft is incomplete: {pending}")
    require(local_assets(args.assets, args.version) == files, "local files changed during upload")
    require(not missing(release_id, files), "draft assets changed before publication")
    check_tag(tag, commit)
    check_release(lookup(tag), tag, commit, release_id, True, notes)
    gh("release", "edit", tag, "--repo", REPO, "--draft=false", "--latest", timeout=120)
    wait_for_visibility(published, f"published {tag} but could not verify the complete latest release")
    print(f"Published and verified https://github.com/{REPO}/releases/tag/{tag}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--notes", type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version), "expected X.Y.Z")
    require(re.fullmatch("[0-9a-f]{7,40}", args.commit), "expected a Git commit ID")
    publish(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"release publication failed: {exc}") from exc
