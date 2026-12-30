#!/usr/bin/env python3
"""Name a published GRAI release on GRAI's site, from which installed copies learn about it.

The site is the branch gh-pages of this repository. This adds one commit that changes only
update/manifest.json, without a checkout and without force, and waits until the site serves it.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import publish

# Published versions of GRAI ask for exactly this address. It never changes.
URL = "https://grai.gaterook.com/update/manifest.json"
PATH = "update/manifest.json"
BRANCH = "refs/heads/gh-pages"
LIMIT = 4 << 20
PUSHES = 5
# GitHub Pages builds for a minute or two, and its CDN keeps an old answer for ten.
PATIENCE = 20 * 60
PAUSE = 15


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse(data):
    """Return the version of a manifest as numbers, or None when it names no release."""
    try:
        version = json.loads(data)["version"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        return None
    return tuple(map(int, version.split(".")))


def git(repo, *args, check=True, env=None, **opts):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", **(env or {}))
    return subprocess.run(["git", "-C", str(repo), *args], check=check, env=env,
                          stdout=subprocess.PIPE, timeout=300, **opts)


def text(repo, *args, **opts):
    return git(repo, *args, **opts).stdout.decode().strip()


def commit(repo, base, data, version):
    """Write a commit on base that changes nothing but the manifest. No branch or file moves."""
    blob = text(repo, "hash-object", "-w", "--stdin", input=data)
    work = Path(repo) / "build"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work, prefix="site.") as folder:
        env = {"GIT_INDEX_FILE": str((Path(folder) / "index").absolute())}
        git(repo, "read-tree", base, env=env)
        git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{PATH}", env=env)
        tree = text(repo, "write-tree", env=env)
    new = text(repo, "commit-tree", tree, "-p", base, "-m", f"Name GRAI {version} as the newest version")
    changed = git(repo, "diff-tree", "-r", "-z", "--name-only", "--no-commit-id", base, new).stdout
    require(changed == PATH.encode() + b"\0", f"the commit for the site changes other files: {changed!r}")
    return new


def put(repo, remote, data, version):
    """Push the manifest. Return False when the site already names a newer release."""
    wanted = parse(data)
    require(wanted and ".".join(map(str, wanted)) == version, "manifest.json names another version")
    for attempt in range(PUSHES):
        if attempt:
            time.sleep(2 ** attempt)
        git(repo, "fetch", "--no-tags", "--no-write-fetch-head", remote, f"+{BRANCH}:refs/grai/site")
        base = text(repo, "rev-parse", "--verify", "refs/grai/site^{commit}")
        listed = git(repo, "ls-tree", "-z", base, "--", PATH).stdout
        current = git(repo, "cat-file", "blob", f"{base}:{PATH}").stdout if listed else b""
        if current == data:
            print(f"{PATH} on gh-pages already names {version}", flush=True)
            return True
        named = parse(current)
        if named and named > wanted:
            print(f"The site already names the newer GRAI {'.'.join(map(str, named))}. It stays as it is.", flush=True)
            return False
        new = commit(repo, base, data, version)
        # Without force the push fails when somebody else moved the branch. Look at the new state then.
        if git(repo, "push", remote, f"{new}:{BRANCH}", check=False).returncode == 0:
            print(f"Put GRAI {version} into {PATH} on gh-pages", flush=True)
            return True
        print("gh-pages moved or refused the push. Trying again.", flush=True)
    raise ValueError(f"could not push {PATH} to gh-pages")


def check_public(data, version):
    """Refuse a release that is not public, complete with this manifest and the latest one."""
    latest = publish.api("releases/latest")
    require(latest["tag_name"] == "v" + version and latest["draft"] is False and latest["prerelease"] is False,
            f"v{version} is not the latest public release")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    require([(a["size"], a["digest"]) for a in latest["assets"] if a["name"] == "manifest.json"] == [(len(data), digest)],
            f"v{version} was published with another manifest.json")


class SameAddress(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # Installed copies accept no other host either.


def fetch(url=URL):
    request = urllib.request.Request(url, headers={"User-Agent": "grai-release", "Accept": "application/json"})
    with urllib.request.build_opener(SameAddress).open(request, timeout=30) as response:
        return response.read(LIMIT + 1)


def wait(data, version, *, read=fetch, patience=PATIENCE):
    """Return once the site serves exactly data."""
    end = time.monotonic() + patience
    seen = "nothing yet"
    while True:
        try:
            served = read()
            if served == data:
                print(f"{URL} names GRAI {version}", flush=True)
                return
            named = parse(served)
            if named and named > parse(data):
                print(f"{URL} names a newer GRAI", flush=True)
                return
            seen = "GRAI " + ".".join(map(str, named)) if named else "no release"
        except (urllib.error.URLError, OSError) as exc:
            seen = f"an error ({exc})"
        if time.monotonic() >= end:
            raise ValueError(f"{URL} still answers with {seen}")
        print(f"Waiting for the site: it answers with {seen}", flush=True)
        time.sleep(PAUSE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--remote", default="origin")
    args = parser.parse_args()
    data = (args.assets / "manifest.json").read_bytes()
    require(len(data) <= LIMIT, "manifest.json is too large")
    check_public(data, args.version)
    if put(args.repo, args.remote, data, args.version):
        wait(data, args.version)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit(
            f"Installed copies do not learn about the release yet: {exc}.\n"
            "The release itself is not affected. Run the same publish command again. It repeats only what is missing.\n"
            "If main has moved since, run this step alone, from any checkout:\n"
            f"  python3 -B scripts/release/site_manifest.py {shlex.join(sys.argv[1:])}\n"
            f"Do not edit {PATH} by hand.") from exc
