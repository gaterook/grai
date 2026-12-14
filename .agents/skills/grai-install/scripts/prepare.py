#!/usr/bin/env python3
"""Build a pinned GRAI distribution for one local user without editing IDE settings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPOSITORY = "https://github.com/gaterook/grai.git"
REVISION = "c6151a33785838323507b9130765270e23573f11"
VERSION = "0.2.1"
RECEIPT = ".grai-build.json"
SERVER = Path("codex/plugins/grai/server/grai")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_tools(build):
    require(sys.platform == "darwin", "GRAI desktop packages require macOS.")
    require(sys.version_info >= (3, 10), "Use Python 3.10 or newer.")
    javac = subprocess.check_output(
        ["/usr/libexec/java_home", "--exec", "javac", "-version"],
        stderr=subprocess.STDOUT, text=True,
    )
    major = re.search(r"javac (\d+)", javac)
    require(major and int(major[1]) >= 21, "The default macOS JDK must be 21 or newer.")
    if build:
        missing = [x for x in ("git", "mvn", "cargo", "rustc", "cc", "python3") if not shutil.which(x)]
        require(not missing, "Missing build tools: " + ", ".join(missing))
        version = subprocess.check_output(["rustc", "--version"], text=True).split()[1]
        require(tuple(map(int, version.split(".")[:2])) >= (1, 91), "Use Rust 1.91 or newer.")


def inventory(root):
    result = {}
    for item in sorted(root.rglob("*")):
        mode = item.lstat().st_mode
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode), f"Unexpected package entry: {item}")
        if stat.S_ISREG(mode) and item != root / RECEIPT and item.name != ".DS_Store":
            result[str(item.relative_to(root))] = hashlib.sha256(item.read_bytes()).hexdigest()
    require(os.access(root / SERVER, os.X_OK) and (root / SERVER).is_file(), "Missing executable")
    return {"revision": REVISION, "files": result}


def verify(root):
    require(not root.is_symlink() and root.is_dir(), f"Unsafe install directory: {root}")
    receipt = root / RECEIPT
    error = f"Unrecognized or modified installation. Inspect and move it aside first: {root}"
    require(not receipt.is_symlink() and receipt.is_file(), error)
    require(json.loads(receipt.read_text()) == inventory(root), error)


def run(command, cwd):
    # An IDE may have inherited a project-specific Git worktree or index.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    subprocess.run(command, cwd=cwd, env=env, check=True, stdout=sys.stderr, stdin=subprocess.DEVNULL)


def build(destination):
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        # Never execute build scripts from the active project or a moving branch tip.
        checkout = Path(tmp) / "source"
        git = ["git", "-c", "core.hooksPath=/dev/null", "--no-replace-objects"]
        run([*git, "clone", "--no-checkout", "--no-tags", "--single-branch",
             "--branch", "main", REPOSITORY, str(checkout)], tmp)
        run([*git, "checkout", "--detach", REVISION], checkout)
        run(["./build.sh"], checkout)
        dist = checkout / "dist"
        run([str(dist / SERVER), "--version"], dist)
        (dist / RECEIPT).write_text(json.dumps(inventory(dist), sort_keys=True))
        require(not os.path.lexists(destination), "Another installation appeared. Retry.")
        dist.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check prerequisites without installing")
    args = parser.parse_args()
    home = Path.home().resolve(strict=True)
    parent = home / ".local/share/grai"
    require(parent.resolve() == parent, f"Refusing a redirected install directory: {parent}")
    root = parent / VERSION
    exists = os.path.lexists(root)
    check_tools(build=not exists)
    if exists:
        verify(root)
    if args.check:
        print(json.dumps({"version": VERSION, "prepared": exists, "destination": str(root)}))
        return
    if not exists:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        build(root)
        verify(root)
    print(json.dumps({
        "version": VERSION, "revision": REVISION, "marketplace": str(root / "codex"),
        "bundle": str(root / "grai.mcpb"),
        "mcpServers": {"grai": {"type": "stdio", "command": str(root / SERVER),
                                "args": ["serve", "--interactive", "--threads", "5", "--setup", "--watch"]}},
    }, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"GRAI preparation failed: {error}")
