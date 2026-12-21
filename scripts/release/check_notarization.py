#!/usr/bin/env python3
"""Verify downloaded release binaries on a clean Mac without any signing credentials."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from notarize import extract
from publish import local_assets
from verify import require


def check(assets, version):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "invalid release version")
    local_assets(assets, version)
    teams = set()
    with tempfile.TemporaryDirectory() as work:
        for arch in ("arm64", "amd64"):
            directory = Path(work) / arch
            hashes = extract(assets, version, arch, directory, teams)
            require(teams == {"3TQQT549QW"}, "unexpected Developer ID team")
            for name in hashes:
                # --check-notarization alone can exit successfully for a signed
                # binary without a ticket. Require the notarized predicate too.
                subprocess.run(["/usr/bin/codesign", "--verify", "--strict",
                                "--check-notarization", "-R=notarized", directory / name],
                               check=True, timeout=60)
            print(f"Verified {len(hashes)} notarized {arch} files including CLI {hashes['grai']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    check(args.assets, args.version)
