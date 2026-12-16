#!/usr/bin/env python3
"""Plan and run TypeScript node:test files in a trusted project.

    grai sync
    python3 node.py --grai /absolute/grai --runner-key deps-v1
    python3 node.py --grai /absolute/grai --runner-key deps-v1 --run

Use Node 22.18+ with erasable types and explicit import extensions. Add
--tsx for a project with the tsx loader installed (including JSX). Set
--runner-key to a non-secret revision covering resolved dependencies,
environment, external inputs and resources. Only --run executes tests.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from time import monotonic
from urllib.parse import unquote, urlsplit


SKIP = {"target", "dist", "build", "generated", "generated-sources", "node_modules", "vendor",
        "out", "keys", "secrets", "__pycache__"}
SUFFIXES = {".ts", ".tsx", ".mts", ".cts", ".java"}
CONFIG = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}


def files(root):
    for path in sorted(root.iterdir()):
        if path.name.startswith(".") or path.name in SKIP:
            continue
        if path.is_symlink():
            raise SystemExit("Linked files require an explicit project-specific runner")
        if path.is_dir():
            yield from files(path)
        elif path.is_file():
            yield path


def inputs(options):
    other = {"node": sha256(options.node.read_bytes()).hexdigest(), "platform": platform.platform(),
             "key": options.runner_key, "tsx": options.tsx, "adapter": sha256(Path(__file__).read_bytes()).hexdigest()}
    sources, tests = {}, []
    for path in files(options.repo):
        name = path.relative_to(options.repo).as_posix()
        if path.suffix in SUFFIXES:
            sources[name] = sha256(path.read_bytes()).hexdigest()
            if re.search(r"\.(spec|test)\.(tsx?|[mc]ts)$", name):
                tests.append(dict(id=name, source=name))
        elif path.name in CONFIG or re.fullmatch(r"tsconfig(?:\..+)?\.json", path.name):
            other["file:" + name] = sha256(path.read_bytes()).hexdigest()
    if not 1 <= len(tests) <= 100:
        raise SystemExit("Expected 1–100 .test or .spec TypeScript files")
    context = sha256(json.dumps(other, sort_keys=True).encode()).hexdigest()
    return dict(context=context, tests=tests), sources


def query(options, action, **args):
    r = subprocess.run([options.grai, "--repo", options.repo, "test", action],
                       input=json.dumps(args), capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise SystemExit(f"grai test {action} failed. {(r.stderr or r.stdout).strip()}")
    return json.loads(r.stdout)


def run(options, test, sources):
    """Use fresh V8 script URLs as partial evidence, including dynamic imports."""
    with tempfile.TemporaryDirectory(prefix="grai-coverage-") as out:
        start = monotonic()
        command = [options.node, *(["--import", "tsx"] if options.tsx else []),
                   "--test", "--test-reporter=tap", "./" + test]
        # No shell evaluation of paths or test output.
        r = subprocess.run(command, cwd=options.repo, text=True, stdout=subprocess.PIPE,
                           env=dict(os.environ, NODE_V8_COVERAGE=out))
        row = dict(id=test, status="error", duration_ms=round(1000 * (monotonic() - start)))
        print(r.stdout, file=sys.stderr, end="")
        if r.returncode:
            return dict(row, status="failed")
        totals = re.findall(r"^# (tests|pass|fail|cancelled|skipped|todo) (\d+)\s*$", r.stdout, re.M)
        data = {k: int(n) for k, n in totals}
        if len(totals) != 6 or len(data) != 6 or not data["tests"]:
            return row
        if data["skipped"] or data["todo"]:
            return dict(row, status="skipped")
        if data["tests"] != data["pass"] or data["cancelled"] or data["fail"]:
            return row
        seen = set()
        for artifact in Path(out).glob("coverage-*.json"):
            for item in json.loads(artifact.read_bytes())["result"]:
                url = urlsplit(item["url"])
                if url.scheme == "file" and not url.netloc:
                    path = Path(unquote(url.path))
                    if path.is_relative_to(options.repo):
                        name = path.relative_to(options.repo).as_posix()
                        if name in sources:
                            seen.add(name)
        if test not in seen:
            return row
        return dict(row, status="passed", covered=sorted(seen))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--grai", required=True, type=Path)
    parser.add_argument("--runner-key", required=True)
    parser.add_argument("--tsx", action="store_true", help="use the project's trusted tsx loader")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--run", action="store_true")
    actions.add_argument("--request", action="store_true")
    parser.add_argument("--full", action="store_true")
    options = parser.parse_args()
    if options.full and not options.run:
        parser.error("--full requires --run")
    options.grai = options.grai.resolve(strict=True)
    options.repo = options.repo.resolve(strict=True)
    if not options.runner_key.strip() or not shutil.which("node"):
        parser.error("Use a nonempty runner key and a trusted Node executable on PATH")
    options.node = Path(shutil.which("node")).resolve(strict=True)
    request, sources = inputs(options)
    plan = query(options, "plan", **request, limit=100)
    encoded = json.dumps(sources, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if sha256(encoded.encode()).hexdigest() != plan["indexed_sources_sha256"]:
        raise SystemExit("Indexed sources differ from runner files. Check exclusions and run full project checks")
    if options.request:
        print(json.dumps(request))
        return
    print(json.dumps(plan, indent=2), flush=True)
    rows = plan["results"]
    if (plan["truncated"] or sorted(t["id"] for t in request["tests"]) != sorted(t["id"] for t in rows)
            or any(t["action"] not in ("run", "cached", "deferred") for t in rows)):
        raise SystemExit("Incomplete catalog. Run the project's full checks")
    selected = [t["id"] for t in rows if options.full or t["action"] == "run"]
    if not options.run or not selected:
        return
    results = [run(options, name, sources) for name in selected]
    if inputs(options) != (request, sources):
        raise SystemExit("Inputs changed during testing. No outcomes recorded")
    receipt = query(options, "record", **request, plan_id=plan["plan_id"], confirm=True, results=results)
    print(json.dumps(dict(receipt=receipt, results=results), indent=2))
    if receipt["recorded"] != len(results) or any(row["status"] != "passed" for row in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
