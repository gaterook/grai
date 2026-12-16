#!/usr/bin/env python3
"""Plan Surefire classes for a trusted, already indexed single-module project.

    grai sync
    python3 /path/to/maven.py --grai /path/to/grai --runner-key deps-v1
    python3 /path/to/maven.py --grai /path/to/grai --runner-key deps-v1 --run

Use Python 3.10+, JAVA_HOME pointing to JDK 21 and trusted mvn on PATH.
Change --runner-key whenever resolved dependencies, Maven settings, profiles
or any external test inputs change. Only use deterministic isolated tests.
All Java sources must be indexed and follow the standard package layout.

Only --run executes Maven, offline, in a fresh copy of pom.xml, .mvn and src.
The example assumes Surefire 3.x defaults, one top-level test class per file,
no custom argLine and at most 100 classes. Class loading supplies partial
evidence, including reflective loads. Use --run --full to check deferred and
cached classes too. Keep the project's own full build for final verification.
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
import xml.etree.ElementTree as ET


def inputs(root, mvn, runner_key, copy=None):
    """Guard all files during a run. Leave Java invalidation to GRAI."""
    java, other, tests = {}, {}, []
    jdk = Path(os.environ["JAVA_HOME"]).resolve()
    for file in [Path(__file__).resolve(), jdk / "release", mvn,
                 *sorted((mvn.parent.parent / "lib").glob("maven-core-*.jar"))]:
        other[str(file)] = sha256(file.read_bytes()).hexdigest()
    for base in ("pom.xml", ".mvn", "src"):
        start = root / base
        if start.is_symlink():
            raise SystemExit(f"Refusing linked input {base}")
        if base == ".mvn" and not start.exists():
            continue
        for file in ([start] if base == "pom.xml" else sorted(start.rglob("*"))):
            rel = file.relative_to(root)
            if file.is_symlink() or not (file.is_file() or file.is_dir()):
                raise SystemExit(f"Unsupported input {rel}")
            if file.is_dir():
                continue
            data = file.read_bytes()
            if copy:
                (copy / rel).parent.mkdir(parents=True, exist_ok=True)
                (copy / rel).write_bytes(data)
            digest = sha256(data).hexdigest()
            if rel == Path("pom.xml") and ET.fromstring(data).find(".//{*}modules") is not None:
                raise SystemExit("Use a standalone Maven module.")
            if rel.parts[:3] in (("src", "main", "java"), ("src", "test", "java")) and file.suffix == ".java":
                if file.stem in ("package-info", "module-info"):
                    # Match the complete index and invalidate every class on metadata edits.
                    java[rel.as_posix()] = (rel.as_posix(), digest)
                    other[rel.as_posix()] = digest
                    continue
                cls = ".".join(rel.with_suffix("").parts[3:])
                if cls in java or not all(re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", p) for p in cls.split(".")):
                    raise SystemExit(f"Unsupported Java class path {rel}")
                java[cls] = (rel.as_posix(), digest)
                if rel.parts[1] == "test" and (file.stem.startswith("Test") or
                                               file.stem.endswith(("Test", "Tests", "TestCase"))):
                    tests.append(dict(id=cls, source=rel.as_posix()))
            else:
                other[rel.as_posix()] = digest
    if not 1 <= len(tests) <= 100:
        raise SystemExit("Expected 1 to 100 conventional Surefire test sources.")
    context = sha256(json.dumps([runner_key, platform.platform(), other], sort_keys=True).encode()).hexdigest()
    return dict(context=context, tests=tests), java


def grai(options, action, **request):
    reply = subprocess.run([options.grai, "--repo", options.repo, "test", action],
                           input=json.dumps(request), capture_output=True, text=True, timeout=120)
    if reply.returncode:
        raise SystemExit(f"grai test {action} failed. {(reply.stderr or reply.stdout).strip()}\n"
                         "Check the index with grai status and refresh changed sources with grai sync.")
    return json.loads(reply.stdout)


def execute(build, mvn, cls, java, index):
    """One fork per class. Accept only the fresh, matching Surefire XML and JVM trace."""
    tag = f"grai-{index}"
    log = Path("target") / f"{tag}.log"
    start = monotonic()
    result = subprocess.run([mvn, "-o", "-B", "-q", f"-Dtest={cls}", "-DforkCount=1", "-DreuseForks=false",
                             "-DfailIfNoTests=true", "-Dsurefire.failIfNoSpecifiedTests=true",
                             f"-Dsurefire.reportNameSuffix={tag}", f"-DargLine=-Xlog:class+load=info:file={log}",
                             "test"], cwd=build, stdout=sys.stderr)
    row = dict(id=cls, duration_ms=round(1000 * (monotonic() - start)), status="error")
    reports = list((build / "target/surefire-reports").glob(f"TEST-*-{tag}.xml"))
    if len(reports) != 1 or reports[0].name != f"TEST-{cls}-{tag}.xml" or not (build / log).is_file():
        return row
    try:
        suite = ET.parse(reports[0]).getroot()
        cases = suite.findall("testcase")
        if (suite.tag != "testsuite" or suite.get("name") != f"{cls}({tag})"
                or not cases or suite.get("tests") != str(len(cases))
                or any(case.get("classname") != cls for case in cases)):
            return row
        if suite.get("skipped") != "0" or suite.find(".//skipped") is not None:
            return dict(row, status="skipped")
        if (result.returncode or suite.get("errors") != "0" or suite.get("failures") != "0"
                or any(child.tag not in ("system-out", "system-err") for case in cases for child in case)):
            return dict(row, status="failed")
        loaded = set()
        with (build / log).open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                match = re.search(r"\[class,load\]\s+(\S+) source: file:", line)
                if match:
                    loaded.add(match[1].split("$")[0])
    except (ET.ParseError, OSError):
        return row
    if cls not in loaded:
        return row
    return dict(row, status="passed", covered=sorted(java[name][0] for name in loaded & java.keys()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--grai", type=Path, required=True, help="trusted GRAI executable")
    parser.add_argument("--runner-key", required=True, help="external input revision, never a credential")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--request", action="store_true", help="print arguments for MCP grai_test_plan")
    actions.add_argument("--run", action="store_true", help="execute selected classes and record results")
    parser.add_argument("--full", action="store_true", help="also execute cached and deferred classes")
    options = parser.parse_args()
    if options.full and not options.run:
        parser.error("--full requires --run")
    if not options.runner_key.strip() or not os.environ.get("JAVA_HOME") or not shutil.which("mvn"):
        parser.error("Set JAVA_HOME, provide mvn on PATH and specify a nonempty runner key")
    options.repo = options.repo.resolve(strict=True)
    options.grai = options.grai.resolve(strict=True)
    mvn = Path(shutil.which("mvn")).resolve(strict=True)
    request, java = inputs(options.repo, mvn, options.runner_key)
    plan = grai(options, "plan", **request, limit=100)
    sources = json.dumps(dict(java.values()), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if plan.get("indexed_sources_sha256") != sha256(sources.encode()).hexdigest():
        raise SystemExit("Java sources differ from the index. Check exclusions and run the full project checks.")
    if options.request:
        print(json.dumps(request))
        return
    print(json.dumps(plan, indent=2), flush=True)
    rows = plan["results"]
    if (plan["truncated"] or sorted(row["id"] for row in rows) != sorted(t["id"] for t in request["tests"])
            or any(row["action"] not in ("run", "cached", "deferred") for row in rows)):
        raise SystemExit("Incomplete test plan. Run the full project checks.")
    selected = [row["id"] for row in rows if options.full or row["action"] == "run"]
    if not options.run or not selected:
        return
    with tempfile.TemporaryDirectory(prefix="grai-maven-") as tmp:
        build = Path(tmp)
        if inputs(options.repo, mvn, options.runner_key, build) != (request, java):
            raise SystemExit("Inputs changed. Plan again.")
        results = [execute(build, mvn, name, java, i) for i, name in enumerate(selected)]
        if any(inputs(path, mvn, options.runner_key) != (request, java) for path in (build, options.repo)):
            raise SystemExit("Inputs changed during testing. No results recorded.")
    receipt = grai(options, "record", **request, plan_id=plan["plan_id"], confirm=True, results=results)
    print(json.dumps(dict(receipt=receipt, results=results), indent=2))
    if receipt["recorded"] != len(results) or any(row["status"] != "passed" for row in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
