#!/usr/bin/env python3
"""Plan local iterations of the updates suite on a trusted GRAI checkout.

    ./build.sh && target/grai sync
    python3 -B tests/tools/grai_test_plan.py updates
    python3 -B tests/tools/grai_test_plan.py updates --run
    python3 -B tests/tools/grai_test_plan.py updates --run --full

Only --run executes Python tests. --full checks every case including cache
hits and deferred tests. The profile maps observed requests to likely worker
sources, not exact line coverage. Keep the standard runner for verification.
"""

import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target/grai"
JAR = BIN.with_suffix(".jar")
SOURCE = "tests/updates.py"
SOURCE_FILE = str(ROOT / SOURCE)
JAVA = "src/main/java/com/grai/"
BUILD_HINT = "Rebuild with ./build.sh and refresh the index with target/grai sync."


def digest(path):
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(ROOT):
        raise SystemExit(f"Missing or unsafe input {path.name}. {BUILD_HINT}")
    return sha256(path.read_bytes()).hexdigest()


def fingerprint():
    """The planner tracks Java. Bind other inputs and guard the exact build during the run."""
    rust = [ROOT / name for name in (
        "Cargo.toml", "Cargo.lock", "build.rs", "build.sh",
        "typescript/analyzer.cjs", "typescript/package.json", "typescript/package-lock.json",
    )]
    java = []
    for path in (ROOT / "src").rglob("*"):
        if any(part.startswith(".") for part in path.relative_to(ROOT).parts):
            continue
        if path.is_symlink():
            raise SystemExit("Refusing a linked source in the updates profile.")
        if path.is_file():
            (java if path.suffix == ".java" else rust).append(path)
    binary, archive = digest(BIN), digest(JAR)
    for product, inputs in ((BIN, rust), (JAR, [ROOT / "pom.xml", *java])):
        if any(path.stat().st_mtime_ns > product.stat().st_mtime_ns for path in inputs):
            raise SystemExit(f"{product.name} is stale. {BUILD_HINT}")
    fixture = [p for p in (ROOT / "examples/shop/src").rglob("*") if p.is_file()
               and not any(part.startswith(".") for part in p.relative_to(ROOT).parts)]
    files = {str(p.relative_to(ROOT)): digest(p) for p in
             [*rust, *fixture, ROOT / "pom.xml", Path(__file__).resolve()]}
    # Keep dependency changes global while letting the graph isolate worker edits.
    with zipfile.ZipFile(JAR) as jar:
        classes = set()
        for entry in jar.infolist():
            name = entry.filename
            if name.startswith("com/grai/") and name.endswith(".class"):
                classes.add("src/main/java/" + name[:-6].split("$")[0] + ".java")
            elif not entry.is_dir():
                files["jar/" + name] = sha256(jar.read(entry)).hexdigest()
    if classes != {str(p.relative_to(ROOT)) for p in java if p.is_relative_to(ROOT / JAVA)}:
        raise SystemExit(f"Worker classes do not match source files. {BUILD_HINT}")
    git = subprocess.check_output(["git", "--version"], text=True).strip()
    jdk = (Path(subprocess.check_output(["/usr/libexec/java_home"], text=True).strip())
           if sys.platform == "darwin" else Path("/usr/bin/java").resolve().parents[1])
    release = sha256((jdk / "release").read_bytes()).hexdigest()
    context = [files, binary, sys.version, platform.platform(), git, release]
    return sha256(json.dumps(context, sort_keys=True).encode()).hexdigest(), digest(ROOT / SOURCE), archive


# These routes mirror Queries.run. An unfamiliar query conservatively includes all worker sources.
INDEX = {"Worker", "Model", "JavaAnalyzer", "JavaCompilerSession", "JavaFacts", "JavaScan", "JavaOffsets"}
QUERIES = {"Queries", "QueryGraph", "QueryInput"}
ROUTES = {"impact": {"QueryImpact", "QuerySearch"}, "outline": {"QuerySearch"}, "get_calls": set()}


class Observed(unittest.TextTestResult):
    """Record names only. Arguments, responses and console output stay out of the cache."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []

    def observe(self, frame, event, arg):
        if event != "call" or frame.f_code.co_filename != SOURCE_FILE:
            return
        if frame.f_code.co_name == "server" and "--watch" in frame.f_locals["flags"]:
            self.cacheable = False  # Real timeouts and watcher sleeps.
        elif frame.f_code.co_name == "rpc" and frame.f_locals["method"] == "tools/call":
            self.tools.add(frame.f_locals["params"]["name"])
        elif frame.f_code.co_name == "run_cli":
            args = frame.f_locals["args"]
            if args[0] == "query":
                self.tools.add(args[1])

    def startTest(self, test):
        super().startTest(test)
        self.started = time.monotonic()
        self.tools = set()
        self.cacheable = True
        self.status = None
        self.previous = sys.getprofile()
        sys.setprofile(self.observe)

    def addSuccess(self, test):
        self.status = self.status or "passed"
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.status = "failed"
        super().addFailure(test, err)

    def addError(self, test, err):
        self.status = "error"
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.status = self.status or "skipped"
        super().addSkip(test, reason)

    def stopTest(self, test):
        sys.setprofile(self.previous)
        # Every updates case exercises indexing. Include shared analyzer code even on a cache hit.
        covered = INDEX.copy()
        for tool in self.tools - {"grai_index", "index_status"}:
            if tool not in ROUTES:
                covered.update(p.stem for p in (ROOT / JAVA).glob("*.java"))
            else:
                covered.update(QUERIES | ROUTES[tool])
        self.rows.append(dict(id=test.id(), status=self.status or "error",
                              cacheable=self.cacheable and self.status == "passed",
                              duration_ms=round(1000 * (time.monotonic() - self.started)),
                              covered=sorted(JAVA + name + ".java" for name in covered)))
        super().stopTest(test)


def query(tool, **args):
    reply = subprocess.run([BIN, "--repo", ROOT, "test", tool], cwd=ROOT, input=json.dumps(args),
                           capture_output=True, encoding="utf-8", timeout=120)
    if reply.returncode:
        raise SystemExit(f"grai test {tool} failed. {(reply.stderr or reply.stdout).strip()}\n{BUILD_HINT}")
    return json.loads(reply.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("suite", choices=["updates"])
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--request", action="store_true", help="print arguments for MCP grai_test_plan")
    actions.add_argument("--run", action="store_true", help="run selected tests locally and record the results")
    parser.add_argument("--full", action="store_true", help="run all cases regardless of the plan")
    parser.add_argument("--failfast", action="store_true", help="stop after the first failure and record only executed cases")
    options = parser.parse_args()
    if (options.full or options.failfast) and not options.run:
        parser.error("--full and --failfast require --run")
    before = fingerprint()
    # Discover cases without importing the test module in plan-only mode.
    tree = ast.parse((ROOT / SOURCE).read_text(encoding="utf-8"))
    names = sorted("updates.Updates." + method.name
                   for cls in tree.body if isinstance(cls, ast.ClassDef) and cls.name == "Updates"
                   for method in cls.body if isinstance(method, ast.FunctionDef) and method.name.startswith("test"))
    request = dict(context=before[0], inputs={SOURCE: before[1]},
                   tests=[dict(id=name, source=SOURCE) for name in names])
    if options.request:
        print(json.dumps(request))
        return
    plan = query("plan", **request, limit=100)
    rows = plan["results"]
    if (plan.get("truncated") or sorted(row["id"] for row in rows) != names
            or any(row["action"] not in ("run", "cached", "deferred") for row in rows)):
        raise SystemExit("Incomplete test plan. Run the standard suite.")
    print(json.dumps(plan, indent=2), flush=True)
    selected = [row["id"] for row in rows if options.full or row["action"] == "run"]
    if not options.run or not selected:
        return
    sys.path.insert(0, str(ROOT / "tests"))
    suite = unittest.defaultTestLoader.loadTestsFromNames(selected)
    result = unittest.TextTestRunner(verbosity=2, resultclass=Observed, failfast=options.failfast).run(suite)
    expected = selected[:len(result.rows)] if options.failfast and not result.wasSuccessful() else selected
    if before != fingerprint() or not expected or [row["id"] for row in result.rows] != expected:
        raise SystemExit("Inputs changed or execution was incomplete. No results recorded.")
    reply = query("record", **request, plan_id=plan["plan_id"], confirm=True, results=result.rows)
    if reply["recorded"] != len(expected):
        raise SystemExit("Incomplete test record.")
    print(json.dumps(reply, indent=2))
    if not result.wasSuccessful():
        sys.exit(1)


if __name__ == "__main__":
    main()
