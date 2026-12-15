#!/usr/bin/env python3
"""Run every GRAI check with one command and report each suite and each skip.

    python3 tests/run.py [--all] [--strict] [--no-build] [--jobs N] [SUITE ...]

In order: rustfmt, ./build.sh (Maven and Cargo tests, then the packages; a
failure stops the run), Clippy, every unittest module under tests/, the
progress widget test, the assert scripts and the package check with every test
client found. --all adds the long speed and scale scripts. --strict fails on
any skip that ENVIRONMENT_SKIPS does not list and refuses --no-build.
--no-build reuses a build that is newer than every change of a build input,
including a copy that keeps its modification time, a deletion and a rename.
--jobs runs the suites after the build and Clippy concurrently. Name suites to
run only those after the build. Logs go to target/test-reports/ and the report
to target/test-report.json. Clients installed with
`npm ci --prefix tests/tools --ignore-scripts` come first on PATH.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import NamedTuple
import unittest


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
LOGS = ROOT / "target/test-reports"
REPORT = ROOT / "target/test-report.json"
CLIENT_BIN = TESTS / "tools/node_modules/.bin"
TIMEOUT = 45 * 60


class Script(NamedTuple):
    name: str
    arguments: tuple
    # Long runs that only --all or an explicit name starts.
    extended: bool = False


SCRIPTS = [
    Script("navigation", ("tests/navigation.py",)),
    Script("corpus", ("tests/corpus.py",)),
    Script("branches", ("tests/branches.py",)),
    Script("worker-speed", ("tests/worker_speed.py",), extended=True),
    Script("scale", ("tests/scale.py",), extended=True),
    Script("scale-3001", ("tests/scale.py", "--files", "3001"), extended=True),
    Script("branches-3000", ("tests/branches.py", "--files", "3000"), extended=True),
    Script("scale-saves", ("tests/scale.py", "--files", "3001", "--saves", "20"), extended=True),
    Script("scale-wide", ("tests/scale.py", "--wide"), extended=True),
]
# Not run by the runner: helpers that need another checkout or a released
# build, and the runner itself.
MANUAL = {"tests/spring.py", "tests/fixtures/generate.py", "tests/run.py"}
# Skips that a strict run accepts: they depend on the machine, or on a client
# that the pinned test clients cannot provide. The Claude Code CLI is such a
# client: its npm package installs its program through an install script,
# which the pinned clients never run. The behavior controls skip only when the
# system itself reports another sentence model, not when an index lacks
# vectors or the probe fails.
ENVIRONMENT_SKIPS = {
    "These two controls are calibrated for the local English revision 1 model",
    "Claude Code CLI unavailable",
}
# Optional clients of the package check: flag, program, whether the flag takes
# the program's path, and the skip reason when it is missing.
CLIENTS = [
    ("--codex", "codex", False, "Codex CLI unavailable"),
    ("--mcpb", "mcpb", True, "Official mcpb CLI unavailable"),
    ("--claude-code", "claude", False, "Claude Code CLI unavailable"),
]
# Files a build reads and writes, for --no-build.
INPUTS = ("src", "build.rs", "build.sh", "Cargo.toml", "Cargo.lock", "pom.xml", "package.py", "packaging", ".mvn")
NOT_INPUTS = {"packaging/check.py"}
OUTPUTS = ("target/grai", "target/grai.jar", "dist/grai.mcpb", "dist/grai-codex.zip", "dist/grai-claude-code.zip")


class Suite(NamedTuple):
    name: str
    command: list
    # unittest: the runner's child reports each test; widget: TAP; script: stdout may be JSON.
    kind: str = "command"
    env: dict = {}
    skipped: tuple = ()


def classify():
    """Every Python file under tests/ by kind, or a problem for a file that fits none."""
    scripts = {script.arguments[0] for script in SCRIPTS}
    modules, problems = [], []
    for path in sorted(TESTS.rglob("*.py")):
        relative = path.relative_to(ROOT).as_posix()
        if "node_modules" in path.parts or "__pycache__" in path.parts:
            continue
        if relative in MANUAL or relative in scripts:
            continue
        if path.parent == TESTS and "unittest.main(" in path.read_text(encoding="utf-8"):
            modules.append(path)
        else:
            problems.append(f"{relative} has no unittest cases and is not a registered script. "
                            "Add it to SCRIPTS or MANUAL in tests/run.py.")
    return modules, problems


def child(path, report):
    """Run one unittest module in this process and write its counts and skips."""
    sys.path.insert(0, str(TESTS))
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(verbosity=2, stream=sys.stderr).run(suite)
    report.write_text(json.dumps(dict(
        tests=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=[dict(test=test.id(), reason=reason) for test, reason in result.skipped])), encoding="utf-8")
    sys.exit(0 if result.wasSuccessful() else 1)


def environment():
    env = dict(os.environ)
    if shutil.which("cargo") is None and (ROOT / "target/toolchain/cargo/bin/cargo").is_file():
        env.update(CARGO_HOME=str(ROOT / "target/toolchain/cargo"), RUSTUP_HOME=str(ROOT / "target/toolchain/rustup"))
        env["PATH"] = str(ROOT / "target/toolchain/cargo/bin") + os.pathsep + env.get("PATH", "")
    env["PATH"] = str(CLIENT_BIN) + os.pathsep + env.get("PATH", "")
    if sys.flags.dont_write_bytecode:
        env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def available(command, env):
    try:
        return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def stale_build():
    """The first build output older than a change of an input, or None.

    A change counts by the later of its modification and status change times,
    since a copy that keeps its modification time still changes its status.
    Folders count too, since a deletion or a rename changes only its folder.
    A folder that holds a file which is not an input does not count, so an
    editor's safe write of that file asks for no build. A folder removed from
    it goes unnoticed. Any other new entry, even Finder's .DS_Store, asks for
    a build."""
    newest, source = 0.0, None
    holders = {Path(name).parent.as_posix() for name in NOT_INPUTS}
    for name in INPUTS:
        path = ROOT / name
        entries = [path, *path.rglob("*")] if path.is_dir() else [path] if path.is_file() else []
        for entry in entries:
            relative = entry.relative_to(ROOT).as_posix()
            if (relative in NOT_INPUTS or relative in holders or "__pycache__" in entry.parts
                    or entry.name == ".DS_Store"):
                continue
            # A link counts by its own change and by its target's.
            statuses = [entry.lstat()]
            if entry.is_symlink() and entry.exists():
                statuses.append(entry.stat())
            changed = max(max(status.st_mtime, status.st_ctime) for status in statuses)
            if changed > newest:
                newest, source = changed, relative
    for name in OUTPUTS:
        output = ROOT / name
        if not output.is_file():
            return f"{name} is missing"
        if output.stat().st_mtime < newest:
            return f"{name} is older than {source}"
    return None


class Runner:
    def __init__(self, env, live):
        self.env = env
        self.live = live
        self.lock = threading.Lock()
        self.processes = set()
        self.results = []
        self.stopping = False

    def run(self, suite):
        """Run one suite and record its result."""
        LOGS.mkdir(parents=True, exist_ok=True)
        log = LOGS / f"{suite.name}.log"
        record = dict(name=suite.name, status="passed", seconds=0.0, tests=None,
                      skipped=[dict(test=suite.name, reason=reason) for reason in suite.skipped], output=None)
        if suite.command is None:
            record["status"] = "skipped"
            self.finish(record)
            return record
        report = LOGS / f"{suite.name}.json"
        command = list(suite.command)
        if suite.kind == "unittest":
            report.unlink(missing_ok=True)
            command += ["--report", str(report)]
        start = time.monotonic()
        stdout = []
        with log.open("w", encoding="utf-8") as sink:
            sink.write("$ " + " ".join(command) + "\n")
            with self.lock:
                # An interrupt stops every suite, including one about to start.
                if self.stopping:
                    return None
                process = subprocess.Popen(command, cwd=ROOT, env={**self.env, **suite.env},
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                           text=True, encoding="utf-8", errors="replace", start_new_session=True)
                self.processes.add(process)
            readers = [threading.Thread(target=self.copy, args=(process.stdout, sink, stdout), daemon=True),
                       threading.Thread(target=self.copy, args=(process.stderr, sink, None), daemon=True)]
            for reader in readers:
                reader.start()
            try:
                code = process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                code = None
            # Also end what the suite left running, so its output pipes close.
            stop(process)
            for reader in readers:
                reader.join(timeout=60)
            # A reader that still waits keeps its pipe.
            for reader, pipe in zip(readers, (process.stdout, process.stderr)):
                if not reader.is_alive():
                    pipe.close()
            with self.lock:
                self.processes.discard(process)
        record["seconds"] = round(time.monotonic() - start, 1)
        record["status"] = "timed out" if code is None else "passed" if code == 0 else "failed"
        if suite.kind == "unittest" and report.is_file():
            counts = json.loads(report.read_text(encoding="utf-8"))
            record["tests"] = counts["tests"]
            record["skipped"] += counts["skipped"]
        elif suite.kind == "unittest" and code == 0:
            record["status"] = "failed"
        elif suite.kind == "widget":
            record["tests"], skips = tap("".join(stdout))
            record["skipped"] += skips
        elif suite.kind == "script":
            record["output"] = parsed("".join(stdout))
        self.finish(record)
        return record

    def copy(self, stream, sink, kept):
        for line in stream:
            with self.lock:
                if not sink.closed:
                    sink.write(line)
                    sink.flush()
                if self.live:
                    sys.stdout.write(line)
                    sys.stdout.flush()
            if kept is not None:
                kept.append(line)

    def finish(self, record):
        with self.lock:
            self.results.append(record)
            if not self.live:
                print(f"{record['name']}: {record['status']} in {record['seconds']} s", flush=True)

    def stop_all(self):
        with self.lock:
            self.stopping = True
            running = list(self.processes)
        for process in running:
            stop(process)


def stop(process):
    """End a suite with every process it started."""
    for sig, wait in ((signal.SIGTERM, 10), (signal.SIGKILL, 10)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def tap(text):
    """The test count and the skipped tests of a TAP report."""
    count = re.search(r"^# tests (\d+)$", text, re.M)
    skips = [dict(test=match[1].strip(), reason=match[2].strip())
             for match in re.finditer(r"^\s*ok \d+ - (.*?) # SKIP\s*(.*)$", text, re.M)]
    return (int(count[1]) if count else None), skips


def parsed(text):
    """JSON a script printed, or None."""
    text = text.strip()
    for candidate in (text, text.rsplit("\n", 1)[-1]):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


def git_state():
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout
        return commit or None, bool(dirty.strip())
    except OSError:
        return None, None


def cargo_version():
    found = re.search(r'^version = "(.*)"$', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.M)
    return found[1] if found else None


def plan(options, modules, env):
    """The suites to run after the build, in order."""
    python = [sys.executable] + (["-B"] if sys.flags.dont_write_bytecode else [])
    suites = []
    clippy_ok = available(["cargo", "clippy", "--version"], env)
    suites.append(Suite("clippy", ["cargo", "clippy", "--release", "--all-targets", "--locked", "--", "-D",
                                   "warnings"] if clippy_ok else None,
                        env=dict(CARGO_TARGET_DIR=str(ROOT / "target")),
                        skipped=() if clippy_ok else ("Clippy unavailable",)))
    for path in modules:
        suites.append(Suite(path.stem, [*python, str(Path(__file__).resolve()), "--child", str(path)], "unittest"))
    node = shutil.which("node", path=env["PATH"])
    suites.append(Suite("progress-widget", [node, "--test", "--test-reporter=tap", "tests/progress-widget.mjs"]
                        if node else None, "widget", skipped=() if node else ("Node.js unavailable",)))
    named = set(options.suites)
    for script in SCRIPTS:
        if not script.extended or options.all or script.name in named:
            suites.append(Suite(script.name, [*python, *script.arguments], "script"))
    flags, missing = [], []
    for flag, program, takes_path, reason in CLIENTS:
        found = shutil.which(program, path=env["PATH"])
        if found:
            flags += [flag, found] if takes_path else [flag]
        else:
            missing.append(reason)
    suites.append(Suite("packaging", [*python, "packaging/check.py", *flags], skipped=tuple(missing)))
    return suites


def summary(results, strict):
    # An interrupt or a selection can leave no result. That run fails, with its report.
    width = max((len(record["name"]) for record in results), default=len("suite"))
    print("\n" + f"{'suite':<{width}}  {'status':<9}  {'tests':>5}  {'skipped':>7}  {'seconds':>8}")
    for record in results:
        tests = "-" if record["tests"] is None else record["tests"]
        print(f"{record['name']:<{width}}  {record['status']:<9}  {tests:>5}  {len(record['skipped']):>7}  "
              f"{record['seconds']:>8}")
    skips = [(record["name"], skip) for record in results for skip in record["skipped"]]
    if skips:
        print("\nSkipped:")
        for name, skip in skips:
            print(f"  {name}: {skip['test']}: {skip['reason']}")
    unexpected = sorted({skip["reason"] for _, skip in skips if skip["reason"] not in ENVIRONMENT_SKIPS})
    failed = [record["name"] for record in results if record["status"] not in ("passed", "skipped")]
    if failed:
        print(f"\nFailed: {', '.join(failed)}. Logs are in {LOGS.relative_to(ROOT)}/.")
    if strict and unexpected:
        print("\nUnexpected skips in strict mode: " + "; ".join(unexpected))
    if not results:
        print("\nNo suite ran.")
    return bool(results) and not failed and not (strict and unexpected)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        parser = argparse.ArgumentParser()
        parser.add_argument("--child", type=Path, required=True)
        parser.add_argument("--report", type=Path, required=True)
        options = parser.parse_args()
        child(options.child, options.report)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--all", action="store_true", help="also run the long speed and scale scripts")
    parser.add_argument("--strict", action="store_true", help="fail on skips that ENVIRONMENT_SKIPS does not list")
    parser.add_argument("--no-build", action="store_true", help="reuse a build newer than every input")
    parser.add_argument("--jobs", type=int, default=1, help="suites to run at once after the build (default 1)")
    parser.add_argument("suites", nargs="*", metavar="SUITE", help="run only these suites after the build")
    options = parser.parse_args()
    if not __debug__:
        parser.error("Run checks with Python assertions enabled")
    if options.strict and options.no_build:
        parser.error("--strict checks a fresh build. Drop --no-build.")
    if options.jobs < 1:
        parser.error("--jobs needs at least 1")
    modules, problems = classify()
    if problems:
        parser.error("\n".join(problems))
    env = environment()
    runner = Runner(env, live=options.jobs == 1)
    suites = plan(options, modules, env)
    known = ["rustfmt", "build"] + [suite.name for suite in suites]
    unknown = [name for name in options.suites if name not in known]
    if unknown:
        parser.error(f"Unknown suites: {', '.join(unknown)}. Known: {', '.join(known)}")
    chosen = set(options.suites)
    fmt_ok = available(["cargo", "fmt", "--version"], env)
    first = [Suite("rustfmt", ["cargo", "fmt", "--check"] if fmt_ok else None,
                   skipped=() if fmt_ok else ("rustfmt unavailable",))]
    if options.no_build:
        stale = stale_build()
        if stale:
            parser.error(f"{stale}. Run ./build.sh or drop --no-build.")
    else:
        first.append(Suite("build", ["./build.sh"]))
    rest = [suite for suite in suites if not chosen or suite.name in chosen]
    first = [suite for suite in first if not chosen or suite.name in chosen or suite.name == "build"]
    if rest and rest[0].name == "clippy":
        first.append(rest.pop(0))
    passed = True
    try:
        for suite in first:
            record = runner.run(suite)
            if suite.name == "build" and record["status"] != "passed":
                print("The build failed. Later suites did not run.")
                break
        else:
            if options.jobs == 1:
                for suite in rest:
                    runner.run(suite)
            else:
                with ThreadPoolExecutor(max_workers=options.jobs) as pool:
                    futures = [pool.submit(runner.run, suite) for suite in rest]
                    try:
                        for future in futures:
                            future.result()
                    except KeyboardInterrupt:
                        runner.stop_all()
                        raise
    except KeyboardInterrupt:
        runner.stop_all()
        print("\nInterrupted. Running suites were stopped.")
        passed = False
    order = {suite.name: index for index, suite in enumerate(first + rest)}
    results = sorted(runner.results, key=lambda record: order.get(record["name"], len(order)))
    passed = summary(results, options.strict) and passed and bool(results)
    commit, dirty = git_state()
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(dict(schema="grai-test-report/1", commit=commit, dirty=dirty,
                                      version=cargo_version(), strict=options.strict, suites=results,
                                      passed=passed), indent=1) + "\n", encoding="utf-8")
    print(f"\n{'Passed' if passed else 'Failed'}. Report: {REPORT.relative_to(ROOT)}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
