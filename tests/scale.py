#!/usr/bin/env python3
"""Time reproducible Java indexing, warm MCP reads and description saves on a synthetic call chain."""

import argparse
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
from time import perf_counter

from corpus import current_snapshot, site_counts
from navigation import session, timeout, TARGET
import signal


def measure(project, options, size, groups=0):
    src = project / "src/main/java/sample"
    src.mkdir(parents=True)
    for n in range(size):
        expression = "x" if n == 0 else f"C{n - 1}.step(x + 1)"
        (src / f"C{n}.java").write_text(
            f"package sample;\nclass C{n} {{\n  static int step(int x) {{ return {expression}; }}\n}}\n",
            encoding="utf-8")
    command = [TARGET / "grai", "--repo", project]
    doctor = json.loads(subprocess.check_output([TARGET / "grai", "doctor"], timeout=45, **options))
    heap = doctor["java_heap_mib"]
    file_limit = 12_000 if heap >= 8192 else 6_000 if heap >= 4096 else 3_000

    def sync(*args):
        start = perf_counter()
        result = json.loads(subprocess.check_output([*command, "sync", *args], timeout=330, **options))
        return result, round((perf_counter() - start) * 1000)

    first, cold = sync()
    assert first["files"] == size and first["threads"] == 5 and not first["skipped"]
    assert len(list((project / ".grai/src").rglob("*.java.grai"))) == size
    assert ("syntax_only_semantic_memory_limit" in first["limitations"]) == (size > file_limit)
    unchanged, idle = sync()
    assert unchanged["unchanged"] and unchanged["maps_written"] == 0
    with session(command, options) as request:
        args = {"symbol": "sample.C0#step(int)", "direction": "in"}
        start = perf_counter()
        response = request("get_calls", args)
        first_query = round((perf_counter() - start) * 1000)
        assert response["results"][0]["caller"] == "sample.C1#step(int)"
        samples = []
        for _ in range(20):
            start = perf_counter()
            assert request("get_calls", args) == response
            samples.append((perf_counter() - start) * 1000)
        file = src / "C0.java"
        file.write_text(file.read_text().replace("return x;", "return x * 2;"))
        assert request("get_calls", args, reject=True)["error"] == "source_changed"
        update, change = sync()
        assert update["changes"] == {"added": 0, "modified": 1, "removed": 0}
        assert update["maps_written"] == 2, update
        assert request("get_calls", args)["snapshot"] == update["snapshot"]
    db = Path(first["database_path"])
    assert db.parent.parent == Path(options["env"]["HOME"]) / ".grai/db" and db.name == "index.db"
    assert db.resolve(strict=True) == db and not (project / ".grai/index.db").exists()
    assert update["database_path"] == unchanged["database_path"] == str(db)
    calls = dict(site_counts(current_snapshot(db))["CALL"])
    assert calls == {("inferred" if size > file_limit else "resolved"): size - 1}, calls
    samples.sort()
    result = dict(files=size, java_heap_mib=heap, five_worker_index_ms=cold, unchanged_ms=idle,
                  update_one_source_ms=change, maps_written_on_update=update["maps_written"],
                  first_mcp_query_ms=first_query, warm_samples=len(samples),
                  p50_ms=round(samples[9], 1), p95_ms=round(samples[math.ceil(len(samples) * .95)-1], 1),
                  calls=calls, db_bytes_with_history=db.stat().st_size, limitations=first["limitations"])
    if groups:
        result["saves"] = saves(command, options, db, groups)
    return result


@contextmanager
def writer(command, options):
    """A setup session that saves descriptions through grai_submit."""
    with subprocess.Popen([*command, "serve", "--setup"], **options, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            request = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                serial += 1
                request["id"] = serial
            child.stdin.write(json.dumps(request) + "\n")
            child.stdin.flush()
            if notify:
                return None
            signal.alarm(300)
            try:
                line = child.stdout.readline()
            finally:
                signal.alarm(0)
            assert line, f"Server closed during {method}"
            reply = json.loads(line)
            assert reply["id"] == serial and "result" in reply, reply
            return reply["result"]

        def call(tool, **args):
            reply = rpc("tools/call", {"name": tool, "arguments": args})
            assert not reply["isError"], (tool, reply["structuredContent"])
            return reply["structuredContent"]

        try:
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "scale-test", "version": "1"}})
            rpc("notifications/initialized", {}, notify=True)
            yield call
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                raise
        assert child.returncode == 0, child.returncode


def saves(command, options, db, groups):
    """Save groups of five declarations one after another, as a worker run does.

    Each save appends one record to the description log. The backup that the
    last full publication wrote stays as it is.
    """
    backup, log = db.with_name("descriptions.json"), db.with_name("descriptions.log")
    kept = backup.read_bytes()
    samples, logs = [], []
    with writer(command, options) as call:
        for _ in range(groups):
            page = call("grai_tasks", limit=5)
            items = [dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                          facts=[dict(text="Returns the next value of the chain.", lines=[task["start_line"]]),
                                 *(dict(sites=[link["site_id"]], text="Starts from the previous class.")
                                   for link in task["links"])])
                     for task in page["tasks"]]
            assert len(items) == 5, page
            start = perf_counter()
            saved = call("grai_submit", snapshot=page["snapshot"], batch=page["batch"],
                         language=page["language"], host="codex", model="gpt-6-luna",
                         confirm=True, items=items)
            samples.append((perf_counter() - start) * 1000)
            assert saved["accepted"] == len(items), saved
            logs.append(log.stat().st_size if log.exists() else 0)
    assert backup.read_bytes() == kept, "A group save rewrote descriptions.json"
    assert all(before < after for before, after in zip([0, *logs], logs)), logs
    # Medians of three keep one slow sample from failing the growth check.
    first, last = statistics.median(samples[:3]), statistics.median(samples[-3:])
    assert last <= 1.5 * first, [round(sample) for sample in samples]
    ordered = sorted(samples)
    return dict(groups=groups, items_per_group=5, first_ms=round(samples[0], 1), last_ms=round(samples[-1], 1),
                p50_ms=round(ordered[math.ceil(len(ordered) * .5) - 1], 1),
                p95_ms=round(ordered[math.ceil(len(ordered) * .95) - 1], 1),
                image_bytes=db.stat().st_size, descriptions_json_bytes=backup.stat().st_size,
                descriptions_log_bytes=logs[-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=1000)
    parser.add_argument("--saves", type=int, default=0, help="also save this many description groups")
    args = parser.parse_args()
    if not __debug__ or not 5 <= args.files <= 12_001:
        parser.error("Use assertions and between 5 and 12,001 files")
    if not 0 <= args.saves * 5 <= args.files:
        parser.error("Save at most one group of five declarations per five files")
    signal.signal(signal.SIGALRM, timeout)
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="scale-") as tmp:
        root = Path(tmp).resolve()
        (root / "home").mkdir(mode=0o700)
        env = dict(HOME=str(root / "home"), TMPDIR=str(root), LANG="en_US.UTF-8", PATH=os.environ["PATH"])
        print(json.dumps(measure(root / "project", dict(env=env, encoding="utf-8", cwd=root), args.files,
                                 args.saves), indent=2))


if __name__ == "__main__":
    main()
