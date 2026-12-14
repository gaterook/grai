#!/usr/bin/env python3
"""Time reproducible Java indexing and warm MCP reads on a synthetic call chain."""

import argparse
from contextlib import closing
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from time import perf_counter

from navigation import session, timeout, TARGET
import signal


def measure(project, options, size):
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
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        calls = dict(conn.execute("SELECT status,count(*) FROM sites WHERE op='CALL' GROUP BY status"))
    assert calls == {("inferred" if size > file_limit else "resolved"): size - 1}, calls
    samples.sort()
    return dict(files=size, java_heap_mib=heap, five_worker_index_ms=cold, unchanged_ms=idle,
                update_one_source_ms=change, maps_written_on_update=update["maps_written"],
                first_mcp_query_ms=first_query, warm_samples=len(samples),
                p50_ms=round(samples[9], 1), p95_ms=round(samples[math.ceil(len(samples) * .95)-1], 1),
                calls=calls, db_bytes_with_history=db.stat().st_size, limitations=first["limitations"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=1000)
    args = parser.parse_args()
    if not __debug__ or not 5 <= args.files <= 12_001:
        parser.error("Use assertions and between 5 and 12,001 files")
    signal.signal(signal.SIGALRM, timeout)
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="scale-") as tmp:
        root = Path(tmp).resolve()
        (root / "home").mkdir(mode=0o700)
        env = dict(HOME=str(root / "home"), TMPDIR=str(root), LANG="en_US.UTF-8", PATH=os.environ["PATH"])
        print(json.dumps(measure(root / "project", dict(env=env, encoding="utf-8", cwd=root), args.files),
                         indent=2))


if __name__ == "__main__":
    main()
