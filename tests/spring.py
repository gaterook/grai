#!/usr/bin/env python3
"""Exercise the real MCP on a disposable Spring Framework checkout without building Spring.

Run python3 tests/spring.py --repo /path/to/spring-framework --home /path/to/empty-home
after building GRAI. The checkout receives Markdown in .grai. Keep the isolated home
to measure a subsequent run. Add --require-resolved for a strict attribution check.
"""

import argparse
from collections import Counter
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
from time import perf_counter

from corpus import current_snapshot, site_counts


BINARY = Path(__file__).resolve().parents[1] / "target/grai"
SOURCE = "spring-core/src/main/java/org/springframework/util/StringUtils.java"
OWNER = "org.springframework.util.StringUtils"
MARKERS = [
    SOURCE,
    "spring-core/src/test/java/org/springframework/util/StringUtilsTests.java",
    "spring-beans/src/main/java/org/springframework/beans/factory/support/DefaultListableBeanFactory.java",
    "spring-context/src/main/java/org/springframework/context/support/AbstractApplicationContext.java",
    "spring-webmvc/src/main/java/org/springframework/web/servlet/DispatcherServlet.java",
]


def timeout(*_):
    raise TimeoutError("No complete MCP response within 600 seconds")


@contextmanager
def server(repo, home, env, elapsed):
    command = [BINARY, "serve", "--interactive", "--multi", "--threads", "5",
               "--setup", "--allow-root", repo]
    with subprocess.Popen(command, cwd=home, env=env, start_new_session=True, encoding="utf-8",
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            serial += 1
            message = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                message["id"] = serial
            child.stdin.write(json.dumps(message) + "\n")
            child.stdin.flush()
            if notify:
                return
            signal.alarm(600)
            try:
                line = child.stdout.readline()
            finally:
                signal.alarm(0)
            assert line, f"Server exited during {method}"
            reply = json.loads(line)
            assert reply.get("id") == serial and "result" in reply, reply.get("error")
            return reply["result"]

        def call(name, **args):
            start = perf_counter()
            reply = rpc("tools/call", dict(name=name, arguments=args))
            elapsed[name] = round((perf_counter() - start) * 1000)
            print(f"{name} {elapsed[name]} ms", file=sys.stderr, flush=True)
            data = reply["structuredContent"]
            assert not reply["isError"], (name, data.get("error"))
            assert json.loads(reply["content"][0]["text"]) == data
            return data

        try:
            init = rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                          clientInfo=dict(name="spring-check", version="1")))
            rpc("notifications/initialized", {}, notify=True)
            names = {tool["name"] for tool in rpc("tools/list", {})["tools"]}
            assert {"grai_analyze", "index_status", "search", "get_symbol", "get_calls", "grai_tasks"} <= names
            yield call, init["serverInfo"]["version"]
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
        assert child.returncode == 0


def inspect_index(repo, home, status):
    db = Path(status["database_path"])
    assert db.resolve(strict=True) == db and db.parent.parent == home / ".grai/db" and db.name == "index.db"
    assert not (repo / ".grai/index.db").exists()
    # The image keeps no lookup tables of sites or files. Count the graph that
    # the Java worker receives.
    snapshot = current_snapshot(db)
    sites = site_counts(snapshot)
    rows = dict(sum(sites.values(), Counter()))
    calls = dict(sites.get("CALL", {}))
    paths = set(snapshot["hashes"])
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0] == status["symbols"]
    assert snapshot["id"] == status["snapshot"] and len(snapshot["analysis"]["symbols"]) == status["symbols"]
    assert rows == status["resolution"] and sum(rows.values()) == status["sites"]
    assert len(paths) == status["files"] and calls
    maps = repo / ".grai/src"
    assert (repo / ".grai/_index.grai").is_file()
    assert {p.relative_to(maps).as_posix().removesuffix(".grai") for p in maps.rglob("*.java.grai")} == paths
    assert set(MARKERS) <= paths, "Expected the entire framework, including tests and multiple modules"
    return dict(database_bytes=db.stat().st_size, calls=calls, maps=len(paths),
                modules=len({p.split("/")[0] for p in paths}))


def exercise(repo, home, env):
    elapsed = {}
    # A reused home shows how the analysis changed an earlier private image.
    earlier = {p: p.stat().st_size for p in home.glob(".grai/db/*/index.db")}
    with server(repo, home, env, elapsed) as (call, version):
        index = call("grai_analyze", confirm=True, path=str(repo))
        handle = index["project_id"]
        status = call("index_status", project_id=handle)
        assert handle and index["selected"] and status["selected"]
        assert status["project_id"] == handle and status["project_path"] == index["project_path"] == str(repo)
        assert status["version"] == version and status["indexed"] and not status["stale"]
        assert status["threads"] == 5 and not status["watching"] and not status["remote_requests"]
        for field in ("snapshot", "files", "symbols", "sites", "enrichment"):
            assert status[field] == index[field], field
        metrics = inspect_index(repo, home, status)
        metrics["database_bytes_before"] = earlier.get(Path(status["database_path"]))
        syntax = any(s.startswith("syntax_only_") for s in status["limitations"])
        assert syntax == (status["resolution"].get("resolved", 0) == 0), status["limitations"]

        def query(name, **args):
            result = call(name, project_id=handle, **args)
            assert result["snapshot"] == status["snapshot"]
            return result

        candidates = query("locate", query=OWNER + "#delete(java.lang.String,java.lang.String)",
                           include_tests=False, limit=3)["results"]
        assert candidates and candidates[0]["file"] == SOURCE
        assert candidates[0]["symbol"].startswith(OWNER + "#delete(")
        hits = query("search", query="delete", path_prefix=SOURCE, kinds=["method"])["results"]
        hit, = [h for h in hits if h["symbol"].startswith(OWNER + "#delete(")]
        symbol, = query("get_symbol", symbol=hit["id"])["results"]
        assert symbol["file"] == SOURCE and symbol["symbol"] == hit["symbol"]
        source = (repo / SOURCE).read_bytes()
        assert symbol["source_sha256"] == sha256(source).hexdigest()
        edge, = query("get_calls", symbol=hit["id"], direction="out")["results"]
        assert edge["caller"] == symbol["symbol"] and edge["target"].startswith(OWNER + "#replace(")
        assert source[slice(*edge["span"])] == b'replace(inString, pattern, "")'
        assert edge["resolution"] in ("resolved", "inferred")
        resolved = edge["resolution"] == "resolved"
        assert not (syntax and resolved)
        page = query("grai_tasks", symbol=hit["id"])
        assert page["project_id"] == handle and page["enrichment"] == status["enrichment"]
        task, = page["tasks"]
        assert task["id"] == hit["id"] and task["source_sha256"] == symbol["source_sha256"]
        assert task["fingerprint"] and task["source"] == source[slice(*symbol["span"])].decode()
        assert [link["target_id"] for link in task["links"]] == ([edge["target_id"]] if resolved else [])
        # Exercise a full coordinator page and separate worker reads without
        # submitting synthetic descriptions or changing the coverage.
        start = perf_counter()
        # The page and the direct run below share one selection's first approval.
        grouped = query("grai_tasks", generating=True, compact=True, workers=5, limit=25, budget=125)
        assert len(grouped["assignments"]) == min(5, len(grouped["tasks"]))
        assigned = []
        for group in grouped["assignments"]:
            reply = call("grai_tasks", project_id=handle, assignment=group["assignment"])
            assert set(reply) == {"language", "tasks"}
            assert [t["ref"] for t in reply["tasks"]] == group["refs"]
            assigned.extend((t["ref"], t["source"]) for t in reply["tasks"])
        assert assigned == [(t["ref"], t["source"]) for t in grouped["tasks"]]
        elapsed["dispatch_and_reads"] = round((perf_counter() - start) * 1000)
        metrics["assigned_tasks"] = len(assigned)
        call("grai_tasks", project_id=handle, end_batch=grouped["batch"])
        # A larger run exposes only opaque initial assignments to the coordinator.
        run = query("grai_tasks", generating=True, compact=True, direct=True, group_by="declaration",
                    workers=5, run_limit=100, host="codex", model="gpt-6-luna")
        assert "tasks" not in run and "source" not in run
        assert run["assigned"] == 100 and len(run["assignments"]) == 5 and run["queued_groups"] >= 15
        assert all(set(g) == {"assignment", "count"} and 1 <= g["count"] <= 5 for g in run["assignments"])
        group = run["assignments"][0]
        first = call("grai_tasks", project_id=handle, assignment=group["assignment"])
        assert first["writing_rules"] and len(first["tasks"]) == group["count"]
        assert all("ref" in t and "source" in t for t in first["tasks"])
        metrics["direct_run"] = dict(assigned=run["assigned"], queued=run["queued_groups"],
                                     coordinator_bytes=len(json.dumps(run, separators=(",", ":")).encode()))
        call("grai_tasks", project_id=handle, end_batch=run["batch"])
        idle = query("index_status")
        assert "ai_active_ms" not in idle and idle["enrichment"] == status["enrichment"]
        metrics.update({k: status[k] for k in ("version", "snapshot", "source_bytes", "threads", "files",
                       "skipped", "symbols", "sites", "resolution", "limitations", "enrichment")})
        metrics.update(analysis="syntax_only" if syntax else "attributed", elapsed_ms=elapsed,
                       maps_written=index["maps_written"], unchanged=index.get("unchanged", False),
                       sample=dict(caller=edge["caller"], target=edge["target"], resolution=edge["resolution"],
                                   line=edge["line"], rank=hit["rank"], task_links=len(task["links"])))
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--require-resolved", action="store_true")
    args = parser.parse_args()
    repo = args.repo.resolve(strict=True)
    home = args.home.resolve()
    if not __debug__ or not all((repo / name).is_file() for name in MARKERS):
        parser.error("Use assertions and a complete, disposable Spring Framework checkout")
    if home == Path.home().resolve() or home.is_relative_to(repo) or repo.is_relative_to(home):
        parser.error("Use a separate, isolated home outside the test checkout")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(p.name != ".grai" or p.is_symlink() for p in home.iterdir()):
        parser.error("Use an empty home or reuse only the private GRAI test home")
    env = dict(PATH="/usr/bin:/bin", LANG="en_US.UTF-8", HOME=str(home), TMPDIR=str(home),
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    signal.signal(signal.SIGALRM, timeout)
    revision = None
    if (repo / ".git").exists():
        revision = subprocess.check_output(["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
                                            "-C", repo, "rev-parse", "--verify", "HEAD"],
                                           env=env, cwd=home, text=True, timeout=10).strip()
    result = exercise(repo, home, env)
    print(json.dumps(dict(result, git_head=revision), sort_keys=True, indent=2))
    if args.require_resolved and result["sample"]["resolution"] != "resolved":
        sys.exit("Expected javac to resolve StringUtils.delete to StringUtils.replace")


if __name__ == "__main__":
    main()
