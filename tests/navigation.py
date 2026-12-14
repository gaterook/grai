#!/usr/bin/env python3
"""Run the real CLI and read-only MCP against a disposable copy of examples/shop."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
CHECKOUT = "src/main/java/shop/Checkout.java"
RESERVE = "shop.Checkout#reserve(int)"
ADD = "shop.Checkout#addOrder(shop.Order)"
INTERFACE = "shop.OrderManager#addOrder(shop.Order)"
BUY = "shop.Basket#buy(shop.Order)"
MAIN = "shop.BasketTest#main(java.lang.String[])"
TOOLS = {"search", "locate", "get_symbol", "outline", "get_calls", "impact", "find_path", "get_source"}

# Fixed, hand-picked targets for a five-file regression fixture. Repeated
# runs measure reproducibility and count only once toward each hit rate.
TARGETS = {
    "reserve": RESERVE,
    "Insufficient stock": ADD,
    "order manager": "shop.OrderManager",
    "basket buy": BUY,
    "available": "shop.Checkout#available",
    "remaining": "shop.Checkout#remaining()",
    "basket": "shop.Basket",
    "Test main": MAIN,
    "AssertionError": MAIN,
    ADD: ADD,
}


@contextmanager
def session(command, options):
    """Start a separate client session so repetitions include a fresh JVM and DB load."""
    with subprocess.Popen([*command, "serve"], **options, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            req = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                serial += 1
                req["id"] = serial
            child.stdin.write(json.dumps(req) + "\n")
            child.stdin.flush()
            if notify:
                return
            signal.alarm(45)
            try:
                line = child.stdout.readline()
            finally:
                signal.alarm(0)
            assert line, f"Server closed during {method}"
            reply = json.loads(line)
            assert reply["jsonrpc"] == "2.0" and reply["id"] == serial and "result" in reply, reply
            return reply["result"]

        def call(tool, args, *, reject=False):
            reply = rpc("tools/call", {"name": tool, "arguments": args})
            value = reply["structuredContent"]
            assert value == json.loads(reply["content"][0]["text"]), tool
            assert reply["isError"] is reject and ("error" in value) is reject, (tool, args, value)
            if not reject:
                assert value["freshness"]["graph"] == "current" and value["snapshot"]
                assert "static_analysis_only" in value["limitations"]
            return value

        try:
            version = "2025-11-25"
            hello = rpc("initialize", {"protocolVersion": version, "capabilities": {},
                                       "clientInfo": {"name": "navigation-test", "version": "1"}})
            assert hello["protocolVersion"] == version
            rpc("notifications/initialized", {}, notify=True)
            tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
            assert "grai_index" not in tools and TOOLS <= tools.keys()
            assert all(tools[t]["annotations"]["readOnlyHint"] for t in TOOLS)
            yield call
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                raise
        assert child.returncode == 0, child.returncode


def trial(call):
    rankings = {}
    for query in TARGETS:
        rows = call("search", {"query": query, "limit": 3})["results"]
        assert [row["rank"] for row in rows] == list(range(1, len(rows) + 1))
        rankings[query] = [row["symbol"] for row in rows]
    return rankings


def pages(call, name, args):
    result = call(name, args)
    rows = list(result["results"])
    cursors = []
    while "cursor" in result:
        cursor = result["cursor"]
        assert result["truncated"] and cursor not in cursors and len(cursors) < 100
        cursors.append(cursor)
        result = call(name, {**args, "cursor": cursor})
        assert result["results"]
        rows.extend(result["results"])
    assert cursors, f"Expected multiple pages for {name}"
    return rows, cursors[0]


def source_args(row):
    return {k: row[k] for k in ("source_id", "source_sha256", "snapshot")}


def evidence(project, row):
    path = (project / row["file"]).resolve(strict=True)
    assert project / "src" in path.parents and path.suffix == ".java"
    raw = path.read_bytes()
    assert sha256(raw).hexdigest() == row["source_sha256"]
    start, end = row["span"]
    assert 0 <= start < end <= len(raw) and row["line"] == raw[:start].count(b"\n") + 1
    return raw[start:end].decode("utf-8")


def navigate(call, project, cli_search):
    # From the observed symptom to the implementation, with no file enumeration.
    candidate = call("locate", {"query": "Insufficient stock"})["results"][0]
    assert candidate["symbol"] == ADD and candidate["basis"] == "literal"
    assert candidate["map"] == f".grai/src/{CHECKOUT}.grai"
    assert any(link["symbol"] == RESERVE for link in candidate["dependencies"])
    fragment, = call("get_source", source_args(candidate))["results"]
    assert fragment["source"] == evidence(project, candidate)
    assert "order.quantity() > available" in fragment["source"]
    assert not call("locate", {"query": "ZzzNoSuchMethodOrMessage"})["results"]

    hit = call("search", {"query": "reserve", "limit": 1})
    assert hit == cli_search and hit["results"][0]["symbol"] == RESERVE
    assert not call("search", {"query": "AssertionError", "include_tests": False})["results"]
    narrowed = call("search", {"query": "Basket", "path_prefix": "src/test", "kinds": ["type"]})
    assert [r["symbol"] for r in narrowed["results"]] == ["shop.BasketTest"]

    package, = call("outline", {})["results"]
    files = call("outline", {"target": package["target"]})["results"]
    assert {r["symbol"] for r in files} == {p.relative_to(project).as_posix() for p in project.rglob("*.java")}
    members = call("outline", {"target": "shop.Checkout"})["results"]
    assert [r["symbol"] for r in members] == [
        "shop.Checkout#available", ADD, RESERVE, "shop.Checkout#remaining()"]
    ambiguous = call("get_symbol", {"symbol": "addOrder"}, reject=True)
    assert ambiguous["error"] == "ambiguous_symbol"
    assert {r["symbol"] for r in ambiguous["candidates"]} == {INTERFACE, ADD}
    reserve, = call("get_symbol", {"symbol": hit["results"][0]["id"]})["results"]
    assert reserve["id"] == members[2]["id"] and reserve["file"] == CHECKOUT
    source = source_args(reserve)
    body, = call("get_source", source)["results"]
    assert body["source"] == evidence(project, reserve) and "available -= quantity;" in body["source"]
    bad = call("get_source", {**source, "source_sha256": "0" * 64}, reject=True)
    assert bad["error"] == "source_changed" and not bad["results"]

    args = {"symbol": ADD, "direction": "out"}
    calls = call("get_calls", {**args, "max_tokens": 8000})["results"]
    # The outer invocation precedes its nested argument in lexical order.
    assert [evidence(project, row) for row in calls] == [
        "order.quantity()", "order.quantity()", 'new IllegalArgumentException("Insufficient stock")',
        "reserve(order.quantity())", "order.quantity()"]
    assert calls[0]["line"] == calls[1]["line"] and calls[0]["span"] < calls[1]["span"]
    assert calls[3]["target_id"] == reserve["id"] and calls[3]["resolution"] == "resolved"
    assert not call("get_calls", {"symbol": BUY, "direction": "in", "include_tests": False})["results"]
    small = {**args, "max_tokens": 500}
    paged, cursor = pages(call, "get_calls", small)
    assert paged == calls
    for wrong in [{"cursor": "broken"}, {"cursor": cursor + "1"}, {"cursor": cursor, "symbol": BUY}]:
        call("get_calls", {**small, **wrong}, reject=True)

    route = {"from": BUY, "to": RESERVE}
    assert not call("find_path", route)["results"]
    path, = call("find_path", {**route, "expand_dispatch": True})["results"]
    first, second = path["steps"]
    assert first["caller"] == BUY and first["declared_target"] == INTERFACE
    assert first["binding"] == "possible_dispatch" and first["runtime_target"] == "unknown"
    assert first["target"] == second["caller"] == ADD and second["target"] == RESERVE
    assert call("impact", {"base": "previous"}, reject=True)["error"] == "missing_base"
    impact = call("impact", {"symbol": RESERVE, "max_tokens": 8000})
    assert {r["symbol"] for r in impact["results"]} == {RESERVE, ADD, BUY, MAIN}
    test, = [r for r in impact["results"] if r["test"]]
    assert test["entry_point"] and [r["target"] for r in test["steps"]] == [BUY, ADD, RESERVE]
    return source, {**small, "cursor": cursor}


def revisions(call, project, cli, old_source, old_page):
    path = project / CHECKOUT
    replacement = "available = available - quantity; // " + "\U0001f6d2" * 600
    path.write_text(path.read_text(encoding="utf-8").replace("available -= quantity;", replacement),
                    encoding="utf-8")
    assert call("get_source", old_source, reject=True)["error"] == "source_changed"
    indexed = cli("sync")
    assert indexed["previous"] == old_source["snapshot"] != indexed["snapshot"]
    call("get_calls", old_page, reject=True)
    call("get_source", old_source, reject=True)
    comparison = call("impact", {"symbol": RESERVE, "base": "previous", "max_tokens": 8000})
    assert comparison["mode"] == "comparison" and comparison["base"] == indexed["previous"]
    assert comparison["head"] == indexed["snapshot"]
    test, = [r for r in comparison["results"] if r["test"]]
    for key, version in [("steps", "head"), ("base_steps", "base")]:
        assert {s["snapshot"] for s in test[key]} == {comparison[version]}
    row, = call("get_symbol", {"symbol": RESERVE})["results"]
    chunks, _ = pages(call, "get_source", {**source_args(row), "max_tokens": 500})
    result = bytearray()
    for chunk in chunks:
        assert chunk["chunk_offset_bytes"] == len(result) and chunk["source"]
        result.extend(chunk["source"].encode("utf-8"))
    text = result.decode("utf-8")
    assert text == evidence(project, row) and replacement in text
    # An external rebuild can discard the base without changing the current snapshot.
    assert cli("rebuild")["snapshot"] == indexed["snapshot"]
    assert call("impact", {"base": "previous"}, reject=True)["error"] == "missing_base"


def timeout(signum, frame):
    raise TimeoutError("No response from GRAI")


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    signal.signal(signal.SIGALRM, timeout)
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="navigation-") as folder:
        base = Path(folder).resolve()
        project = base / "shop"
        shutil.copytree(ROOT / "examples/shop/src", project / "src", symlinks=True)
        assert not any(p.is_symlink() for p in project.rglob("*")), "Expected a plain source fixture"
        home = base / "home"
        home.mkdir(mode=0o700)
        env = {k: os.environ[k] for k in ("JAVA_HOME", "LANG", "PATH") if k in os.environ}
        env.update(HOME=str(home), TMPDIR=str(base))
        options = dict(cwd=base, env=env, encoding="utf-8")
        command = [TARGET / "grai", "--repo", project]

        def cli(*args):
            return json.loads(subprocess.check_output([*command, *args], **options, timeout=45))

        indexed = cli("index")
        assert indexed["files"] == 5 and indexed["threads"] == 5
        db = Path(indexed["database_path"])
        assert db.parent.parent == home / ".grai/db" and db.name == "index.db" and db.is_file()
        assert not (project / ".grai/index.db").exists()
        cli_search = cli("query", "search", json.dumps({"query": "reserve", "limit": 1}))
        with session(command, options) as call:
            baseline = trial(call)
        for threads in (1, 5):
            rebuilt = cli("rebuild", "--threads", str(threads))
            assert rebuilt["snapshot"] == indexed["snapshot"]
            assert rebuilt["database_path"] == str(db)
            with session(command, options) as call:
                assert trial(call) == baseline, "Top-three rankings changed across clean builds"
                if threads == 5:
                    source, page = navigate(call, project, cli_search)
                    revisions(call, project, cli, source, page)
        first = sum(target in baseline[q][:1] for q, target in TARGETS.items())
        missed = {q: baseline[q] for q, target in TARGETS.items() if target not in baseline[q][:3]}
        print(f"Shop fixture, three builds (5/1/5 workers), {len(TARGETS)} fixed queries. "
              f"Hit@1 {first}/{len(TARGETS)}, Hit@3 {len(TARGETS)-len(missed)}/{len(TARGETS)}. Rankings stable.")
        assert not missed, missed
        print("CLI and MCP navigation, evidence, cursors and snapshot comparison passed.")


if __name__ == "__main__":
    main()
