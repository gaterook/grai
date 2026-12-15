#!/usr/bin/env python3
"""Run the real CLI and MCP against a disposable copy of examples/shop."""

from contextlib import contextmanager
from hashlib import sha256
from itertools import groupby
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
TOOLS = {"search", "locate", "get_symbol", "outline", "get_hierarchy", "get_calls", "impact", "find_path", "get_source"}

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
def session(command, options, *, watch=False):
    """Start a separate client session so repetitions include a fresh JVM and DB load."""
    flags = ["--setup", "--watch"] if watch else []
    with subprocess.Popen([*command, "serve", *flags], **options, start_new_session=True,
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
            if not reject and tool != "grai_index":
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
            assert ("grai_index" in tools) == watch and TOOLS <= tools.keys()
            assert all(tools[t]["annotations"]["readOnlyHint"] for t in TOOLS)
            batch = tools["get_source"]["inputSchema"]["properties"]["items"]
            assert (batch["minItems"], batch["maxItems"]) == (1, 10)
            assert set(batch["items"]["required"]) == {"source_id", "source_sha256"}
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


def source_batch(*rows, max_tokens=8000):
    assert len({row["snapshot"] for row in rows}) == 1
    items = [{k: row[k] for k in ("source_id", "source_sha256")} for row in rows]
    return {"snapshot": rows[0]["snapshot"], "items": items, "max_tokens": max_tokens}


def join_chunks(chunks):
    body = bytearray()
    for chunk in chunks:
        assert chunk["chunk_offset_bytes"] == len(body) and chunk["source"]
        body.extend(chunk["source"].encode("utf-8"))
    return body.decode("utf-8")


def evidence(project, row):
    path = (project / row["file"]).resolve(strict=True)
    assert project / "src" in path.parents and path.suffix == ".java"
    raw = path.read_bytes()
    assert sha256(raw).hexdigest() == row["source_sha256"]
    start, end = row["span"]
    assert 0 <= start < end <= len(raw) and row["line"] == raw[:start].count(b"\n") + 1
    return raw[start:end].decode("utf-8")


def hierarchy(call, project):
    for parent, child, kind in [("shop.OrderManager", "shop.Checkout", "IMPLEMENTS"),
                                (INTERFACE, ADD, "OVERRIDES")]:
        for start, target, direction in [(parent, child, "in"), (child, parent, "out")]:
            result = call("get_hierarchy", {"symbol": start, "direction": direction, "kinds": [kind]})
            row, = result["results"]
            assert row["via_id"] == result["root_id"] and row["symbol"] == target
            assert (row["relation"], row["direction"], row["depth"]) == (kind, direction, 1)
            assert evidence(project, row)
    assert not call("get_hierarchy", {"symbol": INTERFACE, "direction": "out"})["results"]
    assert not call("get_hierarchy", {"symbol": "shop.OrderManager", "kinds": ["EXTENDS"]})["results"]


def batch_sources(call, project, reserve, add):
    buy, = call("get_symbol", {"symbol": BUY})["results"]
    batch = source_batch(reserve, add, buy)
    batch["items"][1]["context_lines"] = 1
    first, second, third = call("get_source", batch)["results"]
    assert [r["symbol"] for r in (first, second, third)] == [RESERVE, ADD, BUY]
    assert first["file"] == second["file"] != third["file"]
    assert first["source"] == evidence(project, reserve) and third["source"] == evidence(project, buy)
    assert second["excerpt_start_line"] == add["start_line"] - 1
    assert second["excerpt_end_line"] == add["end_line"] + 1
    lines = (project / second["file"]).read_text(encoding="utf-8").splitlines()
    assert second["source"] == "\n".join(lines[add["start_line"] - 2:add["end_line"] + 1])
    for invalid, error in [({"source_sha256": "0" * 64}, "source_changed"),
                           ({"source_id": "missing"}, "source_unavailable")]:
        items = [*batch["items"][:-1], {**batch["items"][-1], **invalid}]
        reply = call("get_source", {**batch, "items": items}, reject=True)
        assert reply["error"] == error and reply["results"] == []
    for bad in [{"context_lines": 0}, {"source_id": reserve["source_id"]},
                {"items": []}, {"items": batch["items"] + [batch["items"][0]]}]:
        reply = call("get_source", {**batch, **bad}, reject=True)
        assert reply["error"] == "invalid_argument" and reply["field"] == "items"


def navigate(call, project, cli_search):
    # From the observed symptom to the implementation, with no file enumeration.
    candidate = call("locate", {"query": "Insufficient stock"})["results"][0]
    assert candidate["symbol"] == ADD and candidate["basis"] == "literal"
    assert candidate["map"] == f".grai/src/{CHECKOUT}.grai"
    assert any(link["symbol"] == RESERVE for link in candidate["dependencies"])
    # Basket#buy calls the interface; Checkout#addOrder implements it.
    buy, = [link for link in candidate["callers"] if link["symbol"] == BUY]
    assert buy["binding"] == "possible_dispatch" and buy["declared_target"] == INTERFACE
    test, = [link for link in candidate["tests"] if link["symbol"] == MAIN]
    assert test["via"] == BUY and test["binding"] == "possible_dispatch"
    add, = call("get_symbol", {"symbol": ADD})["results"]
    assert any(n["direction"] == "in" and n["caller"] == BUY and n["binding"] == "possible_dispatch"
               and n["declared_target"] == INTERFACE for n in add["neighbors"])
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
    assert ambiguous["total_candidates"] == 2 and ambiguous["hint"]
    assert {r["symbol"] for r in ambiguous["candidates"]} == {INTERFACE, ADD}
    compact = call("get_symbol", {"symbol": "addOrder", "max_tokens": 200}, reject=True)
    assert compact["total_candidates"] == 2 and compact["hint"] and compact["candidates"]
    invalid = call("get_calls", {"symbol": ADD, "depth": 6}, reject=True)
    assert invalid == {"error": "invalid_argument", "field": "depth", "expected": "integer 1..5"}
    unknown = call("get_symbol", {"symbol": ADD, "UNTRUSTED_KEY": "UNTRUSTED_VALUE"}, reject=True)
    assert unknown["error"] == "invalid_argument" and "UNTRUSTED" not in json.dumps(unknown)
    hierarchy(call, project)
    reserve, = call("get_symbol", {"symbol": hit["results"][0]["id"]})["results"]
    assert reserve["id"] == members[2]["id"] and reserve["file"] == CHECKOUT
    source = source_args(reserve)
    body, = call("get_source", source)["results"]
    assert body["source"] == evidence(project, reserve) and "available -= quantity;" in body["source"]
    bad = call("get_source", {**source, "source_sha256": "0" * 64}, reject=True)
    assert bad["error"] == "source_changed" and not bad["results"]
    batch_sources(call, project, reserve, candidate)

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
    # The path's from and each step's target name the callers.
    assert path["from"] == BUY and not {"caller", "snapshot", "span"} & (first.keys() | second.keys())
    assert first["declared_target"] == INTERFACE
    assert first["binding"] == "possible_dispatch" and first["dispatch"] == "interface"
    assert first["target"] == ADD and second["target"] == RESERVE
    assert call("impact", {"base": "previous"}, reject=True)["error"] == "missing_base"
    impact = call("impact", {"symbol": RESERVE, "max_tokens": 8000})
    assert {r["symbol"] for r in impact["results"]} == {RESERVE, ADD, BUY, MAIN}
    test, = [r for r in impact["results"] if r.get("test")]
    assert test["entry_point"] and [r["target"] for r in test["steps"]] == [BUY, ADD, RESERVE]
    size = len(json.dumps(impact, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    assert size < 4000, size
    assert impact["coverage"]["uncertain_dependents"] == 0
    # Small pages reassemble the same rows. At 500 tokens the test row alone
    # exceeds a page, so the pager drops its static summary first.
    paged, _ = pages(call, "impact", {"symbol": RESERVE, "max_tokens": 600})
    assert paged == impact["results"]
    paged, _ = pages(call, "impact", {"symbol": RESERVE, "max_tokens": 500})
    assert [{**row, "summary": None} for row in paged] == [{**row, "summary": None} for row in impact["results"]]
    return source, {**small, "cursor": cursor}


def revisions(call, project, cli, old_source, old_page):
    path = project / CHECKOUT
    # Same-size edits with a restored mtime must still invalidate a warm graph.
    original = path.read_bytes()
    stamp = path.stat()
    path.write_bytes(original.replace(b"available -=", b"available +="))
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    changed = call("get_calls", {"symbol": RESERVE}, reject=True)
    assert changed["error"] == "source_changed" and changed["stale"] and changed["watching"] is False
    assert changed["changes"] == {"added": 0, "modified": 1, "removed": 0}
    replacement = "available = available - quantity; // " + "\U0001f6d2" * 600
    path.write_text(original.decode("utf-8").replace("available -= quantity;", replacement), encoding="utf-8")
    order = path.with_name("Order.java")
    moved = order.rename(path.with_name("Moved.java"))
    stale = call("get_source", old_source, reject=True)
    assert stale["error"] == "source_changed" and stale["watching"] is False
    assert stale["changes"] == {"added": 1, "modified": 1, "removed": 1}
    moved.rename(order)
    indexed = cli("sync")
    assert indexed["previous"] == old_source["snapshot"] != indexed["snapshot"]
    call("get_calls", old_page, reject=True)
    call("get_source", old_source, reject=True)
    comparison = call("impact", {"symbol": RESERVE, "base": "previous", "max_tokens": 8000})
    assert comparison["mode"] == "comparison" and comparison["base"] == indexed["previous"]
    assert comparison["head"] == indexed["snapshot"]
    test, = [r for r in comparison["results"] if r.get("test")]
    # The envelope names both snapshots. Each chain belongs to its version.
    assert test["version"] == "both" and test["base_file"] == test["file"]
    for key in ("steps", "base_steps"):
        assert [s["target"] for s in test[key]] == [BUY, ADD, RESERVE]
        assert not any("snapshot" in s for s in test[key])
    row, = call("get_symbol", {"symbol": RESERVE})["results"]
    chunks, _ = pages(call, "get_source", {**source_args(row), "max_tokens": 500})
    text = join_chunks(chunks)
    assert text == evidence(project, row) and replacement in text
    buy, = call("get_symbol", {"symbol": BUY})["results"]
    add, = call("get_symbol", {"symbol": ADD})["results"]
    batch = source_batch(buy, row, add, max_tokens=200)
    chunks, cursor = pages(call, "get_source", batch)
    groups = [(key, list(group)) for key, group in groupby(chunks, lambda c: c["source_id"])]
    assert [key for key, _ in groups] == [buy["id"], row["id"], add["id"]]
    assert len(groups[1][1]) > 1
    for (_, group), expected in zip(groups, (buy, row, add)):
        assert join_chunks(group) == evidence(project, expected)
    for wrong in [source_args(row), {**batch, "items": batch["items"][::-1]}]:
        call("get_source", {**wrong, "cursor": cursor}, reject=True)
    stale = call("get_source", {**batch, "snapshot": old_source["snapshot"]}, reject=True)
    assert stale["error"] == "source_unavailable" and stale["results"] == []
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
                    text = subprocess.check_output([*command, "locate", "Insufficient stock", "--mode", "code",
                                                    "--text"], **options, timeout=45)
                    assert f"possible dispatch of {INTERFACE}" in text, text
                    revisions(call, project, cli, source, page)
        with session(command, options, watch=True) as call:
            assert call("grai_index", {"confirm": True})["watching"]
            with (project / CHECKOUT).open("a", encoding="utf-8") as f:
                f.write("// Saved after indexing\n")
            stale = call("get_symbol", {"symbol": RESERVE}, reject=True)
            assert stale["error"] == "source_changed" and stale["watching"] is True
            assert stale["changes"] == {"added": 0, "modified": 1, "removed": 0}
        first = sum(target in baseline[q][:1] for q, target in TARGETS.items())
        missed = {q: baseline[q] for q, target in TARGETS.items() if target not in baseline[q][:3]}
        print(f"Shop fixture, three builds (5/1/5 workers), {len(TARGETS)} fixed queries. "
              f"Hit@1 {first}/{len(TARGETS)}, Hit@3 {len(TARGETS)-len(missed)}/{len(TARGETS)}. Rankings stable.")
        assert not missed, missed
        print("CLI and MCP navigation, evidence, cursors and snapshot comparison passed.")


if __name__ == "__main__":
    main()
