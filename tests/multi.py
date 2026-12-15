#!/usr/bin/env python3
"""Check multi-project MCP routing, approval boundaries and independent watchers."""

import fcntl
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time
import unittest

from sessions import CARD, SCOPED, TARGET, write_source


class MultiProject(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="multi-", dir=TARGET)
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home),
                        TMPDIR=str(self.base), LANG="en_US.UTF-8")
        self.a = self.base / "one" / "Java project"
        self.b = self.base / "two" / "Java project"
        write_source(self.a, "alpha")
        write_source(self.b, "beta")

    def server(self, *extra, alias=False, no_watch=False, binary=TARGET / "grai"):
        args = ["mcp"] if alias else ["serve", "--interactive", "--multi", "--setup", "--watch"]
        if no_watch:
            args.append("--no-watch")
        for project in (self.a, self.b, *extra):
            args.extend(["--allow-root", project])
        child = subprocess.Popen([binary, *args], cwd=self.home, env=self.env,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")

        def stop():
            try:
                child.stdin.close()
                self.assertEqual(child.wait(timeout=15), 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                child.stdout.close()
        self.addCleanup(stop)
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            serial += 1
            packet = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                packet["id"] = serial
            child.stdin.write(json.dumps(packet) + "\n")
            child.stdin.flush()
            if not notify:
                self.assertTrue(select.select([child.stdout], [], [], 45)[0], "MCP timeout")
                line = child.stdout.readline()
                self.assertTrue(line, "Server closed the connection")
                reply = json.loads(line)
                self.assertEqual(reply["id"], serial)
                self.assertIn("result", reply)
                return reply["result"]

        def call(name, *, reject=False, **args):
            reply = rpc("tools/call", dict(name=name, arguments=args))
            data = reply["structuredContent"]
            self.assertEqual(reply["isError"], reject, (name, data))
            self.assertEqual("error" in data, reject, (name, data))
            return data

        rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                               clientInfo=dict(name="multi-project-test", version="1")))
        rpc("notifications/initialized", {}, notify=True)
        tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
        self.assertTrue(tools["grai_projects"]["annotations"]["readOnlyHint"])
        status = tools["index_status"]["inputSchema"]
        self.assertIn("project_id", status["properties"])
        self.assertNotIn("project_id", status.get("required", []))
        for tool in SCOPED:
            self.assertIn("project_id", tools[tool]["inputSchema"]["required"])
        initial = call("grai_projects")
        self.assertEqual((initial["projects"], initial["limit"]), ([], 5))
        self.assertFalse(call("index_status")["selected"])
        return call

    def open(self, call, root):
        result = call("grai_analyze", path=str(root), confirm=True)
        self.assertEqual(result["project_path"], str(root))
        self.assertTrue(result["indexed"] and result["watching"])
        self.assertEqual(call("index_status")["project_id"], result["project_id"])
        return result["project_id"]

    def check_projects(self, call, active, expected):
        rows = call("grai_projects")["projects"]
        self.assertEqual(len(rows), len(expected))
        self.assertEqual({r["project_id"]: Path(r["project_path"]) for r in rows}, expected)
        self.assertEqual([r["project_id"] for r in rows if r["active"]], [active] if active else [])
        for row in rows:
            status = call("index_status", project_id=row["project_id"])
            self.assertEqual((status["project_id"], status["project_path"]),
                             (row["project_id"], row["project_path"]))
            self.assertTrue(status["watching"] and row["watching"])
        self.assertEqual(call("index_status").get("project_id"), active)

    def expired(self, call, key):
        for tool, args in [("index_status", {}), ("grai_tasks", {}), ("outline", {}),
                           ("locate", {"query": "entry"}),
                           ("grai_index", {"confirm": True}), ("grai_close", {})]:
            call(tool, project_id=key, reject=True, **args)

    def test_portable_server_survives_cache_eviction(self):
        cache = self.base / "portable server"
        cache.mkdir()
        for name in ("grai", "grai.jar"):
            shutil.copy2(TARGET / name, cache)
        call = self.server(binary=cache / "grai")
        shutil.rmtree(cache)
        first = self.open(call, self.a)
        self.open(call, self.b)
        call("outline", project_id=first)

    def test_explicit_project_routing_and_reselection(self):
        malformed = self.base / "malformed"
        write_source(malformed, "ignored")
        (malformed / "src/Demo.java").write_bytes(b"\xff")
        call = self.server(malformed)
        first = self.open(call, self.a)
        second = self.open(call, self.b)
        self.assertNotEqual(first, second)
        for key, name in [(first, "alpha"), (second, "beta")]:
            edge, = call("get_calls", project_id=key, symbol="entry", direction="out")["results"]
            self.assertEqual(edge["target"], f"Demo#{name}()")
            location, = call("locate", project_id=key, query=name, limit=1)["results"]
            self.assertEqual(location["symbol"], edge["target"])
        for key in (None, "", "0" * 32):
            call("index_status", project_id=key, reject=True)
        call("grai_tasks", reject=True)
        call("grai_close", reject=True)
        call("search", query="entry", reject=True)
        call("locate", query="entry", reject=True)
        call("grai_projects", project_id=first, reject=True)
        call("index_status", project_id=first, path=str(self.b), reject=True)
        call("grai_analyze", path=str(self.base), confirm=True, reject=True)
        call("grai_analyze", path=str(malformed), confirm=True, reject=True)
        call("grai_analyze", path=str(self.a), confirm=False, reject=True)
        self.check_projects(call, second, {first: self.a, second: self.b})
        packet = self.batch(call, first, "Calls alpha.")
        rotated = self.open(call, self.a)
        self.assertNotIn(rotated, (first, second))
        self.expired(call, first)
        call("grai_submit", project_id=rotated, reject=True, **packet)
        self.check_projects(call, rotated, {rotated: self.a, second: self.b})
        self.assertEqual(call("grai_close", project_id=second)["project_id"], rotated)
        self.expired(call, second)
        self.assertFalse(call("grai_close", project_id=rotated)["selected"])
        self.check_projects(call, None, {})

    def batch(self, call, project_id, summary):
        page = call("grai_tasks", project_id=project_id, symbol="Demo#entry()")
        self.assertEqual(page["project_id"], project_id)
        task, = page["tasks"]
        item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                    facts=[dict(text=summary, lines=[task["start_line"]])])
        return dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                    host="codex", model="gpt-6-luna", confirm=True, items=[item])

    def test_alias_binds_cursors_and_submissions_even_for_identical_checkouts(self):
        source = (self.a / "src/Demo.java").read_text().replace("alpha();", "alpha(); /*" + "x" * 2500 + "*/")
        for root in (self.a, self.b):
            (root / "src/Demo.java").write_text(source)
        call = self.server(alias=True)
        first = self.open(call, self.a)
        second = self.open(call, self.b)
        row, = call("get_symbol", project_id=first, symbol="entry")["results"]
        evidence = {k: row[k] for k in ("source_id", "snapshot", "source_sha256")}
        page = call("get_source", project_id=first, max_tokens=500, **evidence)
        continuation = dict(evidence, max_tokens=500, cursor=page["cursor"])
        call("get_source", project_id=second, reject=True, **continuation)
        call("get_source", project_id=first, **continuation)

        draft = self.batch(call, first, "Delegates to alpha.")
        other = self.batch(call, second, "Invokes the alpha method.")
        self.assertEqual(draft["snapshot"], other["snapshot"])
        self.assertEqual(draft["items"][0]["fingerprint"], other["items"][0]["fingerprint"])
        self.assertNotEqual(draft["batch"], other["batch"])
        database = Path(call("index_status", project_id=second)["database_path"])
        self.assertTrue(database.is_relative_to(self.home / ".grai/db"))
        self.assertNotEqual(str(database), call("index_status", project_id=first)["database_path"])
        untouched = database.read_bytes()
        call("grai_submit", reject=True, **draft)
        call("grai_submit", project_id=second, reject=True, **draft)
        self.assertEqual(call("grai_submit", project_id=first, **draft)["accepted"], 1)
        self.assertEqual(database.read_bytes(), untouched)
        self.assertEqual(call("index_status", project_id=second)["enrichment"]["completed"], 0)
        self.assertNotIn("Delegates", (self.b / CARD).read_text())
        self.assertFalse(call("search", project_id=second, query="Delegates")["results"])
        self.assertEqual(call("grai_submit", project_id=second, **other)["accepted"], 1)
        for key, root, packet in [(first, self.a, draft), (second, self.b, other)]:
            row, = call("get_symbol", project_id=key, symbol="entry")["results"]
            self.assertEqual(row["derived_summary"], packet["items"][0]["facts"][0]["text"])
            self.assertIn(row["derived_summary"], (root / CARD).read_text())
        self.assertEqual(call("grai_close", project_id=second)["project_id"], first)
        call("grai_submit", project_id=second, reject=True, **other)
        self.check_projects(call, first, {first: self.a})

    def test_capacity_refusal_precedes_publication_and_releases_on_close(self):
        extra = [self.base / f"extra-{n}" for n in range(4)]
        for root in extra:
            write_source(root, "other")
        call = self.server(*extra)
        projects = {self.open(call, root): root for root in [self.a, self.b, *extra[:-1]]}
        active = next(reversed(projects))
        call("grai_analyze", path=str(extra[-1]), confirm=True, reject=True)
        self.assertFalse((extra[-1] / ".grai").exists())
        self.check_projects(call, active, projects)
        root = projects.pop(active)
        projects[self.open(call, root)] = root
        self.expired(call, active)
        removed = next(iter(projects))
        call("grai_close", project_id=removed)
        del projects[removed]
        current = self.open(call, extra[-1])
        projects[current] = extra[-1]
        self.expired(call, removed)
        self.check_projects(call, current, projects)

    def test_no_watch_alias_refreshes_only_the_requested_project(self):
        call = self.server(alias=True, no_watch=True)
        handles = []
        for root in (self.a, self.b):
            report = call("grai_analyze", path=str(root), confirm=True)
            self.assertTrue(report["indexed"])
            self.assertFalse(report["watching"])
            handles.append(report["project_id"])
        first, second = handles
        saved = (self.b / CARD).read_bytes()
        write_source(self.a, "approved")
        write_source(self.b, "notYetApproved")
        refreshed = call("grai_index", project_id=first, confirm=True)
        self.assertEqual(refreshed["project_id"], first)
        self.assertFalse(refreshed["watching"])
        self.assertIn("approved", (self.a / CARD).read_text())
        self.assertEqual((self.b / CARD).read_bytes(), saved)
        self.assertFalse(call("index_status", project_id=first)["stale"])
        status = call("index_status")
        self.assertEqual(status["project_id"], second)
        self.assertTrue(status["stale"])
        self.assertFalse(status["watch_approved"])

    def test_polling_isolates_failures_and_detaches_only_the_closed_project(self):
        def updated(root, name):
            deadline = time.monotonic() + 20
            card = root / CARD
            while name not in card.read_text() and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertIn(name, card.read_text())

        call = self.server()
        first = self.open(call, self.a)
        second = self.open(call, self.b)
        write_source(self.a, "firstChange")
        write_source(self.b, "secondChange")
        updated(self.a, "firstChange")
        updated(self.b, "secondChange")
        # An unsupported profile makes every scan of b fail until it changes.
        (self.b / ".grai/config.yaml").write_text("version: 2\n")
        write_source(self.a, "stillWatching")
        updated(self.a, "stillWatching")
        call("outline", project_id=second, reject=True)
        call("grai_analyze", path=str(self.b), confirm=True, reject=True)
        rows = {r["project_id"]: r for r in call("grai_projects")["projects"]}
        self.assertTrue(rows[second]["unavailable"] and rows[second]["active"])
        self.assertTrue(rows[first]["watching"] and rows[first]["indexed"])
        hit, = call("search", project_id=first, query="stillWatching", limit=1)["results"]
        self.assertEqual(hit["symbol"], "Demo#stillWatching()")
        self.assertEqual(call("grai_close", project_id=second)["project_id"], first)
        saved = (self.b / CARD).read_bytes()
        write_source(self.b, "afterClose")
        write_source(self.a, "afterPeerClose")
        updated(self.a, "afterPeerClose")
        self.assertEqual((self.b / CARD).read_bytes(), saved)
        self.expired(call, second)

    def test_rows_report_a_blocked_refresh_while_peers_keep_watching(self):
        def updated(root, name):
            deadline = time.monotonic() + 20
            card = root / CARD
            while name not in card.read_text() and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertIn(name, card.read_text())

        def rows():
            return {r["project_id"]: r for r in call("grai_projects")["projects"]}

        call = self.server()
        first = self.open(call, self.a)
        second = self.open(call, self.b)
        with (self.a / ".grai/write.lock").open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            write_source(self.a, "blockedChange")
            deadline = time.monotonic() + 20
            while not rows()[first]["watch_error"] and time.monotonic() < deadline:
                time.sleep(0.2)
            current = rows()
            self.assertTrue(current[first]["watch_error"] and current[first]["watching"])
            self.assertIn("in progress", current[first]["watch_failure"]["cause"])
            self.assertFalse(current[second]["watch_error"])
            self.assertNotIn("watch_failure", current[second])
            write_source(self.b, "peerChange")
            updated(self.b, "peerChange")
            self.assertNotIn("blockedChange", (self.a / CARD).read_text())
        write_source(self.a, "afterRelease")
        updated(self.a, "afterRelease")
        current = rows()
        self.assertFalse(current[first]["watch_error"])
        self.assertNotIn("watch_failure", current[first])


if __name__ == "__main__":
    unittest.main(verbosity=2)
