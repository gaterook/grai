#!/usr/bin/env python3
"""Exercise project selection and isolation across real, headless MCP processes."""

import json
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time
import unittest


TARGET = Path(__file__).resolve().parents[1] / "target"
SCOPED = {"grai_submit", "grai_tasks", "grai_index", "grai_close", "search", "outline", "get_symbol", "get_source",
          "get_hierarchy", "get_calls", "find_path", "impact", "locate"}
CARD = ".grai/src/src/Demo.java.grai"


def write_source(project, name):
    (project / "src").mkdir(parents=True, exist_ok=True)
    (project / "src/Demo.java").write_text(
        f"class Demo {{ void entry() {{ {name}(); }} void {name}() {{}} }}\n", encoding="utf-8")


class Sessions(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=TARGET, prefix="sessions-")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home),
                        TMPDIR=str(self.base), LANG="en_US.UTF-8")
        # Distinct checkouts may share both a directory name and Java signatures.
        self.a = self.base / "one" / "Java project"
        self.b = self.base / "two" / "Java project"
        write_source(self.a, "alpha")
        write_source(self.b, "beta")

    def server(self, *, fixed=False):
        options = (["--repo", self.a, "--setup", "--watch"] if fixed else
                   ["--interactive", "--threads", "5", "--setup", "--watch",
                    "--allow-root", self.a, "--allow-root", self.b])
        p = subprocess.Popen([TARGET / "grai", "serve", *options], cwd=self.base, env=self.env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")

        def stop():
            try:
                p.stdin.close()
                self.assertEqual(p.wait(timeout=10), 0)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                p.stdout.close()
        self.addCleanup(stop)
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            packet = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                serial += 1
                packet["id"] = serial
            p.stdin.write(json.dumps(packet) + "\n")
            p.stdin.flush()
            if notify:
                return
            self.assertTrue(select.select([p.stdout], [], [], 45)[0], "MCP timeout")
            line = p.stdout.readline()
            self.assertTrue(line, "Unexpected server exit")
            reply = json.loads(line)
            self.assertEqual(reply["id"], serial)
            self.assertIn("result", reply)
            return reply["result"]

        def call(name, *, reject=False, **arguments):
            reply = rpc("tools/call", dict(name=name, arguments=arguments))
            data = reply["structuredContent"]
            self.assertEqual(reply["isError"], reject, (name, data))
            self.assertEqual("error" in data, reject, (name, data))
            return data

        hello = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                           "clientInfo": {"name": "grai-session-check", "version": "1"}})
        rpc("notifications/initialized", {}, notify=True)
        tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
        if fixed:
            self.assertNotIn("grai_analyze", tools)
            self.assertNotIn("grai_close", tools)
            self.assertNotIn("prompts", hello["capabilities"])
            # A fixed server submits full batches. It has no direct runs or allowance.
            self.assertIn("submit one reviewed full batch", hello["instructions"])
            for text in ("next_assignment", "budget"):
                self.assertNotIn(text, hello["instructions"])
        else:
            self.assertIn("grai_analyze", tools)
            self.assertIn("prompts", hello["capabilities"])
            self.assertEqual(["grai_analyze","grai_enrich"], [item["name"] for item in rpc("prompts/list", {})["prompts"]])
            prompt = rpc("prompts/get", {"name": "grai_analyze"})
            self.assertIn("grai_analyze", prompt["messages"][0]["content"]["text"])
            # Both prompts carry the model policy, the approval rule and every worker step.
            for name in ("grai_analyze", "grai_enrich"):
                text = rpc("prompts/get", {"name": name})["messages"][0]["content"]["text"]
                for step in ("index_status.worker_policy", "approval_required", "next_assignment", "end_batch", "full batch"):
                    self.assertIn(step, text, name)
            self.assertNotIn("next_assignment", hello["instructions"])
            for key in SCOPED:
                self.assertIn("project_id", tools[key]["inputSchema"]["required"], key)
            # A notification cannot bind a project or authorize a write.
            rpc("tools/call", {"name": "grai_analyze", "arguments": {
                "confirm": True, "path": str(self.a)}}, notify=True)
            status = call("index_status")
            self.assertFalse(status["selected"] or status["indexed"] or status["watching"])
        return call

    def analyze(self, call, project):
        result = call("grai_analyze", path=str(project), confirm=True)
        self.assertTrue(result["indexed"] and result["watching"] and result["selected"])
        self.assertEqual(result["project_path"], str(project))
        self.assertEqual(result["threads"], 5)
        handle = result["project_id"]
        self.assertIsInstance(handle, str)
        self.assertTrue(handle)
        status = call("index_status")
        self.assertEqual(status["project_id"], handle)
        self.assertEqual(status["database_path"], result["database_path"])
        self.assertEqual(Path(result["database_path"]).parent.parent, self.home / ".grai/db")
        self.assertFalse(list(project.rglob("index.db*")))
        return handle

    def check_source(self, call, handle, name):
        row, = call("get_symbol", project_id=handle, symbol="entry")["results"]
        evidence = {k: row[k] for k in ("source_id", "snapshot", "source_sha256")}
        excerpt, = call("get_source", project_id=handle, **evidence)["results"]
        self.assertIn(f"{name}();", excerpt["source"])
        return evidence

    def reject_handle(self, call, handle):
        for name, args in [("outline", {}), ("grai_index", {"confirm": True}), ("grai_close", {})]:
            call(name, reject=True, project_id=handle, **args)

    def test_launch_requires_unambiguous_authority(self):
        for flags in [
            [], ["--interactive"], ["--setup", "--interactive", "--repo", self.a],
            ["--repo", self.a, "--allow-root", self.b],
            ["--interactive", "--setup", "--allow-root", self.a.relative_to(self.base)],
        ]:
            with self.subTest(flags=flags):
                result = subprocess.run([TARGET / "grai", "serve", *flags], cwd=self.base,
                                        env=self.env, input="", text=True, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(self.base.rglob(".grai")))

    def test_exact_grants_and_failed_switch(self):
        call = self.server()
        call("grai_analyze", confirm=True, reject=True)
        other = self.base / "unlisted"
        write_source(other, "unlisted")
        alias = self.base / "alias"
        alias.symlink_to(self.a)
        for path in [other, self.a.parent, self.a / "src", self.a.relative_to(self.base),
                     self.a / ".." / self.a.name, alias, self.home, Path("/")]:
            with self.subTest(path=path):
                call("grai_analyze", confirm=True, path=str(path), reject=True)
        call("grai_analyze", path=str(self.a), confirm=False, reject=True)
        call("grai_analyze", path=str(self.a), confirm=True, repo=str(other), reject=True)
        call("grai_analyze", confirm=True, reject=True)  # No picker in allow-list mode.
        self.assertFalse(call("index_status")["selected"])
        self.assertFalse(list(self.base.rglob(".grai")))
        first = self.analyze(call, self.a)
        call("outline", reject=True)
        call("grai_index", confirm=True, reject=True)
        call("grai_close", reject=True)
        call("grai_analyze", confirm=True, path=str(other), reject=True)
        (self.b / "src/Demo.java").write_bytes(b"\xff")
        call("grai_analyze", confirm=True, path=str(self.b), reject=True)
        self.assertEqual(call("index_status")["project_id"], first)
        self.check_source(call, first, "alpha")
        self.assertFalse((other / ".grai").exists())

    def test_handles_do_not_cross_sessions_or_reactivate(self):
        source = self.a / "src/Demo.java"
        text = source.read_text().replace("alpha();", "alpha(); /*" + "x" * 2400 + "*/")
        source.write_text(text, encoding="utf-8")
        call = self.server()
        first = self.analyze(call, self.a)
        old = self.check_source(call, first, "alpha")
        page = call("get_source", project_id=first, max_tokens=500, **old)
        continuation = dict(old, max_tokens=500, cursor=page["cursor"])
        call("get_source", project_id=first, **continuation)
        independent = self.server()
        parallel = self.analyze(independent, self.a)
        self.assertNotEqual(first, parallel)
        self.reject_handle(independent, first)
        independent("get_source", project_id=parallel, reject=True, **continuation)
        self.reject_handle(call, parallel)
        second = self.analyze(call, self.b)
        first_db = independent("index_status")["database_path"]
        self.assertNotEqual(call("index_status")["database_path"], first_db)
        self.reject_handle(call, first)
        call("get_source", project_id=second, reject=True, **old)
        self.check_source(call, second, "beta")
        self.check_source(independent, parallel, "alpha")
        reopened = self.analyze(call, self.a)
        self.assertEqual(call("index_status")["database_path"], first_db)
        self.assertEqual(len({first, second, reopened, parallel}), 4)
        self.reject_handle(call, first)
        self.reject_handle(call, second)
        call("get_source", project_id=reopened, reject=True, **continuation)
        self.check_source(call, reopened, "alpha")

    def test_replaced_directory_never_inherits_selection(self):
        call = self.server()
        first = self.analyze(call, self.a)
        self.check_source(call, first, "alpha")
        self.a.rename(self.base / "original")
        write_source(self.a, "replacement")
        call("outline", project_id=first, reject=True)
        call("grai_index", project_id=first, confirm=True, reject=True)
        call("grai_analyze", path=str(self.a), confirm=True, reject=True)
        self.assertFalse((self.a / ".grai").exists())
        # The other launch grant must be pinned before its first use too.
        self.b.rename(self.base / "other-original")
        write_source(self.b, "anotherReplacement")
        call("grai_analyze", path=str(self.b), confirm=True, reject=True)
        self.assertFalse((self.b / ".grai").exists())

    def test_switch_and_close_stop_watchers(self):
        call = self.server()
        self.analyze(call, self.a)
        second = self.analyze(call, self.b)
        write_source(self.a, "changedAfterSwitch")
        write_source(self.b, "watched")
        deadline = time.monotonic() + 20
        while "watched" not in (self.b / CARD).read_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertIn("watched", (self.b / CARD).read_text())
        self.check_source(call, second, "watched")
        call("grai_close", project_id=second)
        self.assertFalse(call("index_status")["selected"])
        self.reject_handle(call, second)
        write_source(self.b, "changedAfterClose")
        time.sleep(6)  # One full poll interval after detaching from both roots.
        self.assertIn("alpha", (self.a / CARD).read_text())
        self.assertIn("watched", (self.b / CARD).read_text())
        self.assertFalse(call("index_status")["watching"])

    def test_fixed_mode_cannot_rebind(self):
        call = self.server(fixed=True)
        call("grai_analyze", confirm=True, path=str(self.b), reject=True)
        self.assertTrue(call("grai_index", confirm=True)["indexed"])
        self.assertTrue((self.a / CARD).is_file())
        self.assertFalse((self.b / ".grai").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
