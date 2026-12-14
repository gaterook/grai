#!/usr/bin/env python3
"""Drive roots/list over real stdio with an isolated, preauthorized Git worktree."""

import json
import os
from pathlib import Path
import select
import subprocess
import tempfile
import unittest


TARGET = Path(__file__).resolve().parents[1] / "target"


class HostRoots(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=TARGET, prefix="host-roots-")
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home), LANG="en_US.UTF-8",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.repo = home / "shop #1 %"
        deep = self.repo / "src/main/java"
        deep.mkdir(parents=True)
        (deep / "Example.java").write_text("class Example {}\n", encoding="utf-8")
        self.root = {"uri": deep.as_uri()}
        subprocess.run(["git", "-C", self.repo, "-c", "core.hooksPath=/dev/null", "init", "-q"],
                       check=True, timeout=10, env=env)
        self.client = subprocess.Popen(
            [TARGET / "grai", "serve", "--setup", "--interactive", "--allow-root", self.repo],
            cwd=home, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")
        self.addCleanup(self.stop)
        self.send(id=1, method="initialize", params={
            "protocolVersion": "2025-11-25", "capabilities": {"roots": {"listChanged": True}},
            "clientInfo": {"name": "workspace-probe", "version": "1"}})
        self.receive(1)
        self.send(method="notifications/initialized", params={})

    def stop(self):
        self.client.stdin.close()
        try:
            self.assertEqual(self.client.wait(timeout=10), 0)
        finally:
            if self.client.poll() is None:
                self.client.kill()
                self.client.wait()
            self.client.stdout.close()

    def send(self, **msg):
        self.client.stdin.write(json.dumps(dict(jsonrpc="2.0", **msg)) + "\n")
        self.client.stdin.flush()

    def receive(self, expected=None):
        self.assertTrue(select.select([self.client.stdout], [], [], 12)[0], "No reply")
        message = json.loads(self.client.stdout.readline())
        if expected is None:
            self.assertEqual(message.get("method"), "roots/list", message)
            return message["id"]
        self.assertEqual(message["id"], expected)
        return message["result"]

    def analyze(self, request_id, **options):
        self.send(id=request_id, method="tools/call", params={
            "name": "grai_analyze", "arguments": dict(confirm=True, **options)})

    def test_workspace_and_explicit_override(self):
        self.analyze(2)
        request = self.receive()
        self.analyze(20, path=str(self.repo))
        self.assertTrue(self.receive(20)["isError"])
        self.send(id="wrong-id", result={"roots": [self.root]})
        self.send(id=3, method="ping")
        self.receive(3)
        self.send(id=request, result={"roots": [self.root]})
        selected = self.receive(2)["structuredContent"]
        self.assertEqual(selected["project_path"], str(self.repo))
        self.assertEqual(Path(selected["database_path"]).parent.parent, self.repo.parent / ".grai/db")
        self.analyze(4, path=str(self.repo))
        explicit = self.receive(4)["structuredContent"]
        self.assertTrue(explicit["indexed"])
        self.assertEqual(explicit["database_path"], selected["database_path"])
        self.analyze(5)
        self.send(id=self.receive(), result={"roots": []})
        self.assertTrue(self.receive(5)["isError"])

    def test_ambiguous_or_invalid_roots(self):
        cases = [[], [self.root, self.root], [{"uri": "file://remote/share"}],
                 [{"uri": "https://invalid.example"}], [{"uri": "file:///tmp/%XZ"}],
                 [{"uri": self.root["uri"] + "/%2e%2e"}]]
        for i, roots in enumerate(cases, 2):
            self.analyze(i)
            self.send(id=self.receive(), result={"roots": roots})
            self.assertTrue(self.receive(i)["isError"])
        self.assertFalse((self.repo / ".grai").exists())

    def test_cancellation_change_and_timeout(self):
        self.analyze(2)
        first = self.receive()
        self.send(method="notifications/cancelled", params={"requestId": 2})
        self.send(id=first, result={"roots": [self.root]})
        self.analyze(3)
        second = self.receive()
        self.send(method="notifications/roots/list_changed", params={})
        self.assertTrue(self.receive(3)["isError"])
        self.send(id=second, result={"roots": [self.root]})
        self.analyze(4)
        late = self.receive()
        self.assertTrue(self.receive(4)["isError"])
        self.send(id=late, result={"roots": [self.root]})
        self.send(id=5, method="ping")
        self.receive(5)
        self.assertFalse((self.repo / ".grai").exists())


    def test_an_oversized_frame_is_refused_without_ending_the_session(self):
        self.client.stdin.write(" " * (200 * 1024) + "\n")
        self.client.stdin.flush()
        self.assertTrue(select.select([self.client.stdout], [], [], 12)[0], "No reply")
        refused = json.loads(self.client.stdout.readline())
        self.assertEqual((refused["id"], refused["error"]["code"]), (None, -32600))
        self.send(id=2, method="ping")
        self.receive(2)
if __name__ == "__main__":
    unittest.main(verbosity=2)
