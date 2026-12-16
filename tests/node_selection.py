#!/usr/bin/env python3
"""Run real Node tests, including a non-static dependency that V8 observes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/grai"
ADAPTER = ROOT / "examples/test-selection/node.py"


class NodeSelection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="node-selection-")
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        self.repo = home / "Node demo"
        self.repo.mkdir()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home), LANG="en_US.UTF-8")

    def sync(self):
        subprocess.run([BIN, "--repo", self.repo, "sync"], env=self.env, capture_output=True,
                       check=True, timeout=60)

    def adapter(self, *flags, code=0):
        cmd = [sys.executable, "-B", ADAPTER, "--repo", self.repo, "--grai", BIN,
               "--runner-key", "stdlib-node-v1", *flags]
        result = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        return json.JSONDecoder().raw_decode(result.stdout)[0]

    def test_dynamic_imports_errors_and_unexecuted_cases(self):
        def put(name, data):
            (self.repo / name).write_text(data, encoding="utf-8")

        put("package.json", '{"type":"module"}')
        body = "export const value: number = 2;"
        put("value.ts", body)
        put("value.test.ts", """
import test from 'node:test';
import {strictEqual} from 'node:assert';
test('loads value', async () => {
    const name: string = './value.ts';
    strictEqual((await import(name)).value, 2);
});
""")
        put("extra.spec.mts", "import test from 'node:test'; test('other', () => {});")
        self.sync()
        self.assertEqual(len(self.adapter("--request")["tests"]), 2)
        self.assertEqual(self.adapter("--run")["summary"]["run"], 2)
        self.assertEqual(self.adapter("--run")["summary"]["cached"], 2)
        put("value.ts", "export const value: number = 8;")
        self.sync()
        plan = self.adapter("--run", code=1)
        affected, other = plan["results"]
        self.assertEqual((affected["id"], affected["reason"], affected["changed_input"]),
                         ("value.test.ts", "observed_input_changed", "value.ts"))
        self.assertEqual(other["action"], "deferred")
        put("value.ts", body)
        self.sync()
        restored = self.adapter("--run")
        self.assertEqual(restored["results"][0]["reason"], "previous_not_passed")
        self.assertEqual(restored["summary"]["cached"], 1)
        put("extra.spec.mts", "import test from 'node:test'; test.skip('other', () => {});")
        self.sync()
        self.adapter("--run", code=1)
        self.assertEqual(self.adapter()["results"][0]["last_status"], "skipped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
