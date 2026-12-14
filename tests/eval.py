#!/usr/bin/env python3
"""Exercise all packaged evaluation suites and verify isolation and scoring."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

TARGET = Path(__file__).resolve().parents[1] / "target"
SUITES = ("graph", "markdown", "describe", "search", "agent", "security")


class Evaluation(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=TARGET, prefix="evaluation-")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.project = self.base / "unrelated project"
        self.project.mkdir()
        self.note = self.project / "Local.java"
        self.note.write_text("class Local {}\n")
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.base), TMPDIR=str(self.base),
                        LANG="en_US.UTF-8")

    def invoke(self, suite):
        return subprocess.run([TARGET / "grai", "--repo", self.project, "eval", suite],
                              cwd=self.project, env=self.env, capture_output=True, text=True, timeout=60)

    def report(self, suite):
        result = self.invoke(suite)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        data = json.loads(result.stdout)
        self.assertEqual((data["schema"], data["suite"]), ("grai-eval/1", suite))
        self.assertTrue(data["passed"])
        self.assertEqual(data["checks_total"], len(data["checks"]))
        self.assertGreater(data["checks_total"], 2)
        self.assertEqual(data["checks_passed"], sum(c["passed"] for c in data["checks"]))
        self.assertEqual(data["checks_passed"], data["checks_total"])
        self.assertEqual(data["conditions"]["threads"], 5)
        self.assertEqual(data["conditions"]["model_requests"], 0)
        self.assertNotIn(str(self.base), result.stdout)
        self.assertEqual(list(self.base.iterdir()), [self.project])
        self.assertEqual(list(self.project.iterdir()), [self.note])
        self.assertEqual(self.note.read_text(), "class Local {}\n")
        return data

    def test_controls(self):
        reports = {name: self.report(name) for name in SUITES}
        self.assertEqual(len({r["conditions"]["fixture_sha256"] for r in reports.values()}), 1)
        graph = reports["graph"]["metrics"]
        self.assertEqual((graph["correct"], graph["predicted"], graph["required"]), (6, 6, 6))
        self.assertFalse(reports["markdown"]["metrics"]["broken_links"])
        self.assertEqual(reports["describe"]["metrics"]["accepted"], 1)
        self.assertEqual(reports["agent"]["metrics"]["tool_calls_after_index"], 6)
        self.assertEqual(reports["security"]["metrics"]["negative_controls"], 6)
        self.assertIn({"name": "Tampered private database cannot supply answers", "passed": True},
                      reports["security"]["checks"])
        score = reports["search"]["metrics"]
        ranks = [r["rank"] for r in score["ranking"] if r["rank"] is not None]
        self.assertEqual(score["queries"], len(score["ranking"]))
        self.assertAlmostEqual(score["mrr_at_10"], sum(1 / n for n in ranks) / score["queries"])
        self.assertAlmostEqual(score["recall_at_10"], len(ranks) / score["queries"])
        self.assertEqual(self.report("search"), reports["search"])

    def test_invalid_suite(self):
        result = self.invoke("other")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(list(self.base.iterdir()), [self.project])


if __name__ == "__main__":
    unittest.main()
