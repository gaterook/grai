#!/usr/bin/env python3
"""Run the installed-style CLI shortcuts in private homes with no user settings."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "target/grai"


def checkout(path):
    """Minimal worktree metadata for discovery without invoking Git."""
    (path / ".git/objects").mkdir(parents=True)
    (path / ".git/refs/heads").mkdir(parents=True)
    (path / ".git/HEAD").write_text("ref: refs/heads/main\n")


class Quick(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=BIN.parent, prefix="quick-")
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.env = dict(PATH="/usr/bin:/bin", HOME=str(self.home), TMPDIR=str(self.home),
                        LANG="en_US.UTF-8")
        self.project = self.home / "Java project"
        self.module = self.project / "module"
        self.deep = self.module / "src/main/java"
        self.deep.mkdir(parents=True)
        (self.project / "Outer.java").write_text("class Outer {}\n")
        self.source = self.deep / "Inner.java"
        self.source.write_text("class Inner { void reserve() {} }\n")

    def cli(self, *args, cwd=None, binary=BIN, fail=False):
        result = subprocess.run([binary, *args], cwd=cwd or self.deep, env=self.env,
                                capture_output=True, text=True, timeout=45)
        self.assertEqual(result.returncode != 0, fail, result.stderr + result.stdout)
        return json.loads(result.stdout) if result.stdout else {}

    def files(self):
        return {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in self.home.rglob("*")}

    def test_doctor_is_idle_and_diagnoses_incomplete_install(self):
        single = self.home / "only binary"
        shutil.copy2(BIN, single)
        checkout(self.project)
        before = self.files()
        report = self.cli("doctor")
        self.assertTrue(report["ok"] and report["version"] and report["platform"])
        self.assertEqual((report["java_worker"], report["query_tools"]), ("ready", 9))
        for field in ("selected", "indexed", "watching", "api_key_required", "remote_requests"):
            self.assertIs(report[field], False)
        self.assertEqual(report["model_spend_usd"], 0)
        broken = self.cli("doctor", binary=single, fail=True)
        self.assertFalse(broken["ok"])
        self.assertIn("grai.jar", broken["next"])
        self.assertIn("error", broken)
        self.assertEqual(self.files(), before)

    def test_progress_locates_exact_dashboard_without_scanning(self):
        checkout(self.project)
        before = self.files()
        planned = self.cli("progress")
        self.assertFalse(planned["available"])
        self.assertEqual(planned["project_path"],str(self.project))
        self.assertEqual(self.files(),before)
        report = self.cli("analyze")
        live = self.cli("progress",self.project)
        self.assertTrue(live["available"])
        self.assertEqual(live["progress_path"],planned["progress_path"])
        self.assertEqual(live["progress_path"],report["progress_path"])

    def test_locate_routes_edits_with_context_and_never_writes(self):
        checkout(self.project)
        self.source.write_text("class Inner {\n  void reserve() { save(); }\n  void save() {}\n"
                               "  void loadInner() {}\n  void storeInner() {}\n}\n")
        (self.project / "Outer.java").write_text("class Outer { void run() { new Inner().reserve(); } }\n")
        (self.project / "OuterTest.java").write_text("class OuterTest { void check() { new Inner().reserve(); } }\n")
        before = self.files()
        self.cli("locate", "reserve", fail=True)
        self.assertEqual(self.files(), before)
        analyzed = self.cli("analyze")
        before = self.files()
        args = ["locate", "reserve", "--path-prefix", "module/", "--limit", "1"]
        report = self.cli(*args)
        self.assertEqual(report["project_path"], str(self.project))
        self.assertEqual(report["snapshot"], analyzed["snapshot"])
        hit, = report["results"]
        self.assertEqual((hit["symbol"], hit["line"]), ("Inner#reserve()", 2))
        self.assertEqual(hit["map"], ".grai/src/module/src/main/java/Inner.java.grai")
        self.assertTrue(hit["signals"])
        for group, name in (("callers", "Outer#run()"), ("dependencies", "Inner#save()"),
                            ("tests", "OuterTest#check()")):
            self.assertIn(name, [row["symbol"] for row in hit[group]])
        filtered = self.cli("--repo", self.project, *args, "--no-tests", cwd=self.home)
        self.assertFalse(filtered["results"][0].get("tests"))
        text = subprocess.check_output([BIN, *args, "--text"], cwd=self.deep, env=self.env,
                                       timeout=45, text=True)
        for fragment in ("Inner.java:2", "Inner#reserve()", "Outer#run()", "Inner#save()",
                         "OuterTest#check()", hit["basis"]):
            self.assertIn(fragment, text)
        self.cli("locate", " ", fail=True)
        self.cli("locate", "reserve", "--limit", "11", fail=True)
        self.cli(*args, "--cursor", "invalid", fail=True)
        # Force multiple pages using actual name matches. A class name alone
        # should never promote all methods from the same source file.
        matches = self.cli("locate", "Inner")["results"]
        self.assertEqual({row["symbol"] for row in matches}, {"Inner", "Inner#loadInner()", "Inner#storeInner()"})
        page = self.cli("locate", "Inner", "--max-tokens", "200")
        self.assertTrue(page["truncated"])
        more = self.cli("locate", "Inner", "--cursor", page["cursor"])
        self.assertEqual([row["id"] for row in page["results"] + more["results"]],
                         [row["id"] for row in matches])
        self.assertEqual(self.files(), before)
        self.source.write_text("class Inner { void book() {} }\n")
        self.assertEqual(self.cli("locate", "reserve", fail=True)["error"], "source_changed")

    def test_automatic_root_preview_index_and_read_only_search(self):
        checkout(self.project)
        before = self.files()
        preview = self.cli("analyze", "--dry-run")
        self.assertTrue(preview["dry_run"])
        self.assertEqual(self.files(), before)
        self.assertEqual(preview["project_path"], str(self.project))
        self.assertIn(".grai/src/module/src/main/java/Inner.java.grai", preview["would_write"])
        report = self.cli("analyze")
        self.assertEqual(report["snapshot"], preview["snapshot"])
        self.assertEqual((report["threads"], report["files"]), (5, 2))
        self.assertTrue(report["indexed"])
        self.assertFalse(report["remote_requests"] or report["watching"])
        self.assertEqual(report["model_spend_usd"], 0)
        self.assertGreater(report["enrichment"]["pending"], 0)
        self.assertIn("$grai:analyze", report["next"])
        self.assertFalse((self.deep / ".grai").exists())
        db = Path(report["database_path"])
        self.assertEqual(report["database_path"], preview["database_path"])
        self.assertEqual(report["storage"], "user_private")
        self.assertFalse(report["legacy_database_present"])
        self.assertEqual(db.parent.parent, self.home / ".grai/db")
        self.assertEqual(db.name, "index.db")
        self.assertEqual(db.resolve(strict=True), db)
        self.assertEqual(db.stat().st_mode & 0o077, 0)
        self.assertEqual(db.parent.stat().st_mode & 0o077, 0)
        receipt = self.home / ".grai" / f"{db.parent.name}.json"
        hashes = json.loads(receipt.read_text())
        self.assertEqual(hashes["db"], sha256(db.read_bytes()).hexdigest())
        backup = db.with_name("descriptions.json")
        self.assertEqual(hashes["backup_v2"], dict(base=sha256(backup.read_bytes()).hexdigest()))
        self.assertFalse(any(self.project.rglob("index.db")))
        self.assertEqual(self.cli("status", cwd=self.project)["database_path"], str(db))
        before = self.files()
        found = self.cli("search", "reserve")
        self.assertEqual(found["project_path"], str(self.project))
        self.assertEqual(found["results"][0]["symbol"], "Inner#reserve()")
        self.assertEqual(found["snapshot"], report["snapshot"])
        self.assertEqual(self.files(), before)
        self.source.write_text("class Inner { void book() {} }\n")
        self.assertEqual(self.cli("search", "reserve", fail=True)["error"], "source_changed")
        self.assertEqual(self.cli("analyze")["changes"]["modified"], 1)
        self.assertFalse(self.cli("search", "reserve")["results"])

    def test_status_verifies_live_sources_and_database_before_using_summary(self):
        checkout(self.project)
        db = Path(self.cli("analyze")["database_path"])
        record = self.home / ".grai" / f"{db.parent.name}.json"
        original = record.read_bytes()
        receipt = json.loads(original)
        full = self.cli("check", cwd=self.project)
        self.assertEqual(self.cli("status", cwd=self.project), full)
        self.assertEqual(receipt["status_cache"]["summary"]["symbols"], full["symbols"])

        # An incomplete cache, a corrupted summary and a pre-cache receipt
        # must all fall back to the authenticated database without writing.
        del receipt["status_cache"]["summary"]["sites"]
        record.write_text(json.dumps(receipt))
        self.assertEqual(self.cli("status", cwd=self.project), full)
        receipt = json.loads(original)
        receipt["status_cache"]["summary"]["symbols"] += 1
        record.write_text(json.dumps(receipt))
        self.assertEqual(self.cli("status", cwd=self.project), full)
        del receipt["status_cache"]
        record.write_text(json.dumps(receipt))
        self.assertEqual(self.cli("status", cwd=self.project), full)
        self.assertNotIn("status_cache", json.loads(record.read_text()))
        # The verified database must still contain the selected graph.
        mismatch = json.loads(original)
        mismatch["source_snapshot"] = mismatch["snapshot"]
        mismatch["snapshot"] = "0" * 64
        record.write_text(json.dumps(mismatch))
        self.cli("status", cwd=self.project, fail=True)
        record.write_bytes(original)

        self.source.write_text("class Inner { void book() {} }\n")
        stale = self.cli("status", cwd=self.project)
        self.assertTrue(stale["stale"])
        self.assertEqual(stale["changes"], {"added": 0, "modified": 1, "removed": 0})
        self.cli("analyze")
        refreshed = self.cli("status", cwd=self.project)
        self.assertEqual(refreshed["previous"], full["snapshot"])
        self.assertEqual(refreshed, self.cli("check", cwd=self.project))
        next_record = json.loads(record.read_text())
        next_record["status_cache"] = json.loads(original)["status_cache"]
        record.write_text(json.dumps(next_record))
        self.assertEqual(self.cli("status", cwd=self.project), refreshed)

        with db.open("ab") as target:
            target.write(b"tampered")
        corrupt = self.cli("status", cwd=self.project)
        self.assertFalse(corrupt["indexed"])
        self.assertNotIn("enrichment", corrupt)
        self.cli("check", cwd=self.project, fail=True)

    def test_nested_checkout_and_explicit_selection(self):
        checkout(self.project)
        checkout(self.module)
        report = self.cli("analyze", "--threads", "2")
        self.assertEqual((report["project_path"], report["files"], report["threads"]),
                         (str(self.module), 1, 2))
        self.assertFalse((self.project / ".grai").exists())
        outer = self.cli("analyze", self.project)
        self.assertNotEqual(report["database_path"], outer["database_path"])
        self.assertFalse(any(self.project.rglob("index.db")))
        self.assertFalse(self.cli("search", "Outer")["results"])
        explicit = self.cli("search", "Outer", "--repo", self.project)
        self.assertEqual(explicit["results"][0]["symbol"], "Outer")

    def test_outside_git_needs_explicit_analysis_and_search_uses_only_current_index(self):
        before = self.files()
        self.cli("analyze", fail=True)
        self.cli("search", "reserve", fail=True)
        self.assertEqual(self.files(), before)
        report = self.cli("analyze", "module", cwd=self.project)
        self.assertEqual((report["project_path"], report["files"]), (str(self.module), 1))
        self.assertTrue(self.cli("search", "reserve", cwd=self.module)["results"])
        self.cli("search", "reserve", cwd=self.project, fail=True)
        self.cli("search", "reserve", fail=True)

    def test_invalid_checkout_marker_and_symlink_never_index_the_parent(self):
        checkout(self.project)
        (self.module / ".git").write_text("gitdir: missing\n")
        alias = self.home / "alias"
        alias.symlink_to(self.project)
        before = self.files()
        self.cli("analyze", fail=True)
        self.cli("analyze", alias, fail=True)
        self.assertEqual(self.files(), before)


if __name__ == "__main__":
    unittest.main()
