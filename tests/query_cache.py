#!/usr/bin/env python3
"""Check read-only MCP freshness on warm source and private database caches."""

import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest

from navigation import TARGET, session, timeout


class QueryCache(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=TARGET, prefix="query-cache-")
        self.addCleanup(directory.cleanup)
        base = self.base = Path(directory.name).resolve()
        home = base / "home"
        home.mkdir(mode=0o700)
        self.root = base / "project"
        self.source = self.root / "src/Main.java"
        self.source.parent.mkdir(parents=True)
        self.body = b'class Main { String nickname = "sampleValue"; int count() { return 7; } }\n'
        self.source.write_bytes(self.body)
        self.command = [TARGET / "grai", "--repo", self.root]
        env = dict(HOME=str(home), TMPDIR=str(base), PATH=os.environ["PATH"], LANG="en_US.UTF-8")
        self.options = dict(env=env, cwd=base, encoding="utf-8")
        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, timeout))

    def cli(self, *args):
        return json.loads(subprocess.check_output([*self.command, *args], **self.options, timeout=45))

    def warm(self, call):
        # A graph-only query must detect changes before a separate source read.
        args = {"symbol": "Main#count()"}
        answer = call("get_symbol", args)
        self.assertEqual(answer["results"][0]["symbol"], args["symbol"])
        self.assertEqual(call("get_symbol", args), answer)

    def rewrite(self, path, data, *, replace=False):
        before = path.stat()
        dest = path.with_suffix(".tmp") if replace else path
        dest.write_bytes(data)
        if replace:
            dest.chmod(before.st_mode & 0o777)
        os.utime(dest, ns=(before.st_atime_ns, before.st_mtime_ns))
        if replace:
            dest.replace(path)
        after = path.stat()
        self.assertEqual((after.st_size, after.st_mtime_ns), (before.st_size, before.st_mtime_ns))
        self.assertEqual(after.st_ino != before.st_ino, replace)

    def stale(self, call, *, added=0, modified=0, removed=0):
        error = call("get_symbol", {"symbol": "Main#count()"}, reject=True)
        self.assertEqual(error["error"], "source_changed")
        self.assertTrue(error["stale"])
        self.assertFalse(error["watching"])
        self.assertEqual(error["changes"], dict(added=added, modified=modified, removed=removed))
        self.assertFalse(error.get("results"))

    def test_equal_size_and_mtime_source_edits_replacements_and_path_changes(self):
        self.cli("index")
        with session(self.command, self.options) as call:
            for replace in (False, True):
                self.warm(call)
                self.rewrite(self.source, self.body.replace(b"7", b"8"), replace=replace)
                self.stale(call, modified=1)
                self.source.write_bytes(self.body)
            self.warm(call)
            extra = self.root / "Extra.java"
            extra.write_text("class Extra {}")
            self.stale(call, added=1)
            extra.unlink()
            self.warm(call)
            self.source.rename(extra)
            self.stale(call, removed=1, added=1)
            extra.rename(self.source)
            self.warm(call)
            self.source.unlink()
            self.stale(call, removed=1)

    def test_policy_is_rechecked_even_with_the_same_source_list(self):
        rules = [self.root / ".graiignore", self.source.parent / ".gitignore"]
        for rule in rules:
            rule.write_bytes(b"Hide.java\n")
        self.cli("index")
        with session(self.command, self.options) as call:
            for rule in rules:
                self.warm(call)
                self.rewrite(rule, b"Else.java\n")
                error = call("search", {"query": "count"}, reject=True)
                self.assertIn("Exclusions changed", error["error"])
                self.assertFalse(error.get("results"))
                rule.write_bytes(b"Hide.java\n")
            self.warm(call)
            (self.root / ".grai/config.yaml").write_text("version: 1\nexclude: ['src/Main.java']\n")
            error = call("search", {"query": "count"}, reject=True)
            self.assertIn("Exclusions changed", error["error"])
            self.assertTrue(self.cli("status")["policy_changed"])

    def test_sensitive_files_change_eligibility_and_skip_reasons_are_aggregate_only(self):
        secret = self.root / "PrivateFixture.java"
        hidden = b'class PrivateFixture { String password = "skippedmarker"; }'
        secret.write_bytes(hidden)
        (self.root / "Link.java").symlink_to(self.source)
        with (self.root / "Large.java").open("wb") as large:
            large.truncate(2 * 1024 * 1024 + 1)
        self.cli("index")
        status = self.cli("status")
        self.assertEqual((status["files"], status["skipped"]), (1, 3))
        self.assertEqual(status["skipped_by_reason"], dict(
            links_or_special=1, oversized=1, sensitive=1, encoding=0, unsafe_name=0))
        self.assertNotIn("skipped_files", status)
        for value in ("skippedmarker", "PrivateFixture", "Link.java", "Large.java"):
            self.assertNotIn(value, json.dumps(status))
        with session(self.command, self.options) as call:
            self.warm(call)
            self.assertFalse(call("search", {"query": "skippedmarker"})["results"])
            self.rewrite(secret, hidden.replace(b"password", b"nickname"))
            self.stale(call, added=1)
            secret.write_bytes(hidden)
            self.warm(call)
            self.rewrite(self.source, self.body.replace(b"nickname", b"password"))
            self.stale(call, removed=1)
            self.assertEqual(self.cli("status")["skipped_by_reason"]["sensitive"], 2)

    def test_private_image_equal_size_and_mtime_changes_and_unsafe_links(self):
        db = Path(self.cli("index")["database_path"])
        image = db.read_bytes()
        altered = image[:-1] + bytes([image[-1] ^ 1])
        with session(self.command, self.options) as call:
            for replace in (False, True):
                self.warm(call)
                self.rewrite(db, altered, replace=replace)
                rejected = call("search", {"query": "count"}, reject=True)
                self.assertIn("Index changed", rejected["error"])
                self.assertFalse(rejected.get("results"))
                db.write_bytes(image)
            self.warm(call)
            db.chmod(0o644)
            call("search", {"query": "count"}, reject=True)
            for action in ["status", "check", "sync"]:
                result = subprocess.run([*self.command, action], capture_output=True, **self.options, timeout=45)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("private single-link database", result.stderr + result.stdout)
            db.chmod(0o600)
            self.warm(call)
            other = db.with_suffix(".copy")
            os.link(db, other)
            call("search", {"query": "count"}, reject=True)
            other.unlink()
            self.warm(call)
            db.rename(other)
            db.symlink_to(other)
            call("search", {"query": "count"}, reject=True)

    def workers(self):
        # Each live worker of a server owns one private copy of the jar.
        return sorted(self.base.glob("grai-worker-*.jar"))

    def test_rejected_requests_and_stale_answers_keep_the_warm_worker(self):
        # Queries accept symbols of up to 1024 characters. This one fits, but
        # its answer does not fit the smallest response budget.
        wide = "m" * 1000
        (self.root / "src/Wide.java").write_text(f"class Wide {{ void {wide}() {{}} }}\n")
        db = Path(self.cli("index")["database_path"])
        with session(self.command, self.options) as call:
            self.warm(call)
            jar, = self.workers()
            for tool, args in [("get_symbol", {"symbol": "Main#count()", "max_tokens": 100}),
                               ("get_symbol", {"symbol": "Main#count()", "cursor": "broken"}),
                               ("get_symbol", {"symbol": f"Wide#{wide}()", "max_tokens": 200}),
                               ("search", {"query": "x" * 4097}),
                               ("locate", {"query": "count", "alternatives": []}),
                               ("locate", {"query": "count", "limit": 11}),
                               ("index_status", {"extra": True})]:
                call(tool, args, reject=True)
                self.assertEqual(self.workers(), [jar], tool)
            self.warm(call)
            self.assertEqual(self.workers(), [jar])
            self.rewrite(self.source, self.body.replace(b"7", b"8"))
            self.stale(call, modified=1)
            self.assertEqual(self.workers(), [jar])
            self.source.write_bytes(self.body)
            self.warm(call)
            self.assertEqual(self.workers(), [jar])
            image = db.read_bytes()
            db.write_bytes(image[:-1] + bytes([image[-1] ^ 1]))
            self.assertIn("Index changed", call("search", {"query": "count"}, reject=True)["error"])
            self.assertEqual(self.workers(), [])
            db.write_bytes(image)
            self.warm(call)
            fresh, = self.workers()
            self.assertNotEqual(fresh, jar)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    unittest.main()
