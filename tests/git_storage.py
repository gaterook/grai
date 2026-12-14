#!/usr/bin/env python3
"""Verify local database isolation across real Git staging, cloning and merges."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TARGET = Path(__file__).resolve().parents[1] / "target"
DB = ".grai/index.db"
SIDECARS = [DB + suffix for suffix in ("-wal", "-shm", "-journal")]


def write_type(project, name, method):
    source = project / f"src/{name}.java"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(f"class {name} {{ void {method}() {{}} }}\n", encoding="utf-8")


def fingerprint(path):
    stat = path.stat()
    return stat.st_ino, stat.st_mtime_ns, sha256(path.read_bytes()).hexdigest()


class GitStorage(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="git-storage-", dir=TARGET)
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.repo = self.base / "Java project"
        self.repo.mkdir()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.env = dict(HOME=str(self.home), PATH=os.environ["PATH"], TMPDIR=str(self.base),
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CEILING_DIRECTORIES=str(self.base), GIT_ALLOW_PROTOCOL="file",
                        GIT_TERMINAL_PROMPT="0")

    def git(self, cwd, *args):
        self.assertTrue(cwd.resolve().is_relative_to(self.base))
        command = ["/usr/bin/git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null",
                   "-c", "core.fsmonitor=false", "-c", "user.name=Storage Test",
                   "-c", "user.email=fixture@example.invalid", "-c", "maintenance.auto=false"]
        return subprocess.check_output([*command, *args], cwd=cwd, env=self.env,
                                       stdin=subprocess.DEVNULL, text=True, timeout=20).strip()

    def initialize(self, module="", sha256=False):
        options = ["--object-format=sha256"] if sha256 else []
        try:
            self.git(self.repo, "init", "-q", "-b", "main", *options)
        except subprocess.CalledProcessError:
            if sha256:
                self.skipTest("Installed Git does not support SHA-256 repositories")
            raise
        root = self.repo / module
        write_type(root, "Alpha", "originalAlpha")
        write_type(root, "Beta", "originalBeta")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Initial Java sources")
        return root

    def cli(self, root, *args, home=None, fail=False):
        result = subprocess.run([TARGET / "grai", "--repo", root, *args],
                                env=dict(self.env, HOME=str(home or self.home)), cwd=self.base,
                                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=45)
        if fail:
            self.assertIn(result.returncode, (3, 5), (args, result.stdout, result.stderr))
            return
        self.assertEqual(result.returncode, 0, (args, result.stdout, result.stderr))
        return json.loads(result.stdout)

    def database(self, report, home=None):
        db = Path(report["database_path"])
        state = (home or self.home) / ".grai"
        self.assertTrue(db.is_absolute() and db.resolve().is_relative_to(state / "db"))
        self.assertEqual(db.name, "index.db")
        self.assertEqual(db.parent.parent, state / "db")
        self.assertTrue((state / f"{db.parent.name}.json").is_file())
        self.assertEqual(db.stat().st_mode & 0o777, 0o600)
        self.assertEqual(db.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(db.read_bytes()[:16], b"SQLite format 3\0")
        return db

    def test_add_all_ignores_the_whole_local_directory(self):
        root = self.initialize()
        db = self.database(self.cli(root, "index"))
        self.assertEqual(self.database(self.cli(root, "status")), db)
        self.assertEqual(self.database(self.cli(root, "sync")), db)
        self.assertFalse(list(root.rglob("index.db*")))
        for name in [".grai/conflicts/proposed.md", ".grai/notes/README.md"]:
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("Local fixture\n")
        files = sorted(p.relative_to(root).as_posix() for p in (root / ".grai").rglob("*") if p.is_file())
        self.assertIn(".grai/src/src/Alpha.java.grai", files)
        self.assertEqual(self.git(root, "check-ignore", "--", *files).splitlines(), files)
        self.git(root, "add", "-A")
        self.assertEqual(self.git(root, "ls-files", "--", ".grai"), "")
        self.assertEqual(self.git(root, "status", "--porcelain"), "")

    def test_two_developers_merge_only_sources_then_refresh_their_own_indexes(self):
        self.initialize()
        self.cli(self.repo, "index")
        left, right = self.base / "Developer A", self.base / "Developer B"
        homes = {}
        snapshots = {}
        databases = {}
        for clone, name in [(left, "Alpha"), (right, "Beta")]:
            home = self.base / f"{name}-home"
            home.mkdir(mode=0o700)
            homes[clone] = home
            self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, clone)
            self.assertFalse((clone / ".grai").exists())
            self.git(clone, "switch", "-qc", f"update/{name}")
            previous = self.cli(clone, "index", home=home)
            write_type(clone, name, f"changed{name}")
            report = self.cli(clone, "sync", home=home)
            self.assertEqual(report["previous"], previous["snapshot"])
            databases[clone] = self.database(report, home)
            self.assertEqual(databases[clone], self.database(previous, home))
            self.assertFalse(list(clone.rglob("index.db*")))
            snapshots[clone] = report["snapshot"]
            self.git(clone, "add", "-A")
            self.assertEqual(self.git(clone, "diff", "--cached", "--name-only"), f"src/{name}.java")
            self.git(clone, "commit", "-qm", f"Change {name}")
        self.assertNotEqual(snapshots[left], snapshots[right])
        self.assertNotEqual(databases[left], databases[right])
        before = {clone: fingerprint(db) for clone, db in databases.items()}
        self.git(left, "fetch", "-q", right, "update/Beta")
        self.git(left, "merge", "-q", "--no-ff", "-m", "Merge both Java changes", "FETCH_HEAD")
        self.assertEqual(len(self.git(left, "rev-list", "--parents", "-n1", "HEAD").split()), 3)
        self.assertEqual(self.git(left, "status", "--porcelain"), "")
        self.assertEqual(self.git(left, "ls-files", "--", ".grai"), "")
        self.assertEqual(fingerprint(databases[left]), before[left])
        self.assertTrue(self.cli(left, "status", home=homes[left])["stale"])
        merged = self.cli(left, "sync", home=homes[left])
        self.assertEqual(merged["previous"], snapshots[left])
        self.assertEqual(merged["changes"], {"added": 0, "removed": 0, "modified": 1})
        for name in ("Alpha", "Beta"):
            card = left / f".grai/src/src/{name}.java.grai"
            self.assertIn(f"#changed{name}()", card.read_text())
        self.assertEqual(self.cli(left, "check", home=homes[left])["snapshot"], merged["snapshot"])
        self.assertEqual(fingerprint(databases[right]), before[right])
        self.assertEqual(self.cli(right, "check", home=homes[right])["snapshot"], snapshots[right])
        self.assertFalse(list(left.rglob("index.db*")))

    def legacy_files(self, root, *, commit):
        # Neither old SQLite content nor its transaction files are authoritative.
        (root / ".grai").mkdir()
        legacy = [root / name for name in (DB, *SIDECARS)]
        for file in legacy:
            file.write_bytes(b"Untrusted legacy " + file.name.encode())
        if commit:
            # A valid SQLite graph belonging to a different checkout is untrusted too.
            other = self.base / "foreign"
            home = self.base / "foreign-home"
            home.mkdir(mode=0o700)
            write_type(other, "Other", "foreignMethod")
            foreign = self.database(self.cli(other, "index", home=home), home)
            (root / DB).write_bytes(foreign.read_bytes())
        self.git(root, "add", "-f", "--", DB, *SIDECARS)
        if commit:
            self.git(root, "commit", "-qm", "Simulate accidentally committed legacy state")
        tracked = [*legacy, self.repo / ".git/index"]

        def contents():
            return {p: fingerprint(p) for p in tracked}

        before = contents()
        self.assertFalse(self.cli(root, "status")["indexed"])
        self.cli(root, "query", "outline", fail=True)
        self.cli(root, "analyze", "--dry-run")
        self.assertFalse((self.home / ".grai").exists())
        initial = self.cli(root, "analyze")
        self.assertTrue(initial["legacy_database_present"])
        db = self.database(initial)
        self.assertFalse(self.cli(root, "query", "search", '{"query":"foreignMethod"}')["results"])
        write_type(root, "Beta", "newCode")
        self.assertEqual(self.database(self.cli(root, "sync")), db)
        self.assertTrue(self.cli(root, "check")["indexed"])
        self.cli(root, "rebuild")
        hit, = self.cli(root, "query", "get_symbol", '{"symbol":"newCode"}')["results"]
        self.assertEqual(hit["symbol"], "Beta#newCode()")
        self.assertEqual(contents(), before)

    def test_unknown_committed_legacy_database_is_never_adopted_or_overwritten(self):
        self.legacy_files(self.initialize(), commit=True)

    def test_staged_legacy_module_files_are_preserved_in_index_v4(self):
        root = self.initialize("modules/Java library", sha256=True)
        self.git(root, "update-index", "--index-version=4")
        self.legacy_files(root, commit=False)
        self.assertEqual((self.repo / ".git/index").read_bytes()[:8], b"DIRC\0\0\0\4")
        self.assertFalse((self.repo / ".grai").exists())

    def test_missing_database_recovers_only_after_an_approved_analysis(self):
        root = self.initialize()
        first = self.cli(root, "analyze")
        db = self.database(first)
        db.unlink()
        before = {p: p.read_bytes() for directory in (self.home, root / ".grai")
                  for p in directory.rglob("*") if p.is_file()}
        self.assertFalse(self.cli(root, "status")["indexed"])
        self.cli(root, "check", fail=True)
        self.cli(root, "query", "outline", fail=True)
        self.cli(root, "analyze", "--dry-run")
        request = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name="outline", arguments={}))
        reply = subprocess.run([TARGET / "grai", "--repo", root, "serve"], cwd=self.base, env=self.env,
                               input=json.dumps(request) + "\n", text=True, capture_output=True, check=True, timeout=45)
        self.assertTrue(json.loads(reply.stdout)["result"]["isError"])
        self.assertEqual({p: p.read_bytes() for directory in (self.home, root / ".grai")
                          for p in directory.rglob("*") if p.is_file()}, before)
        recovered = self.cli(root, "analyze")
        self.assertEqual(self.database(recovered), db)
        self.assertEqual(recovered["snapshot"], first["snapshot"])
        self.assertTrue(self.cli(root, "check")["indexed"])
        self.assertFalse(list(root.rglob("index.db*")))

    def test_modified_external_database_requires_explicit_recovery(self):
        root = self.initialize()
        db = self.database(self.cli(root, "index"))
        db.write_bytes(b"Modified external database")
        for args in (("check",), ("query", "outline"), ("analyze",), ("sync",)):
            self.cli(root, *args, fail=True)
            self.assertEqual(db.read_bytes(), b"Modified external database")
        self.assertEqual(self.database(self.cli(root, "rebuild")), db)
        self.assertTrue(self.cli(root, "check")["indexed"])

    def test_redirected_database_directory_cannot_redirect_writes(self):
        root = self.initialize()
        db = self.database(self.cli(root, "index"))
        outside = self.base / "outside"
        db.parent.rename(outside)
        db.parent.symlink_to(outside, target_is_directory=True)
        write_type(root, "Alpha", "changed")
        receipt = self.home / ".grai" / f"{db.parent.name}.json"

        def contents():
            protected = [receipt, *outside.iterdir(), *(root / ".grai").rglob("*.grai")]
            return {p: fingerprint(p) for p in protected}

        before = contents()
        for operation in ("sync", "rebuild"):
            with self.subTest(operation=operation):
                self.cli(root, operation, fail=True)
                self.assertEqual(contents(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
