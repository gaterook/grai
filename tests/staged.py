#!/usr/bin/env python3
"""Exercise passive Git index snapshots without touching any existing checkout."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zlib


TARGET = Path(__file__).resolve().parents[1] / "target"
BIN = TARGET / "grai"
SOURCE = "src with spaces/Price.java"
INDEXED = b"class Price { int staged() { return 2; } }\n"
LIVE = b"class Price { int unsavedForCommit() { return 5; } }\n"


class Staged(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="staged-", dir=TARGET)
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.project = self.base / "Working tree"
        self.project.mkdir()
        self.env = dict(HOME=str(self.home), TMPDIR=str(self.base), PATH=os.environ["PATH"],
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "-q")
        self.put(SOURCE, INDEXED)
        self.put("Api.java", b"class Api {}\n")
        self.git("add", "--", SOURCE, "Api.java")
        self.put(SOURCE, LIVE)

    def put(self, path, data):
        p = self.project / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def git(self, *args, data=None):
        return subprocess.check_output(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                                       env=self.env, cwd=self.project, input=data, timeout=15)

    def cli(self, *args, root=None, fail=False):
        result = subprocess.run([BIN, "--repo", root or self.project, *args], cwd=self.base,
                                env=self.env, text=True, capture_output=True, timeout=45)
        if fail:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def sync(self, *args, **kwargs):
        return self.cli("sync", "--staged", *args, **kwargs)

    def database(self, report):
        db = Path(report["database_path"])
        self.assertEqual(db.parent.parent, self.home / ".grai/db")
        self.assertEqual(db.name, "index.db")
        self.assertEqual(db.resolve(strict=True), db)
        tree = Path(report.get("staged_root", self.project))
        self.assertFalse((tree / ".grai/index.db").exists())
        self.assertTrue((self.home / ".grai" / f"{db.parent.name}.json").is_file())
        return db

    def test_private_snapshot_preserves_git_and_live_graph(self):
        self.put("Untracked.java", b"class Untracked {}\n")
        live = self.cli("index")
        working_db = self.database(live)
        protected = [self.project / ".git/index", working_db,
                     *self.project.rglob("*.grai"), *self.home.rglob("*.json")]
        before = {p: p.read_bytes() for p in protected if p.is_file()}
        report = self.sync(SOURCE)
        tree = Path(report["staged_root"])
        self.assertEqual(tree, self.home / ".grai/staged" / report["staged_id"])
        staged_db = self.database(report)
        self.assertNotEqual(staged_db, working_db)
        self.assertEqual(tree.stat().st_mode & 0o777, 0o700)
        self.assertEqual(report["files"], 2)
        self.assertEqual((tree / SOURCE).read_bytes(), INDEXED)
        self.assertFalse((tree / "Untracked.java").exists())
        self.assertTrue((tree / "Api.java").is_file())
        self.assertIn("- `staged()`", (tree / f".grai/src/{SOURCE}.grai").read_text().splitlines())
        self.assertNotEqual(report["snapshot"], live["snapshot"])
        checked = self.cli("check", root=tree)
        self.assertEqual(checked["snapshot"], report["snapshot"])
        self.assertEqual(checked["database_path"], str(staged_db))
        hit, = self.cli("query", "get_symbol", '{"symbol":"staged"}', root=tree)["results"]
        self.assertEqual(hit["file"], SOURCE)
        repeated = self.sync()
        self.assertTrue(repeated["unchanged"])
        self.assertEqual(self.database(repeated), staged_db)
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertEqual((self.project / SOURCE).read_bytes(), LIVE)

    def test_live_and_staged_policy_intersection_and_secret_filter(self):
        for name in ("Staged", "Live", "Hidden", "Denied", "LiveProfile", "StagedProfile"):
            self.put(f"src/{name}.java", f"class {name} {{}}".encode())
        self.put("src/.gitignore", b"Staged.java\n")
        self.put(".graiignore", b"src/Hidden.java\n")
        self.put(".grai/config.yaml", b"version: 1\nexclude: [src/StagedProfile.java]\n")
        self.put("Secret.java", b'class Secret { String password = "fixtureValue"; }')
        self.put("keys/Private.java", b"class Private {}")
        self.git("add", "-f", ".grai/config.yaml", ".graiignore", "src", "keys", "Secret.java")
        self.put("src/.gitignore", b"Live.java\n")
        self.put(".graiignore", b"src/Denied.java\n")
        self.put(".grai/config.yaml", b"version: 1\nexclude: [src/LiveProfile.java]\n")
        preview = self.sync("--dry-run")
        self.assertFalse(any(self.home.iterdir()))
        self.assertFalse((self.project / ".grai/index.db").exists())
        self.assertEqual((preview["files"], preview["skipped"]), (2, 1))
        report = self.sync()
        self.assertEqual(preview["staged_id"], report["staged_id"])
        tree = Path(report["staged_root"])
        self.assertEqual({p.relative_to(tree).as_posix() for p in tree.rglob("*.java")}, {SOURCE, "Api.java"})
        self.assertNotIn(b"fixtureValue", self.database(report).read_bytes())

    def test_new_stage_does_not_mutate_old_snapshot(self):
        original = self.sync()
        database = self.database(original)
        saved = database.read_bytes()
        self.git("add", "--", SOURCE)
        self.git("rm", "-q", "--cached", "Api.java")
        changed = self.sync("Api.java")
        self.assertNotEqual(original["staged_id"], changed["staged_id"])
        self.assertNotEqual(database, self.database(changed))
        self.assertEqual(database.read_bytes(), saved)
        self.assertEqual((Path(original["staged_root"]) / SOURCE).read_bytes(), INDEXED)
        current = Path(changed["staged_root"])
        self.assertEqual((current / SOURCE).read_bytes(), LIVE)
        self.assertFalse((current / "Api.java").exists())
        (current / SOURCE).write_bytes(b"class Tampered {}")
        self.sync(fail=True)
        self.assertEqual((current / SOURCE).read_bytes(), b"class Tampered {}")

    def test_typescript_uses_only_staged_sources_and_compiler_settings(self):
        config = b'{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/lib/*"]}}}'
        changed = config.replace(b"src/lib", b"src/other")
        self.put("tsconfig.json", config)
        self.put("src/lib/rate.ts", b"export function rate() { return 2; }")
        self.put("src/other/rate.ts", b"export function rate() { return 7; }")
        self.put("src/calc.ts", b"import { rate } from '@lib/rate'; export function price() { return rate(); }")
        self.put("src/calc.spec.tsx", b"import { price } from './calc'; test('price', () => price());")
        self.put("src/private.cts", b"const apiKey = `DO_NOT_INDEX`;")
        self.git("add", "--", "tsconfig.json", "src")
        self.put("tsconfig.json", changed)
        self.put("src/calc.ts", b"export const unsavedForCommit = 0;")

        def resolved(tree):
            edge, = self.cli("query", "get_calls", '{"symbol":"price","direction":"out","kinds":["CALL"]}',
                             root=tree)["results"]
            symbol, = self.cli("query", "get_symbol", json.dumps({"symbol": edge["target_id"]}),
                               root=tree)["results"]
            return symbol["file"]

        report = self.sync("src/calc.ts")
        self.assertEqual((report["scope"], report["files"], report["skipped"]), ("all_staged_sources", 6, 1))
        first = Path(report["staged_root"])
        self.assertEqual((first / "tsconfig.json").read_bytes(), config)
        self.assertEqual(resolved(first), "src/lib/rate.ts")
        self.assertTrue((first / ".grai/src/src/calc.spec.tsx.grai").is_file())
        self.assertFalse((first / ".grai/src/tsconfig.json.grai").exists())
        self.assertFalse((first / "src/private.cts").exists())
        self.assertTrue(self.sync()["unchanged"])
        self.git("add", "--", "tsconfig.json")
        second = Path(self.sync()["staged_root"])
        self.assertNotEqual(first, second)
        self.assertEqual(resolved(second), "src/other/rate.ts")
        (second / "tsconfig.json").write_bytes(config)
        self.assertIn("Staged snapshot changed", self.sync(fail=True))

        self.put(".grai/config.yaml", b"version: 1\nlanguages: [typescript]\n")
        self.git("add", "-f", ".grai/config.yaml")
        preview = self.sync("--dry-run")
        self.assertEqual((preview["scope"], preview["files"]), ("all_staged_typescript", 4))
        self.put(".grai/config.yaml", b"version: 1\nlanguages: [java]\n")
        self.assertEqual(self.sync("--dry-run")["files"], 0)

    def test_placeholders_do_not_count_but_empty_blobs_do(self):
        self.put("Pending.java", b"class Pending {}")
        self.git("add", "-N", "Pending.java")
        self.put("Empty.java", b"")
        self.git("add", "Empty.java")
        tree = Path(self.sync()["staged_root"])
        self.assertFalse((tree / "Pending.java").exists())
        self.assertEqual((tree / "Empty.java").read_bytes(), b"")

    def test_sha256_packed_objects_and_committed_dependencies(self):
        self.project = self.base / "SHA256"
        self.project.mkdir()
        self.git("init", "-q", "--object-format=sha256")
        self.put("Api.java", b"class Api {}\n")
        self.git("add", "Api.java")
        self.git("-c", "user.email=fixture@example.invalid", "-c", "user.name=Test",
                 "commit", "-qm", "Fixture dependency")
        self.git("repack", "-ad")
        self.put(SOURCE, INDEXED)
        self.git("add", SOURCE)
        self.put(SOURCE, LIVE)
        tree = Path(self.sync(SOURCE)["staged_root"])
        self.assertEqual((tree / SOURCE).read_bytes(), INDEXED)
        self.assertTrue((tree / "Api.java").is_file())

    def test_no_project_configuration_or_inherited_git_environment(self):
        tripwire = self.base / "invoked"
        self.git("config", "core.fsmonitor", f"touch '{tripwire}'")
        self.git("config", "filter.example.smudge", f"touch '{tripwire}'")
        self.put(".gitattributes", b"*.java filter=example\n")
        self.env.update(GIT_INDEX_FILE=str(self.base / "missing"), GIT_DIR=str(self.base / "wrong"))
        self.assertEqual(self.sync()["files"], 2)
        self.assertFalse(tripwire.exists())

    def test_conflicts_and_links_are_rejected_without_publication(self):
        for hint in ("../outside", "/tmp/absolute", "a/../b"):
            self.sync(hint, fail=True)
        (self.project / "Link.java").symlink_to("Api.java")
        self.git("add", "Link.java")
        self.sync(fail=True)
        self.git("rm", "-q", "--cached", "Link.java")
        oid = self.git("rev-parse", ":Api.java").strip()
        self.git("update-index", "--index-info", data=b"100644 " + oid + b" 2\tConflict.java\n")
        self.sync(fail=True)
        self.assertFalse(any(self.home.iterdir()))
        self.assertFalse((self.project / ".grai").exists())

    def test_gitfile_requires_a_reciprocal_worktree_pointer(self):
        common = self.project / ".git"
        linked = self.base / "linked"
        linked.mkdir()
        marker = linked / ".git"
        marker.write_text(f"gitdir: {common}\n")
        self.sync(root=linked, fail=True)
        admin = common / "worktrees/linked"
        admin.mkdir(parents=True)
        marker.write_text(f"gitdir: {admin}\n")
        (admin / "index").write_bytes((common / "index").read_bytes())
        (admin / "commondir").write_text("../..\n")
        (admin / "gitdir").write_text(f"{marker}\n")
        tree = Path(self.sync(root=linked)["staged_root"])
        self.assertEqual((tree / SOURCE).read_bytes(), INDEXED)
        (admin / "gitdir").write_text(f"{self.project / '.git'}\n")
        self.sync(root=linked, fail=True)

    def test_wrong_blob_bytes_do_not_reach_disk(self):
        oid = self.git("rev-parse", ":Api.java").decode().strip()
        obj = self.project / ".git/objects" / oid[:2] / oid[2:]
        obj.chmod(0o600)
        forged = b"class Corrupt {}\n"
        obj.write_bytes(zlib.compress(f"blob {len(forged)}\0".encode() + forged))
        self.sync(fail=True)
        self.assertFalse(any(self.home.iterdir()))

    def test_unusable_staged_files_are_skipped_and_counted(self):
        self.put("Latin.java", 'class Latin { String s = "caf\u00e9"; }'.encode("latin-1"))
        self.put("Odd\\Name.java", b"class Odd {}")
        self.put("Icon\r", b"")
        self.git("--literal-pathspecs", "add", "--", "Latin.java", "Odd\\Name.java", "Icon\r")
        preview = self.sync("--dry-run")
        self.assertEqual((preview["files"], preview["skipped"]), (2, 2))
        report = self.sync()
        self.assertEqual((report["files"], report["skipped"]), (2, 2))
        tree = Path(report["staged_root"])
        self.assertEqual({p.relative_to(tree).as_posix() for p in tree.rglob("*.java")}, {SOURCE, "Api.java"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
