#!/usr/bin/env python3
"""Exercise the installed CLI contract on isolated Java sources and local state."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "target/grai"
API = "src/main/java/acme/Api.java"
CLIENT = "src/main/java/acme/Client.java"
CARD = f".grai/src/{CLIENT}.grai"
API_CARD = f".grai/src/{API}.grai"
CONFIG = ".grai/config.yaml"
PROFILE = """version: 1
languages: [java]
include: ["**/src/main/java/**"]
exclude: ["**/Internal.java"]
analysis: {default: syntax, build_execution: false, annotation_processors: false, semantic_import: verified_only}
markdown: {format: grai-md/3, naming: full, tracking: local, notes: .grai/notes}
descriptions: {language: en, generator: off_by_default, call_policy: evidence_first, max_spend_usd: 0}
search: {lexical: true, vectors: false, max_results: 10}
mcp: {transport: stdio, refresh_on_read: false, max_tokens_default: 1500, max_tokens_cap: 8000}
privacy: {remote_requests: false, query_log: false, secret_scan: true}
"""


class Commands(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=BIN.parent, prefix="commands-")
        self.addCleanup(scratch.cleanup)
        base = Path(scratch.name).resolve()
        self.home = base / "home"
        self.home.mkdir(mode=0o700)
        self.project = base / "Java sample"
        self.env = dict(HOME=str(self.home), TMPDIR=str(base), PATH=os.environ["PATH"],
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.put(API, "package acme; class Api { static int rate(Object x) { return 1; } }")
        self.put(CLIENT, 'package acme; class Client { int quote() { return Api.rate("x"); } }')

    def put(self, name, text):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")

    def inventory(self):
        return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for directory in (self.project, self.home) for p in directory.rglob("*")}

    def cli(self, *args, code=0, stdin="", local=False):
        prefix = [BIN] if local else [BIN, "--repo", self.project]
        proc = subprocess.run([*prefix, *args], env=self.env, cwd=self.project if local else self.home,
                              input=stdin, capture_output=True, text=True, timeout=45)
        self.assertEqual(proc.returncode, code, (args, proc.stdout, proc.stderr))
        if code:
            self.assertFalse(proc.stdout)
            self.assertTrue(proc.stderr)
            return proc.stderr
        if "--text" in args:
            return proc.stdout
        result = json.loads(proc.stdout)
        self.assertTrue(result["schema"])
        return result

    def preview(self, *args):
        before = self.inventory()
        plan = self.cli(*args, "--dry-run")
        self.assertTrue(plan["dry_run"])
        self.assertEqual(self.inventory(), before)
        return plan

    def test_init_preview_matches_publication_and_repeat(self):
        plan = self.preview("init")
        self.assertIn(CARD, plan["would_write"])
        self.assertEqual(plan["would_remove"], [])
        self.assertFalse((self.project / ".grai").exists())
        initial = self.cli("init", local=True)
        self.assertEqual(initial["snapshot"], plan["snapshot"])
        self.assertEqual(initial["maps_written"], len(plan["would_write"]))
        self.assertEqual(initial["threads"], 5)
        self.assertFalse(initial["watching"])
        self.assertTrue((self.project / CONFIG).is_file())
        rules = (self.project / ".grai/.gitignore").read_text().splitlines()
        self.assertNotIn("*", rules)
        self.assertIn("!/src/**/*.java.grai", rules)
        self.assertEqual(self.preview("index", "--structure")["would_write"], [])
        self.assertTrue(self.cli("init")["unchanged"])
        self.assertEqual(self.cli("check")["snapshot"], initial["snapshot"])
        self.assertIn(initial["snapshot"], self.cli("status", "--text"))
        self.assertFalse(list((self.project / "src").rglob("*.grai")))

    def test_estimate_reports_skips_and_only_counts_current_pending_work(self):
        self.put("Secret.java", 'class Secret { String password = "fixtureValue"; }')
        self.put("LargeType.java", "class LargeType { void one() {} void two() {} }")
        before = self.inventory()
        status = self.cli("estimate")
        self.assertEqual(self.inventory(), before)
        size = sum((self.project / p).stat().st_size for p in (API, CLIENT, "LargeType.java"))
        self.assertEqual((status["source_bytes"], status["files"], status["skipped"]), (size, 3, 1))
        cost = status["estimate"]
        self.assertEqual(cost["skip_fraction"], 0.25)
        self.assertEqual(cost["raw_source_token_range"], [size // 5, (size + 1) // 2])
        self.assertEqual(cost["grai_spend_usd"], [0, 0])
        self.assertTrue(cost["assumptions"])
        self.assertFalse(status["remote_requests"])
        self.assertIsNone(cost["descriptions"])
        indexed = self.cli("index", "--structure")
        # Each file with pending declarations is read once, with its rules and per-declaration work.
        tokens = size + 3 * 2560 + 7 * 1536
        descriptions = dict(declarations=7, files=3, source_bytes=size, token_range=[tokens // 5, (tokens + 1) // 2])
        self.assertEqual(self.cli("estimate")["estimate"]["descriptions"], descriptions)
        self.assertEqual(indexed["estimate"], descriptions)
        (self.project / CLIENT).unlink()
        changed = self.cli("estimate")
        self.assertTrue(changed["stale"])
        self.assertEqual(changed["changes"]["removed"], 1)
        self.assertIsNone(changed["estimate"]["descriptions"])

    def test_sync_hint_reanalyzes_an_unchanged_caller_and_handles_deleted_paths(self):
        query = ("query", "get_calls", '{"symbol":"acme.Client#quote()","direction":"out"}')
        first = self.cli("index")
        edge, = self.cli(*query)["results"]
        self.assertEqual(edge["target"], "acme.Api#rate(java.lang.Object)")
        self.put(API, "package acme; class Api { static int rate(Object x) { return 1; } "
                      "static int rate(String x) { return 2; } }")
        plan = self.preview("sync", API)
        # The caller's card lists no unexplained call, so only its graph changes.
        self.assertIn(API_CARD, plan["would_write"])
        self.assertNotIn(CARD, plan["would_write"])
        synced = self.cli("sync", API)
        self.assertEqual(synced["scope"], "working_tree_with_dependencies")
        self.assertEqual(synced["requested_paths"], 1)
        self.assertEqual(synced["previous"], first["snapshot"])
        self.assertEqual(synced["snapshot"], plan["snapshot"])
        updated, = self.cli(*query)["results"]
        self.assertEqual(updated["target"], "acme.Api#rate(java.lang.String)")
        self.assertEqual(updated["source_sha256"], edge["source_sha256"])
        (self.project / CLIENT).unlink()
        self.assertIn(CARD, self.preview("sync", CLIENT, API)["would_remove"])
        self.assertEqual(self.cli("sync", CLIENT, API)["requested_paths"], 2)
        self.assertFalse((self.project / CARD).exists())

    def test_yaml_and_legacy_json_select_the_same_sources(self):
        self.put("src/test/java/Test.java", "class Test {}")
        self.put("src/main/java/Internal.java", "class Internal {}")
        self.put("src/main/java/Hidden.java", "class Hidden {}")
        self.put(".graiignore", "Hidden.java")
        self.put(CONFIG, PROFILE)
        result = self.cli("index")
        self.assertEqual((self.project / ".grai/.gitignore").read_text(), "*\n")
        self.assertEqual(result["files"], 2)
        cards = {p.relative_to(self.project / ".grai/src").as_posix()
                 for p in (self.project / ".grai/src").rglob("*.java.grai")}
        self.assertEqual(cards, {API + ".grai", CLIENT + ".grai"})
        self.put(CONFIG, PROFILE.replace("format: grai-md/3, ", ""))
        self.assertEqual(self.cli("check")["snapshot"], result["snapshot"])
        self.put(CONFIG, json.dumps(dict(version=1, include=["**/src/main/java/**"],
                                         exclude=["**/Internal.java"])))
        self.assertEqual(self.cli("check")["snapshot"], result["snapshot"])
        self.put(CONFIG, PROFILE.replace("language: en", "language: de"))
        status = self.cli("status")
        self.assertTrue(status["policy_changed"])
        self.assertEqual(status["description_language"], "de")

    def test_old_shared_rules_upgrade_only_exact_defaults(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", self.project, *args], env=self.env, text=True)

        git("init", "-q")
        legacy = ("/*\n!/.gitignore\n!/.gitattributes\n!/config.yaml\n!/src/\n/src/**\n"
                  "!/src/**/\n!/src/**/*.java.grai\n.grai-tmp-*\n")
        attrs = "src/**/*.java.grai text eol=lf\n"
        ignore = self.project / ".grai/.gitignore"
        attributes = self.project / ".grai/.gitattributes"
        ignore.parent.mkdir()
        ignore.write_text(legacy)
        attributes.write_text(attrs)
        self.preview("init")
        self.cli("init")
        shared = [".grai/evidence/Top.java.json", f".grai/evidence/{CLIENT}.json"]
        private = [".grai/evidence/index.db", ".grai/evidence/src/manual.json",
                   ".grai/evidence/src/Hidden.java.json.bak", ".grai/src/Hidden.java.json"]
        self.assertEqual(git("check-ignore", "--", *shared, *private).splitlines(), private)
        self.assertEqual(git("check-attr", "eol", "--", *shared).splitlines(),
                         [f"{path}: eol: lf" for path in shared])
        # Git's union merge combines both sides of cards and evidence.
        self.assertEqual(git("check-attr", "merge", "--", CARD, *shared).splitlines(),
                         [f"{path}: merge: union" for path in (CARD, *shared)])
        comment = "# Local overrides\n"
        ignore.write_text(legacy + comment)
        attributes.write_text(attrs + comment)
        self.cli("sync")
        self.assertEqual(ignore.read_text(), legacy + comment)
        self.assertEqual(attributes.read_text(), attrs + comment)
        # The exact default of 0.3.7, which merged with conflict markers, is upgraded.
        attributes.write_text("src/**/*.java.grai text eol=lf\nevidence/**/*.java.json text eol=lf\n")
        self.cli("sync")
        self.assertEqual(git("check-attr", "merge", "--", CARD, *shared).splitlines(),
                         [f"{path}: merge: union" for path in (CARD, *shared)])
        attributes.write_text(attrs + comment)
        ignore.write_text(legacy)
        self.put(CONFIG, "version: 1\nmarkdown: {tracking: local}")
        self.cli("sync")
        self.assertEqual(ignore.read_text(), "*\n")
        self.assertEqual(attributes.read_text(), attrs + comment)

    def test_unsafe_and_ambiguous_configuration_never_grants_permissions(self):
        for setting in ("analysis: {build_execution: true}", "analysis: {annotation_processors: true}",
                        "privacy: {remote_requests: true}", "privacy: {secret_scan: false}",
                        "markdown: {notes: ../outside}", "markdown: {format: grai-md/2}",
                        "descriptions: {max_spend_usd: 2}",
                        "mcp: {transport: http}", "include: ['!**']", "exclude: ['!Ignored.java']",
                        "version: 1", "privacy: {secret_scan: false, secret_scan: true}", "exec: run"):
            with self.subTest(setting=setting):
                self.put(CONFIG, "version: 1\n" + setting)
                before = self.inventory()
                self.cli("index", "--dry-run", code=2)
                self.assertEqual(self.inventory(), before)

    def test_duplicate_query_keys_and_invalid_paths_fail_before_use(self):
        self.cli("index")
        before = self.inventory()
        for payload in ['{"query":"a","query":"b"}', r'{"query":"a","qu\u0065ry":"b"}',
                        '{"query":"a","nested":[{"id":1,"id":2}]}']:
            with self.subTest(payload=payload):
                error = self.cli("query", "search", payload, code=2)
                self.assertIn("duplicate", error.lower())
        self.cli("query", "search", '{"query":"a"}{}', code=2)
        # Argument, cursor and length errors are invalid input.
        for tool, payload in [("search", {"query": "a", "max_tokens": 1}),
                              ("search", {"query": "a", "cursor": "broken"}),
                              ("search", {"query": "x" * 4097}),
                              ("locate", {"query": "a", "alternatives": []})]:
            with self.subTest(tool=tool, payload=sorted(payload)):
                self.cli("query", tool, json.dumps(payload), code=2)
        for path in ("../escape", "/absolute", "src/../other", "src//file", ""):
            with self.subTest(path=path):
                self.cli("sync", path, code=2)
        self.assertEqual(self.inventory(), before)

    def test_submission_size_guard_and_no_spending_option(self):
        self.cli("index")
        before = self.inventory()
        # GRAI never makes a billable model call, so it offers no spending limit.
        self.cli("describe", "--max-spend=0", code=2)
        self.cli("describe", "--submit", stdin=" " * 131073, code=4)
        self.cli("describe", "--limit", "1")
        status = self.cli("status")
        self.assertEqual(status["model_spend_usd"], 0)
        self.assertFalse(status["remote_requests"])
        self.assertEqual(self.inventory(), before)

    def test_export_conflict_and_rebuild_previews(self):
        original = self.cli("index")
        card = self.project / CARD
        generated = card.read_bytes()
        card.unlink()
        self.cli("check", code=3)
        self.assertEqual(self.preview("export", "--markdown")["would_write"], [CARD])
        self.assertEqual(self.cli("export", "--markdown")["maps_written"], 1)
        self.assertEqual(card.read_bytes(), generated)
        card.write_text("Personal notes\n")
        before = self.inventory()
        self.cli("export", "--markdown", "--dry-run", code=5)
        self.assertEqual(self.inventory(), before)
        self.cli("export", "--markdown", code=5)
        self.assertEqual(card.read_text(), "Personal notes\n")
        proposal, = (self.project / ".grai/conflicts").glob("*.md")
        self.assertEqual(proposal.read_bytes(), generated)
        card.write_bytes(generated)
        database = Path(original["database_path"])
        self.assertTrue(database.is_relative_to(self.home / ".grai/db"))
        database.write_bytes(b"corrupt")
        self.cli("check", code=5)
        self.assertEqual(self.preview("rebuild")["snapshot"], original["snapshot"])
        self.cli("rebuild")
        self.assertEqual(self.cli("check")["snapshot"], original["snapshot"])

    def test_missing_and_stale_are_unavailable(self):
        self.cli("check", code=3)
        self.cli("index")
        self.put(API, "package acme; class Api {}")
        self.cli("check", code=3)

    def test_unwatch_never_creates_state(self):
        before = self.inventory()
        result = self.cli("unwatch")
        self.assertEqual((result["revoked"], result["watching"], result["watch_approved"]), (False, False, False))
        self.assertEqual(self.inventory(), before)
        initial = self.cli("init")
        self.assertEqual((initial["watching"], initial["watch_approved"]), (False, False))
        self.assertFalse(self.cli("unwatch")["revoked"])
        synced = self.cli("sync")
        self.assertEqual((synced["watching"], synced["watch_approved"]), (False, False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
