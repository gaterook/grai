#!/usr/bin/env python3
"""Check shared Markdown and private indexes across Git staging, cloning, pulls and merges."""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest


TARGET = Path(__file__).resolve().parents[1] / "target"
DB = ".grai/index.db"
SIDECARS = [DB + suffix for suffix in ("-wal", "-shm", "-journal")]
CARD = ".grai/src/src/Alpha.java.grai"
PROOF = ".grai/evidence/src/Alpha.java.json"
SHARED = {".grai/.gitignore", ".grai/.gitattributes", ".grai/config.yaml", CARD, ".grai/src/src/Beta.java.grai"}
METHOD = "Alpha#invoice()"
SUMMARY = "Computes the payable sum."
REASON = "Uses the statutory rate."
SOURCE = """class Alpha {
    int invoice() { return rate(); }
    int rate() { return 12; }
}
"""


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

    def cli(self, root, *args, home=None, fail=False, packet=None):
        result = subprocess.run([TARGET / "grai", "--repo", root, *args],
                                env=dict(self.env, HOME=str(home or self.home)), cwd=self.base,
                                capture_output=True, text=True, input=json.dumps(packet) if packet else "", timeout=45)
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

    def test_add_all_shares_only_source_maps_and_project_policy(self):
        root = self.initialize()
        (root / "Top.java").write_text("class Top {}\n")
        db = self.database(self.cli(root, "index"))
        self.assertEqual(self.database(self.cli(root, "status")), db)
        self.assertEqual(self.database(self.cli(root, "sync")), db)
        self.assertFalse(list(root.rglob("index.db*")))
        for name in [DB, *SIDECARS, ".grai/db/index.db", ".grai/other.sqlite", ".grai/descriptions.json",
                     ".grai/progress.html", ".grai/conflicts/proposed.md", ".grai/notes/README.md",
                     ".grai/.grai-tmp-1", ".grai/src/src/.grai-tmp-2", ".grai/src/src/Other.txt"]:
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("Local fixture\n")
        files = sorted(p.relative_to(root).as_posix() for p in (root / ".grai").rglob("*") if p.is_file())
        shared = SHARED | {".grai/src/Top.java.grai"}
        self.assertTrue(shared.issubset(files))
        self.assertEqual(self.git(root, "check-ignore", "--", *files).splitlines(), sorted(set(files) - shared))
        for card in (CARD, ".grai/src/Top.java.grai"):
            self.assertEqual(self.git(root, "check-attr", "eol", "--", card), f"{card}: eol: lf")
        self.git(root, "add", "-A")
        self.assertEqual(set(self.git(root, "ls-files", "--", ".grai").splitlines()), shared)

    def test_only_the_exact_legacy_ignore_file_is_migrated_by_a_successful_sync(self):
        root = self.initialize()
        self.cli(root, "index")
        policy = root / ".grai/.gitignore"
        attrs = root / ".grai/.gitattributes"
        policy.write_bytes(b"*\n")
        attrs.unlink()
        self.cli(root, "analyze", "--dry-run")
        self.assertEqual(policy.read_bytes(), b"*\n")
        self.assertFalse(attrs.exists())
        self.cli(root, "sync")
        self.assertNotEqual(policy.read_bytes(), b"*\n")
        self.git(root, "add", "-A")
        self.assertEqual(set(self.git(root, "ls-files", "--", ".grai").splitlines()), SHARED)
        policy.write_bytes(b"*\n# Private by local policy\n")
        attrs.write_bytes(b"*.grai text\n")
        before = fingerprint(policy), fingerprint(attrs)
        self.cli(root, "index")
        self.assertEqual((fingerprint(policy), fingerprint(attrs)), before)

    def test_explicit_local_policy_and_git_default_are_reversible_before_commit(self):
        root = self.initialize()
        self.cli(root, "index")
        config = root / ".grai/config.yaml"
        config.write_text("version: 1\nmarkdown: {tracking: local}\n")
        self.cli(root, "sync")
        self.assertEqual(self.git(root, "status", "--porcelain"), "")
        config.write_text("version: 1\nmarkdown: {tracking: git}\n")
        self.cli(root, "sync")
        self.git(root, "add", "-A")
        self.assertEqual(set(self.git(root, "ls-files", "--", ".grai").splitlines()), SHARED)

    def commit_maps(self, message):
        self.git(self.repo, "add", "-A")
        self.assertEqual(set(self.git(self.repo, "ls-files", "--", ".grai").splitlines()),
                         SHARED | ({PROOF} if (self.repo / PROOF).exists() else set()))
        self.git(self.repo, "commit", "-qm", message)

    def test_two_developers_merge_sources_and_maps_then_refresh_private_indexes(self):
        self.initialize()
        self.cli(self.repo, "index")
        self.commit_maps("Share the initial source maps")
        left, right = self.base / "Developer A", self.base / "Developer B"
        homes = {}
        snapshots = {}
        databases = {}
        for clone, name in [(left, "Alpha"), (right, "Beta")]:
            home = self.base / f"{name}-home"
            home.mkdir(mode=0o700)
            homes[clone] = home
            self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, clone)
            self.assertTrue((clone / CARD).is_file())
            self.assertFalse((clone / ".grai/_index.grai").exists())
            self.git(clone, "switch", "-qc", f"update/{name}")
            previous = self.cli(clone, "index", home=home)
            self.assertEqual(self.git(clone, "status", "--porcelain"), "")
            write_type(clone, name, f"changed{name}")
            report = self.cli(clone, "sync", home=home)
            self.assertEqual(report["previous"], previous["snapshot"])
            databases[clone] = self.database(report, home)
            self.assertEqual(databases[clone], self.database(previous, home))
            self.assertFalse(list(clone.rglob("index.db*")))
            snapshots[clone] = report["snapshot"]
            self.git(clone, "add", "-A")
            self.assertEqual(self.git(clone, "diff", "--cached", "--name-only").splitlines(),
                             [f".grai/src/src/{name}.java.grai", f"src/{name}.java"])
            self.git(clone, "commit", "-qm", f"Change {name}")
        self.assertNotEqual(snapshots[left], snapshots[right])
        self.assertNotEqual(databases[left], databases[right])
        before = {clone: fingerprint(db) for clone, db in databases.items()}
        self.git(left, "fetch", "-q", right, "update/Beta")
        self.git(left, "merge", "-q", "--no-ff", "-m", "Merge both Java changes", "FETCH_HEAD")
        self.assertEqual(len(self.git(left, "rev-list", "--parents", "-n1", "HEAD").split()), 3)
        self.assertEqual(self.git(left, "status", "--porcelain"), "")
        self.assertEqual(set(self.git(left, "ls-files", "--", ".grai").splitlines()), SHARED)
        self.assertEqual(fingerprint(databases[left]), before[left])
        self.assertTrue(self.cli(left, "status", home=homes[left])["stale"])
        merged = self.cli(left, "sync", home=homes[left])
        self.assertEqual(merged["previous"], snapshots[left])
        self.assertEqual(merged["changes"], {"added": 0, "removed": 0, "modified": 1})
        for name in ("Alpha", "Beta"):
            card = left / f".grai/src/src/{name}.java.grai"
            self.assertIn(f"## `changed{name}()`", card.read_text())
        self.assertEqual(self.cli(left, "check", home=homes[left])["snapshot"], merged["snapshot"])
        self.assertEqual(self.git(left, "status", "--porcelain"), "")
        self.assertEqual(fingerprint(databases[right]), before[right])
        self.assertEqual(self.cli(right, "check", home=homes[right])["snapshot"], snapshots[right])
        self.assertFalse(list(left.rglob("index.db*")))

    def invoice(self):
        root = self.initialize()
        (root / "src/Alpha.java").write_text(SOURCE)
        return self.cli(root, "analyze")

    def submit_description(self):
        # Exercise the real CLI with a local host-shaped fixture, without calling a model.
        page = self.cli(self.repo, "describe", "--symbol", METHOD)
        task, = page["tasks"]
        link, = task["links"]
        self.assertEqual(link["target"], "Alpha#rate()")
        item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                    facts=[dict(text=SUMMARY, lines=[task["start_line"]]),
                           dict(text=REASON, sites=[link["site_id"]])])
        packet = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                      items=[item], host="codex", model="gpt-6-luna", confirm=True)
        response = self.cli(self.repo, "describe", "--submit", packet=packet)
        self.assertEqual(response["accepted"], 1)
        card = (self.repo / CARD).read_text()
        for term in (SUMMARY, REASON):
            self.assertIn(term, card)
        for local in (str(self.home), str(self.repo), page["batch"]):
            self.assertNotIn(local, card)
        return response["enrichment"]

    def fresh_clone(self):
        root = self.base / "Team checkout"
        home = self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, root)
        self.assertEqual(list(home.iterdir()), [])
        self.assertEqual({p.relative_to(root).as_posix() for p in (root / ".grai").rglob("*") if p.is_file()},
                         SHARED | ({PROOF} if (self.repo / PROOF).exists() else set()))
        return root, home

    def assert_restored(self, root, home, report, expected):
        self.assertEqual(report["enrichment"], expected)
        db = self.database(report, home)
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            self.assertEqual(conn.execute("SELECT summary FROM descriptions").fetchall(), [(SUMMARY,)])
            self.assertEqual(conn.execute("SELECT start_byte, summary FROM link_descriptions").fetchall(),
                             [(SOURCE.encode().index(b"rate()"), REASON)])
        self.assertEqual(self.cli(root, "describe", "--symbol", METHOD, home=home)["tasks"], [])
        hit, = self.cli(root, "search", "payable", home=home)["results"]
        self.assertEqual((hit["symbol"], hit["basis"]), (METHOD, "derived_summary"))
        edge, = self.cli(root, "query", "search", '{"query":"statutory","kinds":["call"]}', home=home)["results"]
        self.assertEqual(edge["derived_rationale"], REASON)
        for word, signal in (("payable", "derived_summary"), ("statutory", "derived_rationale")):
            hit = self.cli(root, "locate", word, home=home)["results"][0]
            self.assertEqual(hit["symbol"], METHOD)
            self.assertIn(signal, hit["signals"])
            self.assertEqual(hit["dependencies"][0]["derived_rationale"], REASON)
        self.assertEqual(self.git(root, "status", "--porcelain"), "")

    def test_compact_source_keeps_prose_once_and_requires_matching_evidence(self):
        self.invoice()
        self.submit_description()
        card = (self.repo / CARD).read_text()
        self.assertIn("# `Alpha`", card)
        self.assertIn("## `invoice()`", card)
        self.assertIn("## `rate()`", card)
        self.assertIn("`Alpha.rate()` — " + REASON, card)
        self.assertIn("<!-- grai-md/2 source=", card)
        for text in (SUMMARY, REASON):
            self.assertEqual(card.count(text), 1)
            self.assertNotIn(text, (self.repo / PROOF).read_text())
        for noise in ("[static]", "AI evidence", "Referenced by", "Input fingerprint", "gpt-6", "Candidate", "Calls "):
            self.assertNotIn(noise, card)
        self.commit_maps("Share a verified description")
        root, home = self.fresh_clone()
        proof = root / PROOF
        original = proof.read_bytes()
        for damaged in (None, original + b" ", b"{}"):
            if damaged is None:
                proof.unlink()
            else:
                proof.write_bytes(damaged)
            self.cli(root, "analyze", home=home, fail=True)
            self.assertEqual((root / CARD).read_text(), card)
            self.assertFalse(list(home.rglob("index.db")))
        proof.write_bytes(original)
        self.assertEqual(self.cli(root, "analyze", home=home)["enrichment"]["completed"], 1)

    def test_old_card_reuses_claims_on_a_clean_machine_and_migrates_once(self):
        self.invoice()
        task, = self.cli(self.repo, "describe", "--symbol", METHOD)["tasks"]
        site = task["links"][0]["site_id"]
        head = ("# `Alpha`\n\n- Format · `grai-md/1`\n- Source · [`src/Alpha.java`](../../../src/Alpha.java) · L1–4\n"
                f"- SHA-256 · `{sha256(SOURCE.encode()).hexdigest()}`\n")
        body = ("- Scope · Java · main\n\n"
                f"## `{METHOD}` · L2–2\n\nAI evidence [derived] · `java-v2` · `en`\n\n"
                f"- Host · `codex` · Model · `gpt-6-luna` · Input fingerprint · `{task['fingerprint']}`\n"
                f"- Fact · `{SUMMARY}` · L2\n- Fact · `{REASON}` · `{site}`\n")
        checksum = sha256((head + body).encode()).hexdigest()[:16]
        (self.repo / CARD).write_text(head + f"- Card · `{checksum}`\n" + body)
        self.commit_maps("Share a legacy card")
        root, home = self.fresh_clone()
        first = self.cli(root, "analyze", home=home)
        self.assertEqual(first["enrichment"]["completed"], 1)
        self.assertEqual(first["enrichment"]["links"], 1)
        self.assertTrue((root / PROOF).is_file())
        compact = (root / CARD).read_text()
        self.assertNotIn("AI evidence", compact)
        self.assertIn(SUMMARY, compact)
        self.assertIn(REASON, compact)
        self.assertEqual(self.cli(root, "sync", home=home)["maps_written"], 0)
        self.assertEqual(self.cli(root, "check", home=home)["enrichment"], first["enrichment"])

    def test_fresh_clone_reuses_descriptions_and_requeues_after_callee_change(self):
        initial = self.invoice()
        expected = self.submit_description()
        self.commit_maps("Share the reviewed invoice description and call explanation")
        root, home = self.fresh_clone()
        before = fingerprint(root / CARD)
        report = self.cli(root, "analyze", home=home)
        self.assertFalse(report["remote_requests"])
        self.assertEqual(report["model_spend_usd"], 0)
        self.assertNotEqual(initial["database_path"], report["database_path"])
        self.assertEqual(fingerprint(root / CARD), before)
        self.assert_restored(root, home, report, expected)
        # The caller text is identical, but its evidence depends on the callee body.
        (root / "src/Alpha.java").write_text(SOURCE.replace("return 12;", "return 15;"))
        refreshed = self.cli(root, "sync", home=home)
        self.assertEqual(refreshed["enrichment"], initial["enrichment"])
        task, = self.cli(root, "describe", "--symbol", METHOD, home=home)["tasks"]
        self.assertEqual(task["signature"], METHOD)
        for text in (SUMMARY, REASON):
            self.assertNotIn(text, (root / CARD).read_text())
        self.assertFalse(self.cli(root, "search", "payable", home=home)["results"])

    def test_pull_of_map_only_updates_description_and_search_without_source_changes(self):
        self.invoice()
        self.commit_maps("Share the initial maps")
        root, home = self.fresh_clone()
        initial = self.cli(root, "analyze", home=home)
        self.assertEqual(initial["enrichment"]["completed"], 0)
        expected = self.submit_description()
        self.commit_maps("Describe the invoice without changing Java")
        self.assertEqual(self.git(self.repo, "diff", "--name-only", "HEAD^", "HEAD").splitlines(), [PROOF, CARD])
        self.git(root, "pull", "-q", "--ff-only", "origin", "main")
        refreshed = self.cli(root, "sync", home=home)
        self.assertEqual(refreshed["snapshot"], initial["snapshot"])
        self.assertEqual(refreshed["database_path"], initial["database_path"])
        self.assert_restored(root, home, refreshed, expected)

    def test_first_analysis_of_a_new_checkout_rejects_stale_callee_evidence(self):
        initial = self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        root, home = self.fresh_clone()
        (root / "src/Alpha.java").write_text(SOURCE.replace("return 12;", "return 15;"))
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(report["enrichment"], initial["enrichment"])
        self.assertNotIn(SUMMARY, (root / CARD).read_text())
        self.assertNotIn(REASON, (root / CARD).read_text())
        self.assertEqual(self.git(root, "diff", "--name-only").splitlines(), [PROOF, CARD, "src/Alpha.java"])

    def test_recalculated_card_checksum_cannot_authorize_invalid_line_evidence(self):
        self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        root, home = self.fresh_clone()
        card = root / CARD
        proof = root / PROOF
        data = json.loads(proof.read_bytes())
        data["entries"][0]["facts"][0]["lines"] = [99999]
        proof.write_text(json.dumps(data))
        body, footer = card.read_text().rsplit("<!-- grai-md/2 ", 1)
        source = footer.split()[0].split("=")[1]
        evidence = sha256(proof.read_bytes()).hexdigest()
        prefix = f"{body}<!-- grai-md/2 source={source} evidence={evidence}"
        checksum = sha256(("src/Alpha.java" + chr(0) + prefix).encode()).hexdigest()
        card.write_text(f"{prefix} card={checksum} -->\n")
        before = fingerprint(card)
        self.cli(root, "analyze", home=home, fail=True)
        self.assertEqual(fingerprint(card), before)
        self.assertFalse(list(home.rglob("index.db")))

    def test_modified_shared_description_is_never_overwritten_or_imported(self):
        original = self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        root, home = self.fresh_clone()
        for project, profile, command in ((root, home, "analyze"), (self.repo, self.home, "sync")):
            with self.subTest(command=command):
                card = project / CARD
                card.write_text(card.read_text().replace(SUMMARY, "Manual replacement.", 1))
                before = fingerprint(card)
                db = Path(original["database_path"])
                previous = fingerprint(db)
                self.cli(project, command, home=profile, fail=True)
                self.assertEqual(fingerprint(card), before)
                self.assertEqual(fingerprint(db), previous)
                self.assertFalse(list(home.rglob("index.db")))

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
