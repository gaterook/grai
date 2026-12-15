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


LEDGER = """package shop;
class Ledger {
    void record(Order order) {}
    void stamp(java.util.Date day) {}
    void stamp(java.sql.Date day) {}
}
"""
BASKET = """package shop;
import java.util.List;
class Basket {
    private final Ledger ledger = new Ledger();
    void checkout(List<Order> orders, java.util.Date day) {
        orders.forEach(order -> ledger.record(order));
        orders.forEach(ledger::record);
        ledger.stamp(day);
    }
    void close() { checkout(List.of(), null); }
}
"""
CHECKOUT = "shop.Basket#checkout(java.util.List,java.util.Date)"
RECORD = "shop.Ledger#record(shop.Order)"
STAMP = "shop.Ledger#stamp(java.util.Date)"


def short(text):
    return sha256(text.encode()).hexdigest()[:12]


def write_type(project, name, method):
    source = project / f"src/{name}.java"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(f"class {name} {{ void {method}() {{}} }}\n", encoding="utf-8")


def fingerprint(path):
    stat = path.stat()
    return stat.st_ino, stat.st_mtime_ns, sha256(path.read_bytes()).hexdigest()


def held(report):
    """The held cards a result reports, as (path, reason) pairs."""
    return [(card["path"], card["reason"]) for card in report.get("held_cards", {}).get("cards", [])]


def detail(report):
    """The import error of the first held card."""
    return report["held_cards"]["cards"][0]["detail"]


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

    def cli(self, root, *args, home=None, fail=False, packet=None, code=None):
        result = subprocess.run([TARGET / "grai", "--repo", root, *args],
                                env=dict(self.env, HOME=str(home or self.home)), cwd=self.base,
                                capture_output=True, text=True, input=json.dumps(packet) if packet else "", timeout=45)
        if code:
            self.assertEqual(result.returncode, code, (args, result.stdout, result.stderr))
            return result.stderr
        if fail:
            self.assertIn(result.returncode, (3, 5), (args, result.stdout, result.stderr))
            return result.stderr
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
                     ".grai/descriptions.log", ".grai/.grai-tmp-1", ".grai/src/src/.grai-tmp-2", ".grai/src/src/Other.txt"]:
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
            self.assertIn(f"\n- `changed{name}()`\n", card.read_text())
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
        # One fact per line: the type, each method with its description, and
        # each explained call under its caller. Only the trailer follows a blank line.
        body, trailer = card.split("\n<!-- grai-md/3 ")
        self.assertEqual(body, f"# `Alpha` class\n- `invoice()` — {SUMMARY}\n"
                               f"  - `invoice` -> `Alpha.rate()` — {REASON}\n- `rate()`\n")
        self.assertEqual(trailer, f"{short(SOURCE)} -->\n")
        for text in (SUMMARY, REASON):
            self.assertEqual(card.count(text), 1)
            self.assertNotIn(text, (self.repo / PROOF).read_text())
        # Evidence keys each entry by its declaration, one entry per line, and
        # names each claim by a short hash of the text the card holds.
        lines = (self.repo / PROOF).read_text().splitlines()
        self.assertEqual((len(lines), lines[0], lines[-1]), (3, "[", '{"schema":"java-v2","language":"en"}]'))
        entry = json.loads(lines[1].removesuffix(","))
        self.assertEqual(entry["key"], METHOD)
        self.assertEqual([fact["hash"] for fact in entry["facts"]], [short(SUMMARY), short(REASON)])
        for noise in ("[static]", "AI evidence", "Referenced by", "Input fingerprint", "gpt-6", "Candidate", "Calls "):
            self.assertNotIn(noise, card)
        self.commit_maps("Share a verified description")
        root, home = self.fresh_clone()
        proof = root / PROOF
        original = proof.read_bytes()
        cases = ((None, "Missing verification data"), (b"{}", "expected a sequence"),
                 (original.replace(short(SUMMARY).encode(), b"0" * 12), "has no matching evidence"))
        for damaged, cause in cases:
            if damaged is None:
                proof.unlink()
            else:
                proof.write_bytes(damaged)
            # The card is held: neither imported nor rewritten, and the rest publishes.
            report = self.cli(root, "analyze", home=home)
            self.assertEqual(held(report), [(CARD, "unverified")])
            self.assertIn(cause, detail(report))
            self.assertEqual((root / CARD).read_text(), card)
            self.assertEqual(proof.read_bytes() if damaged else proof.exists(), damaged or False)
            self.assertEqual(report["enrichment"]["completed"], 0)
            self.database(report, home)
            self.assertIn(CARD, self.cli(root, "check", home=home, code=5))
        proof.write_bytes(original)
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(report["enrichment"]["completed"], 1)
        self.assertNotIn("held_cards", report)
        self.cli(root, "check", home=home)

    def test_shared_card_in_another_layout_names_the_remedy_and_stays_untouched(self):
        self.invoice()
        self.submit_description()
        card = self.repo / CARD
        body = card.read_text().split("\n<!-- grai-md/3 ")[0]
        card.write_text(body + "\n<!-- grai-md/2 source=00 evidence=00 card=00 -->\n")
        self.commit_maps("Share a card in an older layout")
        root, home = self.fresh_clone()
        shared = (root / CARD).read_bytes()
        beta = (root / ".grai/src/src/Beta.java.grai").read_bytes()
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(held(report), [(CARD, "unsupported_layout")])
        self.assertIn("Unsupported card layout", detail(report))
        self.assertEqual((root / CARD).read_bytes(), shared)
        self.assertEqual((root / ".grai/src/src/Beta.java.grai").read_bytes(), beta)
        self.database(report, home)
        (root / CARD).unlink()
        (root / PROOF).unlink()
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(report["enrichment"]["completed"], 0)
        self.assertNotIn("held_cards", report)
        self.assertIn("\n<!-- grai-md/3 ", (root / CARD).read_text())

    def test_first_layout_card_names_the_remedy_and_stays_untouched(self):
        self.invoice()
        head = ("# `Alpha`\n\n- Format · `grai-md/1`\n- Source · [`src/Alpha.java`](../../../src/Alpha.java) · L1–4\n"
                f"- SHA-256 · `{sha256(SOURCE.encode()).hexdigest()}`\n- Card · `0123456789abcdef`\n")
        (self.repo / CARD).write_text(head + f"- Scope · Java · main\n\n## `{METHOD}` · L2–2\n")
        self.commit_maps("Share a card in the first layout")
        root, home = self.fresh_clone()
        shared = (root / CARD).read_bytes()
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(held(report), [(CARD, "unsupported_layout")])
        self.assertIn("Unsupported card layout", detail(report))
        self.assertEqual((root / CARD).read_bytes(), shared)
        self.database(report, home)
        (root / CARD).unlink()
        report = self.cli(root, "analyze", home=home)
        self.assertNotIn("held_cards", report)
        self.assertIn("\n<!-- grai-md/3 ", (root / CARD).read_text())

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

    def describe_symbol(self, root, symbol, summary, reasons=()):
        page = self.cli(root, "describe", "--symbol", symbol)
        task, = page["tasks"]
        facts = [dict(text=summary, lines=[task["start_line"]])]
        facts += [dict(text=reason, sites=[link["site_id"]])
                  for reason, link in zip(reasons, task["links"], strict=True)]
        packet = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                      items=[dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                                  facts=facts)], host="codex", model="gpt-6-luna", confirm=True)
        return task, self.cli(root, "describe", "--submit", packet=packet)

    def test_explained_calls_in_lambdas_and_method_references_survive_clones_and_branches(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        shop = self.repo / "src/shop"
        shop.mkdir(parents=True)
        (shop / "Order.java").write_text("package shop;\nrecord Order(int value) {}\n")
        (shop / "Ledger.java").write_text(LEDGER)
        (shop / "Basket.java").write_text(BASKET)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Shop sources")
        self.cli(self.repo, "analyze")
        reasons = ["Books each order from a callback.", "Books each order by reference.", "Dates the entry."]
        task, response = self.describe_symbol(self.repo, CHECKOUT, SUMMARY, reasons)
        # A lambda's calls belong to the enclosing method, and a method reference
        # is a call that a description can explain.
        self.assertEqual([(link["op"], link["target"]) for link in task["links"]],
                         [("CALL", RECORD), ("REFERENCE", RECORD), ("CALL", STAMP)])
        self.assertEqual(response["enrichment"]["links"], 3)
        basket = self.repo / ".grai/src/src/shop/Basket.java.grai"
        card = basket.read_text()
        # A callee is named as its own card names it, whatever the caller's card declares.
        self.assertEqual(card.split("\n<!-- grai-md/3 ")[0], (
            f"# `shop.Basket` class\n- `checkout(List,Date)` — {SUMMARY}\n"
            f"  - `checkout` -> [`Ledger.record(Order)`](Ledger.java.grai) — {reasons[0]}\n"
            f"  - `checkout` -> [`Ledger.record(Order)`](Ledger.java.grai) — {reasons[1]}\n"
            f"  - `checkout` -> [`Ledger.stamp(java.util.Date)`](Ledger.java.grai) — {reasons[2]}\n"
            "- `close()`\n"))
        # Describing the callee renders only its own card and keeps the caller's edges.
        self.describe_symbol(self.repo, RECORD, "Books one order.")
        self.assertEqual(basket.read_text(), card)
        self.assertIn("\n- `record(Order)` — Books one order.\n- `stamp(java.util.Date)`\n"
                      "- `stamp(java.sql.Date)`\n", (self.repo / ".grai/src/src/shop/Ledger.java.grai").read_text())

        def verify(root, home=None):
            # One text search over the shared maps lists each explained caller with its reason.
            hits = [line for path in sorted((root / ".grai/src").rglob("*.grai"))
                    for line in path.read_text().splitlines() if "`Ledger.record(Order)`" in line]
            self.assertEqual([hit.rsplit(" — ", 1)[1] for hit in hits], reasons[:2])

            def query(tool, **args):
                return self.cli(root, "query", tool, json.dumps(dict(args, max_tokens=8000)), home=home)["results"]

            callers = query("get_calls", symbol=RECORD, direction="in")
            self.assertEqual([(c["caller"], c["operation"], c.get("condition"), c["derived_rationale"])
                              for c in callers],
                             [(CHECKOUT, "CALL", "lambda body", reasons[0]),
                              (CHECKOUT, "REFERENCE", None, reasons[1])])
            # The lambda is no dead end: impact reaches the method and its callers.
            self.assertEqual({row["symbol"] for row in query("impact", symbol=RECORD)},
                             {RECORD, CHECKOUT, "shop.Basket#close()"})

        verify(self.repo)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Share call explanations")
        clone, home = self.base / "Team checkout", self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, clone)
        report = self.cli(clone, "analyze", home=home)
        self.assertEqual((report["enrichment"]["completed"], report["enrichment"]["links"]), (2, 3))
        self.assertEqual(self.git(clone, "status", "--porcelain"), "")
        verify(clone, home)
        # A branch that changes the method drops its explanations there.
        # Switching back restores every explanation from the shared card.
        self.git(self.repo, "checkout", "-q", "-b", "refactor")
        (shop / "Basket.java").write_text(BASKET.replace("        orders.forEach(ledger::record);\n", ""))
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["links"], 0)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Refactor checkout")
        self.git(self.repo, "checkout", "-q", "main")
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["links"], 3)
        self.assertEqual(basket.read_text(), card)
        verify(self.repo)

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

    def test_shared_evidence_cannot_authorize_invalid_line_citations(self):
        self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        root, home = self.fresh_clone()
        card = root / CARD
        proof = root / PROOF
        data = json.loads(proof.read_bytes())
        data[0]["facts"][0]["lines"] = [99999]
        proof.write_text(json.dumps(data))
        before = fingerprint(card)
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(held(report), [(CARD, "unverified")])
        self.assertEqual(report["enrichment"]["completed"], 0)
        self.assertEqual(fingerprint(card), before)

    def describe_on_branches(self, texts, branches):
        # In one checkout a description follows identical code to the next
        # branch, so the second branch is described in its own worktree.
        first, second = branches
        self.git(self.repo, "checkout", "-q", "-b", first, "main")
        self.cli(self.repo, "sync")
        self.describe_symbol(self.repo, f"Alpha#{first}()", texts[first])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", f"Describe {first}")
        tree = self.base / "Second worktree"
        self.git(self.repo, "worktree", "add", "-q", "-b", second, str(tree), "main")
        self.cli(tree, "analyze")
        self.describe_symbol(tree, f"Alpha#{second}()", texts[second])
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-qm", f"Describe {second}")

    def test_descriptions_follow_identical_code_across_branches(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        original = "class Alpha {\n    int alpha() { return 1; }\n    void beta() {}\n}\n"
        source.write_text(original)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Share the map")
        plain = (self.repo / CARD).read_text()
        line = "- `alpha()` — Returns one.\n"
        reports = []

        def sync(branch=None):
            if branch:
                self.git(self.repo, "checkout", "-q", branch)
            reports.append(self.cli(self.repo, "sync"))
            return reports[-1]["enrichment"]["completed"]

        def changed():
            status = self.git(self.repo, "status", "--porcelain", "--untracked-files=all")
            return sorted(entry.split(maxsplit=1)[1] for entry in status.splitlines())

        def discard():
            # On the same branch a card is authoritative: discarding the change
            # removes the description, and the pool forgets it.
            self.git(self.repo, "checkout", "-q", "--", ".grai")
            self.assertEqual(sync(), 0)
            self.assertEqual(reports[-1]["card_import"], {"cards": 1, "descriptions": 0, "removed": 1})
            self.assertEqual(changed(), [])

        self.git(self.repo, "checkout", "-q", "-b", "described")
        self.describe_symbol(self.repo, "Alpha#alpha()", "Returns one.")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe alpha")
        # A switch keeps the description of identical code on the new branch.
        self.assertEqual(sync("main"), 1)
        self.assertEqual(reports[-1]["card_import"]["removed"], 0)
        self.assertIn(line, (self.repo / CARD).read_text())
        self.assertEqual(changed(), sorted([CARD, PROOF]))
        discard()
        self.assertEqual((self.repo / CARD).read_text(), plain)
        # Changed code drops the description, and the pool keeps it. It returns
        # with the same code on a branch whose card lacks it.
        self.assertEqual(sync("described"), 1)
        self.git(self.repo, "checkout", "-q", "-b", "changed")
        source.write_text(original.replace("return 1;", "return 2;"))
        self.assertEqual(sync(), 0)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Change alpha")
        self.assertEqual(sync("main"), 1)
        self.assertIn(line, (self.repo / CARD).read_text())
        self.assertEqual(changed(), sorted([CARD, PROOF]))
        discard()
        # The forgotten description stays away after another round trip.
        self.assertEqual(sync("changed"), 0)
        self.assertEqual(sync("main"), 0)
        self.assertEqual(changed(), [])
        # A rebuild trusts only the cards and forgets the pool.
        self.assertEqual(sync("described"), 1)
        self.assertEqual(sync("changed"), 0)
        self.assertEqual(self.cli(self.repo, "rebuild")["enrichment"]["completed"], 0)
        self.assertEqual(sync("main"), 0)
        self.assertEqual(changed(), [])

    def test_branches_describing_different_methods_merge_without_conflicts(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        names = ("alpha", "beta", "middle", "gamma", "omega")
        source.write_text("class Alpha {\n" + "".join(f"    void {n}() {{}}\n" for n in names) + "}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        texts = {"middle": "Sits between the others.", "alpha": "Opens the list.", "omega": "Closes the list."}
        self.describe_symbol(self.repo, "Alpha#middle()", texts["middle"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe the middle method")
        self.describe_on_branches(texts, ("alpha", "omega"))
        # Each branch changed one card line and inserted one evidence line.
        self.git(self.repo, "merge", "-q", "--no-edit", "omega")
        card = (self.repo / CARD).read_text()
        for name in names:
            line = f"- `{name}()` — {texts[name]}\n" if name in texts else f"- `{name}()`\n"
            self.assertIn(line, card)
        evidence = (self.repo / PROOF).read_text().splitlines()
        self.assertEqual([json.loads(line.removesuffix(","))["key"] for line in evidence[1:-1]],
                         ["Alpha#alpha()", "Alpha#middle()", "Alpha#omega()"])
        merged = [(self.repo / p).read_bytes() for p in (CARD, PROOF)]
        # Sync imports all three descriptions and leaves the merged files as they are.
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 3)
        self.assertEqual([(self.repo / p).read_bytes() for p in (CARD, PROOF)], merged)
        self.assertEqual(self.git(self.repo, "status", "--porcelain"), "")
        clone, home = self.base / "Team checkout", self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, clone)
        self.assertEqual(self.cli(clone, "analyze", home=home)["enrichment"]["completed"], 3)
        self.assertEqual(self.git(clone, "status", "--porcelain"), "")

    def test_sync_resolves_conflicts_between_adjacent_descriptions(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        self.git(self.repo, "config", "merge.conflictStyle", "diff3")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        names = ("alpha", "beta", "gamma")
        source.write_text("class Alpha {\n" + "".join(f"    void {n}() {{}}\n" for n in names) + "}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Share the map")
        texts = {"alpha": "Opens the list.", "beta": "Follows the first."}
        self.describe_on_branches(texts, ("alpha", "beta"))
        results = {}

        def verify(driver):
            # Union keeps both sides without markers. Without it, adjacent card
            # lines and their adjacent evidence entries conflict in Git.
            self.assertEqual("<<<<<<<" in (self.repo / CARD).read_text(), driver == "text")
            # Sync verifies the prose of both sides and rewrites both files.
            self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 2)
            card = (self.repo / CARD).read_text()
            self.assertNotIn("<<<<<<<", card)
            for name in names:
                line = f"- `{name}()` — {texts[name]}\n" if name in texts else f"- `{name}()`\n"
                self.assertEqual(card.count(f"- `{name}()`"), 1)
                self.assertIn(line, card)
            evidence = (self.repo / PROOF).read_text().splitlines()
            self.assertEqual([json.loads(line.removesuffix(","))["key"] for line in evidence[1:-1]],
                             ["Alpha#alpha()", "Alpha#beta()"])
            self.git(self.repo, "add", "-A")
            self.git(self.repo, "commit", "-qm", "Merge the descriptions")
            self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 2)
            self.assertEqual(self.git(self.repo, "status", "--porcelain"), "")
            results[driver] = [(self.repo / path).read_bytes() for path in (CARD, PROOF)]

        self.merge_both_ways("beta", verify)
        self.assertEqual(results["union"], results["text"])

    def test_returning_to_approved_exclusions_needs_no_new_approval(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("class Alpha { void alpha() {} }\n")
        source.with_name("Hidden.java").write_text("class Hidden { void hidden() {} }\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.assertEqual(self.cli(self.repo, "analyze")["files"], 2)
        self.git(self.repo, "checkout", "-q", "-b", "narrow")
        ignore = self.repo / ".graiignore"
        ignore.write_text("Hidden.java\n")
        self.git(self.repo, "add", ".graiignore")
        self.git(self.repo, "commit", "-qm", "Exclude a file")
        # Exclusions never approved in this checkout need approval. A CLI sync
        # is one; a watcher or a session needs it from the user.
        self.assertTrue(self.cli(self.repo, "status")["policy_changed"])
        self.assertEqual(self.cli(self.repo, "sync")["files"], 1)
        for branch, files in (("main", 2), ("narrow", 1), ("main", 2)):
            self.git(self.repo, "checkout", "-q", branch)
            status = self.cli(self.repo, "status")
            self.assertTrue(status["stale"] and not status["policy_changed"], branch)
            self.assertEqual(self.cli(self.repo, "sync")["files"], files)
        receipt = json.loads(next((self.home / ".grai").glob("*.json")).read_text())
        self.assertEqual(len(receipt["approved"]), 1)
        self.assertNotIn(receipt["policy"], receipt["approved"])
        ignore.write_text("Alpha.java\n")
        self.assertTrue(self.cli(self.repo, "status")["policy_changed"])

    def test_conflicted_edits_are_never_imported(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("class Alpha {\n    void alpha() {}\n    void beta() {}\n}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        card = self.repo / CARD
        clean = card.read_text()
        cases = {
            "unfinished": clean.replace("- `alpha()`\n", "<<<<<<< HEAD\n- `alpha()`\n=======\n"),
        }
        causes = {"unfinished": "An unfinished merge conflict remains"}
        for case, text in cases.items():
            with self.subTest(case=case):
                card.write_text(text)
                report = self.cli(self.repo, "sync")
                self.assertEqual(held(report), [(CARD, "unverified")])
                self.assertIn(causes[case], detail(report))
                self.assertEqual(card.read_text(), text)
                # An unchanged held card keeps the map check quiet.
                again = self.cli(self.repo, "sync")
                self.assertEqual((again["unchanged"], again["maps_written"]), (True, 0))
                self.assertEqual(held(again), [(CARD, "unverified")])
        # Hand-written prose in a merged card has no evidence: sync never
        # imports it and rewrites the card.
        card.write_text(clean.replace("- `alpha()`\n", "<<<<<<< HEAD\n- `alpha()` — Typed by hand.\n"
                                      "=======\n- `alpha()`\n>>>>>>> other\n"))
        report = self.cli(self.repo, "sync")
        self.assertNotIn("held_cards", report)
        self.assertEqual(report["enrichment"]["completed"], 0)
        self.assertEqual(card.read_text(), clean)
        card.write_text(clean)
        self.assertNotIn("held_cards", self.cli(self.repo, "sync"))
        self.cli(self.repo, "check")

    def test_modified_shared_description_is_never_overwritten_or_imported(self):
        self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        root, home = self.fresh_clone()
        for project, profile, command in ((root, home, "analyze"), (self.repo, self.home, "sync")):
            with self.subTest(command=command):
                card = project / CARD
                card.write_text(card.read_text().replace(SUMMARY, "Manual replacement.", 1))
                before = fingerprint(card)
                report = self.cli(project, command, home=profile)
                self.assertEqual(held(report), [(CARD, "unverified")])
                self.assertEqual(fingerprint(card), before)
                self.assertFalse(self.cli(project, "search", "Manual replacement", home=profile)["results"])
        # The checkout that wrote the card keeps its own description of the file.
        hit, = self.cli(self.repo, "search", "payable")["results"]
        self.assertEqual(hit["symbol"], METHOD)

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

    def merge_both_ways(self, other, verify):
        """Merge with the managed union driver, then again with conflict markers."""
        start = self.git(self.repo, "rev-parse", "HEAD")
        self.git(self.repo, "merge", "-q", "--no-edit", other)
        self.assertEqual(self.git(self.repo, "diff", "--name-only", "--diff-filter=U"), "")
        verify("union")
        # A customized rule or a web merge without the driver leaves markers.
        self.git(self.repo, "reset", "-q", "--hard", start)
        (self.repo / ".git/info/attributes").write_text("*.grai merge=text\n*.json merge=text\n")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git(self.repo, "merge", "-q", "--no-edit", other)
        conflicted = self.git(self.repo, "diff", "--name-only", "--diff-filter=U").split()
        self.assertEqual(sorted(conflicted), sorted([CARD, PROOF]))
        verify("text")

    def test_branches_changing_one_java_file_merge_cards_without_conflicts(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        names = ("alpha", "beta", "gamma", "delta", "omega")
        original = "class Alpha {\n" + "".join(f"    int {n}() {{ return {i}; }}\n"
                                                for i, n in enumerate(names)) + "}\n"
        source.write_text(original)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        texts = {"gamma": "Sits in the middle.", "beta": "Follows alpha.", "delta": "Precedes omega."}
        self.describe_symbol(self.repo, "Alpha#gamma()", texts["gamma"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe gamma")
        # Each branch changes one method body, so both change the card trailer.
        # The second describes beta, next to the first branch's change.
        self.git(self.repo, "checkout", "-q", "-b", "first")
        source.write_text(original.replace("return 0;", "return 10;"))
        self.cli(self.repo, "sync")
        self.describe_symbol(self.repo, "Alpha#delta()", texts["delta"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Change alpha and describe delta")
        tree = self.base / "Second worktree"
        self.git(self.repo, "worktree", "add", "-q", "-b", "second", str(tree), "main")
        (tree / "src/Alpha.java").write_text(original.replace("return 4;", "return 40;"))
        self.cli(tree, "analyze")
        self.describe_symbol(tree, "Alpha#beta()", texts["beta"])
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-qm", "Change omega and describe beta")
        self.git(self.repo, "merge", "-q", "--no-edit", "second")
        self.assertEqual(self.git(self.repo, "diff", "--name-only", "--diff-filter=U"), "")
        self.assertEqual((self.repo / CARD).read_text().count("<!-- grai-md/3 "), 2)
        merged = source.read_text()
        self.assertEqual(merged, original.replace("return 0;", "return 10;").replace("return 4;", "return 40;"))
        report = self.cli(self.repo, "sync")
        self.assertEqual(report["enrichment"]["completed"], 3)
        self.assertNotIn("held_cards", report)
        card = (self.repo / CARD).read_text()
        body, trailer = card.split("\n<!-- grai-md/3 ")
        self.assertEqual(trailer, f"{short(merged)} -->\n")
        for name in names:
            line = f"- `{name}()` — {texts[name]}\n" if name in texts else f"- `{name}()`\n"
            self.assertEqual(body.count(f"- `{name}()`"), 1)
            self.assertIn(line, body)
        evidence = (self.repo / PROOF).read_text().splitlines()
        self.assertEqual([json.loads(line.removesuffix(","))["key"] for line in evidence[1:-1]],
                         ["Alpha#beta()", "Alpha#gamma()", "Alpha#delta()"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Rewrite the merged maps")
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 3)
        self.assertEqual(self.git(self.repo, "status", "--porcelain"), "")
        clone, home = self.base / "Team checkout", self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", "-b", "first", self.repo, clone)
        self.assertEqual(self.cli(clone, "analyze", home=home)["enrichment"]["completed"], 3)
        self.assertEqual(self.git(clone, "status", "--porcelain"), "")

    def test_neighbour_description_survives_a_callee_change_on_another_branch(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        original = ("class Alpha {\n    int alpha() { return rate(); }\n    int beta() { return 2; }\n"
                    "    int apple() { return 3; }\n    int rate() { return 1; }\n}\n")
        source.write_text(original)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.describe_symbol(self.repo, "Alpha#alpha()", "Returns the rate.", ["Reads the rate."])
        self.describe_symbol(self.repo, "Alpha#apple()", "Returns three.")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe alpha and apple")
        # A callee change drops alpha's description on one branch, while the
        # other describes beta on the next card line.
        self.git(self.repo, "checkout", "-q", "-b", "callee")
        source.write_text(original.replace("return 1;", "return 5;"))
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 1)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Change the rate")
        tree = self.base / "Second worktree"
        self.git(self.repo, "worktree", "add", "-q", "-b", "neighbour", str(tree), "main")
        self.cli(tree, "analyze")
        self.describe_symbol(tree, "Alpha#beta()", "Returns two.")
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-qm", "Describe beta")

        def verify(driver):
            report = self.cli(self.repo, "sync")
            self.assertNotIn("held_cards", report)
            self.assertEqual(report["enrichment"]["completed"], 2)
            card = (self.repo / CARD).read_text()
            self.assertIn("- `alpha()`\n- `beta()` — Returns two.\n- `apple()` — Returns three.\n", card)
            self.assertNotIn("Returns the rate.", card)
            evidence = (self.repo / PROOF).read_text().splitlines()
            self.assertEqual([json.loads(line.removesuffix(","))["key"] for line in evidence[1:-1]],
                             ["Alpha#beta()", "Alpha#apple()"])
            self.assertEqual(self.cli(self.repo, "describe", "--symbol", "Alpha#alpha()")["tasks"][0]["signature"],
                             "Alpha#alpha()")

        self.merge_both_ways("neighbour", verify)

    def test_both_branches_describing_one_method_keep_the_current_text(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("class Alpha {\n    void alpha() {}\n    void beta() {}\n    void gamma() {}\n}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Share the map")
        texts = {"first": "Written on the first branch.", "second": "Written on the second branch."}
        self.git(self.repo, "checkout", "-q", "-b", "first")
        self.describe_symbol(self.repo, "Alpha#beta()", texts["first"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe beta")
        tree = self.base / "Second worktree"
        self.git(self.repo, "worktree", "add", "-q", "-b", "second", str(tree), "main")
        self.cli(tree, "analyze")
        self.describe_symbol(tree, "Alpha#beta()", texts["second"])
        self.git(tree, "add", "-A")
        self.git(tree, "commit", "-qm", "Describe beta differently")
        self.git(self.repo, "merge", "-q", "--no-edit", "second")
        self.assertEqual(self.git(self.repo, "diff", "--name-only", "--diff-filter=U"), "")
        merged = (self.repo / CARD).read_text()
        self.assertTrue(all(text in merged for text in texts.values()))
        report = self.cli(self.repo, "sync")
        self.assertNotIn("held_cards", report)
        self.assertEqual(report["enrichment"]["completed"], 1)
        card = (self.repo / CARD).read_text()
        self.assertIn(f"- `beta()` — {texts['first']}\n", card)
        self.assertNotIn(texts["second"], card)
        self.assertEqual(card.count("- `beta()`"), 1)
        evidence = (self.repo / PROOF).read_text().splitlines()
        self.assertEqual([json.loads(line.removesuffix(","))["key"] for line in evidence[1:-1]], ["Alpha#beta()"])

    def test_one_damaged_card_never_blocks_other_cards(self):
        self.invoice()
        self.submit_description()
        self.describe_symbol(self.repo, "Beta#originalBeta()", "Does nothing yet.")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe both types")
        root, home = self.base / "Team checkout", self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, root)
        card = root / CARD
        card.write_text(card.read_text().replace(SUMMARY, "Damaged summary.", 1))
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(report["enrichment"]["completed"], 1)
        self.assertEqual(held(report), [(CARD, "unverified")])
        self.assertEqual(report["held_cards"]["count"], 1)
        self.assertEqual(self.git(root, "status", "--porcelain").split(), ["M", CARD])
        status = self.cli(root, "status", home=home)
        self.assertEqual(held(status), [(CARD, "unverified")])
        self.assertEqual(status["next"], "Ready for local graph queries. 1 shared card could not be imported "
                                         "and stays untouched. Report held_cards to the user.")
        self.assertIn(f"Map conflict in {CARD}: ", self.cli(root, "check", home=home, code=5))
        self.git(root, "checkout", "-q", "--", ".grai")
        report = self.cli(root, "sync", home=home)
        self.assertEqual(report["enrichment"]["completed"], 2)
        self.assertNotIn("held_cards", report)
        self.assertNotIn("held_cards", self.cli(root, "check", home=home))
        self.assertEqual(self.git(root, "status", "--porcelain"), "")

    def test_card_from_a_newer_grai_is_held_until_an_upgrade(self):
        self.invoice()
        self.submit_description()
        card = self.repo / CARD
        card.write_text(card.read_text().split("\n<!-- grai-md/3 ")[0] + "\n<!-- grai-md/9 0123456789ab -->\n")
        self.commit_maps("Share a card from a newer GRAI")
        root, home = self.fresh_clone()
        shared = {path: (root / path).read_bytes() for path in (CARD, PROOF, ".grai/src/src/Beta.java.grai")}
        report = self.cli(root, "analyze", home=home)
        self.assertEqual(held(report), [(CARD, "newer_layout")])
        self.assertIn("A newer GRAI wrote this card. Upgrade GRAI before syncing", detail(report))
        self.assertTrue(report["held_cards"]["next"].startswith("Upgrade GRAI, then run grai sync."))
        self.assertEqual({path: (root / path).read_bytes() for path in shared}, shared)
        self.assertTrue((root / ".grai/_index.grai").is_file())
        self.assertEqual(self.git(root, "status", "--porcelain"), "")
        error = self.cli(root, "check", home=home, code=6)
        self.assertIn(f"A newer GRAI wrote {CARD}. Upgrade GRAI, then run grai sync", error)
        self.assertTrue(self.cli(root, "status", home=home)["next"].startswith("Upgrade GRAI."))

    def test_descriptions_made_while_a_card_is_held_join_it_when_released(self):
        self.invoice()
        self.submit_description()
        self.commit_maps("Share the invoice map")
        card = self.repo / CARD
        card.write_text(card.read_text().replace(SUMMARY, "Typed by hand.", 1))
        edited = card.read_bytes()
        self.assertEqual(held(self.cli(self.repo, "sync")), [(CARD, "unverified")])
        # The private index accepts descriptions of a held file. Its card waits.
        _, response = self.describe_symbol(self.repo, "Alpha#rate()", "Returns the statutory rate.")
        self.assertEqual(response["accepted"], 1)
        self.assertEqual(card.read_bytes(), edited)
        # Once the card imports again, it keeps the descriptions it lacks.
        self.git(self.repo, "checkout", "-q", "--", ".grai/src")
        report = self.cli(self.repo, "sync")
        self.assertNotIn("held_cards", report)
        self.assertEqual(report["enrichment"]["completed"], 2)
        text = card.read_text()
        self.assertIn(f"- `invoice()` — {SUMMARY}\n", text)
        self.assertIn("- `rate()` — Returns the statutory rate.\n", text)
        self.cli(self.repo, "check")

    def test_attributed_analysis_keeps_descriptions_written_in_syntax_mode(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/p/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("package p;\nimport java.util.List;\nclass Alpha {\n"
                          "    int take(List<String> xs) { return helper(xs.size()); }\n"
                          "    int helper(int n) { return n; }\n}\n")
        # A second declaration of p.Alpha leaves both files to the syntax scan.
        duplicate = self.repo / "dup/p/Alpha.java"
        duplicate.parent.mkdir(parents=True)
        duplicate.write_text("package p;\nclass Alpha {}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.assertIn("duplicate_type_declarations", self.cli(self.repo, "analyze")["limitations"])
        card, proof = ".grai/src/src/p/Alpha.java.grai", ".grai/evidence/src/p/Alpha.java.json"

        def keys(root):
            return [json.loads(line.removesuffix(","))["key"] for line in (root / proof).read_text().splitlines()[1:-1]]

        task, response = self.describe_symbol(self.repo, "p.Alpha#take(List)", "Takes the size of the list.")
        self.assertEqual(task["links"], [])
        self.assertEqual(keys(self.repo), ["p.Alpha#take(List)"])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe take in syntax mode")
        # Without the duplicate the analysis is attributed and spells types canonically.
        self.git(self.repo, "rm", "-q", "dup/p/Alpha.java", ".grai/src/dup/p/Alpha.java.grai")
        self.git(self.repo, "commit", "-qm", "Remove the duplicate type")
        clone, home = self.base / "Team checkout", self.base / "Team home"
        home.mkdir(mode=0o700)
        self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, clone)
        for root, profile, command in ((self.repo, None, "sync"), (clone, home, "analyze")):
            with self.subTest(command=command):
                report = self.cli(root, command, home=profile)
                self.assertNotIn("duplicate_type_declarations", report["limitations"])
                self.assertNotIn("held_cards", report)
                self.assertEqual(report["enrichment"]["completed"], 1)
                self.assertLessEqual(report["enrichment"]["pending"], response["enrichment"]["pending"])
                self.assertIn(" — Takes the size of the list.\n", (root / card).read_text())
                self.assertEqual(keys(root), ["p.Alpha#take(java.util.List)"])
                hit = self.cli(root, "search", "size of the list", home=profile)["results"][0]
                self.assertEqual(hit["symbol"], "p.Alpha#take(java.util.List)")

    def test_description_dropped_beside_an_undescribed_change_stays_pending(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/Alpha.java"
        source.parent.mkdir(parents=True)

        def method(name, value):
            return f"    int {name}() {{\n        return {value};\n    }}\n"

        def keys(root):
            return [json.loads(line.removesuffix(","))["key"] for line in (root / PROOF).read_text().splitlines()[1:-1]]

        names = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta")
        original = "class Alpha {\n" + "".join(method(n, i) for i, n in enumerate(names)) + "}\n"
        source.write_text(original)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.describe_symbol(self.repo, "Alpha#alpha()", "Returns zero.")
        self.describe_symbol(self.repo, "Alpha#gamma()", "Returns two.")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe alpha and gamma")
        # A change to alpha drops its description with its evidence entry.
        self.git(self.repo, "checkout", "-q", "-b", "change")
        source.write_text(original.replace("return 0;", "return 10;"))
        self.assertEqual(self.cli(self.repo, "sync")["enrichment"]["completed"], 1)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Change alpha")
        # A method added or removed next to alpha changes a card line that has
        # no evidence entry, so Git keeps alpha's old line beside the new one.
        neighbours = {"added": original.replace(method("alpha", 0), method("alpha", 0) + method("added", 7)),
                      "removed": original.replace(method("beta", 1), "")}
        for name, text in neighbours.items():
            tree = self.base / name
            self.git(self.repo, "worktree", "add", "-q", "-b", name, str(tree), "main")
            (tree / "src/Alpha.java").write_text(text)
            self.cli(tree, "analyze")
            self.describe_symbol(tree, "Alpha#zeta()", "Returns five.")
            self.git(tree, "add", "-A")
            self.git(tree, "commit", "-qm", f"Describe zeta with a method {name}")
        attributes = self.repo / ".git/info/attributes"
        for name in neighbours:
            for root, other in ((self.repo, name), (self.base / name, "change")):
                start = self.git(root, "rev-parse", "HEAD")
                for driver in ("union", "text"):
                    with self.subTest(neighbour=name, merged_into=root.name, driver=driver):
                        if driver == "union":
                            self.git(root, "merge", "-q", "--no-edit", other)
                        else:
                            # Without the union driver only the card conflicts.
                            attributes.write_text("*.grai merge=text\n*.json merge=text\n")
                            with self.assertRaises(subprocess.CalledProcessError):
                                self.git(root, "merge", "-q", "--no-edit", other)
                            self.assertEqual(self.git(root, "diff", "--name-only", "--diff-filter=U"), CARD)
                        self.assertIn("- `alpha()` — Returns zero.\n", (root / CARD).read_text())
                        self.assertEqual(keys(root), ["Alpha#gamma()", "Alpha#zeta()"])
                        # The prose without evidence is never imported, and alpha stays pending.
                        report = self.cli(root, "sync")
                        self.assertNotIn("held_cards", report)
                        self.assertEqual(report["enrichment"]["completed"], 2)
                        card = (root / CARD).read_text()
                        self.assertNotIn("Returns zero.", card)
                        self.assertEqual(card.count("- `alpha()`"), 1)
                        self.assertEqual(card.count("<!-- grai-md/3 "), 1)
                        for line in ("- `alpha()`\n", "- `gamma()` — Returns two.\n", "- `zeta()` — Returns five.\n"):
                            self.assertIn(line, card)
                        self.assertEqual(keys(root), ["Alpha#gamma()", "Alpha#zeta()"])
                        self.assertEqual(self.cli(root, "describe", "--symbol", "Alpha#alpha()")["tasks"][0]["signature"],
                                         "Alpha#alpha()")
                        self.cli(root, "check")
                        self.git(root, "add", "-A")
                        self.git(root, "commit", "-qm", "Merge the maps")
                        self.assertEqual(self.cli(root, "sync")["enrichment"]["completed"], 2)
                        self.assertEqual(self.git(root, "status", "--porcelain"), "")
                    self.git(root, "reset", "-q", "--hard", start)
                    attributes.unlink(missing_ok=True)

    def test_carried_syntax_descriptions_invalidate_normally(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/p/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("package p;\nimport java.util.List;\nclass Alpha {\n"
                          "    int take(List<String> xs) { return helper(xs.size()); }\n"
                          "    int helper(int n) { return n; }\n}\n")
        # A second declaration of p.Alpha leaves both files to the syntax scan.
        duplicate = self.repo / "dup/p/Alpha.java"
        duplicate.parent.mkdir(parents=True)
        duplicate.write_text("package p;\nclass Alpha {}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        self.describe_symbol(self.repo, "p.Alpha#take(List)", "Takes the size of the list.")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe take in syntax mode")
        described = " — Takes the size of the list.\n"
        for case in ("removed later", "removed with the carry", "callee changed"):
            with self.subTest(case=case):
                root, home = self.base / case, self.base / f"{case} home"
                home.mkdir(mode=0o700)
                self.git(self.base, "clone", "--no-hardlinks", "-q", self.repo, root)
                card, proof = root / ".grai/src/src/p/Alpha.java.grai", root / ".grai/evidence/src/p/Alpha.java.json"

                def sync(completed):
                    report = self.cli(root, "sync", home=home)
                    self.assertNotIn("held_cards", report)
                    self.assertEqual(report["enrichment"]["completed"], completed)
                    self.assertEqual(described in card.read_text(), completed == 1)

                def commit(message):
                    self.git(root, "add", "-A")
                    self.git(root, "commit", "-qm", message)

                def remove():
                    card.write_text(card.read_text().replace(described, "\n"))
                    proof.unlink()

                self.assertEqual(self.cli(root, "analyze", home=home)["enrichment"]["completed"], 1)
                # Without the duplicate the analysis is attributed.
                self.git(root, "rm", "-q", "dup/p/Alpha.java", ".grai/src/dup/p/Alpha.java.grai")
                if case == "removed with the carry":
                    remove()
                    sync(0)
                else:
                    sync(1)
                    commit("Carry the description")
                    if case == "removed later":
                        remove()
                    else:
                        (root / "src/p/Alpha.java").write_text(
                            (root / "src/p/Alpha.java").read_text().replace("return n;", "return n + 1;"))
                    sync(0)
                commit(case)
                sync(0)
                # A new analysis fills from the pool, which never brings it back.
                with (root / "src/p/Alpha.java").open("a") as java:
                    java.write("\n")
                sync(0)
                self.cli(root, "check", home=home)

    def test_descriptions_written_before_their_calls_resolve_invalidate_normally(self):
        self.git(self.repo, "init", "-q", "-b", "main")
        source = self.repo / "src/p/Alpha.java"
        source.parent.mkdir(parents=True)
        source.write_text("package p;\nclass Alpha {\n    int take(int n) { return Beta.twice(n); }\n}\n")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Java sources")
        self.cli(self.repo, "analyze")
        task, _ = self.describe_symbol(self.repo, "p.Alpha#take(int)", "Doubles the number.")
        self.assertEqual(task["links"], [])
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Describe take")
        card = self.repo / ".grai/src/src/p/Alpha.java.grai"
        beta = self.repo / "src/p/Beta.java"

        def sync(completed):
            report = self.cli(self.repo, "sync")
            self.assertEqual(report["enrichment"]["completed"], completed)
            self.assertEqual(" — Doubles the number.\n" in card.read_text(), completed == 1)

        # The description explains no call, so it stays when the call resolves.
        beta.write_text("package p;\nclass Beta {\n    static int twice(int n) { return n + n; }\n}\n")
        sync(1)
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-qm", "Add Beta")
        self.assertEqual(self.cli(self.repo, "describe", "--symbol", "p.Alpha#take(int)")["tasks"], [])
        # Then a change to the callee invalidates it like any other description.
        beta.write_text(beta.read_text().replace("n + n;", "2 * n;"))
        sync(0)
        self.assertEqual(len(self.cli(self.repo, "describe", "--symbol", "p.Alpha#take(int)")["tasks"]), 1)
        # Without the callee, exactly the described code returns, and so does its description.
        beta.unlink()
        sync(1)

    def test_code_symbols_in_descriptions_survive_clones_exactly(self):
        self.invoice()
        summary = "Returns 0 when count <= 0 -> List<Order>"
        reason = "Calls `rate()` for the factor."
        self.assertEqual(self.describe_symbol(self.repo, METHOD, summary, [reason])[1]["accepted"], 1)
        card = (self.repo / CARD).read_text()
        self.assertIn(" — Returns 0 when count \\<= 0 -> List\\<Order>\n", card)
        self.assertIn(" — Calls \\`rate()\\` for the factor.\n", card)
        self.commit_maps("Share descriptions that cite code symbols")
        root, home = self.fresh_clone()
        db = self.database(self.cli(root, "analyze", home=home), home)
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            self.assertEqual(conn.execute("SELECT summary FROM descriptions").fetchall(), [(summary,)])
            self.assertEqual(conn.execute("SELECT summary FROM link_descriptions").fetchall(), [(reason,)])
        hit, = self.cli(root, "search", "count", home=home)["results"]
        self.assertEqual((hit["symbol"], hit["basis"]), (METHOD, "derived_summary"))
        edge, = self.cli(root, "query", "search", '{"query":"factor","kinds":["call"]}', home=home)["results"]
        self.assertEqual(edge["derived_rationale"], reason)
        self.assertEqual(self.git(root, "status", "--porcelain"), "")
        shared = root / CARD
        shared.write_text(shared.read_text().replace("\\<= 0", "<= 0", 1))
        before = fingerprint(shared)
        # A bare '<' fails the escape round trip: the card is held, left
        # untouched, and named by check.
        self.assertEqual(held(self.cli(root, "sync", home=home)), [(CARD, "unverified")])
        self.assertEqual(fingerprint(shared), before)
        self.assertIn(CARD, self.cli(root, "check", home=home, code=5))

    def test_cards_of_earlier_versions_that_name_a_www_host_stay_readable(self):
        # Earlier versions accepted a www. host in prose. New text refuses it,
        # but the cards they wrote are still imported, rebuilt and shared.
        self.invoice()
        summary = "Strips the www. prefix from host names."
        stand_in = summary.replace("www.", "wwwX")
        self.assertEqual(self.describe_symbol(self.repo, METHOD, stand_in, [REASON])[1]["accepted"], 1)
        card, proof = self.repo / CARD, self.repo / PROOF
        card.write_text(card.read_text().replace(stand_in, summary))
        proof.write_text(proof.read_text().replace(short(stand_in), short(summary)))
        self.commit_maps("Share a description that an earlier version wrote")
        root, home = self.fresh_clone()
        db = self.database(self.cli(root, "analyze", home=home), home)
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            self.assertEqual(conn.execute("SELECT summary FROM descriptions").fetchall(), [(summary,)])
        self.assertEqual(self.git(root, "status", "--porcelain"), "")
        self.cli(self.repo, "rebuild")
        self.assertIn(summary, card.read_text())
        self.assertEqual(self.git(self.repo, "status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
