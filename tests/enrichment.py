#!/usr/bin/env python3
"""Submit host-authored descriptions through real MCP sessions without model calls."""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest


BIN = Path(__file__).resolve().parents[1] / "target/grai"
FILE = "src/Invoice.java"
TOTAL = "demo.Invoice#total()"
RATE = "demo.Invoice#rate()"
DUE = "demo.Invoice#due()"
SUMMARY = "Computes the payable amount."
REASON = "Uses the statutory multiplier."
SOURCE = """package demo;
class Invoice {
    int due() { return 7; } // €
    int total() { return rate(); }
    int rate() { return 12; }
}
"""


def item(task, summary=SUMMARY):
    result = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                  facts=[dict(text=summary, lines=[task["start_line"]])])
    for link in task["links"]:
        result["facts"].append(dict(sites=[link["site_id"]], text=REASON))
    return result


class Enrichment(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=BIN.parent, prefix="enrichment-")
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home), TMPDIR=str(self.home),
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.root = self.home / "Java project"
        self.source = self.root / FILE
        self.source.parent.mkdir(parents=True)
        self.source.write_text(SOURCE, encoding="utf-8")
        self.source.with_name("Extra.java").write_text(
            "package demo; class Extra { void run() {} }\n", encoding="utf-8")
        self.card = self.root / f".grai/src/{FILE}.grai"
        self.evidence = self.root / f".grai/evidence/{FILE}.json"
        self.db = None

    def check_database(self, report):
        db = Path(report["database_path"])
        state = self.home / ".grai"
        self.assertEqual(db.parent.parent, state / "db")
        self.assertEqual(db.name, "index.db")
        self.assertEqual(db.resolve(strict=True), db)
        with db.open("rb") as stream:
            self.assertEqual(stream.read(16), b"SQLite format 3\0")
        self.receipt = state / f"{db.parent.name}.json"
        for private in (state, db.parent.parent, db.parent, db, self.receipt):
            self.assertEqual(private.stat().st_mode & 0o077, 0, private)
        self.assertFalse(list(self.root.rglob("index.db*")))
        if self.db is not None:
            self.assertEqual(db, self.db)
        self.db = db
        self.backup = db.with_name("descriptions.json")
        self.log = db.with_name("descriptions.log")

    @contextmanager
    def server(self, *, readonly=False, watch=False):
        flags = ["--repo", self.root] if readonly else ["--interactive", "--setup", "--allow-root", self.root]
        if watch:
            flags.append("--watch")
        process = subprocess.Popen([BIN, "serve", *flags], cwd=self.home, env=self.env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")
        serial = 0

        def rpc(method, params, notify=False):
            nonlocal serial
            serial += 1
            request = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                request["id"] = serial
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            if not notify:
                self.assertTrue(select.select([process.stdout], [], [], 45)[0], "MCP timeout")
                reply = json.loads(process.stdout.readline())
                self.assertEqual(reply["id"], serial)
                return reply["result"]

        scope = {}

        def call(name, *, reject=False, scoped=True, **args):
            if scoped and name not in ("grai_analyze", "index_status"):
                args = {**scope, **args}
            data = rpc("tools/call", dict(name=name, arguments=args))
            value = data["structuredContent"]
            self.assertEqual(data["isError"], reject, (name, value))
            self.assertEqual("error" in value, reject, (name, value))
            return value

        try:
            rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                   clientInfo=dict(name="enrichment-test", version="1")))
            rpc("notifications/initialized", {}, notify=True)
            tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
            self.assertTrue(tools["grai_tasks"]["annotations"]["readOnlyHint"])
            if readonly:
                self.assertNotIn("grai_submit", tools)
            else:
                self.assertFalse(tools["grai_submit"]["annotations"]["readOnlyHint"])
                for name in ("grai_submit", "grai_tasks"):
                    self.assertIn("project_id", tools[name]["inputSchema"]["required"])
                report = call("grai_analyze", path=str(self.root), confirm=True)
                scope["project_id"] = report["project_id"]
                self.check_database(report)
                status = call("index_status")
                self.assertEqual(status["database_path"], str(self.db))
                self.assertEqual(report["enrichment"], status["enrichment"])
                estimate = report["estimate"]
                self.assertEqual(estimate["declarations"], report["enrichment"]["pending"])
                for key in ("files", "source_bytes"):
                    self.assertEqual(estimate[key] > 0, estimate["declarations"] > 0)
            yield call
        finally:
            process.stdin.close()
            try:
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()

    def tasks(self, call):
        page = call("grai_tasks", limit=25)
        return page["snapshot"], {t["signature"]: t for t in page["tasks"]}

    def batch(self, call, *symbols):
        snapshot, tasks = self.tasks(call)
        assigned = call("grai_tasks", ids=[tasks[s]["id"] for s in symbols])
        return dict(snapshot=snapshot, batch=assigned["batch"], language=assigned["language"], host="codex", model="gpt-6-luna", confirm=True,
                    items=[item(tasks[s]) for s in symbols])

    def artifacts(self):
        maps = self.root / ".grai"
        paths = [self.db, self.backup, self.log, self.receipt, *maps.rglob("*.grai"),
                 *(maps / "evidence").rglob("*.json")]
        return {p: p.read_bytes() for p in paths if p.is_file()}

    def test_compact_drafts_preserve_evidence_scope_and_atomicity(self):
        with self.server() as call:
            full = self.batch(call, TOTAL, DUE)
            ids = [i["id"] for i in full["items"]]
            call("grai_tasks", ids=ids, compact=True, reject=True)
            page = call("grai_tasks", ids=ids, compact=True, generating=True)
            self.assertEqual(page["batch"], full["batch"])
            refs = {}
            for t in page["tasks"]:
                self.assertRegex(t["ref"], r"^[0-9a-f]{12}$")
                self.assertNotIn("fingerprint", t)
                self.assertIn("source", t)
                refs[t["id"]] = t["ref"]
            items = [dict(ref=refs[i["id"]], facts=i["facts"], purpose=None, unknown=[])
                     for i in full["items"]]
            self.assertLess(len(json.dumps(items)), len(json.dumps(full["items"])))
            packet = dict(full, items=items)
            before = self.artifacts()
            for change in (dict(items=items[:1]), dict(items=items[:1]*2),
                           dict(items=[dict(items[0], ref="0"*12), items[1]]),
                           dict(items=[items[0], full["items"][1]]),
                           dict(items=[dict(items[0], id=ids[0]), items[1]]),
                           dict(items=[dict(items[0], facts=[dict(text="Invalid", lines=[9000])]), items[1]]),
                           dict(snapshot="0"*64), dict(batch="0"*64)):
                call("grai_submit", reject=True, **dict(packet, **change))
                self.assertEqual(self.artifacts(), before)
            call("grai_tasks", symbol=RATE)
            accepted = call("grai_submit", **packet)
            self.assertEqual(accepted["accepted"], 2)
            self.assertEqual(accepted["enrichment"]["links"], 1)
            self.assertEqual(call("grai_submit", **packet)["accepted"], 0)
            self.assertIn(REASON, self.card.read_text())
            call("grai_tasks", generating=True, compact=True)
            call("grai_submit", reject=True, **packet)

    def test_compact_drafts_expire_on_cancel_and_cannot_cross_sessions(self):
        with self.server() as first, self.server() as second:
            full = self.batch(first, TOTAL)
            def assignment(call):
                page = call("grai_tasks", symbol=TOTAL, generating=True, compact=True)
                return dict(full, batch=page["batch"], items=[
                    dict(ref=page["tasks"][0]["ref"], facts=full["items"][0]["facts"],
                         purpose=None, unknown=[])])
            left, right = assignment(first), assignment(second)
            second("grai_submit", reject=True, **dict(left, batch=right["batch"]))
            first("grai_tasks", end_batch=left["batch"])
            first("grai_submit", reject=True, **left)
            self.source.write_text(SOURCE.replace("return 12", "return 22"))
            second("grai_submit", reject=True, **right)
            self.assertNotIn(REASON, self.card.read_text())

    def test_worker_assignments_partition_the_page_and_only_return_scoped_evidence(self):
        with self.server() as call:
            before = self.artifacts()
            progress = self.db.with_name("progress.html")
            saved = progress.read_bytes()
            for workers in (1, 3, 5):
                page = call("grai_tasks", generating=True, compact=True, workers=workers, limit=25)
                tasks = {task["ref"]: task for task in page["tasks"]}
                self.assertEqual(len(tasks), len(page["tasks"]))
                self.assertEqual(len(tasks), 6)
                groups = page["assignments"]
                self.assertEqual(len(groups), workers)
                self.assertEqual(len({group["assignment"] for group in groups}), workers)
                self.assertCountEqual([ref for group in groups for ref in group["refs"]], tasks.keys())
                for group in groups:
                    self.assertRegex(group["assignment"], r"^[0-9a-f]{32}$")
                    self.assertTrue(group["refs"])
                    result = call("grai_tasks", assignment=group["assignment"])
                    self.assertEqual(result["language"], page["language"])
                    self.assertEqual(set(result), {"tasks", "language"})
                    self.assertCountEqual([t["ref"] for t in result["tasks"]], group["refs"])
                    for task in result["tasks"]:
                        self.assertRegex(task["ref"], r"^[0-9a-f]{12}$")
                        self.assertFalse({"id", "fingerprint", "source_sha256"} & task.keys())
                        self.assertFalse(any("target_id" in link for link in task["links"]))
                        original = tasks[task["ref"]]
                        for key in ("signature", "source", "start_line", "end_line", "links"):
                            self.assertEqual(task[key], original[key])
            self.assertEqual(self.artifacts(), before)
            self.assertEqual(progress.read_bytes(), saved)

    def test_worker_assignment_rejects_extra_arguments_and_foreign_sessions(self):
        with self.server() as first, self.server() as second:
            before = self.artifacts()
            for workers in (0, 6, True, 1.5, "2", None):
                first("grai_tasks", generating=True, compact=True, workers=workers, reject=True)
            for options in ({}, dict(generating=True), dict(compact=True), dict(generating=True, compact=False)):
                first("grai_tasks", workers=2, reject=True, **options)
            page = first("grai_tasks", generating=True, compact=True, workers=2, limit=25)
            token = page["assignments"][0]["assignment"]
            second("grai_tasks", generating=True, compact=True, workers=2, limit=25)
            second("grai_tasks", assignment=token, reject=True)
            first("grai_tasks", scoped=False, assignment=token, reject=True)
            for assignment in ("", "0" * 32, token + "0", None):
                first("grai_tasks", assignment=assignment, reject=True)
            for key, value in dict(limit=25, file=FILE, symbol=TOTAL, ids=[page["tasks"][0]["id"]],
                                   after=page["tasks"][0]["id"], generating=True, compact=True,
                                   workers=1, end_batch=page["batch"], budget=10, unexpected=True).items():
                with self.subTest(key=key):
                    first("grai_tasks", assignment=token, reject=True, **{key: value})
            self.assertTrue(first("grai_tasks", assignment=token)["tasks"])
            self.assertEqual(self.artifacts(), before)

    def test_worker_assignments_expire_on_replacement_cancellation_and_source_changes(self):
        with self.server() as call:
            before = self.artifacts()
            params = dict(generating=True, compact=True, workers=1, limit=25)
            page = call("grai_tasks", symbol=TOTAL, **params)
            replaced = page["assignments"][0]["assignment"]
            next_page = call("grai_tasks", symbol=DUE, **params)
            call("grai_tasks", assignment=replaced, reject=True)
            cancelled = next_page["assignments"][0]["assignment"]
            self.assertTrue(call("grai_tasks", assignment=cancelled)["tasks"])
            call("grai_tasks", end_batch=next_page["batch"])
            call("grai_tasks", assignment=cancelled, reject=True)
            page = call("grai_tasks", symbol=TOTAL, **params)
            stale = page["assignments"][0]["assignment"]
            self.source.write_text(SOURCE.replace("return 12", "return 22"))
            call("grai_tasks", assignment=stale, reject=True)
            self.assertEqual(self.artifacts(), before)

    def test_worker_reads_end_after_submit_while_the_coordinator_can_retry(self):
        with self.server() as call:
            page = call("grai_tasks", symbol=TOTAL, generating=True, compact=True, workers=5, limit=25)
            group, = page["assignments"]
            token = group["assignment"]
            task, = call("grai_tasks", assignment=token)["tasks"]
            draft = dict(ref=task["ref"], purpose=None, unknown=[],
                         facts=[dict(text=SUMMARY, lines=[task["start_line"]]),
                                dict(text=REASON, sites=[task["links"][0]["site_id"]])])
            packet = dict(batch=page["batch"], snapshot=page["snapshot"], language=page["language"],
                          items=[draft], host="codex", model="gpt-6-luna", confirm=True)
            self.assertEqual(call("grai_submit", **packet)["accepted"], 1)
            saved = self.artifacts()
            call("grai_tasks", assignment=token, reject=True)
            self.assertEqual(call("grai_submit", **packet)["accepted"], 0)
            self.assertEqual(self.artifacts(), saved)

    def test_workers_require_current_small_family_and_declared_host(self):
        with self.server() as call:
            batch = self.batch(call, TOTAL)
            before = self.artifacts()
            for host, model in (("codex", "gpt-5.6-luna"), ("codex", "gpt-6-astra"),
                                ("claude", "claude-haiku-4-5"), ("claude", "unknown"),
                                ("claude", "gpt-6-luna")):
                call("grai_submit", **dict(batch, host=host, model=model), reject=True)
                self.assertEqual(before, self.artifacts())
            accepted = call("grai_submit", **dict(batch, host="claude", model="claude-haiku-5-5"))
            self.assertEqual(accepted["accepted"], 1)
            # A provider form matches the family. Provenance keeps the reported ID.
            provider = "us.anthropic.claude-haiku-5-5-20261001-v1:0"
            due = call("grai_submit", **dict(self.batch(call, DUE), host="claude", model=provider))
            self.assertEqual(due["accepted"], 1)
            row, = call("get_symbol", symbol=DUE)["results"]
            self.assertEqual((row["provenance"]["host"], row["provenance"]["model"]), ("claude", provider))
            # Other clients need a family in the private worker policy.
            other = dict(self.batch(call, RATE), host="other", model="local-mini-2")
            refused = call("grai_submit", reject=True, **other)["error"]
            self.assertTrue(refused.startswith("Worker model local-mini-2 is not allowed for host other. "
                                               "Allowed: none configured for this host."), refused)
            for text in ("locate with mode=code", "~/.grai/workers.json"):
                self.assertIn(text, refused)
            policy = self.home / ".grai/workers.json"
            family = dict(host="other", name="Local Mini", pattern="^local-mini-(?P<major>[0-9]+)$",
                          minimum="2", example="local-mini-2")
            valid = json.dumps(dict(version=1, families=[family]))
            target = self.home / "elsewhere.json"
            target.write_text(valid)
            state = policy.parent
            # Access control entries widen the modes that GRAI checks: another
            # user could rewrite the file or swap it in the directory.
            acl = dict(file=(policy, "everyone allow write,append"),
                       directory=(state, "everyone allow add_file,delete_child"))
            for broken in ("corrupt", "group-writable", "symlink", "hard link", "file ACL", "directory ACL"):
                with self.subTest(broken=broken):
                    if broken == "symlink":
                        policy.symlink_to(target)
                    else:
                        policy.write_text("{" if broken == "corrupt" else valid)
                        policy.chmod(0o620 if broken == "group-writable" else 0o600)
                    if broken == "hard link":
                        os.link(policy, self.home / "linked.json")
                    elif broken.endswith(" ACL"):
                        path, entry = acl[broken.removesuffix(" ACL")]
                        subprocess.run(["/bin/chmod", "+a", entry, path], check=True, timeout=10)
                        self.assertEqual(oct(path.stat().st_mode & 0o7777), "0o700" if path == state else "0o600")
                    try:
                        status = call("index_status")
                        error = status["worker_policy"]["error"]
                        self.assertTrue(error.startswith("Invalid ~/.grai/workers.json: "), error)
                        if broken in ("hard link", "file ACL", "directory ACL"):
                            self.assertIn("hard link" if broken == "hard link" else "access control entry", error)
                        self.assertTrue(call("grai_submit", reject=True, **other)["error"].startswith(
                            "Invalid ~/.grai/workers.json: "))
                        call("grai_tasks", reject=True, generating=True, compact=True, direct=True, workers=1,
                             host="claude", model="claude-haiku-5-5")
                        self.assertEqual(call("get_symbol", symbol=TOTAL)["results"][0]["derived_summary"], SUMMARY)
                        self.assertTrue(call("outline")["results"])
                        self.assertEqual(status["enrichment"]["completed"], 2)
                    finally:
                        subprocess.run(["/bin/chmod", "-N", state], check=True, timeout=10)
                        (self.home / "linked.json").unlink(missing_ok=True)
                        policy.unlink()
            policy.write_text(valid)
            policy.chmod(0o600)
            families = call("index_status")["worker_policy"]["families"]
            self.assertEqual([(f["host"], f["source"]) for f in families],
                             [("codex", "built-in"), ("claude", "built-in"), ("other", "user")])
            self.assertEqual(call("grai_submit", **other)["accepted"], 1)
            row, = call("get_symbol", symbol=RATE)["results"]
            self.assertEqual((row["provenance"]["host"], row["provenance"]["model"]), ("other", "local-mini-2"))

    def test_pending_tasks_are_bounded_and_grounded_in_source(self):
        with self.server() as call:
            self.assertEqual(call("index_status")["enrichment"],
                             dict(eligible=6, pending=6, completed=0, links=0, parallelism=5, opted_out=0))
            page = call("grai_tasks")
            self.assertEqual(len(page["tasks"]), 5)
            self.assertTrue(page["truncated"])
            for limit in (0, 26):
                call("grai_tasks", limit=limit, reject=True)
            task, = call("grai_tasks", symbol=TOTAL)["tasks"]
            self.assertEqual(call("grai_tasks", symbol=task["id"], file=FILE)["tasks"], [task])
            self.assertFalse(call("grai_tasks", symbol=TOTAL, file="src/Extra.java")["tasks"])
            self.assertEqual(task["source_sha256"], sha256(self.source.read_bytes()).hexdigest())
            self.assertFalse(task["source_truncated"])
            self.assertEqual(task["source"].encode(), self.source.read_bytes()[task["start_byte"]:task["end_byte"]])
            self.assertEqual((task["file"], task["start_line"], task["end_line"]), (FILE, 4, 4))
            link, = task["links"]
            self.assertEqual((link["target"], link["line"], link["start_byte"]),
                             (RATE, 4, SOURCE.encode().index(b"rate()")))
            self.assertEqual(link["site_id"], f's{link["start_byte"] - task["start_byte"]}')

    def test_rejected_batch_never_commits_a_valid_prefix(self):
        with self.server() as call:
            before = self.artifacts()
            batch = self.batch(call, DUE, TOTAL)
            first, last = batch["items"]
            call("grai_tasks", scoped=False, reject=True)
            call("grai_submit", scoped=False, reject=True, **batch)
            call("grai_submit", reject=True, **{k: v for k, v in batch.items() if k != "confirm"})
            for field, value in [("project_id", "0" * 32), ("confirm", False), ("host", "other"),
                                 ("snapshot", "0" * 64), ("model", ""), ("items", [first, first]),
                                 ("batch", "0" * 64), ("language", "xx"), ("items", [first])]:
                with self.subTest(field=field):
                    call("grai_submit", reject=True, **{**batch, field: value})
            for patch in [dict(id=first["id"]), dict(fingerprint="0" * 64), dict(summary="extra"),
                          dict(facts=[]), dict(facts=[dict(text=REASON)]),
                          dict(purpose={"text": "No proof."}), dict(purpose={"text": "Bad.", "lines": [1]}),
                          dict(unknown=['token = "abcdefgh"']), dict(facts=[dict(text=REASON, sites=["s0"])]),
                          dict(facts=[dict(text=REASON, lines=[4], extra=True)]),
                          dict(facts=[dict(text=REASON, lines=[4, 4])]), dict(facts=[dict(text=REASON, lines=[])]),
                          dict(facts=[dict(text="a\nb", lines=[4])]), dict(facts=[dict(text="x" * 301, lines=[4])])]:
                with self.subTest(patch=patch):
                    call("grai_submit", reject=True, **dict(batch, items=[first, {**last, **patch}]))
            self.assertEqual(self.artifacts(), before)
            self.assertEqual(call("index_status")["enrichment"]["completed"], 0)

    def test_large_graph_bytes_survive_enrichment_and_restart(self):
        # Keep the graph large enough for compression without a large filesystem fixture.
        self.source.write_text(SOURCE.replace("return rate();", "return new Invoice().rate();"))
        self.source.with_name("Work.java").write_text(
            "package demo; class Work { int v; void many() {\n" + "v++;\n" * 6500 + "} }\n")

        def graph():
            with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                return db.execute("SELECT graph FROM snapshots WHERE slot=0").fetchone()[0]

        with self.server() as call:
            original = graph()
            self.assertTrue(original.startswith(b"GRAI-LZ4-1"))
            batch = self.batch(call, TOTAL)
            self.assertEqual(call("grai_submit", **batch)["accepted"], 1)
            self.assertEqual(graph(), original)
        with self.server(readonly=True) as call:
            symbol, = call("get_symbol", symbol=TOTAL)["results"]
            self.assertEqual(symbol["derived_summary"], SUMMARY)
            edges = call("get_calls", symbol=TOTAL, direction="out")["results"]
            self.assertEqual([edge["derived_rationale"] for edge in edges], [REASON, REASON])
            self.assertEqual([edge["operation"] for edge in edges], ["CONSTRUCT", "CALL"])
            self.assertFalse(call("grai_tasks", symbol=TOTAL)["tasks"])
            self.assertEqual(call("index_status")["enrichment"]["completed"], 1)

    def test_compact_card_keeps_prose_and_explained_edges_separate_from_verification(self):
        with self.server() as call:
            self.assertFalse(self.evidence.exists())
            pending = self.card.read_text()
            self.assertIn("\n- `total()`\n- `rate()`\n", pending)
            self.assertNotIn(" -> ", pending)
            packet = self.batch(call, "demo.Invoice", TOTAL)
            overview = "Calculates the invoice amount and payment deadline."
            packet["items"][0]["facts"][0]["text"] = overview
            call("grai_submit", **packet)
            card = self.card.read_text()
            body, footer = card.rstrip().rsplit("\n", 1)
            # The trailer names only the source, so a description change touches its own lines.
            self.assertEqual(footer, f"<!-- grai-md/3 {sha256(self.source.read_bytes()).hexdigest()[:12]} -->")
            self.assertEqual(body.splitlines(), [
                "# `demo.Invoice` class", overview, "- `due()`", f"- `total()` — {SUMMARY}",
                f"  - `total` -> `Invoice.rate()` — {REASON}", "- `rate()`"])
            for text in (overview, SUMMARY, REASON):
                self.assertEqual(body.count(text), 1)
            for term in ("\nCalls ", "AI evidence", "Input fingerprint", "Referenced by", "[static]",
                         "Host", "Model", "resolved", "gpt-6-luna", "SHA-256", "<!--"):
                self.assertNotIn(term, body)
            before = self.artifacts()
            self.assertEqual(call("grai_index", confirm=True)["maps_written"], 0)
            self.assertEqual(self.artifacts(), before)

    def test_constructor_targets_keep_nested_types_apart_and_descriptions_stay_plain(self):
        self.source.write_text("""package demo;
class Invoice {
    static class A { static class Key { Key(int n) {} } }
    static class B { static class Key { Key(int n) {} } }
    void run() { new A.Key(1); new B.Key(2); }
}
""")
        with self.server() as call:
            packet = self.batch(call, "demo.Invoice", "demo.Invoice#run()")
            # Leading spaces never turn a description into Markdown structure.
            packet["items"][0]["facts"][0]["text"] = "   # Issues invoices."
            call("grai_submit", **packet)
            lines = self.card.read_text().splitlines()
            self.assertEqual(lines[:2], ["# `demo.Invoice` class", "\\# Issues invoices."])
            # A constructor shows its type, so equal explanations of calls to
            # same-named nested types stay two lines.
            for target in ("demo.Invoice.A.Key(int)", "demo.Invoice.B.Key(int)"):
                self.assertIn(f"  - `run` -> `{target}` — {REASON}", lines)

    def test_chain_links_bind_to_spans_after_relocation_recovery_and_rebuild(self):
        chain = SOURCE.replace("return rate();", "return prepare().rate();").replace(
            "int rate()", "Invoice prepare() { return this; }\n    @Test int rate()") + "@interface Test {}\n"
        self.source.write_text(chain)
        prepare = "demo.Invoice#prepare()"
        reason = "Normalizes billing inputs."

        def verify(call):
            edges = call("get_calls", symbol=TOTAL, direction="out")["results"]
            self.assertEqual([(e["target"], e["derived_rationale"]) for e in edges],
                             [(prepare, reason), (RATE, REASON)])
            start = self.source.read_bytes().index(b"prepare().rate()")
            self.assertEqual([e["span"] for e in edges],
                             [[start, start + len(code)] for code in (b"prepare()", b"prepare().rate()")])
            for query, edge in zip(("normalizes", "statutory"), edges):
                hit, = call("locate", mode="behavior", query=query)["results"]
                self.assertEqual(hit["match_target"], edge["target"])
                self.assertEqual([hit["match_site"], hit["match_site_end"]], edge["span"])
            visible, = call("locate", mode="behavior", query="normalizes", include_tests=False)["results"]
            self.assertEqual(visible["match_target"], prepare)
            self.assertFalse(call("locate", mode="behavior", query="statutory", include_tests=False)["results"])
            body = self.card.read_text()
            self.assertIn(f"`Invoice.prepare()` — {reason}", body)
            self.assertIn(f"`Invoice.rate()` — {REASON}", body)

        with self.server() as call:
            task, = call("grai_tasks", symbol=TOTAL)["tasks"]
            inner, outer = task["links"]
            self.assertEqual(inner["start_byte"], outer["start_byte"])
            for link in (inner, outer):
                self.assertEqual(link["site_id"],
                                 f's{link["start_byte"] - task["start_byte"]}_{link["end_byte"] - task["start_byte"]}')
            packet = self.batch(call, TOTAL)
            facts = packet["items"][0]["facts"]
            facts[1]["text"] = reason
            for invalid in (inner["site_id"].split("_")[0], inner["site_id"] + "0", outer["site_id"]):
                facts[1]["sites"] = [invalid]
                call("grai_submit", reject=True, **packet)
            facts[1]["sites"] = [inner["site_id"]]
            self.assertEqual(call("grai_submit", **packet)["enrichment"]["links"], 2)
            verify(call)
            self.source.write_text("// €\n" + chain)
            self.assertEqual(call("grai_index", confirm=True)["enrichment"]["links"], 2)
            verify(call)
        self.db.unlink()
        with self.server() as recovered:
            verify(recovered)
        subprocess.run([BIN, "--repo", self.root, "rebuild"], env=self.env, capture_output=True,
                       cwd=self.home, check=True, timeout=45)
        with self.server(readonly=True) as rebuilt:
            verify(rebuilt)

    def test_repeated_calls_share_one_explanation_and_restore_distinct_sites(self):
        self.source.write_text(SOURCE.replace("return rate();", "return rate() + rate();"))
        summary = "Adds two rate values to calculate total_cost in €."
        with self.server() as call:
            packet = self.batch(call, TOTAL)
            packet["items"][0]["facts"][0]["text"] = summary
            submitted = call("grai_submit", **packet)
            self.assertEqual(submitted["enrichment"]["links"], 2)
            body = self.card.read_text()
            self.assertEqual(body.count(REASON), 1)
            self.assertEqual(body.count("Invoice.rate()"), 1)
            self.assertNotIn(REASON, self.evidence.read_text())
            self.assertNotIn(summary, self.evidence.read_text())
        subprocess.run([BIN, "--repo", self.root, "rebuild"], env=self.env, capture_output=True,
                       cwd=self.home, check=True, timeout=45)
        with self.server(readonly=True) as read:
            row, = read("get_symbol", symbol=TOTAL)["results"]
            self.assertEqual(row["derived_summary"], summary)
            edges = read("get_calls", symbol=TOTAL, direction="out")["results"]
            self.assertEqual([edge["derived_rationale"] for edge in edges], [REASON, REASON])
            self.assertNotEqual(edges[0]["span"], edges[1]["span"])
            self.assertEqual(self.card.read_text(), body)

    def test_submit_retry_restart_and_readonly_mode(self):
        with self.server(watch=True) as call:
            batch = self.batch(call, TOTAL)
            valid = self.batch(call, DUE)
            reply = call("grai_submit", **batch)
            self.assertEqual((reply["snapshot"], reply["accepted"]), (batch["snapshot"], 1))
            self.assertEqual(reply["enrichment"], dict(eligible=6, pending=5, completed=1, links=1, parallelism=5,
                                                       opted_out=0))
            saved = self.artifacts()
            self.assertEqual(call("grai_submit", **batch)["accepted"], 0)
            call("grai_submit", reject=True, **dict(batch, host="claude", model="claude-haiku-5-5"))
            conflict = dict(batch["items"][0], facts=[dict(text="Replacement.", lines=[4])])
            call("grai_submit", reject=True, **dict(batch, items=[conflict]))
            self.assertTrue(call("index_status")["watching"])
            card = self.card.read_text()
            for text in (SUMMARY, REASON):
                self.assertEqual(card.count(text), 1)
            self.assertNotIn("[derived]", card)
            status = call("index_status")["enrichment"]
            self.assertEqual((status["completed"], status["pending"]), (1, 5))
            with closing(sqlite3.connect(self.db)) as db:
                tables = {name for name, in db.execute("SELECT name FROM sqlite_master")}
                self.assertFalse(tables & {"files", "sites", "candidates", "relations", "description_jobs",
                                           "callers", "callees"})
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (2,))
                proof, key = db.execute("SELECT evidence,cache_key FROM descriptions").fetchone()
                self.assertEqual(json.loads(proof)["facts"][0]["lines"], [4])
                self.assertEqual(len(key), 64)
                self.assertEqual(db.execute("SELECT summary FROM descriptions").fetchall(), [(SUMMARY,)])
                self.assertEqual(db.execute("SELECT start_byte, summary FROM link_descriptions").fetchall(),
                                 [(SOURCE.encode().index(b"rate()"), REASON)])
        with self.server(readonly=True) as read:
            self.assertEqual(read("index_status")["enrichment"], reply["enrichment"])
            self.assertFalse(read("grai_tasks", symbol=TOTAL)["tasks"])
            row, = read("get_symbol", symbol=TOTAL)["results"]
            self.assertEqual(row["derived_summary"], SUMMARY)
            self.assertEqual(row["provenance"], dict(kind="derived", host="codex", model="gpt-6-luna",
                                                     fingerprint=batch["items"][0]["fingerprint"]))
            hit, = read("search", query="payable")["results"]
            self.assertEqual((hit["symbol"], hit["basis"]), (TOTAL, "derived_summary"))
            edge, = read("search", query="statutory", kinds=["call"])["results"]
            self.assertEqual((edge["basis"], edge["derived_rationale"]), ("derived_rationale", REASON))
            read("grai_submit", reject=True, **valid)
            self.assertEqual(self.artifacts(), saved)

    def test_approved_analysis_recovers_missing_database_and_host_evidence(self):
        with self.server() as call:
            submitted = call("grai_submit", **self.batch(call, TOTAL))
            original, = call("get_symbol", symbol=TOTAL)["results"]
            card = self.card.read_bytes()
            self.assertEqual(self.backup.stat().st_mode & 0o077, 0)
            receipt = json.loads(self.receipt.read_text())
            self.assertEqual(receipt["backup_v2"]["base"], sha256(self.backup.read_bytes()).hexdigest())
            self.assertEqual(receipt["db"], sha256(self.db.read_bytes()).hexdigest())
            self.assertFalse(list(self.root.rglob("descriptions.json")))
            # The group save appended its description to the log only.
            self.assertIn(SUMMARY.encode(), self.log.read_bytes())
            self.assertNotIn(SUMMARY.encode(), self.backup.read_bytes())
            self.assertFalse(list(self.root.rglob("descriptions.log")))
        self.db.unlink()
        with self.server(readonly=True) as read:
            self.assertFalse(read("index_status")["indexed"])
            read("get_symbol", symbol=TOTAL, reject=True)
        self.assertFalse(self.db.exists())
        with self.server() as call:
            self.assertEqual(call("index_status")["enrichment"], submitted["enrichment"])
            self.assertFalse(call("grai_tasks", symbol=TOTAL)["tasks"])
            restored, = call("get_symbol", symbol=TOTAL)["results"]
            self.assertEqual(restored["derived_summary"], SUMMARY)
            self.assertEqual(restored["provenance"], original["provenance"])
            hit, = call("search", query="payable")["results"]
            self.assertEqual((hit["symbol"], hit["basis"]), (TOTAL, "derived_summary"))
            edge, = call("search", query="statutory", kinds=["call"])["results"]
            self.assertEqual(edge["derived_rationale"], REASON)
            self.assertEqual(self.card.read_bytes(), card)

    def test_recovery_never_replays_changed_method_claims(self):
        with self.server() as call:
            call("grai_submit", **self.batch(call, TOTAL))
        self.db.unlink()
        self.source.write_text(SOURCE.replace("return rate();", "return 0;"), encoding="utf-8")
        with self.server() as call:
            self.assertEqual(call("index_status")["enrichment"]["completed"], 0)
            self.assertTrue(call("grai_tasks", symbol=TOTAL)["tasks"])
            self.assertFalse(call("search", query="payable")["results"])
            self.assertFalse(call("search", query="statutory")["results"])
            self.assertNotIn(SUMMARY, self.card.read_text())

    def test_repair_tampered_backup_only_from_verified_database(self):
        with self.server() as call:
            call("grai_submit", **self.batch(call, TOTAL))
            record = self.log.read_bytes()
            self.assertIn(SUMMARY.encode(), record)
            self.log.write_bytes(record.replace(SUMMARY.encode(), b"Untrusted replacement."))
        with self.server() as call:
            # The restart compacts the backup from the verified database.
            saved = self.backup.read_bytes()
            self.assertIn(SUMMARY.encode(), saved)
            state = json.loads(self.receipt.read_text())["backup_v2"]
            self.assertEqual(state, dict(base=sha256(saved).hexdigest()))
            changed = saved.replace(SUMMARY.encode(), b"Untrusted replacement.")
            self.assertNotEqual(changed, saved)
            self.backup.write_bytes(changed)
            self.db.unlink()
            before = self.artifacts()
            call("grai_analyze", path=str(self.root), confirm=True, reject=True)
            self.assertEqual(self.artifacts(), before)
            self.assertFalse(self.db.exists())

    def test_stale_snapshot_and_incremental_reuse(self):
        with self.server() as call:
            batch = self.batch(call, DUE, TOTAL)
            call("grai_submit", **dict(batch, host="claude", model="claude-haiku-5-5"))
            old = self.batch(call, RATE)
            before = self.artifacts()
            shifted = SOURCE.replace("return 7;", "return 1000;\n    ")
            self.source.write_text(shifted, encoding="utf-8")
            call("grai_submit", reject=True, **old)
            call("grai_tasks", reject=True)
            self.assertEqual(self.artifacts(), before)
            report = call("grai_index", confirm=True)
            self.assertEqual(report["enrichment"]["completed"], 1)
            call("grai_submit", reject=True, **old)
            snapshot, pending = self.tasks(call)
            self.assertNotEqual(snapshot, old["snapshot"])
            self.assertIn(DUE, pending)
            self.assertNotIn(TOTAL, pending)
            edge, = call("get_calls", symbol=TOTAL, direction="out")["results"]
            self.assertEqual((edge["line"], edge["span"][0]), (5, shifted.encode().index(b"rate()")))
            with closing(sqlite3.connect(self.db)) as db:
                proof = json.loads(db.execute("SELECT evidence FROM descriptions").fetchone()[0])
                self.assertEqual(proof["facts"][0]["lines"], [5])
            self.assertEqual((edge["derived_rationale"], edge["provenance"]["host"]), (REASON, "claude"))
            self.source.write_text(shifted.replace("return 12;", "return 14;"), encoding="utf-8")
            self.assertEqual(call("grai_index", confirm=True)["enrichment"]["completed"], 0)
            self.assertIn(TOTAL, self.tasks(call)[1])
            self.assertNotIn(REASON, self.card.read_text())
            self.assertFalse(call("search", query="payable")["results"])

    def test_revoked_watch_disallows_submissions(self):
        with self.server(watch=True) as call:
            batch = self.batch(call, TOTAL)
            subprocess.run([BIN, "--repo", self.root, "unwatch"], env=self.env, capture_output=True,
                           cwd=self.home, check=True, timeout=45)
            self.assertFalse(call("index_status")["watch_approved"])
            before = self.artifacts()
            call("grai_tasks", reject=True)
            call("grai_submit", reject=True, **batch)
            self.assertEqual(self.artifacts(), before)

    def test_renewed_approval_preserves_valid_evidence_after_policy_change(self):
        with self.server(watch=True) as first:
            batch = self.batch(first, TOTAL, DUE)
            first("grai_submit", **batch)
            original = self.card.read_bytes()
            (self.root / ".graiignore").write_text("Extra.java\n")
            paused = first("index_status")
            self.assertTrue(paused["policy_changed"] and not paused["watching"])
            first("grai_index", confirm=True, reject=True)
            self.assertEqual(self.card.read_bytes(), original)
            with self.server(watch=True) as second:
                status = second("index_status")
                self.assertEqual(status["files"], 1)
                self.assertEqual(status["enrichment"]["completed"], 2)
                self.assertEqual(status["enrichment"]["links"], 1)
                self.assertFalse(second("grai_tasks", symbol=TOTAL)["tasks"])
                first("grai_submit", reject=True, **batch)

    def test_a_session_returns_to_exclusions_approved_before_it_started(self):
        ignore = self.root / ".graiignore"
        ignore.write_text("Extra.java\n")
        subprocess.run([BIN, "--repo", self.root, "analyze"], cwd=self.home, env=self.env,
                       check=True, capture_output=True, timeout=45)
        ignore.unlink()
        with self.server(watch=True) as call:
            self.assertEqual(call("index_status")["files"], 2)
            # The checkout remembers the narrower exclusions, so the watcher
            # follows a return to them without a new selection.
            ignore.write_text("Extra.java\n")
            self.assertFalse(call("index_status")["policy_changed"])
            deadline = time.monotonic() + 20
            while call("index_status")["stale"] and time.monotonic() < deadline:
                time.sleep(0.3)
            status = call("index_status")
            self.assertFalse(status["stale"] or status["policy_changed"])
            self.assertTrue(status["watching"])
            self.assertEqual(status["files"], 1)
            self.assertFalse(call("search", query="Extra")["results"])
            # Exclusions never approved here still pause the session.
            ignore.write_text("Other.java\n")
            self.assertTrue(call("index_status")["policy_changed"])

    def test_a_watcher_never_turns_a_private_policy_into_sharing(self):
        policy = self.root / ".grai/.gitignore"
        with self.server(watch=True) as call:
            self.assertEqual(call("index_status")["files"], 2)
            policy.write_text("*\n")
            self.source.write_text(self.source.read_text() + "// saved\n")
            deadline = time.monotonic() + 20
            while call("index_status")["stale"] and time.monotonic() < deadline:
                time.sleep(0.3)
            self.assertFalse(call("index_status")["stale"])
            self.assertEqual(policy.read_text(), "*\n")
        # An explicitly approved sync may share the maps, and says so.
        result = subprocess.run([BIN, "--repo", self.root, "sync"], cwd=self.home, env=self.env,
                                check=True, capture_output=True, text=True, timeout=45)
        self.assertTrue(json.loads(result.stdout)["maps_sharing_enabled"])
        self.assertNotEqual(policy.read_text(), "*\n")

    def test_peer_approval_never_expands_an_existing_selection(self):
        ignore = self.root / ".graiignore"
        ignore.write_text("Extra.java\n")
        with self.server(watch=True) as first:
            self.assertEqual(first("index_status")["files"], 1)
            ignore.unlink()
            self.assertTrue(first("index_status")["policy_changed"])
            with self.server(watch=True) as second:
                self.assertEqual(second("index_status")["files"], 2)
                self.assertTrue(first("index_status")["policy_changed"])
                first("grai_tasks", reject=True)
                first("grai_index", confirm=True, reject=True)
                first("search", query="Extra", reject=True)
                self.assertTrue(second("search", query="Extra")["results"])

    def test_disjoint_batches_survive_another_session_publishing_first(self):
        with self.server() as first, self.server() as second:
            # Prime both query workers before either session updates the same source snapshot.
            for call in (first, second):
                self.assertFalse(call("search", query="payable")["results"])
            batch = self.batch(first, TOTAL)
            other = self.batch(second, DUE)
            other["items"][0]["facts"][0]["text"] = "Returns the payment deadline."
            first("grai_submit", **batch)
            hit, = second("search", query="payable")["results"]
            self.assertEqual(hit["symbol"], TOTAL)
            second("grai_submit", **dict(other, host="claude", model="claude-haiku-5-5"))
            hit, = first("search", query="deadline")["results"]
            self.assertEqual(hit["symbol"], DUE)
            page = first("grai_tasks")
            remaining = page["tasks"]
            self.assertEqual(len(remaining), 4)
            first("grai_submit", **dict(batch, batch=page["batch"], items=[item(t, "Fixture description.") for t in remaining]))
            self.assertEqual(second("grai_tasks")["tasks"], [])
            self.assertEqual(second("grai_index", confirm=True)["enrichment"],
                             dict(eligible=6, pending=0, completed=6, links=1, parallelism=5, opted_out=0))

    def test_unknown_and_purpose_cli_preview(self):
        def cli(*args, packet=None, code=0):
            proc = subprocess.run([BIN, "--repo", self.root, *args], input=packet, text=True,
                                  env=self.env, capture_output=True, cwd=self.home, timeout=45)
            self.assertEqual(proc.returncode, code, proc.stderr)
            return json.loads(proc.stdout) if code == 0 else proc.stderr
        for command in ("index", "status", "sync"):
            self.check_database(cli(command))
        page = cli("describe", "--file", FILE)
        items = [item(t) for t in page["tasks"]]
        self.assertEqual(len(items), 4)
        items[0].update(facts=[], unknown=["runtime_target"])
        items[1].update(purpose=dict(text="A supported purpose.", lines=[page["tasks"][1]["start_line"]]))
        packet = json.dumps(dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                                 items=items, host="claude", model="claude-haiku-5-5", confirm=True))
        before = self.artifacts()
        cli("describe", "--submit", packet=packet.replace('"facts":', '"facts": [], "facts":', 1), code=2)
        # The CLI enforces the worker policy too, previews included.
        unknown = packet.replace('"claude-haiku-5-5"', '"unknown"')
        for preview in ((), ("--dry-run",)):
            stderr = cli("describe", "--submit", *preview, packet=unknown, code=2)
            self.assertTrue(stderr.startswith("grai: Worker model unknown is not allowed for host claude"), stderr)
        self.assertEqual(self.artifacts(), before)
        self.assertEqual(cli("describe", "--submit", "--dry-run", packet=packet)["would_accept"], 4)
        self.assertEqual(self.artifacts(), before)
        self.assertEqual(cli("describe", "--submit", packet=packet)["accepted"], 4)
        self.assertEqual(cli("describe", "--submit", packet=packet)["accepted"], 0)
        card = self.card.read_text()
        self.assertIn("A supported purpose.", card)
        self.assertNotIn("runtime_target", card)
        self.assertIn("runtime_target", self.evidence.read_text())
        self.assertEqual(cli("describe", "--file", FILE)["tasks"], [])

    def test_batch_verifies_omitted_cards_and_keeps_directory_links(self):
        (self.root / "Top.java").write_text(
            "package demo; class Top { int price() { return new Invoice().total(); } }\n")
        with self.server() as call:
            batch = self.batch(call, TOTAL, DUE)
            mirror = self.root / ".grai"
            untouched = [mirror / "src/src/Extra.java.grai", mirror / "index/src/_index.grai",
                         mirror / "src/Top.java.grai"]
            for path in untouched:
                saved = path.read_bytes()
                for edit in (None, b"Local changes\n"):
                    if edit is None:
                        path.unlink()
                    else:
                        path.write_bytes(edit)
                    before = self.artifacts()
                    call("grai_submit", reject=True, **batch)
                    self.assertEqual(self.artifacts(), before)
                    path.write_bytes(saved)
            before = self.artifacts()
            submitted = call("grai_submit", **batch)
            self.assertEqual(submitted["maps_written"], 2)
            after = self.artifacts()
            self.assertEqual(before.keys() | {self.evidence, self.log}, after.keys())
            changed = {p for p in before if p.suffix == ".grai" and before[p] != after[p]}
            self.assertEqual(changed, {self.card, mirror / "_index.grai"})
            self.assertNotIn("Top", self.card.read_text())
            edge, = call("get_calls", symbol=TOTAL, direction="in")["results"]
            self.assertEqual(edge["caller"], "demo.Top#price()")
            self.assertEqual(call("grai_index", confirm=True)["maps_written"], 0)

    def test_card_conflict_and_altered_database(self):
        with self.server() as call:
            batch = self.batch(call, TOTAL)
            original = self.card.read_bytes()
            self.card.write_text("Local notes\n")
            conflict = self.artifacts()
            call("grai_submit", reject=True, **batch)
            self.assertEqual(self.artifacts(), conflict)
            self.card.write_bytes(original)
            call("grai_submit", **batch)
            pending = self.batch(call, DUE)
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("UPDATE descriptions SET summary='Untrusted replacement'")
                db.commit()
            altered = self.artifacts()
            call("grai_tasks", reject=True)
            call("get_symbol", reject=True, symbol=TOTAL)
            call("grai_submit", reject=True, **pending)
            call("grai_analyze", path=str(self.root), confirm=True, reject=True)
            self.assertEqual(self.artifacts(), altered)

    def test_cli_refreshes_keep_the_watch_grant(self):
        with self.server(watch=True) as call:
            for command in ("analyze", "index", "sync", "rebuild"):
                result = subprocess.run([BIN, "--repo", self.root, command], cwd=self.home, env=self.env,
                                        check=True, capture_output=True, text=True, timeout=45)
                report = json.loads(result.stdout)
                self.assertEqual((report["watching"], report["watch_approved"]), (False, True), command)
                status = call("index_status")
                self.assertEqual((status["watching"], status["watch_approved"]), (True, True), command)
            self.source.write_text(self.source.read_text() + "// saved\n")
            deadline = time.monotonic() + 20
            while call("index_status")["stale"] and time.monotonic() < deadline:
                time.sleep(0.3)
            self.assertFalse(call("index_status")["stale"])

    def test_code_symbols_reach_cards_escaped_and_stay_exact(self):
        text = "Throws when quantity <= 0 and returns List<Order> -> `total`"
        with self.server() as call:
            batch = self.batch(call, TOTAL)
            batch["items"][0]["facts"][0]["text"] = text
            self.assertEqual(call("grai_submit", **batch)["accepted"], 1)
            card = self.card.read_text()
            self.assertIn("Throws when quantity \\<= 0 and returns List\\<Order> -> \\`total\\`\n", card)
            self.assertNotIn(text, card)
            with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                self.assertEqual(db.execute("SELECT summary FROM descriptions").fetchall(), [(text,)])
            symbol, = call("get_symbol", symbol=TOTAL)["results"]
            self.assertEqual(symbol["derived_summary"], text)

    def test_legacy_batch_lists_every_problem_by_item_and_id(self):
        with self.server() as call:
            before = self.artifacts()
            batch = self.batch(call, DUE, TOTAL)
            first, last = batch["items"]
            first["facts"][0]["lines"] = [99]
            last["unknown"] = ["See https://example.com"]
            invalid = call("grai_submit", reject=True, **batch)
            self.assertEqual(invalid["error"], "invalid_submission")
            self.assertEqual([(p["item"], p["id"], p["path"], p["reason"]) for p in invalid["problems"]],
                             [(0, first["id"], "facts[0].lines[0]", "line_outside_declaration"),
                              (1, last["id"], "unknown[0]", "link")])
            self.assertEqual(invalid["problems"][0]["allowed"], dict(lines=[3, 3]))
            self.assertEqual(invalid["problems"][1]["at"], 4)
            self.assertTrue(all(p["message"] for p in invalid["problems"]))
            self.assertNotIn("example.com", json.dumps(invalid))
            self.assertEqual(self.artifacts(), before)
            self.assertEqual(call("index_status")["enrichment"]["completed"], 0)

    def test_cli_dry_run_names_each_invalid_path_with_exit_code_2(self):
        for command in ("index", "sync"):
            subprocess.run([BIN, "--repo", self.root, command], env=self.env, cwd=self.home,
                           check=True, capture_output=True, timeout=45)
        cli = [BIN, "--repo", self.root, "describe"]
        page = json.loads(subprocess.run([*cli, "--file", FILE], env=self.env, cwd=self.home, check=True,
                                         capture_output=True, text=True, timeout=45).stdout)
        items = [item(t) for t in page["tasks"]]
        items[0]["facts"][0]["lines"] = [99]
        items[1]["unknown"] = ["token: abc123def456"]
        packet = json.dumps(dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                                 items=items, host="codex", model="gpt-6-luna", confirm=True))
        result = subprocess.run([*cli, "--submit", "--dry-run"], input=packet, env=self.env, cwd=self.home,
                                capture_output=True, text=True, timeout=45)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("items[0].facts[0].lines[0] line_outside_declaration", result.stderr)
        self.assertIn("items[1].unknown[0] credential at 0", result.stderr)
        self.assertNotIn("abc123", result.stderr)

    def test_description_switches_choose_offered_work_without_new_approval(self):
        sources = {
            "src/Port.java": "package demo;\ninterface Port {\n    int send();\n"
                             "    default int retry() { return send(); }\n}\n",
            "src/Base.java": "package demo;\nabstract class Base {\n    abstract int size();\n"
                             "    native long address();\n    int twice() { return size() * 2; }\n}\n",
            "src/Marker.java": "package demo;\n@interface Marker {\n    String value();\n}\n",
            "src/test/InvoiceTest.java": "package demo;\nclass InvoiceTest {\n"
                                         "    int checksTotal() { return new Invoice().total(); }\n}\n",
        }
        for path, text in sources.items():
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        bodyless = {"demo.Port#send()", "demo.Base#size()", "demo.Base#address()", "demo.Marker#value()"}
        tests = {"demo.InvoiceTest", "demo.InvoiceTest#checksTotal()"}
        test_file = "src/test/InvoiceTest.java"
        test_card = self.root / f".grai/src/{test_file}.grai"
        direct = dict(generating=True, compact=True, direct=True, workers=5, host="codex", model="gpt-6-luna")
        with self.server() as call:
            counts = call("index_status")["enrichment"]
            self.assertEqual((counts["pending"], counts["opted_out"], counts["completed"]), (13, 4, 0))
            self.assertEqual(counts["eligible"], counts["completed"] + counts["pending"])
            offered = {t["signature"] for t in call("grai_tasks", limit=25)["tasks"]}
            self.assertEqual(len(offered), 13)
            self.assertFalse(offered & bodyless)
            self.assertLessEqual(tests, offered)
            everything = {t["signature"]: t for t in call("grai_tasks", limit=25, bodyless=True)["tasks"]}
            self.assertEqual(set(everything), offered | bodyless)
            # A named declaration is offered whatever the switches say.
            send = everything["demo.Port#send()"]
            self.assertEqual(call("grai_tasks", symbol="demo.Port#send()")["tasks"], [send])
            self.assertEqual([t["id"] for t in call("grai_tasks", ids=[send["id"]])["tasks"]], [send["id"]])
            for key in ("tests", "bodyless"):
                self.assertEqual(call("grai_tasks", reject=True, **{key: "yes"})["error"], f"Expected boolean {key}")
            accepted = call("grai_submit", **self.batch(call, "demo.InvoiceTest#checksTotal()"))
            self.assertEqual(accepted["accepted"], 1)
            card = test_card.read_bytes()
            before = call("index_status")
            (self.root / ".grai/config.yaml").write_text(
                '{"version":1,"exclude":[],"descriptions":{"tests":false}}\n', encoding="utf-8")
            after = call("index_status")
            self.assertFalse(after["policy_changed"])
            for key in ("snapshot", "source_snapshot"):
                self.assertEqual(after[key], before[key])
            # The cached status follows the switches at once. Saved work stays completed.
            self.assertEqual(after["enrichment"], dict(before["enrichment"], eligible=12, pending=11, opted_out=5))
            hidden = {t["signature"] for t in call("grai_tasks", limit=25)["tasks"]}
            self.assertFalse(hidden & tests)
            shown = {t["signature"] for t in call("grai_tasks", limit=25, tests=True)["tasks"]}
            self.assertEqual(shown - hidden, {"demo.InvoiceTest"})
            refreshed = call("grai_index", confirm=True)
            self.assertTrue(refreshed["unchanged"])
            self.assertEqual(refreshed["enrichment"], after["enrichment"])
            self.assertEqual(refreshed["estimate"]["declarations"], 11)
            self.assertEqual(call("index_status")["enrichment"], after["enrichment"])
            self.assertEqual(test_card.read_bytes(), card)
            # A direct dispatch follows the setting unless the request overrides it.
            none = call("grai_tasks", file=test_file, **direct)
            self.assertEqual((none["assigned"], none["files_assigned"]), (0, 0))
            run = call("grai_tasks", file=test_file, tests=True, **direct)
            self.assertEqual((run["assigned"], run["files_assigned"]), (1, 1))
            call("grai_tasks", end_batch=run["batch"])
        # Export keeps the published root, whose counts predate the edit.
        def cli(*args, code=0):
            result = subprocess.run([BIN, "--repo", self.root, *args], env=self.env, cwd=self.home,
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, code, result.stderr)
            return json.loads(result.stdout) if code == 0 else result.stderr
        root = (self.root / ".grai/_index.grai").read_bytes()
        self.assertEqual(cli("export", "--markdown")["maps_written"], 0)
        self.assertEqual((self.root / ".grai/_index.grai").read_bytes(), root)
        self.assertEqual(test_card.read_bytes(), card)
        preview = {t["signature"] for t in cli("describe", "--limit", "25")["tasks"]}
        self.assertFalse(preview & (bodyless | tests))
        with_bodyless = {t["signature"] for t in cli("describe", "--limit", "25", "--bodyless", "true")["tasks"]}
        self.assertEqual(with_bodyless - preview, bodyless)
        self.assertIn("demo.InvoiceTest", {t["signature"] for t in cli("describe", "--limit", "25", "--tests", "true")["tasks"]})
        cli("describe", "--tests", "maybe", code=2)
        (self.root / ".grai/config.yaml").write_text(
            '{"version":1,"exclude":[],"descriptions":{"bodyless":"yes"}}\n', encoding="utf-8")
        self.assertIn("Expected descriptions.bodyless to be boolean", cli("status", code=2))

    def test_a_watcher_renews_the_status_hint_after_a_switch_edit(self):
        test = self.root / "src/test/InvoiceTest.java"
        test.parent.mkdir(parents=True)
        test.write_text("package demo;\nclass InvoiceTest {\n    int checksTotal() { return new Invoice().total(); }\n}\n",
                        encoding="utf-8")
        with self.server(watch=True) as call:
            before = call("index_status")
            record = json.loads(self.receipt.read_text())

            def hint():
                return json.loads(self.receipt.read_text())["status_cache"]["summary"]["enrichment"]

            self.assertEqual(hint(), before["enrichment"])
            (self.root / ".grai/config.yaml").write_text(
                '{"version":1,"exclude":[],"descriptions":{"tests":false}}\n', encoding="utf-8")
            after = call("index_status")
            self.assertEqual(after["enrichment"]["opted_out"], before["enrichment"]["opted_out"] + 2)
            # Status never writes. The next poll renews the stored hint, so
            # later reads stop decoding the whole store.
            deadline = time.monotonic() + 20
            while hint() != after["enrichment"] and time.monotonic() < deadline:
                time.sleep(0.3)
            self.assertEqual(hint(), after["enrichment"])
            renewed = json.loads(self.receipt.read_text())
            self.assertEqual((renewed["db"], renewed["snapshot"]), (record["db"], record["snapshot"]))
            status = call("index_status")
            self.assertEqual(status["enrichment"], after["enrichment"])
            self.assertEqual((status["stale"], status["watch_error"]), (False, False))

    def test_an_override_offers_tasks_without_changing_the_reported_counts(self):
        test = self.root / "src/test/InvoiceTest.java"
        test.parent.mkdir(parents=True)
        test.write_text("package demo;\nclass InvoiceTest {\n    int checksTotal() { return new Invoice().total(); }\n}\n",
                        encoding="utf-8")
        tests = {"demo.InvoiceTest", "demo.InvoiceTest#checksTotal()"}
        with self.server() as call:
            (self.root / ".grai/config.yaml").write_text(
                '{"version":1,"exclude":[],"descriptions":{"tests":false}}\n', encoding="utf-8")
            counts = call("index_status")["enrichment"]
            self.assertEqual(counts["opted_out"], 2)
            default = call("grai_tasks", limit=25)
            override = call("grai_tasks", limit=25, tests=True)
            self.assertFalse(tests & {t["signature"] for t in default["tasks"]})
            self.assertLessEqual(tests, {t["signature"] for t in override["tasks"]})
            # Both pages report the configured counts, so pending never
            # includes the work that only the override offers.
            self.assertEqual(default["enrichment"], counts)
            self.assertEqual(override["enrichment"], counts)
            self.assertEqual(counts["pending"], len(default["tasks"]))

    def test_group_saves_append_records_and_sync_compacts(self):
        due = "Returns the due day."
        with self.server() as call:
            base = self.backup.read_bytes()
            call("grai_submit", **self.batch(call, TOTAL))
            batch = self.batch(call, DUE)
            batch["items"][0]["facts"][0]["text"] = due
            call("grai_submit", **batch)
            self.assertEqual(self.backup.read_bytes(), base)
            log = self.log.read_bytes()
            first, second = log.splitlines(keepends=True)
            state = json.loads(self.receipt.read_text())["backup_v2"]
            self.assertEqual(json.loads(first)["prev"], state["base"])
            self.assertEqual(json.loads(second)["prev"], sha256(first).hexdigest())
            self.assertEqual((state["log_len"], state["head"]), (len(log), sha256(second).hexdigest()))
            summaries = [d["summary"] for d in saved_descriptions(self.db, self.receipt).values()]
            self.assertCountEqual(summaries, [SUMMARY, due])
            # A full publication starts a new copy that holds both.
            self.source.with_name("Extra.java").write_text(
                "package demo; class Extra { void run() { } }\n", encoding="utf-8")
            call("grai_analyze", path=str(self.root), confirm=True)
            state = json.loads(self.receipt.read_text())["backup_v2"]
            self.assertEqual(state, dict(base=sha256(self.backup.read_bytes()).hexdigest()))
            saved = json.loads(self.backup.read_bytes())["descriptions"]
            self.assertCountEqual([d["summary"] for d in saved.values()], summaries)

    def test_shared_descriptions_keep_provenance_without_the_writers_policy(self):
        # Only the writer's private policy admits host other. A reader imports
        # the shared cards with that provenance whatever its own policy is.
        state = self.home / ".grai"
        state.mkdir(mode=0o700)
        policy = state / "workers.json"
        policy.write_text(json.dumps(dict(version=1, families=[dict(
            host="other", name="Local Mini", pattern="^local-mini-(?P<major>[0-9]+)$", minimum="2",
            example="local-mini-2")])))
        policy.chmod(0o600)
        with self.server() as call:
            saved = call("grai_submit", **dict(self.batch(call, TOTAL), host="other", model="local-mini-3"))
            self.assertEqual(saved["accepted"], 1)
        policy.unlink()
        reader = self.home / "reader"
        reader.mkdir(mode=0o700)
        copy = reader / "Java project"
        shutil.copytree(self.root, copy)

        def cli(*args, packet=None, code=0):
            proc = subprocess.run([BIN, "--repo", copy, *args], input=packet, text=True, capture_output=True,
                                  env=dict(self.env, HOME=str(reader)), cwd=reader, timeout=45)
            self.assertEqual(proc.returncode, code, proc.stderr)
            return json.loads(proc.stdout) if code == 0 else proc.stderr
        cli("index")
        status = cli("status")
        self.assertEqual(status["enrichment"]["completed"], 1)
        self.assertEqual([f["source"] for f in status["worker_policy"]["families"]], ["built-in", "built-in"])
        row, = cli("query", "get_symbol", json.dumps(dict(symbol=TOTAL)))["results"]
        self.assertEqual(row["derived_summary"], SUMMARY)
        self.assertEqual((row["provenance"]["host"], row["provenance"]["model"]), ("other", "local-mini-3"))
        # The reader's own policy still refuses new descriptions from host other.
        page = cli("describe", "--file", FILE)
        packet = json.dumps(dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                                 items=[item(t) for t in page["tasks"]], host="other", model="local-mini-3",
                                 confirm=True))
        stderr = cli("describe", "--submit", packet=packet, code=2)
        self.assertTrue(stderr.startswith("grai: Worker model local-mini-3 is not allowed for host other"), stderr)

    def test_policy_refusals_exit_2_whatever_the_model_or_family_says(self):
        def cli(*args, packet=None, code=0):
            proc = subprocess.run([BIN, "--repo", self.root, *args], input=packet, text=True,
                                  env=self.env, capture_output=True, cwd=self.home, timeout=45)
            self.assertEqual(proc.returncode, code, proc.stderr)
            return json.loads(proc.stdout) if code == 0 else proc.stderr

        def packet(host, model):
            return json.dumps(dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                                   items=[item(t) for t in page["tasks"]], host=host, model=model, confirm=True))
        self.check_database(cli("index"))
        page = cli("describe", "--file", FILE)
        before = self.artifacts()
        # Words that mean an integrity problem or a limit elsewhere change nothing here.
        for model in ("conflict-1", "digest-mini", "budget-mini"):
            stderr = cli("describe", "--submit", "--dry-run", packet=packet("claude", model), code=2)
            self.assertTrue(stderr.startswith(f"grai: Worker model {model} is not allowed"), stderr)
        state = self.home / ".grai"
        state.chmod(0o700)
        policy = state / "workers.json"
        families = [dict(host="other", name="Budget Mini", pattern="^budget-mini-(?P<major>[0-9]+)$", minimum="2",
                         example="budget-mini-2"),
                    # A pattern may spell out a provider's version suffix.
                    dict(host="other", name="Bedrock Llama", pattern="^meta\\.llama4-scout-17b-instruct-v1:0$",
                         example="meta.llama4-scout-17b-instruct-v1:0")]
        policy.write_text(json.dumps(dict(version=1, families=families)))
        policy.chmod(0o600)
        self.assertEqual([f["source"] for f in cli("doctor")["worker_policy"]["families"]],
                         ["built-in", "built-in", "user", "user"])
        stderr = cli("describe", "--submit", "--dry-run", packet=packet("other", "budget-mini-1"), code=2)
        self.assertIn("Allowed: Budget Mini 2 or newer", stderr)
        for model in ("budget-mini-2", "meta.llama4-scout-17b-instruct-v1:0"):
            self.assertEqual(cli("describe", "--submit", "--dry-run", packet=packet("other", model))["would_accept"],
                             len(page["tasks"]))
        self.assertEqual(self.artifacts(), before)

    def test_a_paused_selection_still_reports_the_worker_policy(self):
        with self.server(watch=True) as call:
            (self.root / ".graiignore").write_text("Extra.java\n")
            paused = call("index_status")
            self.assertTrue(paused["policy_changed"])
            self.assertEqual([f["host"] for f in paused["worker_policy"]["families"]], ["codex", "claude"])


def saved_descriptions(db, receipt):
    """The private description copy, merged with the log records that the receipt pins."""
    state = json.loads(receipt.read_text())["backup_v2"]
    descriptions = json.loads(db.with_name("descriptions.json").read_bytes())["descriptions"]
    log = db.with_name("descriptions.log").read_bytes()[:state["log_len"]] if state.get("log_len") else b""
    for line in log.splitlines():
        descriptions.update(json.loads(line)["descriptions"])
    return descriptions


if __name__ == "__main__":
    unittest.main(verbosity=2)
