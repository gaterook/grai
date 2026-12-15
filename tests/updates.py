#!/usr/bin/env python3
"""Exercise publication, authorization, Git transitions and active MCP sessions on disk."""

import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
import unittest
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/grai"
FILE = "src/main/java/shop/Basket.java"
CARD = ".grai/src/" + FILE + ".grai"


class Updates(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="updates-", dir=ROOT / "target")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.project = self.base / "Java demo"
        shutil.copytree(ROOT / "examples/shop/src", self.project / "src")
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.env = dict(HOME=str(self.home), TMPDIR=str(self.base), PATH=os.environ["PATH"],
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LANG="en_US.UTF-8")
        self.args = [BIN, "--repo", self.project]
        self.source = self.project / FILE
        self.card = self.project / CARD
        self.maps = self.project / ".grai"
        self.state = self.home / ".grai"

    def run_cli(self, *args, fail=False):
        r = subprocess.run([*self.args, *args], env=self.env, capture_output=True, text=True, timeout=45)
        if fail:
            self.assertNotEqual(r.returncode, 0, r.stdout)
            return r.stderr or r.stdout
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test",
             "-c", "user.email=test@example.invalid", *args],
            cwd=self.project, env=self.env, text=True, timeout=10)

    def server(self, *flags):
        p = subprocess.Popen([*self.args, "serve", *flags], env=self.env, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        def stop():
            p.stdin.close()
            try:
                self.assertEqual(p.wait(timeout=10), 0)
            finally:
                p.stdout.close()
                if p.poll() is None:
                    p.kill()
                    p.wait()
        self.addCleanup(stop)

        def rpc(method, params, notify=False):
            req = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                req["id"] = 1
            p.stdin.write(json.dumps(req) + "\n")
            p.stdin.flush()
            if notify:
                return
            self.assertTrue(select.select([p.stdout], [], [], 30)[0], "MCP timeout")
            response = json.loads(p.stdout.readline())
            return response.get("result", response.get("error"))

        def call(tool, **args):
            return rpc("tools/call", {"name": tool, "arguments": args})["structuredContent"]
        return call, rpc

    def test_git_checkout_dirty_file_and_rename(self):
        self.git("init", "-q", "-b", "initial")
        self.git("add", ".")
        self.git("commit", "-qm", "Initial fixture")
        initial = self.run_cli("index")
        self.assertEqual(self.git("status", "--porcelain"), "?? .grai/\n")
        self.git("add", ".grai")
        self.git("commit", "-qm", "Track source maps")
        self.assertEqual(self.git("status", "--porcelain"), "")
        before = self.card.stat().st_mtime_ns
        stable = self.run_cli("sync")
        self.assertEqual(stable["maps_written"], 0)
        self.assertEqual(before, self.card.stat().st_mtime_ns)
        self.git("switch", "-qc", "feature")
        old = self.source.stat()
        self.source.write_bytes(self.source.read_bytes().replace(b"void buy", b"void pay"))
        os.utime(self.source, ns=(old.st_atime_ns, old.st_mtime_ns))
        self.assertEqual(self.run_cli("status")["changes"]["modified"], 1)
        self.run_cli("check", fail=True)
        self.assertIn("source_changed", self.run_cli("query", "outline", fail=True))
        change = self.run_cli("sync")
        self.assertEqual(change["previous"], initial["snapshot"])
        self.assertIn("- `pay(Order)`", self.card.read_text())
        # Git can reuse its cached stat for the deliberately identical size and
        # mtime above. Give the separate checkout test a normal saved edit.
        os.utime(self.source, None)
        self.git("add", FILE, ".grai/src")
        self.assertIn("void pay", self.git("show", ":" + FILE))
        self.git("commit", "-qm", "Rename operation")
        self.assertTrue(self.run_cli("sync")["unchanged"])
        self.git("switch", "-q", "initial")
        self.assertEqual(self.run_cli("sync")["snapshot"], initial["snapshot"])
        self.assertIn("- `buy(Order)`", self.card.read_text())
        new_path = self.project / "module # [1] /Basket.java"
        new_path.parent.mkdir()
        self.source.rename(new_path)
        self.assertEqual(self.run_cli("sync")["changes"], {"added": 1, "modified": 0, "removed": 1})
        changed = self.project / ".grai/src/module # [1] /Basket.java.grai"
        self.assertFalse(self.card.exists())
        self.assertTrue(changed.exists())
        for index in (self.project / ".grai").rglob("_index.grai"):
            for url in re.findall(r"\]\(([^)]+)\)", index.read_text()):
                self.assertTrue((index.parent / unquote(url)).is_file(), url)
        new_path.unlink()
        self.assertGreater(self.run_cli("sync")["maps_removed"], 0)
        self.assertFalse(changed.exists())
        self.assertEqual(self.run_cli("check")["files"], 4)
        self.assertFalse(list((self.project / "src").rglob("*.grai")))

    def test_watch_approval_changes_and_revocation(self):
        call, rpc = self.server("--setup", "--watch")
        self.assertIn("2026-07-28", rpc("server/discover", {})["supportedVersions"])
        self.assertEqual(rpc("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "bad"}})["code"], -32022)
        rpc("tools/call", {"name": "grai_index", "arguments": {"confirm": True}}, notify=True)
        self.assertIn("error", call("grai_index", confirm=False))
        self.assertIn("error", call("grai_index", confirm=True, repo="/"))
        self.assertFalse(call("index_status")["indexed"])
        self.assertFalse(self.maps.exists() or self.state.exists())
        self.assertTrue(call("grai_index", confirm=True)["watching"])
        self.source.write_bytes(self.source.read_bytes().replace(b"void buy", b"void pay"))
        deadline = time.monotonic() + 20
        while "- `pay(Order)`" not in self.card.read_text() and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertIn("- `pay(Order)`", self.card.read_text())
        self.assertFalse(call("index_status")["stale"])
        (self.project / ".graiignore").write_text(FILE + "\n")
        time.sleep(5.7)
        status = call("index_status")
        self.assertTrue(status["stale"] and status["policy_changed"] and not status["watching"])
        self.assertTrue(self.card.exists())
        self.assertIn("error", call("outline"))
        self.assertIsNone(call("grai_index", confirm=True)["previous"])
        self.assertFalse(self.card.exists())
        # A CLI refresh keeps the server's watch grant. Only unwatch revokes it.
        report = self.run_cli("index")
        self.assertEqual((report["watching"], report["watch_approved"]), (False, True))
        self.assertTrue(call("index_status")["watching"])
        self.assertTrue(self.run_cli("unwatch")["revoked"])
        self.assertFalse(call("index_status")["watching"])

    def test_exclusions_and_private_inputs(self):
        (self.project / "src/.gitignore").write_text("Ignored.java\n")
        (self.project / ".graiignore").write_text("Excluded.java\n")
        for f in ["src/Ignored.java", "Excluded.java", "keys/Unsafe.java", "target/Generated.java"]:
            path = self.project / f
            path.parent.mkdir(exist_ok=True)
            path.write_text("class Omitted {}")
        (self.project / "Secret.java").write_text('class Private { String password = "fixtureValue"; }')
        (self.project / "Large.java").write_bytes(b"x" * (2 * 1024 * 1024 + 1))
        outside = self.base / "Outside.java"
        outside.write_text("class CannotRead {}")
        (self.project / "Linked.java").symlink_to(outside)
        os.link(outside, self.project / "Hard.java")
        result = self.run_cli("init")
        self.assertEqual((result["files"], result["skipped"]), (5, 4))
        self.assertIn("some_files_skipped", result["limitations"])
        database = Path(result["database_path"])
        self.assertTrue(database.is_relative_to(self.state / "db"))
        data = database.read_bytes()
        for name in (b"fixtureValue", b"CannotRead", b"Omitted"):
            self.assertNotIn(name, data)
        self.assertEqual(len(list((self.project / ".grai/src").rglob("*.grai"))), 5)
        self.assertEqual(database.stat().st_mode & 0o777, 0o600)
        (self.project / "Large.java").unlink()
        self.assertTrue(self.run_cli("status")["stale"])
        self.assertIsNone(self.run_cli("sync")["previous"])

    def test_conflict_lock_integrity_and_recovery(self):
        database = Path(self.run_cli("index")["database_path"])
        self.assertTrue(database.resolve().is_relative_to(self.state / "db"))
        with (self.project / ".grai/write.lock").open("r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("in progress", self.run_cli("index", fail=True))
        generated = self.card.read_bytes()
        self.card.write_text("Handwritten\n")
        self.assertIn("conflict", self.run_cli("export", "--markdown", "--dry-run", fail=True))
        self.assertFalse((self.maps / "conflicts").exists())
        self.assertIn("conflict", self.run_cli("export", "--markdown", fail=True))
        proposed, = (self.maps / "conflicts").glob("*.md")
        self.assertEqual(proposed.read_bytes(), generated)
        proposed.write_bytes(b"New notes")
        self.run_cli("export", "--markdown", fail=True)
        self.assertEqual(proposed.read_bytes(), b"New notes")
        # Sync holds the edited card instead of stopping the project.
        held, = self.run_cli("sync")["held_cards"]["cards"]
        self.assertEqual((held["path"], held["reason"], held["detail"]), (CARD, "unverified", "Missing map footer"))
        self.assertIn("conflict", self.run_cli("check", fail=True))
        self.assertEqual(self.card.read_text(), "Handwritten\n")
        self.card.rename(self.base / "keep.md")
        self.assertEqual(self.run_cli("sync")["maps_written"], 1)
        call, _ = self.server()
        self.assertIn("results", call("outline"))
        database.write_bytes(b"untrusted database")
        self.assertIn("error", call("outline"))
        self.assertIn("error", call("grai_index", confirm=True))
        self.assertFalse(self.run_cli("status")["indexed"])
        self.run_cli("index", fail=True)
        self.run_cli("rebuild")
        self.assertTrue(self.run_cli("check")["indexed"])
        copy = self.base / "replacement"
        shutil.copytree(self.project, copy)
        self.project.rename(self.base / "old")
        copy.rename(self.project)
        self.assertIn("error", call("outline"))
        self.assertFalse(self.run_cli("status")["indexed"])

    def test_recover_interrupted_publication_before_and_after_database_switch(self):
        database = Path(self.run_cli("index")["database_path"])
        self.assertTrue(database.resolve().is_relative_to(self.state / "db"))
        state = self.state / f"{database.parent.name}.json"
        prior = json.loads(state.read_text())
        original = database.read_bytes()
        root = self.project / ".grai/_index.grai"
        old_index = root.read_bytes()
        self.source.write_text(self.source.read_text().replace("order == null", "null == order"))
        new = self.run_cli("sync")
        pending = json.loads(state.read_text())
        self.assertNotEqual(prior["db"], pending["db"])
        # Simulate a crash after the SQLite rename and before the root index.
        root.write_bytes(old_index)
        state.write_text(json.dumps(dict(prior, pending=pending)))
        self.assertIn("interrupted", self.run_cli("check", fail=True))
        self.run_cli("sync")
        self.assertEqual(self.run_cli("check")["snapshot"], new["snapshot"])
        # Simulate an earlier crash. A human edit still cannot be adopted.
        database.write_bytes(original)
        root.write_bytes(old_index)
        state.write_text(json.dumps(dict(prior, pending=pending)))
        self.source.write_text(self.source.read_text() + "// next change\n")
        self.card.write_text("New notes")
        held, = self.run_cli("sync")["held_cards"]["cards"]
        self.assertEqual((held["path"], held["detail"]), (CARD, "Missing map footer"))
        self.assertIn("conflict", self.run_cli("check", fail=True))
        self.assertEqual(self.card.read_text(), "New notes")
        self.card.rename(self.base / "kept.md")
        self.assertEqual(self.run_cli("sync")["maps_written"], 1)
        self.assertFalse(self.run_cli("check")["stale"])

    def test_a_session_request_finishes_an_interrupted_publication(self):
        database = Path(self.run_cli("index")["database_path"])
        state = self.state / f"{database.parent.name}.json"
        prior = json.loads(state.read_text())
        root = self.project / ".grai/_index.grai"
        old_index = root.read_bytes()
        self.source.write_text(self.source.read_text().replace("order == null", "null == order"))
        new = self.run_cli("sync")
        pending = json.loads(state.read_text())
        # Simulate a full disk after the SQLite rename and before the root index.
        root.write_bytes(old_index)
        state.write_text(json.dumps(dict(prior, pending=pending)))
        # A check only reports the interrupted publication.
        self.assertIn("interrupted", self.run_cli("check", fail=True))
        self.assertIn("pending", json.loads(state.read_text()))
        # The next request of a session finishes it without a manual sync.
        status = self.run_cli("query", "index_status")
        self.assertEqual((status["snapshot"], status["stale"]), (new["snapshot"], False))
        self.assertNotIn("pending", json.loads(state.read_text()))
        self.assertEqual(root.read_bytes(), old_index)
        self.assertFalse(self.run_cli("check")["stale"])

    def test_compact_map_keeps_explicit_overloads_and_leaves_unexplained_calls_to_the_graph(self):
        (self.project / "Inventory.java").write_text("""class Inventory {
    static final int LIMIT = 4;
    Inventory() {}
    void load() { load(1); load(2); sync(); flush(); close(); System.gc(); }
    void load(int n) {}
    void sync() {}
    void flush() {}
    void close() {}
    Runnable callback = () -> {};
    record Entry(int value) { int read() { return value; } }
    int size() { return LIMIT; }
}
""")
        self.run_cli("index")
        card = (self.maps / "src/Inventory.java.grai").read_text()
        # Types are separated by blank lines. A card lists no unexplained call:
        # the source shows it and get_calls returns every one.
        self.assertEqual(card.split("\n<!-- grai-md/3 ")[0].split("\n\n"), [
            "# `Inventory` class\n- `Inventory()`\n- `load()`\n"
            "- `load(int)`\n- `sync()`\n- `flush()`\n- `close()`\n- `size()`",
            "# `Inventory.Entry` record\n- `read()`\n",
        ])
        self.assertNotIn(" -> ", card)
        for detail in ("LIMIT", "lambda", "callback", "System", "gc()", "value()",
                       "Referenced by", "Candidate", "Field and type dependencies", "resolved", "[static]"):
            self.assertNotIn(detail, card)
        calls = self.run_cli("query", "get_calls", json.dumps(
            {"symbol": "Inventory#load()", "direction": "out", "max_tokens": 8000}))["results"]
        self.assertEqual([edge["target"] for edge in calls if edge["resolution"] == "resolved"],
                         ["Inventory#load(int)", "Inventory#load(int)", "Inventory#sync()",
                          "Inventory#flush()", "Inventory#close()"])

    def test_compact_map_keeps_a_type_name_qualified_when_the_card_declares_another(self):
        (self.project / "Calendar.java").write_text("""class Calendar {
    record Date(int day) {}
    void plan(java.util.Date when) {}
}
""")
        self.run_cli("index")
        card = (self.maps / "src/Calendar.java.grai").read_text()
        self.assertEqual(card.split("\n<!-- grai-md/3 ")[0],
                         "# `Calendar` class\n- `plan(java.util.Date)`\n\n# `Calendar.Date` record\n")

    def test_compact_headings_name_every_kind_and_project_supertype(self):
        (self.project / "src/main/java/shop/Kinds.java").write_text("""package shop;
interface Named {}
interface Priced extends Named, OrderManager {}
abstract class Base implements Named {}
final class Item extends Base implements Priced, Comparable<Item> {
    public int compareTo(Item other) { return 0; }
    public void addOrder(Order order) {}
}
enum Size implements Named { SMALL }
@interface Audited {}
""")
        self.run_cli("index")
        card = self.card.with_name("Kinds.java.grai").read_text()
        # JDK supertypes stay out of headings. Supertypes in other files link to their cards.
        self.assertEqual([line for line in card.splitlines() if line.startswith("#")], [
            "# `shop.Named` interface",
            "# `shop.Priced` interface extends `shop.Named`, [`shop.OrderManager`](OrderManager.java.grai)",
            "# `shop.Base` class implements `shop.Named`",
            "# `shop.Item` class extends `shop.Base` implements `shop.Priced`",
            "# `shop.Size` enum implements `shop.Named`",
            "# `shop.Audited` annotation"])

    def test_compact_map_keeps_unqualified_type_names_apart(self):
        # A default-package type has no dot, yet it clashes with java.util.Date.
        (self.project / "Date.java").write_text(
            "class Date { void of(java.util.Date day) {} void of(Date day) {} }\n")
        self.run_cli("index")
        card = (self.maps / "src/Date.java.grai").read_text()
        self.assertEqual(card.split("\n<!-- grai-md/3 ")[0],
                         "# `Date` class\n- `of(java.util.Date)`\n- `of(Date)`\n")

    def test_profile_export_and_markdown_links(self):
        self.assertEqual(self.run_cli("init", "--dry-run")["files"], 5)
        self.assertFalse(self.maps.exists() or self.state.exists())
        first = self.run_cli("index", "--structure")
        card = self.card.read_text().splitlines()
        self.assertEqual(card[:3], ["# `shop.Basket` class", "- `Basket(OrderManager)`", "- `buy(Order)`"])
        self.assertFalse([line for line in card if " -> " in line])
        ref = self.card.with_name("OrderManager.java.grai").read_text()
        self.assertTrue(ref.startswith("# `shop.OrderManager` interface\n"))
        self.assertTrue(self.card.with_name("Checkout.java.grai").read_text().startswith(
            "# `shop.Checkout` class implements [`shop.OrderManager`](OrderManager.java.grai)\n"))
        self.assertTrue(self.card.with_name("Order.java.grai").read_text().startswith("# `shop.Order` record\n"))
        self.assertNotIn("Referenced by", ref)
        self.assertNotIn("shop.Basket#buy(shop.Order)", ref)
        self.assertNotIn("inferred", self.card.with_name("Checkout.java.grai").read_text())
        call, _ = self.server()
        edge, = call("get_calls", symbol="shop.OrderManager#addOrder(shop.Order)", direction="in")["results"]
        self.assertEqual((edge["caller"], edge["line"], edge["resolution"]),
                         ("shop.Basket#buy(shop.Order)", 12, "resolved"))
        edges = call("get_calls", symbol="shop.Checkout#addOrder(shop.Order)",
                     direction="out", max_tokens=8000)["results"]
        self.assertEqual([e["line"] for e in edges if e["target"] == "shop.Order#quantity()"
                          and e["resolution"] == "inferred"], [8, 8, 11])
        for path in self.maps.rglob("*.grai"):
            for url in re.findall(r"\]\(([^)]+)\)", path.read_text()):
                target = (path.parent / unquote(url)).resolve()
                self.assertTrue(target.is_relative_to(self.project) and target.is_file(), url)
        self.card.unlink()
        self.assertEqual(self.run_cli("export", "--markdown")["maps_written"], 1)
        self.assertEqual(self.run_cli("check")["snapshot"], first["snapshot"])
        profile = self.maps / "config.yaml"
        profile.write_text(json.dumps({"version": 1, "exclude": ["src/test/"]}))
        self.assertTrue(self.run_cli("status")["policy_changed"])
        self.run_cli("export", "--markdown", fail=True)
        renewed = self.run_cli("sync")
        self.assertEqual(renewed["files"], 4)
        self.assertIsNone(renewed["previous"])
        profile.write_text(json.dumps({"version": 1, "exclude": [], "exec": "forbidden"}))
        self.run_cli("index", fail=True)

    def test_symlinked_mirror_and_invalid_input(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.project / ".grai").symlink_to(outside)
        self.run_cli("index", fail=True)
        self.assertFalse(list(outside.iterdir()))
        (self.project / ".grai").unlink()
        self.run_cli("index", "--threads", "33", fail=True)
        self.assertFalse(self.maps.exists() or self.state.exists())

    def test_reload_previous_even_when_head_is_unchanged(self):
        a = self.run_cli("index")
        call, _ = self.server()
        self.assertIn("results", call("outline"))
        old = self.source.read_bytes()
        self.source.write_bytes(old.replace(b"void buy", b"void pay"))
        b = self.run_cli("sync")
        self.source.write_bytes(old)
        self.assertEqual(self.run_cli("sync")["snapshot"], a["snapshot"])
        result = call("impact", base="previous", max_tokens=8000)
        self.assertEqual(result["base"], b["snapshot"])
        self.assertEqual(result["changed_file_count"], 1)
        self.run_cli("rebuild")
        self.assertEqual(call("impact", base="previous")["error"], "missing_base")

    def test_unusable_names_and_encodings_are_skipped_and_named(self):
        original = self.source.read_bytes()
        self.source.write_bytes(original + "// caf\u00e9\n".encode("latin-1"))
        odd = self.project / "src/main/java/shop/Odd\\Name.java"
        odd.write_text("package shop; class Odd {}\n")
        (self.project / "src/.gitignore").write_text("Ignored?.java\n")
        (self.project / "src/Ignored\r.java").write_text("class Ignored {}\n")
        (self.project / "Icon\r").write_bytes(b"")
        result = self.run_cli("index")
        self.assertEqual((result["files"], result["skipped"]), (4, 2))
        named = [dict(path=FILE, reason="encoding"),
                 dict(path="src/main/java/shop/Odd\\\\Name.java", reason="unsafe_name")]
        self.assertEqual(result["skipped_files"], named)
        self.assertIn("some_files_skipped", result["limitations"])
        self.assertFalse(self.card.exists())
        self.assertTrue(self.card.with_name("Checkout.java.grai").exists())
        status = self.run_cli("status")
        self.assertEqual(status["skipped_by_reason"], dict(
            links_or_special=0, oversized=0, sensitive=0, encoding=1, unsafe_name=1))
        self.assertEqual(status["skipped_files"], named)
        self.source.write_bytes(original)
        odd.unlink()
        restored = self.run_cli("sync")
        self.assertEqual(restored["files"], 5)
        self.assertNotIn("skipped_files", restored)
        self.assertTrue(self.card.exists())
        # Exclusions protect privacy: rules that cannot be read stop the scan.
        (self.project / "src/main/.graiignore").write_bytes(b"\xff\n")
        r = subprocess.run([*self.args, "index"], env=self.env, capture_output=True, text=True, timeout=45)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("src/main/.graiignore", r.stderr)

    def test_watcher_settles_saves_and_backs_off_a_blocked_refresh(self):
        call, _ = self.server("--setup", "--watch")
        before = call("grai_index", confirm=True)["snapshot"]
        text = self.source.read_text()

        def published(name, seconds):
            deadline = time.monotonic() + seconds
            while f"- `{name}(Order)`" not in self.card.read_text() and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertIn(f"- `{name}(Order)`", self.card.read_text())

        # Saves one second apart for longer than a poll interval are analyzed
        # once, after they settle. Without settling a poll publishes one of
        # the intermediate versions first.
        for i in range(1, 8):
            self.source.write_text(text.replace("void buy", f"void pay{i}"))
            time.sleep(1)
        published("pay7", 20)
        self.assertEqual(call("index_status")["previous"], before)
        with (self.project / ".grai/write.lock").open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.source.write_text(text.replace("void buy", "void blocked"))
            deadline = time.monotonic() + 20
            status = call("index_status")
            while not status["watch_error"] and time.monotonic() < deadline:
                time.sleep(0.2)
                status = call("index_status")
            self.assertTrue(status["watch_error"])
            failure = status["watch_failure"]
            self.assertIn("in progress", failure["cause"])
            self.assertGreaterEqual(failure["failures"], 1)
            self.assertTrue(0 <= failure["retry_in_s"] <= 600, failure)
            self.assertLessEqual(failure["since"], time.time())
            # The pause before a retry of the same input doubles, and the
            # watcher leaves that input alone until the pause ends. Each retry
            # also waits for a second poll, so the gaps are about 7 and 12 s.
            deadline = time.monotonic() + 20
            while failure["failures"] < 2 and time.monotonic() < deadline:
                time.sleep(0.2)
                failure = call("index_status")["watch_failure"]
            self.assertEqual(failure["failures"], 2, failure)
            self.assertTrue(5 < failure["retry_in_s"] <= 10, failure)
            time.sleep(failure["retry_in_s"] - 1.5)
            self.assertEqual(call("index_status")["watch_failure"]["failures"], 2)
        self.source.write_text(text.replace("void buy", "void unblocked"))
        published("unblocked", 30)
        status = call("index_status")
        self.assertFalse(status["watch_error"])
        self.assertNotIn("watch_failure", status)

    def test_a_failed_refresh_ends_when_the_watcher_stops(self):
        call, _ = self.server("--setup", "--watch")
        self.assertTrue(call("grai_index", confirm=True)["watching"])

        def status_until(check, seconds):
            deadline = time.monotonic() + seconds
            status = call("index_status")
            while not check(status) and time.monotonic() < deadline:
                time.sleep(0.2)
                status = call("index_status")
            self.assertTrue(check(status), status)
            return status

        def failures(status):
            return status.get("watch_failure", {}).get("failures", 0)

        with (self.project / ".grai/write.lock").open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.source.write_text(self.source.read_text().replace("void buy", "void blocked"))
            status_until(lambda s: s["watch_error"], 20)
            # New exclusions wait for approval. They are not a failure, and
            # the earlier failure is not retried.
            ignore = self.project / ".graiignore"
            ignore.write_text("Unrelated.java\n")
            status = status_until(lambda s: s["policy_changed"] and not s["watch_error"], 15)
            self.assertNotIn("watch_failure", status)
            ignore.unlink()
            # Wait for a second failure: its 10-second pause outlasts the
            # unwatch below, so the watcher cannot refresh first.
            status_until(lambda s: failures(s) == 2, 30)
        # A CLI index keeps the watch grant, and `grai unwatch` ends it.
        # Nothing retries the failure then, so the edit stays unpublished.
        self.assertTrue(self.run_cli("unwatch")["revoked"])
        status = status_until(lambda s: not s["watch_error"], 15)
        self.assertFalse(status["watching"])
        self.assertTrue(status["stale"])
        self.assertNotIn("watch_failure", status)

    def describe_next(self, code=0):
        """Save one description through the CLI, as a host would, without a model."""
        page = self.run_cli("describe", "--limit", "1")
        task, = page["tasks"]
        facts = [dict(text=f"Describes {task['signature']}.", lines=[task["start_line"]])]
        facts += [dict(text="Explains the call.", sites=[link["site_id"]]) for link in task["links"]]
        item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[], facts=facts)
        packet = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"], items=[item],
                      host="codex", model="gpt-6-luna", confirm=True)
        r = subprocess.run([*self.args, "describe", "--submit"], input=json.dumps(packet), env=self.env,
                           capture_output=True, text=True, timeout=45)
        self.assertEqual(r.returncode, code, r.stderr)
        if code:
            return r.stderr
        self.assertEqual(json.loads(r.stdout)["accepted"], 1)

    def test_a_group_save_drops_a_torn_description_record(self):
        database = Path(self.run_cli("index")["database_path"])
        state = self.state / f"{database.parent.name}.json"
        log = database.with_name("descriptions.log")
        self.describe_next()
        first = log.read_bytes()
        # A failed publication can leave a record past the pinned length,
        # longer than the next one.
        with log.open("ab") as stream:
            stream.write(b'{"prev":"torn",' + b" " * 65536)
        self.describe_next()
        records = log.read_bytes()
        self.assertTrue(records.startswith(first))
        self.assertEqual(json.loads(records[len(first):])["prev"], sha256(first).hexdigest())
        self.assertEqual(json.loads(state.read_text())["backup_v2"]["log_len"], len(records))
        # Both records restore their descriptions after a lost database.
        database.unlink()
        self.run_cli("sync")
        self.assertEqual(self.run_cli("status")["enrichment"]["completed"], 2)

    def test_an_interrupted_group_save_keeps_its_description_record(self):
        database = Path(self.run_cli("index")["database_path"])
        state = self.state / f"{database.parent.name}.json"
        self.describe_next()
        prior = json.loads(state.read_text())
        self.describe_next()
        pending = json.loads(state.read_text())
        self.assertGreater(pending["backup_v2"]["log_len"], prior["backup_v2"]["log_len"])
        # Simulate a crash after the SQLite rename and before the final receipt.
        state.write_text(json.dumps(dict(prior, pending=pending)))
        self.assertIn("interrupted", self.run_cli("check", fail=True))
        self.run_cli("sync")
        self.assertEqual(json.loads(state.read_text())["backup_v2"], pending["backup_v2"])
        database.unlink()
        self.run_cli("sync")
        self.assertEqual(self.run_cli("status")["enrichment"]["completed"], 2)

    def test_an_image_of_a_newer_format_is_refused_until_a_rebuild(self):
        database = Path(self.run_cli("index")["database_path"])
        state = self.state / f"{database.parent.name}.json"
        self.describe_next()
        # A newer GRAI writes another image format and pins it in the receipt.
        image = bytearray(database.read_bytes())
        image[60:64] = (3).to_bytes(4, "big")
        database.write_bytes(image)
        receipt = json.loads(state.read_text())
        receipt["db"] = sha256(image).hexdigest()
        state.write_text(json.dumps(receipt))
        newer = {path: path.read_bytes() for path in (database, state)}
        unknown = "grai: Unknown index format. Upgrade GRAI or run grai rebuild\n"

        def refused(*args):
            r = subprocess.run([*self.args, *args], env=self.env, capture_output=True, text=True, timeout=45)
            self.assertEqual((r.returncode, r.stderr), (3, unknown), args)
            self.assertEqual({path: path.read_bytes() for path in newer}, newer)

        # Reads, task pages and a sync with a card to restore refuse it.
        card = self.card.read_bytes()
        self.card.unlink()
        refused("sync")
        self.card.write_bytes(card)
        for args in (("check",), ("query", "outline"), ("describe", "--limit", "1")):
            refused(*args)
        # A source edit does not republish it in this format either.
        self.source.write_text(self.source.read_text() + "\n// Edited.\n")
        refused("sync")
        # A rebuild never reads the old image. The description returns from its card.
        rebuilt = self.run_cli("rebuild")
        self.assertTrue(rebuilt["indexed"])
        self.assertEqual(int.from_bytes(database.read_bytes()[60:64], "big"), 2)
        self.assertEqual(self.run_cli("status")["enrichment"]["completed"], 1)

    def test_a_widened_description_log_stops_a_group_save_before_any_write(self):
        database = Path(self.run_cli("index")["database_path"])
        log = database.with_name("descriptions.log")
        self.describe_next()
        # A restore or a recursive chmod can widen the private log's mode.
        log.chmod(0o640)
        written = lambda: {p: p.read_bytes() for p in [*self.state.rglob("*"), *self.maps.rglob("*")]
                           if p.is_file() and p.name != "progress.html"}
        before = written()
        error = self.describe_next(code=3)
        # Refused before the pending receipt: no card, record or image changed.
        after = written()
        self.assertEqual(after.keys(), before.keys())
        self.assertEqual([p.name for p in before if after[p] != before[p]], [])
        # The message names the file and the fix.
        self.assertEqual(error, f"grai: Expected a private single-link description log (0600) at "
                                f"~/.grai/db/{database.parent.name}/descriptions.log. "
                                f"Run chmod 600 on it or remove it\n")
        self.assertEqual(self.run_cli("status")["enrichment"]["completed"], 1)
        log.chmod(0o600)
        self.describe_next()
        self.assertEqual(self.run_cli("status")["enrichment"]["completed"], 2)
        # A sync after an edit and a rebuild write a full copy, so they never
        # write the log. They unlink it, and the next group save starts a new one.
        for command in ("sync", "rebuild"):
            log.chmod(0o644)
            self.source.write_text(self.source.read_text() + "\n// Edited.\n")
            self.assertTrue(self.run_cli(command)["indexed"], command)
            self.assertFalse(log.exists(), command)
            completed = self.run_cli("status")["enrichment"]["completed"]
            self.describe_next()
            self.assertEqual(log.stat().st_mode & 0o7777, 0o600)
            self.assertEqual(self.run_cli("status")["enrichment"]["completed"], completed + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
