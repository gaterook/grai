#!/usr/bin/env python3
"""Exercise behavior-only lookup over reviewed descriptions with a real CLI and MCP."""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "target/grai"
OWNER = "Gate#run(int)"
SUMMARY = "Blocks expired invitations when the deadline has passed."
RATIONALE = "Increments the rejection counter for reporting."
TARGET = "Audit#mark()"
SOURCE = """class Gate {
    boolean run(int remaining) {
        if (remaining < 0) {
            Audit.mark();
            return false;
        }
        return true;
    }
}
"""


def platform_model(language="en"):
    """The model ID GRAI derives from the system's sentence embedding for a
    language, "" without one, or None when the probe fails."""
    script = (f'ObjC.import("NaturalLanguage"); var m = $.NLEmbedding.sentenceEmbeddingForLanguage("{language}"); '
              'm.isNil() ? "" : "r" + m.revision + ":d" + m.dimension')
    try:
        probe = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", script],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    found = probe.stdout.strip()
    if probe.returncode or not (found == "" or found.startswith("r")):
        return None
    return found and f"apple-sentence-v1:{language}:{found}"


class Behavior(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="behavior-", dir=BIN.parent)
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home), TMPDIR=str(self.home),
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.root = self.home / "Java project"
        module = self.root / "app"
        module.mkdir(parents=True)
        self.source = module / "Gate.java"
        self.source.write_text(SOURCE)
        (module / "Audit.java").write_text("class Audit { static int n; static void mark() { n++; } }")
        (module / "Entry.java").write_text("class Entry { boolean accept(int n) { return new Gate().run(n); } }")
        (module / "GateTest.java").write_text("class GateTest { void denies() { assert !new Gate().run(-1); } }")
        (self.root / "Decoy.java").write_text('class Decoy { String expired() { return "rejection counter"; } }')

        self.server = subprocess.Popen([BIN, "mcp", "--no-watch", "--allow-root", self.root],
                                       cwd=self.home, env=self.env, text=True,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.serial = 0
        hello = self.rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                             clientInfo=dict(name="behavior-test", version="1")))
        self.assertIn("description_language", hello["instructions"])
        self.rpc("notifications/initialized", {}, notify=True)
        tools = {tool["name"]: tool for tool in self.rpc("tools/list", {})["tools"]}
        self.locate = tools["locate"]
        self.key = self.call("grai_analyze", path=str(self.root), confirm=True)["project_id"]
        status = self.call("index_status", project_id=self.key)
        self.assertEqual((status["project_path"], status["description_language"]), (str(self.root), "en"))
        self.db = Path(status["database_path"])
        self.assertEqual(self.db.resolve().parent.parent, self.home / ".grai/db")

    def stop(self):
        try:
            self.server.stdin.close()
            self.assertEqual(self.server.wait(timeout=15), 0)
        finally:
            if self.server.poll() is None:
                self.server.kill()
                self.server.wait()
            self.server.stdout.close()

    def rpc(self, method, params, notify=False):
        self.serial += 1
        request = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            request["id"] = self.serial
        self.server.stdin.write(json.dumps(request) + "\n")
        self.server.stdin.flush()
        if not notify:
            self.assertTrue(select.select([self.server.stdout], [], [], 60)[0], "MCP timeout")
            reply = json.loads(self.server.stdout.readline())
            self.assertEqual(reply["id"], self.serial)
            self.assertIn("result", reply)
            return reply["result"]

    def call(self, name, *, reject=False, **args):
        reply = self.rpc("tools/call", {"name": name, "arguments": args})
        result = reply["structuredContent"]
        self.assertEqual(json.loads(reply["content"][0]["text"]), result)
        self.assertEqual(reply["isError"], reject, (name, result))
        self.assertEqual("error" in result, reject)
        return result

    def cli(self, *args, reject=False):
        reply = subprocess.run([BIN, "--repo", self.root, "locate", *args], cwd=self.home, env=self.env,
                               text=True, capture_output=True, timeout=60)
        self.assertEqual(reply.returncode != 0, reject, reply.stdout + reply.stderr)
        if not reject:
            return reply.stdout if "--text" in args else json.loads(reply.stdout)

    def describe(self):
        page = self.call("grai_tasks", project_id=self.key, symbol=OWNER)
        task, = page["tasks"]
        edge, = task["links"]
        self.assertEqual(edge["target"], TARGET)
        item = dict(id=task["id"], fingerprint=task["fingerprint"], unknown=[], purpose=None,
                    facts=[dict(text=SUMMARY, lines=[3, 5]), dict(text=RATIONALE, sites=[edge["site_id"]])])
        result = self.call("grai_submit", project_id=self.key, snapshot=page["snapshot"], batch=page["batch"],
                           language=page["language"], confirm=True, host="codex", model="gpt-6-luna", items=[item])
        self.assertEqual(result["accepted"], 1)

    def test_strict_mode_without_descriptions_and_explicit_code_fallback(self):
        schema = self.locate["inputSchema"]
        self.assertTrue(self.locate["annotations"]["readOnlyHint"])
        self.assertIn("project_id", schema["required"])
        self.assertEqual(set(schema["properties"]["mode"]["enum"]), {"behavior", "code", "auto"})
        self.assertEqual(schema["properties"]["alternatives"]["maxItems"], 3)
        strict = self.call("locate", project_id=self.key, mode="behavior", query="expired")
        self.assertEqual((strict["strategy"], strict["results"], strict["coverage"]["completed"]),
                         ("behavior", [], 0))
        self.assertIn("behavior_unavailable", strict["limitations"])
        self.assertEqual(self.cli("expired", "--mode", "behavior")["results"], [])
        automatic = self.cli("expired")
        self.assertEqual(automatic["strategy"], "code")
        self.assertIn("behavior_unavailable", automatic["limitations"])
        self.assertEqual(automatic["results"][0]["symbol"], "Decoy#expired()")
        self.assertIn("code fallback", self.cli("expired", "--text"))

    def test_behavior_ignores_competing_identifiers_and_retains_verified_context(self):
        self.describe()
        report = self.call("locate", project_id=self.key, mode="behavior", query="expired")
        hit, = report["results"]
        self.assertEqual((hit["symbol"], hit["basis"], hit["match_text"]), (OWNER, "derived_summary", SUMMARY))
        self.assertIn(hit["match_kind"], ("semantic", "lexical", "hybrid"))
        self.assertIn("derived_summary", hit["signals"])
        self.assertEqual(report["strategy"], "behavior")
        self.assertIn(report["freshness"]["vectors"], ("current", "partial", "absent"))
        self.assertEqual(report["coverage"]["completed"], 1)
        self.assertLess(1, report["coverage"]["eligible"])
        self.assertIn("partial_description_coverage", report["limitations"])
        for field, symbol in (("callers", "Entry#accept(int)"), ("dependencies", TARGET), ("tests", "GateTest#denies()")):
            self.assertIn(symbol, [item["symbol"] for item in hit[field]])
        binding = {key: hit[key] for key in ("source_id", "snapshot", "source_sha256")}
        source, = self.call("get_source", project_id=self.key, **binding)["results"]
        self.assertIn("if (remaining < 0)", source["source"])
        self.assertEqual(self.cli("expired", "--mode", "code")["results"][0]["symbol"], "Decoy#expired()")
        self.assertEqual(self.cli("expired invitations")["strategy"], "behavior")
        output = self.cli("expired", "--mode", "behavior", "--text")
        for fragment in ("behavior", SUMMARY, OWNER, "Entry#accept(int)", "GateTest#denies()", "partial"):
            self.assertIn(fragment, output)
        self.assertNotIn("Decoy", output)

    def test_call_explanation_and_paraphrases_with_filters(self):
        self.describe()
        query = "track denials"
        alternatives = ["record refusals", "rejection counter", "report blocked access"]
        report = self.call("locate", project_id=self.key, mode="behavior", query=query,
                           alternatives=alternatives, path_prefix="app/", include_tests=False)
        hit, = report["results"]
        self.assertEqual((hit["symbol"], hit["basis"], hit["match_text"]),
                         (OWNER, "derived_rationale", RATIONALE))
        self.assertEqual((hit["match_target"], hit["match_line"], hit["match_file"]),
                         (TARGET, 4, "app/Audit.java"))
        self.assertFalse(hit.get("tests"))
        self.assertEqual(report["coverage"]["links"], 1)
        args = [query, "--mode", "behavior", "--no-tests", "--path-prefix", "app/"]
        for alternative in alternatives:
            args.extend(["--alternative", alternative])
        self.assertEqual(self.cli(*args)["results"][0]["match_text"], RATIONALE)
        output = self.cli(*args, "--text")
        self.assertEqual(output.count(RATIONALE), 1)
        for fragment in ("behavior", TARGET, "app/Audit.java:1", "Entry#accept(int)"):
            self.assertIn(fragment, output)
        self.assertEqual(output.count(TARGET), 1)
        self.assertNotIn("GateTest", output)
        outside = self.cli("rejection counter", "--mode", "behavior", "--path-prefix", "Decoy.java")
        self.assertEqual(outside["results"], [])

    def describe_competing_actions(self):
        self.describe()
        other = "Decoy#expired()"
        label = "Returns the rejection counter label."
        page = self.call("grai_tasks", project_id=self.key, symbol=other)
        task, = page["tasks"]
        item = dict(id=task["id"], fingerprint=task["fingerprint"], unknown=[], purpose=None,
                    facts=[dict(text=label, lines=[1])])
        accepted = self.call("grai_submit", project_id=self.key, snapshot=page["snapshot"], batch=page["batch"],
                             language=page["language"], confirm=True, host="codex", model="gpt-6-luna", items=[item])
        self.assertEqual(accepted["accepted"], 1)
        return other, label

    def test_action_disambiguates_descriptions_and_reindex_retires_changed_evidence(self):
        other, label = self.describe_competing_actions()
        request = dict(project_id=self.key, mode="behavior", limit=1)
        for action, owner, text in [("increment", OWNER, RATIONALE), ("return", other, label)]:
            with self.subTest(action=action):
                result = self.call("locate", **request, query=f"{action} the rejection counter")
                self.assertEqual(result["coverage"]["completed"], 2)
                hit, = result["results"]
                self.assertEqual((hit["symbol"], hit["match_text"]), (owner, text))

        # Keep the symbol identity but remove the rejection and its explained call.
        self.source.write_text("class Gate { boolean run(int remaining) { return true; } }")
        refreshed = self.call("grai_index", project_id=self.key, confirm=True)
        self.assertEqual(refreshed["enrichment"]["completed"], 1)
        result = self.call("locate", **request, query="rejection counter")
        self.assertEqual((result["coverage"]["passages"], result["coverage"]["links"]), (1, 0))
        hit, = result["results"]
        self.assertEqual((hit["symbol"], hit["match_text"]), (other, label))
        self.assertEqual(self.call("locate", **request, query="expired")["results"], [])
        model, count = self.vectors()
        self.assertEqual(count, 1 if model else 0)

    def test_excluded_test_target_does_not_consume_last_result_slot(self):
        audit = self.root / "app/Audit.java"
        audit.rename(audit.with_name("AuditTest.java"))
        self.call("grai_index", project_id=self.key, confirm=True)
        other, label = self.describe_competing_actions()
        result = self.call("locate", project_id=self.key, mode="behavior", query="rejection counter",
                           include_tests=False, limit=1)
        self.assertNotIn("behavior_evidence_mismatch", result["limitations"])
        self.assertEqual((result["matches"], result["truncated"]), (1, False))
        hit, = result["results"]
        self.assertEqual((hit["symbol"], hit["match_text"]), (other, label))

    def vectors(self):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            model, size = db.execute("SELECT model, bytes FROM sentence_model").fetchone()
            count, total = db.execute("SELECT COUNT(*), COALESCE(SUM(length(vector)),0) FROM sentence_vectors").fetchone()
            self.assertEqual(size, total)
            return model, count

    def test_offline_sentence_matches_without_shared_words(self):
        # Ask the system, not the index, so an index that lost its vectors fails.
        expected = "apple-sentence-v1:en:r1:d512"
        platform = platform_model()
        if platform is None:
            self.skipTest("The system sentence model could not be probed")
        if platform != expected:
            self.skipTest("These two controls are calibrated for the local English revision 1 model")
        self.describe()
        self.assertEqual(self.vectors(), (expected, 2))
        for query, text, basis in [("Declines access requests after their due date.", SUMMARY, "derived_summary"),
                                   ("Tallies refusal metrics.", RATIONALE, "derived_rationale")]:
            with self.subTest(query=query):
                result = self.call("locate", project_id=self.key, mode="behavior", query=query)
                self.assertEqual(result["freshness"]["vectors"], "current")
                coverage = result["coverage"]
                self.assertEqual((coverage["language"], coverage["passages"], coverage["vector_passages"]),
                                 ("en", 2, 2))
                hit, = result["results"]
                self.assertEqual((hit["match_kind"], hit["basis"], hit["match_text"], hit["symbol"]),
                                 ("semantic", basis, text, OWNER))

    def test_behavior_remains_available_when_vectors_are_disabled(self):
        self.describe()
        initial = self.vectors()
        query = dict(project_id=self.key, mode="behavior", query="expired invitations")
        before = self.call("locate", **query)
        config = self.root / ".grai/config.yaml"
        config.write_text("version: 1\nexclude: []\nsearch: {vectors: false}\n")
        result = self.call("grai_index", project_id=self.key, confirm=True)
        self.assertEqual(result["enrichment"]["completed"], 1)
        lexical = self.call("locate", project_id=self.key, mode="behavior",
                            query="decline a late request", alternatives=["expired invitations"])
        self.assertEqual(self.vectors(), (None, 0))
        self.assertEqual(lexical["freshness"]["vectors"], "absent")
        hit, = lexical["results"]
        self.assertEqual((hit["symbol"], hit["match_kind"]), (OWNER, "lexical"))
        self.assertEqual(hit["match_text"], SUMMARY)
        # The identifier alone must not route the behavior query to a code match.
        miss = self.cli("Decoy", "--mode", "behavior")
        self.assertEqual((miss["strategy"], miss["results"]), ("behavior", []))
        fallback = self.cli("Decoy")
        self.assertEqual(fallback["strategy"], "code")
        self.assertEqual(fallback["results"][0]["symbol"], "Decoy")
        self.assertIn("no_behavior_match", fallback["limitations"])
        config.write_text("version: 1\nexclude: []\nsearch: {vectors: true}\n")
        restored = self.call("grai_index", project_id=self.key, confirm=True)
        self.assertEqual((restored["enrichment"]["completed"], restored["maps_written"]), (1, 0))
        self.assertEqual(self.vectors(), initial)
        after = self.call("locate", **query)
        self.assertEqual(after["freshness"], before["freshness"])
        self.assertEqual(after["results"], before["results"])

    def test_old_verified_index_recovers_vectors_only_during_approved_sync(self):
        self.describe()
        expected = self.vectors()
        receipt = self.home / ".grai" / (self.db.parent.name + ".json")
        record = json.loads(receipt.read_text())
        self.assertEqual(sha256(self.db.read_bytes()).hexdigest(), record["db"])
        # Simulate a pre-vector image in this disposable home, preserving verified prose.
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("DROP TABLE sentence_vectors; DROP TABLE sentence_model;")
        request = dict(project_id=self.key, mode="behavior", query="expired invitations")
        self.call("locate", **request, reject=True)
        legacy = self.db.read_bytes()
        record["db"] = sha256(legacy).hexdigest()
        record.pop("status_cache", None)
        receipt.write_text(json.dumps(record))
        page = self.call("locate", **request)
        self.assertEqual(page["freshness"]["vectors"], "absent")
        self.assertEqual(page["results"][0]["match_text"], SUMMARY)
        self.assertEqual(self.db.read_bytes(), legacy)
        restored = self.call("grai_index", project_id=self.key, confirm=True)
        self.assertEqual((restored["maps_written"], restored["enrichment"]["completed"]), (0, 1))
        self.assertEqual(self.vectors(), expected)
        self.assertEqual(self.call("locate", **request)["results"][0]["symbol"], OWNER)

    def test_invalid_input_unauthorized_stale_and_closed_selection(self):
        params = dict(query="expired", mode="behavior")
        self.call("locate", **params, reject=True)
        self.call("locate", project_id="0" * 32, **params, reject=True)
        for alternatives in ([], "", [" "], ["x", "x"], ["x" * 513], ["a", "b", "c", "d"]):
            self.call("locate", project_id=self.key, **params, alternatives=alternatives, reject=True)
        self.cli("expired", "--mode", "invalid", reject=True)
        self.cli("expired", "--alternative", " ", reject=True)
        self.cli("expired", "--alternative", "a", "--alternative", "b", "--alternative", "c",
                 "--alternative", "d", reject=True)
        self.describe()
        self.source.write_text(SOURCE.replace("remaining < 0", "remaining <= 0"))
        stale = self.call("locate", project_id=self.key, **params, reject=True)
        self.assertEqual(stale["error"], "source_changed")
        self.assertNotIn("results", stale)
        self.cli("expired", "--mode", "behavior", reject=True)
        self.call("grai_close", project_id=self.key)
        self.call("locate", project_id=self.key, **params, reject=True)

    def submit(self, symbol, summary, explain=None):
        """Describe one declaration on its first line, optionally explaining its call to a target."""
        page = self.call("grai_tasks", project_id=self.key, symbol=symbol)
        task, = page["tasks"]
        facts = [dict(text=summary, lines=[task["start_line"]])]
        if explain:
            target, text = explain
            edge = next(link for link in task["links"] if link["target"] == target)
            facts.append(dict(text=text, sites=[edge["site_id"]]))
        item = dict(id=task["id"], fingerprint=task["fingerprint"], unknown=[], purpose=None, facts=facts)
        result = self.call("grai_submit", project_id=self.key, snapshot=page["snapshot"], batch=page["batch"],
                           language=page["language"], confirm=True, host="codex", model="gpt-6-luna", items=[item])
        self.assertEqual(result["accepted"], 1)

    def lexical(self):
        """Rank descriptions by words alone so that ties and verb forms are deterministic."""
        (self.root / ".grai/config.yaml").write_text("version: 1\nexclude: []\nsearch: {vectors: false}\n")

    def test_auto_lists_exact_code_matches_before_descriptions(self):
        self.describe()
        expired = self.cli("expired")
        self.assertEqual(expired["strategy"], "mixed")
        self.assertEqual([(row["symbol"], row["basis"]) for row in expired["results"][:2]],
                         [("Decoy#expired()", "identifier"), (OWNER, "derived_summary")])
        counter = self.cli("rejection counter")
        self.assertEqual([(row["symbol"], row["basis"]) for row in counter["results"][:2]],
                         [("Decoy#expired()", "literal"), (OWNER, "derived_rationale")])
        self.submit("Entry#accept(int)", "Checks the gate before each run.")
        first = self.cli("Gate#run(int)")["results"][0]
        self.assertEqual((first["symbol"], first["basis"]), (OWNER, "exact_signature"))
        (self.root / "app/Orders.java").write_text(
            "class Orders {\n    void cancelOrder() {}\n    void close() {\n        cancelOrder();\n    }\n}\n")
        self.call("grai_index", project_id=self.key, confirm=True)
        self.submit("Orders#close()", "Closes the order.",
                    explain=("Orders#cancelOrder()", "Calls cancelOrder to release the reservation."))
        cancel = self.cli("cancelOrder")
        self.assertEqual([(row["symbol"], row["basis"]) for row in cancel["results"][:2]],
                         [("Orders#cancelOrder()", "identifier"), ("Orders#close()", "derived_rationale")])
        self.assertEqual(self.cli("expired invitations")["strategy"], "behavior")

    def test_auto_adds_strong_code_matches_while_descriptions_are_partial(self):
        (self.root / "app/Invitations.java").write_text("class Invitations { int expiredInvitations() { return 0; } }")
        self.call("grai_index", project_id=self.key, confirm=True)
        self.describe()
        report = self.call("locate", project_id=self.key, query="expired invitations")
        self.assertEqual(report["strategy"], "mixed")
        self.assertEqual([row["symbol"] for row in report["results"]], [OWNER, "Invitations#expiredInvitations()"])
        self.assertEqual(report["results"][0]["match_text"], SUMMARY)
        self.assertIn("partial_description_coverage", report["limitations"])
        self.assertIn("mixed", self.cli("expired invitations", "--text"))

    def test_imperative_query_meets_third_person_description(self):
        self.lexical()
        (self.root / "app/Cart.java").write_text(
            "class Cart {\n    int size;\n    void remove(int item) { size--; }\n    void add(int item) { size++; }\n}\n")
        self.call("grai_index", project_id=self.key, confirm=True)
        self.submit("Cart#remove(int)", "Removes the item from the cart.")
        self.submit("Cart#add(int)", "Adds the item to the cart.")
        report = self.call("locate", project_id=self.key, mode="behavior", query="add item to cart", limit=1)
        self.assertEqual(report["freshness"]["vectors"], "absent")
        hit, = report["results"]
        self.assertEqual((hit["symbol"], hit["match_text"]), ("Cart#add(int)", "Adds the item to the cart."))

    def test_described_initializer_and_anonymous_class_are_located(self):
        self.lexical()
        (self.root / "app/Registry.java").write_text("""class Registry {
    static java.util.List<String> names = new java.util.ArrayList<>();
    static {
        names.add("euro");
    }
    Runnable reset() {
        return new Runnable() {
            public void run() {
                names.clear();
            }
        };
    }
}
""")
        self.call("grai_index", project_id=self.key, confirm=True)
        block, anonymous, reset = "Registry#<clinit>@1", "Registry#reset().<anonymous>@1", "Registry#reset()"
        registers = "Registers the euro as a currency for every list."
        self.submit(block, registers)
        self.submit(anonymous, "Forgets every registered currency.")
        self.submit(reset, "Returns a task that forgets every registered currency.")
        request = dict(project_id=self.key, mode="behavior")
        own = self.call("locate", **request, query="register the euro currency", limit=1)
        hit, = own["results"]
        self.assertEqual((hit["symbol"], hit["match_text"]), (block, registers))
        self.assertNotIn("match_symbol", hit)
        created = self.call("locate", **request, query="forget every registered currency", limit=1)
        hit, = created["results"]
        self.assertEqual((hit["symbol"], hit["match_symbol"]), (reset, anonymous))
        self.assertEqual(hit["match_text"], "Forgets every registered currency.")
        self.assertNotIn("behavior_evidence_mismatch", created["limitations"])
        self.assertIn("In " + anonymous, self.cli("forget every registered currency", "--mode", "behavior",
                                                  "--limit", "1", "--text"))
        # Both reset descriptions name one edit point; a spare ranked row fills the second slot.
        spare = self.call("locate", **request, query="every registered currency to forget", limit=2)
        self.assertEqual([row["symbol"] for row in spare["results"]], [reset, block])
        self.assertNotIn("behavior_evidence_mismatch", spare["limitations"])
        euro = self.call("locate", project_id=self.key, mode="code", query="euro")
        self.assertEqual(euro["results"][0]["symbol"], block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
