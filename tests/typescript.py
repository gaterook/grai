#!/usr/bin/env python3
"""Exercise the TypeScript compiler, shared Java graph queries and test history over MCP."""

from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

import enrichment
import updates


CONFIG = '''{
  // A compiler API host may parse this file but must never run its plugins.
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {"@billing/*": ["src/billing/*"]},
    "jsx": "preserve",
    "plugins": [{"name": "local-placeholder"}]
  }
}'''
CONTEXT = sha256(b"typescript-test-runner/1").hexdigest()
FEE = "src/billing/fee.ts"
CHARGE = "src/charge.ts"
INVOICE = "src/Invoice.tsx"
BILLING_TEST = "spec/charge.test.ts"
OTHER_TEST = "spec/label.spec.tsx"


def text(row, root):
    data = (root / row["file"]).read_bytes()
    assert sha256(data).hexdigest() == row["source_sha256"]
    start, end = row["span"]
    assert 0 <= start < end <= len(data) and row["line"] == data[:start].count(b"\n") + 1
    return data[start:end].decode("utf-8")


class TypeScript(unittest.TestCase):
    server = enrichment.Enrichment.server
    check_database = enrichment.Enrichment.check_database
    tasks = enrichment.Enrichment.tasks
    batch = enrichment.Enrichment.batch

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=enrichment.BIN.parent, prefix="typescript-")
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home), TMPDIR=str(self.home),
                        LANG="en_US.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.root = self.home / "TypeScript project"
        self.db = None

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def demo(self):
        self.put("tsconfig.json", CONFIG)
        self.put("src/globals.d.ts", "declare function test(name: string, run: () => void): void;")
        # UTF-16 compiler offsets must never escape into the UTF-8 graph protocol.
        self.put(FEE, """/* 💳 税 */ export function computeFee(cents: number) {
  // 'comment-only marker'
  if (cents < 0) throw 'Invalid billing amount';
  return cents + 5;
}
""")
        self.put("src/billing/index.ts", "export { computeFee as price } from './fee';\n")
        self.put("src/gate.ts", "export interface Gate { accept(cents: number): number }\n")
        self.put("src/Checkout.ts", """import type { Gate } from './gate';
import { price } from '@billing/index';
export class Checkout implements Gate {
  accept(cents: number) { return price(cents); }
}
""")
        self.put(CHARGE, """import type { Gate } from './gate';
export const charge = (gate: Gate, cents: number) => gate.accept(cents);
""")
        self.put(INVOICE, """import { charge } from './charge';
import { Checkout } from './Checkout';
export function Invoice() {
  const title = `Confirm payment`;
  return <div title={title}>{charge(new Checkout(), 5)}</div>;
}
""")
        self.put(BILLING_TEST, """import { charge } from '../src/charge';
import { Checkout } from '../src/Checkout';
test('amount', () => { charge(new Checkout(), 10); });
""")
        self.put(OTHER_TEST, "test('label', () => { const view = <span>Ready</span>; });\n")

    def test_navigation_aliases_dispatch_literals_and_verified_source(self):
        self.demo()
        with self.server() as call:
            fee, = call("get_symbol", symbol="computeFee")["results"]
            self.assertEqual(fee["file"], FEE)
            body, = call("get_source", **{k: fee[k] for k in ("snapshot", "source_sha256", "source_id")})["results"]
            self.assertEqual(body["source"], text(fee, self.root))
            self.assertIn("function computeFee", body["source"])
            search = call("search", query="computeFee", kinds=["method"], path_prefix="src/billing")
            self.assertEqual(search["results"][0]["id"], fee["id"])
            self.assertEqual(search["coverage"]["scope"], "indexed_typescript_sources")
            for query, file in ((CHARGE, CHARGE), ("Invoice.tsx", INVOICE), ("Invalid billing amount", FEE),
                                ("Confirm payment", INVOICE)):
                row = call("locate", query=query, mode="code")["results"][0]
                self.assertEqual(row["file"], file)
                self.assertTrue((self.root / row["map"]).is_file())
            self.assertFalse(call("locate", query="comment-only marker", mode="code")["results"])
            charge, = call("get_symbol", symbol="charge")["results"]
            self.assertIn(charge["id"], {s["id"] for s in call("outline", target=CHARGE)["results"]})
            self.assertIn(CHARGE, {s["target"] for s in call("outline", target="src")["results"]})
            caller, = call("get_calls", symbol=fee["id"], direction="in", kinds=["CALL"])["results"]
            self.assertEqual(caller["file"], "src/Checkout.ts")
            self.assertIn("price", text(caller, self.root))
            self.assertEqual(caller["resolution"], "resolved")
            gate, = call("get_hierarchy", symbol="Checkout", direction="out", kinds=["IMPLEMENTS"])["results"]
            self.assertEqual(gate["file"], "src/gate.ts")
            impl, = call("get_hierarchy", symbol="Gate.accept", direction="in", kinds=["OVERRIDES"])["results"]
            self.assertEqual(impl["file"], "src/Checkout.ts")
            route = {"from": charge["id"], "to": fee["id"]}
            self.assertFalse(call("find_path", **route)["results"])
            path, = call("find_path", **route, expand_dispatch=True)["results"]
            self.assertEqual([e["target_id"] for e in path["steps"]], [impl["id"], fee["id"]])
            self.assertEqual(path["steps"][0]["binding"], "possible_dispatch")
            incoming = dict(symbol=charge["id"], direction="in", kinds=["CALL"])
            self.assertIn(BILLING_TEST, {r["file"] for r in call("get_calls", **incoming)["results"]})
            self.assertEqual({r["file"] for r in call("get_calls", **incoming, include_tests=False)["results"]},
                             {INVOICE})

    def test_impact_selection_and_reuse_after_restart(self):
        self.demo()
        with self.server() as call:
            cold = call("grai_test_plan", context=CONTEXT)
            tests = {r["id"]: r["action"] for r in cold["results"]}
            self.assertEqual(tests, {BILLING_TEST: "run", OTHER_TEST: "run"})
            call("grai_test_record", context=CONTEXT, confirm=True, plan_id=cold["plan_id"],
                 results=[dict(id=name, status="passed") for name in tests])
        with self.server() as call:
            self.assertEqual(call("grai_test_plan", context=CONTEXT)["summary"]["cached"], 2)
            source = self.root / FEE
            source.write_text(source.read_text().replace("cents + 5", "cents + 7"))
            self.assertEqual(call("grai_test_plan", context=CONTEXT, reject=True)["error"], "source_changed")
            call("grai_index", confirm=True)
            changed = call("grai_test_plan", context=CONTEXT)
            self.assertEqual({r["id"]: r["action"] for r in changed["results"]},
                             {BILLING_TEST: "run", OTHER_TEST: "deferred"})
            self.assertEqual(changed["results"][0]["reason"], "static_dependency_changed")
            impact = call("impact", base="previous", max_tokens=8000)
            self.assertEqual(impact["changed_file_count"], 1)
            self.assertIn(BILLING_TEST, {r["file"] for r in impact["results"]})
            self.assertNotIn(OTHER_TEST, {r["file"] for r in impact["results"]})

    def test_config_refresh_exclusions_and_virtual_resolution(self):
        config = self.put("tsconfig.json", CONFIG)
        self.put(CHARGE, "import { rate } from '@billing/rate'; export function price() { return rate(); }")
        for folder in ("billing", "backup"):
            self.put(f"src/{folder}/rate.ts", f"export function rate() {{ return '{folder}'; }}")
        self.put(".graiignore", "src/private/\n")
        self.put("src/private/hidden.ts", "export const neverIndexed = 7;")
        self.put("node_modules/lib/hidden.ts", "export const neverIndexed = 9;")
        marker = self.root / "ran"
        side_effect = f"require('node:fs').writeFileSync({json.dumps(str(marker))}, 'ran');"
        self.put("src/side.ts", side_effect)
        self.put("node_modules/local-placeholder/index.js", side_effect)
        self.put("node_modules/typescript/index.js", side_effect)
        self.put("package.json", json.dumps(dict(scripts=dict(pretest="node src/side.ts"))))
        with self.server() as call:
            self.assertFalse(call("search", query="neverIndexed")["results"])
            first, = call("get_calls", symbol="price", direction="out", kinds=["CALL"])["results"]
            self.assertEqual(call("get_symbol", symbol=first["target_id"])["results"][0]["file"], "src/billing/rate.ts")
            config.write_text(CONFIG.replace("src/billing/*", "src/backup/*"))
            self.assertEqual(call("get_symbol", symbol="price", reject=True)["error"], "source_changed")
            call("grai_index", confirm=True)
            second, = call("get_calls", symbol="price", direction="out", kinds=["CALL"])["results"]
            self.assertEqual(call("get_symbol", symbol=second["target_id"])["results"][0]["file"], "src/backup/rate.ts")
            self.assertNotEqual(first["snapshot"], second["snapshot"])
        self.assertFalse(marker.exists())
        for name in ("tsconfig.json", "node_modules/lib/hidden.ts", "src/private/hidden.ts"):
            self.assertFalse((self.root / ".grai/src" / (name + ".grai")).exists())

    def test_cache_guards_config_changes_and_unresolved_dependencies(self):
        config = self.put("tsconfig.json", CONFIG)
        test = self.put(BILLING_TEST, "import '../src/charge'; test('amount', () => {});")
        self.put(CHARGE, "export const cents = 50;")
        with self.server() as call:
            call("grai_test_plan", context=CONTEXT, inputs={CHARGE: CONTEXT}, reject=True)
            request = dict(context=CONTEXT, inputs={"outside.ts": CONTEXT})
            first = call("grai_test_plan", **request)
            call("grai_test_record", **request, plan_id=first["plan_id"], confirm=True,
                 results=[dict(id=BILLING_TEST, status="passed")])
            self.assertEqual(call("grai_test_plan", **request)["summary"]["cached"], 1)
            config.write_text(CONFIG.replace("src/billing/*", "src/backup/*"))
            call("grai_index", confirm=True)
            self.assertEqual(call("grai_test_plan", **request)["results"][0]["reason"], "inventory_changed")
            config.write_text('{"extends":"./config/unindexed.json"}')
            call("grai_index", confirm=True)
            self.assertEqual(call("grai_test_plan", **request)["results"][0]["reason"], "incomplete_graph")
            config.write_text(CONFIG)
            test.write_text("import '../missing'; test('value', () => {});")
            call("grai_index", confirm=True)
            self.assertEqual(call("grai_test_plan", **request)["results"][0]["reason"], "incomplete_graph")

    def test_watcher_refreshes_on_config_only_edits(self):
        config = self.put("tsconfig.json", CONFIG)
        self.put(CHARGE, "import { rate } from '@billing/rate'; export function price() { return rate(); }")
        for folder in ("billing", "backup"):
            self.put(f"src/{folder}/rate.ts", "export function rate() { return 1; }")
        self.args = [enrichment.BIN, "--repo", self.root]
        call, _ = updates.Updates.server(self, "--setup", "--watch")
        before = call("grai_index", confirm=True)["snapshot"]

        def target():
            edge, = call("get_calls", symbol="price", direction="out", kinds=["CALL"])["results"]
            return call("get_symbol", symbol=edge["target_id"])["results"][0]["file"]

        self.assertEqual(target(), "src/billing/rate.ts")
        config.write_text(CONFIG.replace("src/billing/*", "src/backup/*"))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            status = call("index_status")
            if status.get("snapshot") != before and status.get("indexed"):
                break
            time.sleep(0.5)
        self.assertNotEqual(status.get("snapshot"), before, status)
        self.assertTrue(status["watching"])
        self.assertEqual(target(), "src/backup/rate.ts")

    def test_mixed_catalog_uses_independent_test_sources(self):
        self.put("InvoiceTest.java", "class InvoiceTest { int invoice() { return 10; } }")
        source = self.put("fee.ts", "export const fee = 5;")
        self.put("fee.test.ts", "import { fee } from './fee'; test('fee', () => fee);")
        with self.server() as call:
            plan = call("grai_test_plan", context=CONTEXT)
            self.assertEqual(plan["catalog"], "mixed_test_sources")
            self.assertEqual(plan["coverage"]["limitations"].count("static_analysis_only"), 1)
            self.assertEqual({r["id"] for r in plan["results"]}, {"InvoiceTest.java", "fee.test.ts"})
            call("grai_test_record", context=CONTEXT, confirm=True, plan_id=plan["plan_id"],
                 results=[dict(id=t["id"], status="passed") for t in plan["results"]])
            self.assertEqual(call("grai_test_plan", context=CONTEXT)["summary"]["cached"], 2)
            source.write_text("export const fee = 7;")
            call("grai_index", confirm=True)
            changed = call("grai_test_plan", context=CONTEXT)
            self.assertEqual({r["id"]: r["action"] for r in changed["results"]},
                             {"InvoiceTest.java": "deferred", "fee.test.ts": "run"})

    def test_java_and_typescript_names_are_separate(self):
        self.put("src/Invoice.java", "class Invoice { int total() { return 3; } int due() { return total(); } }")
        self.put("src/invoice.mts", "export class Invoice { total() { return 4; } due() { return this.total(); } }")
        self.put("src/summary.cts", "export const gross = () => 1;")
        with self.server() as call:
            matches = call("get_symbol", symbol="Invoice", reject=True)
            self.assertEqual(matches["error"], "ambiguous_symbol")
            self.assertEqual({r["file"] for r in matches["candidates"]}, {"src/Invoice.java", "src/invoice.mts"})
            reply = call("search", query="due", kinds=["method"])
            self.assertEqual(reply["coverage"]["scope"], "indexed_java_and_typescript_sources")
            hits = [r for r in reply["results"] if r["basis"] == "identifier"]
            self.assertEqual(len(hits), 2)
            for hit in hits:
                row, = call("get_calls", symbol=hit["id"], direction="out", kinds=["CALL"])["results"]
                target, = call("get_symbol", symbol=row["target_id"])["results"]
                self.assertEqual(target["file"], hit["file"])
                self.assertIn("total", target["symbol"])
            self.assertEqual(call("get_symbol", symbol="gross")["results"][0]["file"], "src/summary.cts")

    def test_description_submission_and_behavior_lookup(self):
        self.put("src/amount.ts", "export function due(cents: number) { return cents + 5; }\n")
        with self.server() as call:
            due, = call("get_symbol", symbol="due")["results"]
            self.assertEqual(call("grai_submit", **self.batch(call, due["symbol"]))["accepted"], 1)
            self.assertEqual(call("get_symbol", symbol="due")["results"][0]["derived_summary"], enrichment.SUMMARY)
            self.assertIn(enrichment.SUMMARY, (self.root / ".grai/src/src/amount.ts.grai").read_text())
        with self.server(readonly=True) as call:
            hit = call("locate", query=enrichment.SUMMARY, mode="behavior")["results"][0]
            self.assertEqual(hit["id"], due["id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
