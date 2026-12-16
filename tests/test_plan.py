#!/usr/bin/env python3
"""Exercise hybrid test planning and result reuse through real MCP processes."""

from hashlib import sha256
import json
import subprocess
import unittest

import enrichment


PLAN = "grai_test_plan"
RECORD = "grai_test_record"
CONTEXT = sha256(b"jdk21 / unit").hexdigest()
OTHER = sha256(b"jdk21 / integration").hexdigest()
INVOICE = "src/test/java/demo/InvoiceTest.java"
EXTRA = "src/test/java/demo/ExtraTest.java"


def passed(test, **options):
    return dict(id=test, status="passed", duration_ms=110, **options)


class TestPlan(unittest.TestCase):
    server = enrichment.Enrichment.server
    check_database = enrichment.Enrichment.check_database

    def setUp(self):
        # The two production classes share a package but no references.
        enrichment.Enrichment.setUp(self)
        (self.root / INVOICE).parent.mkdir(parents=True)
        (self.root / INVOICE).write_text(
            "package demo; class InvoiceTest { void check() { new Invoice().total(); } }\n")
        (self.root / EXTRA).write_text(
            "package demo; class ExtraTest { void check() { new Extra().run(); } }\n")

    def plan(self, call, invoice, extra, context=CONTEXT):
        page = call(PLAN, context=context)
        self.assertFalse(page["truncated"])
        self.assertEqual(len(page["results"]), 2)
        self.assertEqual({r["id"]: r["action"] for r in page["results"]},
                         {INVOICE: invoice, EXTRA: extra}, page)
        self.assertEqual(page["summary"]["total"], 2)
        for action in ("run", "cached", "deferred"):
            self.assertEqual(page["summary"][action], (invoice, extra).count(action))
        return page["plan_id"]

    def record(self, call, plan_id, *results):
        answer = call(RECORD, confirm=True, context=CONTEXT, plan_id=plan_id, results=results)
        self.assertEqual(answer["recorded"], len(results))

    def test_partial_records_persist_and_only_success_is_reusable(self):
        with self.server() as call:
            first = self.plan(call, "run", "run")
            self.record(call, first, passed(INVOICE))
            second = self.plan(call, "cached", "run")
            self.record(call, second, passed(EXTRA))
            self.plan(call, "cached", "cached")
            self.plan(call, "run", "run", context=OTHER)
        with self.server(readonly=True) as call:
            current = self.plan(call, "cached", "cached")
            call(RECORD, confirm=True, context=CONTEXT, plan_id=current,
                 results=[dict(id=INVOICE, status="failed")], reject=True)
        with self.server() as call:
            current = self.plan(call, "cached", "cached")
            self.record(call, current, dict(id=INVOICE, status="failed"), dict(id=EXTRA, status="skipped"))
            self.plan(call, "run", "run")

    def test_rejected_results_are_atomic_and_bound_to_the_plan(self):
        with self.server() as call:
            plan = self.plan(call, "run", "run")
            packet = dict(context=CONTEXT, confirm=True, plan_id=plan, results=[passed(INVOICE)])
            call(PLAN, context=CONTEXT, scoped=False, reject=True)
            call(RECORD, **packet, scoped=False, reject=True)
            call(PLAN, context=CONTEXT, project_id="0" * 32, reject=True)
            call(RECORD, **packet, project_id="0" * 32, reject=True)
            for invalid in (dict(context=""), dict(limit=0), dict(limit=101),
                            dict(inputs={"../secret": OTHER}), dict(inputs={enrichment.FILE: OTHER})):
                call(PLAN, reject=True, **({"context": CONTEXT} | invalid))
            for change in [dict(confirm=False), dict(context=OTHER),
                           dict(results=[passed(INVOICE, cacheable=None)]),
                           dict(results=[passed(INVOICE, complete=True, covered=[])]),
                           dict(results=[passed(INVOICE), passed(INVOICE)]),
                           dict(results=[passed(INVOICE), passed("unknown")]),
                           dict(results=[passed(INVOICE), passed(EXTRA, covered=["src/Missing.java"])])]:
                call(RECORD, reject=True, **dict(packet, **change))
            self.assertEqual(self.plan(call, "run", "run"), plan)
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 13"))
            self.assertEqual(call(PLAN, context=CONTEXT, reject=True)["error"], "source_changed")
            call(RECORD, **packet, reject=True)
            call("grai_index", confirm=True)
            call(RECORD, **packet, reject=True)
            self.plan(call, "run", "run")

    def test_preview_non_cacheable_and_damaged_history(self):
        with self.server() as call:
            preview = call(PLAN)
            self.assertTrue(preview["preview"])
            call(RECORD, context=CONTEXT, confirm=True, plan_id=preview["plan_id"],
                 results=[passed(INVOICE)], reject=True)
            plan = self.plan(call, "run", "run")
            self.record(call, plan, passed(INVOICE, cacheable=False), dict(id=EXTRA, status="error"))
            rows = call(PLAN, context=CONTEXT)["results"]
            self.assertEqual([(r["id"], r["reason"]) for r in rows],
                             [(EXTRA, "previous_not_passed"), (INVOICE, "always_run")])
            plan = self.plan(call, "run", "run")
            self.record(call, plan, passed(INVOICE), passed(EXTRA))
            self.assertEqual(call(PLAN)["summary"]["cached"], 0)
            saved = call(PLAN, context=CONTEXT)
            self.assertEqual(saved["summary"]["cached_duration_ms"], 220)
            cache = self.db.with_name("test-results-v1.json")
            self.assertEqual(cache.stat().st_mode & 0o077, 0)
            self.assertFalse(list(self.root.rglob(cache.name)))
            cache.write_bytes(cache.read_bytes().replace(b'"passed"', b'"failed"'))
            cold = call(PLAN, context=CONTEXT)
            self.assertTrue(cold["cache_damaged"])
            self.assertEqual(cold["summary"]["run"], 2)
            self.record(call, cold["plan_id"], passed(EXTRA))
            self.plan(call, "run", "cached")

    def test_runner_java_source_outside_test_directories(self):
        source = "src/Smoke.java"
        (self.root / source).write_text("package demo; class Smoke { void smoke() { new Invoice().total(); } }")
        args = dict(context=CONTEXT, tests=[dict(id="check", source=source)])
        with self.server() as call:
            first = call(PLAN, **args)
            call(RECORD, **args, plan_id=first["plan_id"], confirm=True, results=[passed("check")])
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 13"))
            call("grai_index", confirm=True)
            row, = call(PLAN, **args)["results"]
            self.assertEqual((row["action"], row["reason"]), ("run", "static_dependency_changed"))

    def test_cli_and_two_sessions_cannot_overwrite_newer_results(self):
        def cli(action, **args):
            result = subprocess.run([enrichment.BIN, "--repo", self.root, "test", action],
                                    input=json.dumps(args), env=self.env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        with self.server() as a, self.server() as b:
            first = self.plan(a, "run", "run")
            other = self.plan(b, "run", "run")
            cli_plan = cli("plan", context=CONTEXT)
            self.assertNotEqual(first, other)
            cli("record", context=CONTEXT, confirm=True, plan_id=cli_plan["plan_id"], results=[passed(EXTRA)])
            for call, old in [(a, first), (b, other)]:
                call(RECORD, confirm=True, context=CONTEXT, plan_id=old, results=[passed(INVOICE)], reject=True)
                self.plan(call, "run", "cached")
            current = self.plan(a, "run", "cached")
            self.record(a, current, passed(INVOICE))
            self.plan(b, "cached", "cached")
            self.assertEqual(cli("plan", context=CONTEXT)["summary"]["cached"], 2)

    def test_paging_keeps_the_plan_and_expires_on_changed_results(self):
        with self.server() as call:
            first = call(PLAN, context=CONTEXT, limit=1)
            self.assertTrue(first["truncated"])
            self.assertEqual(first["summary"]["run"], 2)
            args = dict(context=CONTEXT, limit=1, cursor=first["cursor"])
            last = call(PLAN, **args)
            self.assertEqual(first["plan_id"], last["plan_id"])
            self.assertFalse(last["truncated"])
            left, = first["results"]
            right, = last["results"]
            self.assertEqual({left["id"], right["id"]}, {INVOICE, EXTRA})
            call(PLAN, **dict(args, context=OTHER), reject=True)
            self.record(call, last["plan_id"], passed(left["id"]), passed(right["id"]))
            call(PLAN, **args, reject=True)
            self.plan(call, "cached", "cached")

    def test_static_and_observed_dependencies_survive_multiple_refreshes(self):
        with self.server() as call:
            plan = self.plan(call, "run", "run")
            self.record(call, plan, passed(INVOICE), passed(EXTRA))
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 13"))
            call("grai_index", confirm=True)
            # A static edge forces InvoiceTest. A missing edge alone proves nothing.
            plan = self.plan(call, "run", "deferred")
            self.record(call, plan, passed(INVOICE, complete=True, covered=[enrichment.FILE]),
                        passed(EXTRA, complete=True, covered=[enrichment.FILE, "src/Extra.java"]))
            self.source.with_name("Extra.java").write_text("package demo; class Extra { void run() { return; } }")
            call("grai_index", confirm=True)
            self.plan(call, "cached", "run")
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 14"))
            call("grai_index", confirm=True)
            # Restore only Extra. Its recorded runtime link to Invoice must still force a run.
            self.source.with_name("Extra.java").write_text("package demo; class Extra { void run() {} }\n")
            call("grai_index", confirm=True)
            self.plan(call, "run", "run")

    def test_new_or_removed_inputs_widen_even_complete_profiles(self):
        old = self.source.with_name("Old.java")
        old.write_text("package demo; class Old {}")
        new = self.source.with_name("New.java")
        with self.server() as call:
            plan = self.plan(call, "run", "run")
            for operation in (lambda: new.write_text("package demo; class New {}"), old.unlink):
                self.record(call, plan, passed(INVOICE, complete=True, covered=[enrichment.FILE]),
                            passed(EXTRA, complete=True, covered=["src/Extra.java"]))
                self.plan(call, "cached", "cached")
                operation()
                call("grai_index", confirm=True)
                plan = self.plan(call, "run", "run")

    def test_external_test_uses_declared_source_and_covered_inputs(self):
        source = "tests/updates.py"
        test = "updates.Updates.test_reload"
        args = dict(context=CONTEXT, tests=[dict(id=test, source=source)], inputs={source: OTHER})
        with self.server() as call:
            first = call(PLAN, **args)
            self.assertEqual([(r["id"], r["action"]) for r in first["results"]], [(test, "run")])
            packet = dict(plan_id=first["plan_id"], confirm=True, results=[passed(test, covered=[enrichment.FILE])])
            changed = dict(args, inputs={source: sha256(b"edited").hexdigest()})
            call(RECORD, **packet, **changed, reject=True)
            call(RECORD, **packet, **args)
            self.assertEqual(call(PLAN, **args)["summary"]["cached"], 1)
            self.assertEqual(call(PLAN, **changed)["summary"]["run"], 1)
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 13"))
            call("grai_index", confirm=True)
            self.assertEqual(call(PLAN, **args)["summary"]["run"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
