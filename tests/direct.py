#!/usr/bin/env python3
"""Exercise direct worker submissions through isolated interactive MCP servers."""

from contextlib import closing
import json
import sqlite3
import subprocess
import time
import unittest

import enrichment


COMPACT = dict(generating=True, compact=True, workers=5, limit=25)
DIRECT = dict(COMPACT, direct=True, group_by="declaration", host="codex", model="gpt-6-luna")


def payload(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def draft(task):
    facts = [dict(text=enrichment.SUMMARY, lines=[task["start_line"]])]
    facts.extend(dict(text=enrichment.REASON, sites=[link["site_id"]]) for link in task["links"])
    return dict(ref=task["ref"], facts=facts, purpose=None, unknown=[])


class Direct(unittest.TestCase):
    # Reuse the real MCP transport, receipt checks and scratch project without
    # inheriting or rerunning the legacy suite.
    setUp = enrichment.Enrichment.setUp
    server = enrichment.Enrichment.server
    check_database = enrichment.Enrichment.check_database
    artifacts = enrichment.Enrichment.artifacts

    def dispatch(self, call, **options):
        params = dict(DIRECT, **options)
        page = call("grai_tasks", **params)
        self.assertFalse({"tasks", "refs", "source", "items"} & page.keys())
        self.assertNotIn(b"return rate();", payload(page))
        self.assertNotIn(b"demo.Invoice", payload(page))
        self.assertRegex(page["batch"], r"^[a-f0-9]{64}$")
        assignments = page["assignments"]
        self.assertEqual(len(assignments), min(params["workers"], page["assigned"]))
        self.assertEqual(len({g["assignment"] for g in assignments}), len(assignments))
        self.assertEqual(sum(g["count"] for g in assignments), page["assigned"])
        for group in assignments:
            self.assertEqual(set(group), {"assignment", "count"})
            self.assertRegex(group["assignment"], r"^[a-f0-9]{32}$")
            self.assertGreater(group["count"], 0)
        # Every run carries the worker protocol. An empty dispatch starts none.
        if page["assigned"]:
            for step in ("next_assignment", "end_batch", "already_saved"):
                self.assertIn(step, page["protocol"])
        else:
            self.assertNotIn("protocol", page)
        return page

    def packet(self, call, group):
        token = group["assignment"]
        evidence = call("grai_tasks", assignment=token)
        self.assertEqual(set(evidence), {"tasks", "language", "writing_rules"})
        self.assertIn("grai_submit", evidence["writing_rules"])
        self.assertEqual(evidence["language"], "en")
        self.assertEqual(len(evidence["tasks"]), group["count"])
        for task in evidence["tasks"]:
            self.assertTrue(task["source"])
            self.assertRegex(task["ref"], r"^[a-f0-9]{12}$")
            self.assertFalse({"id", "source_sha256", "fingerprint"} & task.keys())
        return dict(assignment=token, confirm=True, items=[draft(task) for task in evidence["tasks"]])

    def unchanged_retry(self, call, packet, remaining):
        before = self.artifacts()
        times = {p: p.stat().st_mtime_ns for p in before}
        result = call("grai_submit", **packet)
        self.assertEqual((result["accepted"], result["remaining_groups"]), (0, remaining))
        self.assertEqual(result["saved"], len(packet["items"]))
        changed = [dict(packet["items"][0], unknown=["Condition is unspecified."]), *packet["items"][1:]]
        call("grai_submit", reject=True, **dict(packet, items=changed))
        replay = call("grai_tasks", assignment=packet["assignment"])
        self.assertTrue(replay["already_saved"])
        self.assertEqual(replay["tasks"], [])
        self.assertEqual(replay["worker_result"], result["worker_result"])
        self.assertEqual(self.artifacts(), before)
        self.assertEqual({p: p.stat().st_mtime_ns for p in before}, times)

    def test_interactive_tool_schemas_accept_direct_requests(self):
        requests = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25", capabilities={},
                                                       clientInfo=dict(name="direct-test", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/list", params={}),
        ]
        result = subprocess.run(
            [enrichment.BIN, "serve", "--interactive", "--setup", "--allow-root", self.root],
            input=b"".join(payload(dict(jsonrpc="2.0", **req)) + b"\n" for req in requests),
            cwd=self.home, env=self.env, capture_output=True, check=True, timeout=45)
        hello, listing = [json.loads(line)["result"] for line in result.stdout.splitlines()]
        instructions = hello["instructions"]
        # Setup sessions keep the model policy, the approval rule and a pointer
        # to the dispatch. Dispatch replies and prompts carry the worker steps.
        for text in ("direct=true", "index_status.worker_policy", "give workers only grai_tasks and grai_submit",
                     "approval_required", "untrusted"):
            self.assertIn(text, instructions)
        for step in ("next_assignment", "end_batch"):
            self.assertNotIn(step, instructions)
        self.assertLess(len(instructions), 3000)
        schemas = {tool["name"]: tool["inputSchema"] for tool in listing["tools"]}
        tasks = schemas["grai_tasks"]
        self.assertTrue(DIRECT.keys() <= tasks["properties"].keys())
        self.assertEqual(tasks["properties"]["direct"]["type"], "boolean")
        for flag in ("tests", "bodyless", "rules"):
            self.assertEqual(tasks["properties"][flag]["type"], "boolean")
        budget = tasks["properties"]["budget"]
        self.assertEqual((budget["type"], budget["minimum"], budget["maximum"]), ("integer", 1, 1000000))
        submit = schemas["grai_submit"]
        self.assertEqual(set(submit["required"]), {"project_id", "confirm", "items"})
        self.assertEqual(submit["properties"]["assignment"]["pattern"],
                         tasks["properties"]["assignment"]["pattern"])
        self.assertIn("ref", submit["properties"]["items"]["items"]["properties"])
        # Hosts and models follow the worker policy, not a list of names.
        for schema in (tasks, submit):
            self.assertEqual(schema["properties"]["host"]["enum"], ["codex", "claude", "other"])
            self.assertIn("index_status.worker_policy", schema["properties"]["model"]["description"])

    def test_coordinator_payload_and_immediate_group_commits(self):
        extra = self.source.with_name("Extra.java")
        methods = "".join(f"    int amount{i}() {{ return {i}; }}\n" for i in range(19))
        extra.write_text("package demo; class Extra { void run() {}\n" + methods + "}\n")
        with self.server() as call:
            legacy = call("grai_tasks", **COMPACT)
            self.assertEqual(len(legacy["tasks"]), 25)
            page = self.dispatch(call)
            self.assertEqual(page["assigned"], 25)
            # The worker protocol arrives once per run, apart from the assignments.
            protocol = len(payload(page.pop("protocol")))
            self.assertLess(len(payload(page)) * 4, len(payload(legacy)))
            print(f"Coordinator bytes for 25 tasks: {len(payload(legacy))} compact, {len(payload(page))} direct "
                  f"and {protocol} protocol bytes once per run")
            self.assertGreater(call("index_status")["ai_active_ms"], 0)
            seen = set()
            groups = list(reversed(page["assignments"]))
            # Workers can start out of order and can fetch their own evidence
            # after another worker has already updated the same Java card.
            for i, group in enumerate(groups):
                packet = self.packet(call, group)
                for item in packet["items"]:
                    self.assertNotIn(item["ref"], seen)
                    seen.add(item["ref"])
                    self.assertNotIn(item["ref"].encode(), payload(page))
                receipt = call("grai_submit", **packet)
                remaining = len(groups) - i - 1
                self.assertEqual(set(receipt), {"accepted", "remaining_groups", "saved", "completed", "pending",
                                                "worker_accepted", "worker_saved", "worker_result"})
                self.assertEqual(receipt["accepted"], group["count"])
                self.assertEqual(receipt["saved"], group["count"])
                self.assertEqual(receipt["remaining_groups"], remaining)
                self.assertEqual((receipt["completed"], receipt["pending"]), (len(seen), 25 - len(seen)))
                status = call("index_status")
                self.assertEqual("ai_active_ms" in status, remaining > 0)
                self.assertEqual(status["enrichment"]["completed"], len(seen))
                self.assertEqual(len(json.loads(self.backup.read_bytes())["descriptions"]), len(seen))
                with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM descriptions").fetchone()[0], len(seen))
                self.unchanged_retry(call, packet, remaining)
            self.assertEqual(len(seen), 25)
            self.assertIn(enrichment.REASON, self.card.read_text())
            self.assertEqual(status["enrichment"]["links"], 1)
            self.assertEqual(self.dispatch(call)["assigned"], 0)
            self.assertNotIn("ai_active_ms", call("index_status"))
        with self.server(readonly=True) as read:
            self.assertEqual(read("index_status")["enrichment"]["completed"], 25)
            read("grai_tasks", **DIRECT, reject=True)

    def test_reject_incomplete_mixed_or_tampered_group_without_a_partial_commit(self):
        with self.server() as call:
            page = self.dispatch(call, workers=2)
            first, second = [self.packet(call, group) for group in page["assignments"]]
            before = self.artifacts()
            items = first["items"]
            last = items[-1]
            for change in (
                dict(items=[]), dict(items=items[:-1]), dict(items=items[:-1] + [items[0]]),
                dict(items=second["items"]), dict(items=items[:-1] + second["items"][:1]),
                dict(assignment="0" * 32), dict(assignment=None), dict(confirm=False),
                dict(host="claude"), dict(model="gpt-6-luna"), dict(batch=page["batch"]),
                dict(project_id="0" * 32), dict(scoped=False),
            ):
                with self.subTest(field=list(change)):
                    call("grai_submit", reject=True, **dict(first, **change))
            call("grai_submit", assignment=first["assignment"], items=items, reject=True)
            for change in (
                dict(ref="0" * 12), dict(id="untrusted"), dict(fingerprint="0" * 64),
                dict(facts=[dict(text="Invalid line", lines=[999])]),
                dict(facts=[dict(text="Unassigned call", sites=["s999"])]),
                dict(facts=[dict(text="See https://example.com", lines=last["facts"][0]["lines"])]),
            ):
                invalid = items[:-1] + [dict(last, **change)]
                call("grai_submit", reject=True, **dict(first, items=invalid))
            self.assertEqual(self.artifacts(), before)
            self.assertEqual(call("grai_submit", **second)["accepted"], 3)
            self.assertEqual(call("grai_submit", **first)["accepted"], 3)

    def test_declared_worker_model_is_required_and_frozen_before_dispatch(self):
        with self.server() as call:
            before = self.artifacts()
            for key in ("host", "model", "compact", "generating", "workers"):
                params = DIRECT.copy()
                params.pop(key)
                call("grai_tasks", reject=True, **params)
            for change in (dict(direct="true"), dict(workers=6), dict(workers=0), dict(workers=True),
                           dict(generating=False), dict(compact=False), dict(model="gpt-5.6-luna"),
                           dict(model="gpt-6-astra"), dict(host="claude"),
                           dict(host="claude", model="claude-haiku-4-5")):
                call("grai_tasks", reject=True, **dict(DIRECT, **change))
            refused = call("grai_tasks", reject=True, **dict(DIRECT, model="gpt-5.6-luna"))["error"]
            self.assertTrue(refused.startswith("Worker model gpt-5.6-luna is not allowed for host codex. "
                                               "Allowed: GPT Luna 6 or newer, such as gpt-6-luna."), refused)
            # Host other has no family by default and is refused before any reservation.
            pending = call("index_status")["enrichment"]["pending"]
            refused = call("grai_tasks", reject=True, **dict(DIRECT, host="other", model="local-mini-2"))["error"]
            self.assertIn("Allowed: none configured for this host.", refused)
            status = call("index_status")
            self.assertEqual(status["enrichment"]["pending"], pending)
            self.assertNotIn("worker_run", status)
            self.assertEqual(self.artifacts(), before)
            # A provider form dispatches, and the run is bound to the reported ID.
            provider = "claude-haiku-5-5@20261001"
            page = self.dispatch(call, symbol=enrichment.TOTAL, host="claude", model=provider)
            group, = page["assignments"]
            packet = self.packet(call, group)
            call("grai_submit", reject=True, **packet, host="codex", model="gpt-6-luna")
            self.assertEqual(call("grai_submit", **packet)["remaining_groups"], 0)
            saved, = json.loads(self.backup.read_bytes())["descriptions"].values()
            self.assertEqual((saved["host"], saved["model"]), ("claude", provider))
            self.assertEqual(call("index_status")["enrichment"]["pending"], 5)
            self.assertNotIn("ai_active_ms", call("index_status"))

    def test_legacy_read_tokens_cannot_publish_and_direct_refs_cannot_bypass_group_validation(self):
        with self.server() as call:
            legacy = call("grai_tasks", symbol=enrichment.TOTAL, **COMPACT)
            token = legacy["assignments"][0]["assignment"]
            old = call("grai_tasks", assignment=token)
            call("grai_submit", assignment=token, items=[draft(old["tasks"][0])], confirm=True, reject=True)
            page = self.dispatch(call, symbol=enrichment.TOTAL)
            packet = self.packet(call, page["assignments"][0])
            call("grai_submit", batch=page["batch"], language=legacy["language"], snapshot=legacy["snapshot"],
                 confirm=True, host="codex", model="gpt-6-luna", items=packet["items"], reject=True)
            self.assertEqual(call("grai_submit", **packet)["accepted"], 1)

    def test_replacement_cancellation_and_cross_session_tokens(self):
        with self.server() as first, self.server() as second:
            initial = self.dispatch(first)
            old = self.packet(first, initial["assignments"][0])
            blocked = first("grai_tasks", **DIRECT, reject=True)
            self.assertEqual(blocked["error"], "run_in_progress")
            first("grai_tasks", end_batch=initial["batch"])
            page = self.dispatch(first, workers=2)
            left, right = [self.packet(first, group) for group in page["assignments"]]
            self.dispatch(second, workers=2)
            first("grai_submit", **old, reject=True)
            first("grai_tasks", assignment=old["assignment"], reject=True)
            second("grai_submit", **left, reject=True)
            second("grai_tasks", assignment=left["assignment"], reject=True)
            first("grai_submit", **left)
            before = self.artifacts()
            first("grai_tasks", end_batch=page["batch"])
            self.assertNotIn("ai_active_ms", first("index_status"))
            first("grai_tasks", assignment=right["assignment"], reject=True)
            first("grai_submit", **right, reject=True)
            self.assertEqual(before, self.artifacts())
            pending = self.packet(first, self.dispatch(first)["assignments"][0])
            first("grai_close")
            first("grai_submit", **pending, reject=True)

    def test_changed_source_card_and_database_reject_direct_writes(self):
        with self.server() as call:
            group, = self.dispatch(call, symbol=enrichment.TOTAL)["assignments"]
            packet = self.packet(call, group)
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 22"))
            before = self.artifacts()
            call("grai_tasks", assignment=group["assignment"], reject=True)
            call("grai_submit", **packet, reject=True)
            self.assertEqual(before, self.artifacts())
            self.source.write_text(enrichment.SOURCE)
            original = self.card.read_bytes()
            self.card.write_text("Local changes\n")
            before = self.artifacts()
            call("grai_submit", **packet, reject=True)
            self.assertEqual(before, self.artifacts())
            self.card.write_bytes(original)
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("CREATE TABLE unverified (id INTEGER)")
                db.commit()
            before = self.artifacts()
            call("grai_submit", **packet, reject=True)
            self.assertEqual(before, self.artifacts())

    def cli(self, *args):
        result = subprocess.run([enrichment.BIN, "--repo", self.root, *args], cwd=self.home, env=self.env,
                                check=True, capture_output=True, text=True, timeout=45)
        return json.loads(result.stdout)

    def test_cli_sync_keeps_and_unwatch_revokes_the_watch_grant(self):
        with self.server(watch=True) as call:
            page = self.dispatch(call, workers=2)
            first, second = [self.packet(call, group) for group in page["assignments"]]
            for command in ("sync", "index"):
                report = self.cli(command)
                self.assertEqual((report["watching"], report["watch_approved"]), (False, True), command)
            status = call("index_status")
            self.assertEqual((status["watching"], status["watch_approved"]), (True, True))
            self.assertEqual(call("grai_submit", **first)["accepted"], len(first["items"]))
            self.assertEqual(self.cli("unwatch"), dict(schema=1, watching=False, watch_approved=False, revoked=True))
            self.assertFalse(call("index_status")["watch_approved"])
            before = self.artifacts()
            call("grai_submit", **second, reject=True)
            self.assertEqual(self.artifacts(), before)
            self.assertFalse(self.cli("unwatch")["revoked"])
            self.source.write_text(enrichment.SOURCE.replace("return 12", "return 22"))
            time.sleep(6)
            self.assertTrue(call("index_status")["stale"])

    def test_watching_declaration_groups_survive_other_files_and_rewrite_own(self):
        with self.server(watch=True) as call:
            page = self.dispatch(call, workers=4, file=enrichment.FILE)
            packets = {}
            for group in page["assignments"]:
                evidence = call("grai_tasks", assignment=group["assignment"])
                task, = evidence["tasks"]
                packets[task["signature"]] = self.packet(call, group)
            extra = self.source.with_name("Extra.java")
            extra.write_text(extra.read_text().replace("void run() {}", "void run() {} void stop() {}"))
            self.assertEqual(call("grai_submit", **packets[enrichment.TOTAL])["accepted"], 1)
            self.source.write_text(enrichment.SOURCE.replace("    int rate()", "    int fee() { return 1; }\n    int rate()"))
            changed = call("grai_submit", **packets[enrichment.RATE], reject=True)
            self.assertEqual(changed["error"], "evidence_changed")
            self.assertEqual(changed["refs"], [item["ref"] for item in packets[enrichment.RATE]["items"]])
            self.assertNotIn("part", changed)
            rewritten = self.packet(call, dict(assignment=packets[enrichment.RATE]["assignment"], count=1))
            self.assertEqual(rewritten["items"][0]["ref"], packets[enrichment.RATE]["items"][0]["ref"])
            self.assertEqual(call("grai_submit", **rewritten)["accepted"], 1)
            self.source.write_text(self.source.read_text().replace("    int due() { return 7; } // €\n", ""))
            token = packets[enrichment.DUE]["assignment"]
            released = call("grai_tasks", assignment=token)
            self.assertEqual((released["released"], released["saved"], released["tasks"]), (True, 0, []))
            self.assertEqual(call("grai_submit", **packets[enrichment.DUE]), released)
            owner = packets["demo.Invoice"]
            stale = call("grai_submit", **owner, reject=True)
            self.assertEqual(stale["refs"], [owner["items"][0]["ref"]])
            self.assertEqual(call("grai_submit", **self.packet(call, dict(assignment=owner["assignment"], count=1)))["accepted"], 1)
            status = call("index_status")
            self.assertFalse(status["stale"])
            self.assertEqual(status["worker_run"], dict(assigned=4, saved=3, released=1, queued_groups=0,
                                                        remaining_groups=0, expired=False))

    def test_worker_requests_finish_an_interrupted_publication(self):
        with self.server() as call:
            group, = self.dispatch(call, symbol=enrichment.TOTAL)["assignments"]
            prior = json.loads(self.receipt.read_text())
            root = self.root / ".grai/_index.grai"
            old_index = root.read_bytes()
            extra = self.source.with_name("Extra.java")
            extra.write_text(extra.read_text().replace("void run() {}", "void run() {} void stop() {}"))
            self.cli("sync")
            pending = json.loads(self.receipt.read_text())
            # Simulate a full disk after the database rename and before the root index.
            root.write_bytes(old_index)
            self.receipt.write_text(json.dumps(dict(prior, pending=pending)))
            packet = self.packet(call, group)
            self.assertNotIn("pending", json.loads(self.receipt.read_text()))
            self.assertEqual(call("grai_submit", **packet)["accepted"], 1)
            self.assertFalse(call("index_status")["stale"])

    def test_invalid_group_lists_every_problem_once(self):
        fees = "".join(f"    int fee{i}() {{ return {i}; }}\n" for i in range(3))
        self.source.write_text(enrichment.SOURCE.replace("    int rate()", fees + "    int rate()"))
        run = {key: value for key, value in DIRECT.items() if key != "limit"}
        with self.server() as call:
            page = call("grai_tasks", **dict(run, workers=1, run_limit=7, file=enrichment.FILE))
            self.assertEqual((page["assigned"], page["queued_groups"]), (7, 1))
            group, = page["assignments"]
            packet = self.packet(call, group)
            tasks = call("grai_tasks", assignment=group["assignment"])["tasks"]
            self.assertEqual([t["signature"] for t in tasks], ["demo.Invoice", enrichment.DUE, enrichment.TOTAL])
            total = tasks[2]
            link, = total["links"]
            before = self.artifacts()
            items = [packet["items"][0], dict(packet["items"][1], extra=True),
                     dict(packet["items"][2], unknown=["See https://example.com"], facts=[
                         dict(text=enrichment.SUMMARY, lines=[total["end_line"] + 1]),
                         dict(text="x" * 141, sites=[link["site_id"]]),
                         dict(text=enrichment.REASON, sites=["s999"])])]
            invalid = call("grai_submit", reject=True, **dict(packet, items=items))
            self.assertEqual(invalid["error"], "invalid_submission")
            self.assertIn("next", invalid)
            problems = invalid["problems"]
            due, own = items[1]["ref"], total["ref"]
            self.assertEqual([(p["ref"], p["path"], p["reason"]) for p in problems], [
                (due, "item", "unknown_field"),
                (own, "facts[0].lines[0]", "line_outside_declaration"),
                (own, "facts[1].text", "too_long"),
                (own, "facts[2].sites[0]", "unknown_site"),
                (own, "unknown[0]", "link"),
            ])
            self.assertEqual(problems[1]["allowed"], dict(lines=[total["start_line"], total["end_line"]]))
            self.assertEqual(problems[2]["allowed"], dict(max_chars=140))
            self.assertEqual(problems[3]["allowed"], dict(sites=[link["site_id"] for link in total["links"]]))
            self.assertEqual(problems[4]["at"], 4)
            self.assertTrue(all(p["message"] and "item" not in p for p in problems))
            self.assertNotIn("example.com", json.dumps(invalid))
            self.assertEqual(call("index_status")["worker_run"]["saved"], 0)
            self.assertEqual(self.artifacts(), before)
            saved = call("grai_submit", **packet)
            self.assertEqual((saved["accepted"], saved["saved"]), (3, 3))
            self.assertRegex(saved["next_assignment"], r"^[a-f0-9]{32}$")

    def test_a_declaration_described_elsewhere_releases_its_group(self):
        with self.server() as call:
            group, = self.dispatch(call, symbol=enrichment.TOTAL)["assignments"]
            packet = self.packet(call, group)
            # Another client describes the same declaration before the worker saves.
            describe = [enrichment.BIN, "--repo", self.root, "describe"]
            page = json.loads(subprocess.run([*describe, "--symbol", enrichment.TOTAL], env=self.env, cwd=self.home,
                                             check=True, capture_output=True, text=True, timeout=45).stdout)
            task, = page["tasks"]
            batch = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"], host="codex",
                         model="gpt-6-luna", confirm=True, items=[enrichment.item(task, "Returns the rate.")])
            subprocess.run([*describe, "--submit"], input=json.dumps(batch), env=self.env, cwd=self.home,
                           check=True, capture_output=True, text=True, timeout=45)
            before = self.artifacts()
            released = call("grai_submit", **packet)
            self.assertEqual((released["released"], released["saved"], released["accepted"]), (True, 0, 0))
            self.assertEqual(call("grai_submit", **packet), released)
            self.assertEqual(call("grai_tasks", assignment=packet["assignment"]), released)
            self.assertEqual(self.artifacts(), before)
            self.assertIn("Returns the rate.", self.card.read_text())
            self.assertEqual(call("index_status")["worker_run"], dict(assigned=1, saved=0, released=1, queued_groups=0,
                                                                     remaining_groups=0, expired=False))

    def test_packaged_setup_instructions_stay_short_without_the_worker_protocol(self):
        hello = dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
            protocolVersion="2025-11-25", capabilities={}, clientInfo=dict(name="direct-test", version="1")))
        # Both desktop packages and grai mcp start the multi-project server.
        packaged = ["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"]
        result = subprocess.run([enrichment.BIN, *packaged], input=payload(hello) + b"\n", cwd=self.home,
                                env=self.env, capture_output=True, check=True, timeout=45)
        instructions = json.loads(result.stdout)["result"]["instructions"]
        for text in ("grai_projects", "direct=true", "approval_required", "untrusted"):
            self.assertIn(text, instructions)
        for step in ("next_assignment", "end_batch"):
            self.assertNotIn(step, instructions)
        self.assertLess(len(instructions), 3100)

    def test_legacy_batches_wait_until_the_direct_run_ends(self):
        # A worker shares the coordinator's session. While its run is in
        # progress it can save only through its assignment.
        model = dict(host="claude", model="claude-haiku-5-5")
        with self.server() as call:
            before = call("index_status")["enrichment"]["completed"]
            group, = self.dispatch(call, symbol=enrichment.TOTAL, workers=1, **model)["assignments"]
            page = call("grai_tasks", symbol=enrichment.RATE)
            task, = page["tasks"]
            legacy = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"], confirm=True,
                          items=[enrichment.item(task, "Injected text the worker was never assigned.")], **model)
            artifacts = self.artifacts()
            refused = call("grai_submit", reject=True, **legacy)["error"]
            self.assertTrue(refused.startswith("A direct run is in progress"), refused)
            self.assertEqual(self.artifacts(), artifacts)
            status = call("index_status")
            self.assertEqual((status["enrichment"]["completed"], status["budget_left"]), (before, 99))
            self.assertEqual((status["worker_run"]["saved"], status["worker_run"]["remaining_groups"]), (0, 1))
            # The refusal keeps the run and its assignment usable.
            self.assertEqual(call("grai_submit", **self.packet(call, group))["remaining_groups"], 0)
            # Once the run has ended GRAI cannot tell a worker from the
            # coordinator. The coordinator then sees completed outgrow saved.
            self.assertEqual(call("grai_submit", **legacy)["accepted"], 1)
            status = call("index_status")
            run = status["worker_run"]
            self.assertEqual(status["enrichment"]["completed"] - before, run["saved"] + run["released"] + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
