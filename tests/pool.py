#!/usr/bin/env python3
"""Check bounded direct work queues with real MCP requests in disposable homes."""

import json
import unittest

import direct
import enrichment


RUN = {key: value for key, value in direct.DIRECT.items() if key != "limit"}
FILE = "src/Extra.java"
METHODS = 108


class Pool(unittest.TestCase):
    server = direct.Direct.server
    check_database = direct.Direct.check_database
    artifacts = direct.Direct.artifacts

    def setUp(self):
        direct.Direct.setUp(self)
        self.extra = self.source.with_name("Extra.java")
        body = "".join(f"    int amount{i}() {{ return {i}; }}\n" for i in range(METHODS))
        self.extra.write_text("package demo; class Extra {\n" + body + "}\n")

    def start(self, call, workers, limit, **options):
        owner, = call("grai_tasks", symbol="demo.Extra")["tasks"]
        page = call("grai_tasks", **dict(RUN, workers=workers, run_limit=limit, file=FILE, after=owner["id"],
                                         **options))
        self.assertEqual(page["assigned"], limit)
        self.assertNotIn("tasks", page)
        self.assertNotIn("refs", page)
        self.assertNotIn(b"amount", direct.payload(page))
        groups = page["assignments"]
        self.assertEqual(len(groups), workers)
        self.assertGreater(page["queued_groups"], 0)
        for group in groups:
            self.assertEqual(set(group), {"assignment", "count"})
            self.assertIn(group["count"], range(1, 6))
        # Only initial assignments start worker chains, which receive the rules.
        self.heads = getattr(self, "heads", set()) | {g["assignment"] for g in groups}
        return page

    def read(self, call, token, expected=None):
        self.assertRegex(token, r"^[a-f0-9]{32}$")
        data = call("grai_tasks", assignment=token)
        if token in self.heads:
            self.assertEqual(set(data), {"language", "tasks", "writing_rules"})
            self.assertIn("grai_submit", data["writing_rules"])
        else:
            self.assertEqual(set(data), {"language", "tasks"})
        self.assertEqual(data["language"], "en")
        tasks = data["tasks"]
        self.assertIn(len(tasks), range(1, 6))
        if expected is not None:
            self.assertEqual(len(tasks), expected)
        items = []
        for task in tasks:
            self.assertEqual(task["file"], FILE)
            self.assertFalse({"id", "fingerprint", "source_sha256"} & task.keys())
            number = task["start_line"] - 2
            self.assertEqual(task["signature"], f"demo.Extra#amount{number}()")
            self.assertEqual(task["source"].strip(), f"int amount{number}() {{ return {number}; }}")
            item = direct.draft(task)
            item["facts"][0]["text"] = f"Returns the fixed amount {number}."
            items.append(item)
        return dict(assignment=token, confirm=True, items=items)

    def drain(self, call, workers, limit):
        page = self.start(call, workers, limit)
        pending = [self.read(call, group["assignment"], group["count"]) for group in page["assignments"]]
        tokens = {packet["assignment"] for packet in pending}
        self.assertEqual(len(tokens), workers)
        queued = page["queued_groups"]
        refs = set()
        completed = 0
        first = None
        # Hold the first worker's entire packet until the faster workers have
        # committed all other groups, including those on the same Java card.
        slow = pending.pop(0)
        by_worker = {}
        while pending:
            packet = pending.pop()
            if not completed:
                mixed = packet["items"][:-1] + slow["items"][:1]
                call("grai_submit", **dict(packet, items=mixed), reject=True)
            receipt = call("grai_submit", **packet)
            count = len(packet["items"])
            completed += count
            own = by_worker.get(packet["assignment"], 0) + count
            self.assertEqual((receipt["worker_saved"], receipt["worker_accepted"]), (own, own))
            if "next_assignment" in receipt:
                by_worker[receipt["next_assignment"]] = own
            refs.update(item["ref"] for item in packet["items"])
            self.assertEqual(len(refs), completed)
            self.assertEqual((receipt["accepted"], receipt["saved"]), (count, count))
            self.assertEqual(receipt["completed"], completed)
            self.assertEqual(receipt["remaining_groups"], queued + len(pending) + 1)
            self.assertEqual("next_assignment" in receipt, queued > 0)
            if first is not None:
                prior = call("grai_submit", **first)
                self.assertEqual(prior["accepted"], 0)
                self.assertNotIn("next_assignment", prior)
                first = None
            if queued:
                queued -= 1
                token = receipt["next_assignment"]
                self.assertNotIn(token, tokens)
                self.assertNotIn(token.encode(), direct.payload(page))
                tokens.add(token)
                if completed == count:
                    # Recover a lost acknowledgement without consuming another group.
                    first = packet
                    retry = call("grai_submit", **packet)
                    self.assertEqual(retry, dict(receipt, accepted=0))
                    recovered = call("grai_tasks", assignment=packet["assignment"])
                    self.assertEqual(recovered["tasks"], [])
                    self.assertTrue(recovered["already_saved"])
                    self.assertEqual(recovered["next_assignment"], token)
                    self.assertEqual(recovered["worker_saved"], count)
                    reordered = dict(packet, items=packet["items"][::-1])
                    self.assertEqual(call("grai_submit", **reordered), retry)
                    changed = [dict(packet["items"][0], unknown=["Unexpected value."]), *packet["items"][1:]]
                    call("grai_submit", **dict(packet, items=changed), reject=True)
                pending.append(self.read(call, token))
        self.assertEqual(queued, 0)
        self.assertEqual(len(tokens), workers + page["queued_groups"])
        self.assertEqual(completed, limit - len(slow["items"]))
        self.assertGreater(call("index_status")["ai_active_ms"], 0)
        last = call("grai_submit", **slow)
        refs.update(item["ref"] for item in slow["items"])
        self.assertEqual(len(refs), limit)
        self.assertEqual(last["remaining_groups"], 0)
        self.assertEqual(last["worker_saved"], len(slow["items"]))
        self.assertNotIn("next_assignment", last)
        status = call("index_status")
        self.assertNotIn("ai_active_ms", status)
        self.assertEqual(status["worker_run"], dict(assigned=limit, saved=limit, released=0, queued_groups=0,
                                                     remaining_groups=0, expired=False))
        self.assertEqual(status["enrichment"]["completed"], limit)
        self.assertEqual(status["enrichment"]["pending"], METHODS + 5 - limit)
        saved = enrichment.saved_descriptions(self.db, self.receipt)
        self.assertCountEqual([row["summary"] for row in saved.values()],
                              [f"Returns the fixed amount {n}." for n in range(limit)])
        owner, = call("grai_tasks", symbol="demo.Extra")["tasks"]
        next_task, = call("grai_tasks", file=FILE, after=owner["id"], limit=1)["tasks"]
        self.assertEqual(next_task["signature"], f"demo.Extra#amount{limit}()")

    def test_worker_receipts_and_repair_after_rejected_fields(self):
        with self.server() as call:
            page = self.start(call, workers=1, limit=40)
            token = page["assignments"][0]["assignment"]
            for n in range(1, 9):
                packet = self.read(call, token)
                if n == 2:
                    bad = call("grai_submit", **packet, snapshot="do-not-echo", reject=True)
                    self.assertEqual((bad["error"], bad["problems"][0]["path"]), ("invalid_submission", "arguments"))
                    self.assertNotIn("do-not-echo", json.dumps(bad))
                    items = [*packet["items"]]
                    items[1] = dict(items[1], extra=True)
                    invalid = call("grai_submit", **dict(packet, items=items), reject=True)
                    problem, = invalid["problems"]
                    self.assertEqual((problem["ref"], problem["path"], problem["reason"]),
                                     (items[1]["ref"], "item", "unknown_field"))
                    self.assertEqual(call("index_status")["worker_run"]["saved"], 5)
                saved = call("grai_submit", **packet)
                self.assertEqual(saved["saved"], 5)
                self.assertEqual((saved["worker_saved"], saved["worker_accepted"]), (n * 5, n * 5))
                token = saved.get("next_assignment")
            self.assertIsNone(token)
            self.assertEqual(saved["worker_result"], "worker_saved: 40, worker_accepted: 40")
            self.assertEqual(call("index_status")["worker_run"]["saved"], 40)

    def test_fast_worker_can_drain_before_slow_worker(self):
        with self.server() as call:
            self.drain(call, workers=2, limit=37)

    def test_five_workers_complete_full_cap_exactly_once(self):
        with self.server() as call:
            self.drain(call, workers=5, limit=100)

    def test_cancel_revokes_followups_and_preserves_saved_groups(self):
        with self.server() as call:
            page = self.start(call, workers=2, limit=38)
            fast, slow = [self.read(call, group["assignment"]) for group in page["assignments"]]
            saved = call("grai_submit", **fast)
            token = saved["next_assignment"]
            call("grai_tasks", assignment=token, run_limit=100, reject=True)
            call("grai_tasks", assignment=token, project_id="0" * 32, reject=True)
            next_packet = self.read(call, token)
            before = self.artifacts()
            call("grai_tasks", end_batch=page["batch"])
            for packet in (fast, slow, next_packet):
                call("grai_tasks", assignment=packet["assignment"], reject=True)
                call("grai_submit", **packet, reject=True)
            status = call("index_status")
            self.assertNotIn("ai_active_ms", status)
            self.assertEqual(status["enrichment"]["completed"], saved["accepted"])
            self.assertEqual(before, self.artifacts())
            new = self.start(call, workers=2, limit=38)
            self.assertNotEqual(new["batch"], page["batch"])
            call("grai_tasks", end_batch=page["batch"])
            self.read(call, new["assignments"][0]["assignment"])

    def test_replacement_and_changed_source_revoke_outstanding_work(self):
        with self.server() as call:
            # Two runs of 55 need more than a selection's first 100 declarations.
            page = self.start(call, workers=2, limit=55, budget=110)
            token = page["assignments"][0]["assignment"]
            followup = call("grai_submit", **self.read(call, token))["next_assignment"]
            old = self.read(call, followup)
            blocked = call("grai_tasks", **dict(RUN, workers=2, run_limit=55), reject=True)
            self.assertEqual(blocked["error"], "run_in_progress")
            call("grai_index", confirm=False, reject=True)
            self.assertEqual(self.read(call, followup), old)
            call("grai_tasks", end_batch=page["batch"])
            update = self.start(call, workers=2, limit=55)
            call("grai_tasks", assignment=followup, reject=True)
            call("grai_submit", **old, reject=True)
            active = update["assignments"][0]["assignment"]
            new_token = call("grai_submit", **self.read(call, active))["next_assignment"]
            new = self.read(call, new_token)
            before = self.artifacts()
            self.extra.write_text(self.extra.read_text().replace("return 0;", "return -1;"))
            call("grai_tasks", assignment=new_token, reject=True)
            call("grai_submit", **new, reject=True)
            self.assertEqual(self.artifacts(), before)

    def test_byte_budget_can_split_a_group_before_five_tasks(self):
        # Each method fits the worker budget. Five source excerpts with 32
        # resolved call sites each cannot fit the same evidence packet.
        body = "/*" + "x" * 7100 + "*/ return " + "+".join(["rate()"] * 32) + ";"
        methods = "".join(f"    int amount{i}() {{ {body} }}\n" for i in range(5))
        self.extra.write_text("package demo; class Extra {\n" + methods + "    int rate() { return 1; }\n}\n")
        with self.server() as call:
            run = self.start(call, workers=1, limit=5)
            token = run["assignments"][0]["assignment"]
            observed = []
            for i in range(run["queued_groups"] + 1):
                evidence = call("grai_tasks", assignment=token)
                tasks = evidence["tasks"]
                self.assertLess(len(tasks), 5)
                self.assertTrue(all(len(task["links"]) == 32 for task in tasks))
                observed.extend(task["signature"] for task in tasks)
                saved = call("grai_submit", assignment=token, confirm=True, items=[direct.draft(t) for t in tasks])
                self.assertEqual(saved["remaining_groups"], run["queued_groups"] - i)
                token = saved.get("next_assignment")
            self.assertIsNone(token)
            self.assertCountEqual(observed, [f"demo.Extra#amount{i}()" for i in range(5)])

    def test_run_limit_is_direct_only_and_excludes_page_limit(self):
        with self.server() as call:
            before = self.artifacts()
            for value in (0, -1, 101, "5", True, None, 1.5):
                call("grai_tasks", **RUN, run_limit=value, reject=True)
            for params in ({}, dict(generating=True, compact=True, workers=2), direct.DIRECT,
                           dict(RUN, direct=False), dict(RUN, limit=1), dict(RUN, compact=False),
                           dict(RUN, workers=0), dict(RUN, generating=False)):
                call("grai_tasks", **params, run_limit=5, reject=True)
            self.assertEqual(self.artifacts(), before)
            self.assertNotIn("ai_active_ms", call("index_status"))

    def test_small_filtered_and_empty_runs_do_not_pull_unrelated_work(self):
        with self.server() as call:
            invoice = call("grai_tasks", file=enrichment.FILE)["tasks"]
            ids = [task["id"] for task in invoice if task["signature"] in (enrichment.TOTAL, enrichment.RATE)]
            self.assertEqual(len(ids), 2)
            options = dict(RUN, run_limit=100, ids=ids)
            page = call("grai_tasks", **options)
            self.assertEqual((page["assigned"], page["queued_groups"]), (2, 0))
            observed = set()
            for group in page["assignments"]:
                token = group["assignment"]
                tasks = call("grai_tasks", assignment=token)["tasks"]
                observed.update(t["signature"] for t in tasks)
                receipt = call("grai_submit", assignment=token, confirm=True, items=[direct.draft(t) for t in tasks])
                self.assertNotIn("next_assignment", receipt)
            self.assertEqual(observed, {enrichment.TOTAL, enrichment.RATE})
            empty = call("grai_tasks", **options)
            self.assertEqual((empty["assigned"], empty["queued_groups"], empty["assignments"]), (0, 0, []))
            self.assertNotIn("tasks", empty)
            one = call("grai_tasks", **RUN, run_limit=1, symbol=enrichment.DUE)
            self.assertEqual((one["assigned"], one["queued_groups"]), (1, 0))
            task, = call("grai_tasks", assignment=one["assignments"][0]["assignment"])["tasks"]
            self.assertEqual(task["signature"], enrichment.DUE)

    def test_explicit_refresh_keeps_outstanding_assignments(self):
        with self.server() as call:
            page = self.start(call, workers=2, limit=55)
            token = page["assignments"][0]["assignment"]
            followup = call("grai_submit", **self.read(call, token))["next_assignment"]
            packet = self.read(call, followup)
            self.source.write_text(self.source.read_text().replace("return 12;", "return 13;"))
            # Without a watcher, a stale read waits for an explicit refresh.
            call("grai_tasks", assignment=followup, reject=True)
            self.assertTrue(call("grai_index", confirm=True)["indexed"])
            self.assertEqual(self.read(call, followup), packet)
            saved = call("grai_submit", **packet)
            self.assertEqual(saved["accepted"], len(packet["items"]))
            blocked = call("grai_tasks", **dict(RUN, workers=2, run_limit=55), reject=True)
            self.assertEqual(blocked["error"], "run_in_progress")
            run = call("index_status")["worker_run"]
            self.assertEqual((run["saved"], run["released"]), (10, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
