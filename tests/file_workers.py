#!/usr/bin/env python3
"""Exercise direct, file-scoped workers against real MCP sessions in disposable homes."""

import re
import unittest

import direct
import enrichment


EXTRA = "src/Extra.java"
FILE_RUN = dict(direct=True, generating=True, compact=True, workers=5, host="codex", model="gpt-6-luna")
# Physical lines end with LF, a lone CR or CRLF, as GRAI counts them.
LINE = re.compile(r"[^\r\n]*(?:\r\n?|\n)|[^\r\n]+\Z")
PART_LINES = 3000
PART_BYTES = 32 * 1024


def windows(lines):
    """Each part's first and last line: a part ends after 3,000 lines or before
    the line that would take its JSON string, quotes included, over 32 KiB."""
    parts, first, count, size = [], 1, 0, 2
    for number, line in enumerate(lines, 1):
        cost = len(direct.payload(line)) - 2
        if count and (count == PART_LINES or size + cost > PART_BYTES):
            parts.append((first, number - 1))
            first, count, size = number, 0, 2
        count += 1
        size += cost
    return [*parts, (first, len(lines))]


class FileWorkers(unittest.TestCase):
    setUp = direct.Direct.setUp
    server = direct.Direct.server
    check_database = direct.Direct.check_database
    artifacts = direct.Direct.artifacts

    def dispatch(self, call, **options):
        params = dict(FILE_RUN, **options)
        page = call("grai_tasks", **params)
        self.assertEqual(page["group_by"], "file")
        self.assertFalse({"tasks", "file_context", "source", "refs"} & page.keys())
        self.assertNotIn(b"return rate();", direct.payload(page))
        groups = page["assignments"]
        self.assertLessEqual(len(groups), params["workers"])
        self.assertEqual(min(page["files_assigned"], params["workers"]), len(groups))
        self.assertEqual(len({g["assignment"] for g in groups}), len(groups))
        for group in groups:
            self.assertEqual(set(group), {"assignment", "count"})
            self.assertRegex(group["assignment"], r"^[a-f0-9]{32}$")
            self.assertIn(group["count"], range(1, 26))
        # Initial assignments start worker chains. Their first part carries the rules.
        self.heads = getattr(self, "heads", set()) | {g["assignment"] for g in groups}
        return page

    def read(self, call, token, *, reuse=False, **options):
        reply = call("grai_tasks", assignment=token, **options)
        self.assertEqual(reply["language"], "en")
        head = token in getattr(self, "heads", ()) and options.get("part", 1) == 1
        if head or options.get("rules") is True:
            self.assertIn("grai_submit", reply["writing_rules"])
        else:
            self.assertNotIn("writing_rules", reply)
        # A worker read stays under 60 KiB, within the default MCP output limits of hosts.
        self.assertLess(len(direct.payload(reply)), 60 * 1024)
        context = reply["file_context"]
        path = context["file"]
        self.assertIn(path, (EXTRA, enrichment.FILE))
        # read_text() would normalize CRLF and mask broken byte boundaries.
        lines = LINE.findall((self.root / path).read_bytes().decode("utf-8"))
        parts = windows(lines)
        part = context["part"]
        self.assertEqual(context["parts"], len(parts))
        self.assertIn(part, range(1, context["parts"] + 1))
        start, end = context["start_line"], context["end_line"]
        self.assertEqual((start, end), parts[part - 1])
        self.assertLessEqual(end - start + 1, PART_LINES)
        if reuse:
            self.assertTrue(context["reuse"])
            self.assertNotIn("source", context)
        else:
            self.assertEqual(context["source"], "".join(lines[start - 1:end]))
            self.assertLessEqual(len(direct.payload(context["source"])), PART_BYTES)
        self.assertLessEqual(len(reply["tasks"]), 25)
        for task in reply["tasks"]:
            self.assertEqual(task["file"], path)
            self.assertRegex(task["ref"], r"^[a-f0-9]{12}$")
            self.assertFalse({"source", "id", "fingerprint", "source_sha256"} & task.keys())
            self.assertIsInstance(task["links"], list)
            self.assertLessEqual(task["start_line"], task["end_line"])
            self.assertIn(task["end_line"], range(1, end + 1))
        return reply

    def save(self, call, token, reply):
        self.assertTrue(reply["tasks"])
        items = [direct.draft(task) for task in reply["tasks"]]
        receipt = call("grai_submit", assignment=token, confirm=True, items=items)
        self.assertEqual((receipt["accepted"], receipt["saved"]), (len(items), len(items)))
        return receipt

    def test_default_dispatch_assigns_each_complete_file_to_just_one_worker(self):
        expected = {
            enrichment.FILE: {"demo.Invoice", enrichment.DUE, enrichment.RATE, enrichment.TOTAL},
            EXTRA: {"demo.Extra", "demo.Extra#run()"},
        }
        with self.server() as call:
            page = self.dispatch(call)
            self.assertEqual(page["assigned"], 6)
            self.assertEqual(len(page["assignments"]), 2)
            for group in reversed(page["assignments"]):
                token = group["assignment"]
                reply = self.read(call, token)
                path = reply["file_context"]["file"]
                signatures = expected.pop(path)
                self.assertEqual(group["count"], len(signatures))
                self.assertCountEqual([t["signature"] for t in reply["tasks"]], signatures)
                saved = self.save(call, token, reply)
                self.assertNotIn("next_assignment", saved)
                self.assertEqual(saved["worker_saved"], len(signatures))
                replay = call("grai_tasks", assignment=token)
                self.assertTrue(replay["already_saved"])
                self.assertEqual(replay["tasks"], [])
                self.assertNotIn("file_context", replay)
            self.assertFalse(expected)
            status = call("index_status")["enrichment"]
            self.assertEqual((status["pending"], status["links"]), (0, 1))
            empty = self.dispatch(call)
            self.assertEqual((empty["assigned"], empty["assignments"]), (0, []))

    def methods(self, count):
        body = "".join(f"    int amount{i}() {{ return {i}; }}\n" for i in range(count))
        (self.root / EXTRA).write_text("package demo; class Extra {\n" + body + "}\n")
        return {"demo.Extra"} | {f"demo.Extra#amount{i}()" for i in range(count)}

    def test_explicit_budget_can_queue_another_whole_file_for_one_worker(self):
        with self.server() as call:
            page = self.dispatch(call, workers=1, run_limit=6)
            self.assertEqual((page["files_assigned"], page["queued_groups"]), (2, 1))
            token = page["assignments"][0]["assignment"]
            first = self.read(call, token)
            token = self.save(call, token, first)["next_assignment"]
            second = self.read(call, token)
            self.assertNotEqual(first["file_context"]["file"], second["file_context"]["file"])
            saved = self.save(call, token, second)
            self.assertEqual((saved["worker_saved"], saved["remaining_groups"]), (6, 0))

    def test_one_worker_reserves_only_one_file_and_3000_lines_fit_one_part(self):
        (self.root / EXTRA).write_text("package demo; class Extra {\n" + "// ñ\n" * 2998 + "}\n")
        pending = {EXTRA: 1, enrichment.FILE: 4}
        with self.server() as call:
            for _ in range(2):
                page = self.dispatch(call, workers=1)
                group, = page["assignments"]
                token = group["assignment"]
                reply = self.read(call, token)
                context = reply["file_context"]
                self.assertEqual(context["parts"], 1)
                count = pending.pop(context["file"])
                self.assertEqual((page["assigned"], group["count"]), (count, count))
                self.assertNotIn("next_assignment", self.save(call, token, reply))
            self.assertEqual(call("index_status")["enrichment"]["pending"], 0)

    def test_large_file_continues_on_its_own_worker_and_reuses_the_source(self):
        expected = self.methods(109)
        with self.server() as call:
            page = self.dispatch(call, workers=2, budget=len(expected) + 4)
            self.assertEqual(page["assigned"], len(expected) + 4)
            self.assertEqual(len(page["assignments"]), 2)
            packets = {}
            for group in page["assignments"]:
                token = group["assignment"]
                reply = self.read(call, token)
                self.assertEqual(len(reply["tasks"]), group["count"])
                packets[reply["file_context"]["file"]] = token, reply
            # The fast worker cannot take a continuation reserved for the large file.
            fast = self.save(call, *packets[enrichment.FILE])
            self.assertNotIn("next_assignment", fast)
            self.assertEqual(fast["worker_saved"], 4)
            token, reply = packets[EXTRA]
            original = token
            refs = set()
            while True:
                for task in reply["tasks"]:
                    expected.remove(task["signature"])
                    self.assertNotIn(task["ref"], refs)
                    refs.add(task["ref"])
                saved = self.save(call, token, reply)
                self.assertEqual(saved["worker_saved"], len(refs))
                recovered = call("grai_tasks", assignment=original)
                self.assertTrue(recovered["already_saved"])
                self.assertEqual(recovered["worker_saved"], len(refs))
                self.assertEqual(recovered.get("next_assignment"), saved.get("next_assignment"))
                self.assertEqual(recovered.get("worker_result"), saved.get("worker_result"))
                if not expected:
                    self.assertNotIn("next_assignment", saved)
                    self.assertEqual(saved["remaining_groups"], 0)
                    break
                token = saved["next_assignment"]
                reply = self.read(call, token, reuse=True)
                recovered = self.read(call, token, part=1)
                self.assertEqual(recovered["tasks"], reply["tasks"])
                self.assertEqual(recovered["file_context"]["file"], EXTRA)
            self.assertEqual(call("index_status")["enrichment"]["pending"], 0)

    def test_cancel_and_redispatch_only_pending_declarations_with_full_context(self):
        pending = self.methods(31)
        with self.server() as call:
            page = self.dispatch(call, group_by="file", file=EXTRA)
            self.assertEqual(page["assigned"], len(pending))
            group, = page["assignments"]
            token = group["assignment"]
            reply = self.read(call, token)
            for task in reply["tasks"]:
                pending.remove(task["signature"])
            saved = self.save(call, token, reply)
            call("grai_tasks", end_batch=page["batch"])
            call("grai_tasks", assignment=saved["next_assignment"], reject=True)
            renewed = self.dispatch(call, file=EXTRA)
            self.assertEqual(renewed["assigned"], len(pending))
            remaining, = renewed["assignments"]
            rest = self.read(call, remaining["assignment"])
            self.assertCountEqual([t["signature"] for t in rest["tasks"]], pending)
            self.assertEqual(rest["file_context"]["source"], reply["file_context"]["source"])
            self.save(call, remaining["assignment"], rest)
            self.assertEqual(call("index_status")["enrichment"]["pending"], 4)

    def test_interleaved_continuations_stay_on_the_same_file_after_replay(self):
        self.methods(31)
        methods = "".join(f"    int value{i}() {{ return {i}; }}\n" for i in range(30))
        self.source.write_text("package demo; class Invoice {\n" + methods + "}\n")
        counts = {EXTRA: 32, enrichment.FILE: 31}
        with self.server() as call:
            page = self.dispatch(call, workers=2)
            self.assertEqual(page["queued_groups"], 2)
            followups = {}
            for group in reversed(page["assignments"]):
                token = group["assignment"]
                reply = self.read(call, token)
                saved = self.save(call, token, reply)
                replay = call("grai_tasks", assignment=token)
                self.assertTrue(replay["already_saved"])
                self.assertEqual(replay["next_assignment"], saved["next_assignment"])
                followups[reply["file_context"]["file"]] = saved["next_assignment"]
            self.assertEqual(followups.keys(), counts.keys())
            for path, token in followups.items():
                reply = self.read(call, token, reuse=True)
                self.assertEqual(reply["file_context"]["file"], path)
                saved = self.save(call, token, reply)
                self.assertEqual(saved["worker_saved"], counts[path])
                self.assertNotIn("next_assignment", saved)
            self.assertEqual(call("index_status")["enrichment"]["pending"], 0)

    def test_last_group_waits_for_trailing_source_after_the_last_declaration(self):
        (self.root / EXTRA).write_text("package demo; class Extra {}\n" + "// €\n" * 3000)
        with self.server() as call:
            page = self.dispatch(call, file=EXTRA)
            group, = page["assignments"]
            token = group["assignment"]
            first = self.read(call, token)
            self.assertEqual((first["tasks"], first["next_part"]), ([], 2))
            tail = self.read(call, token, part=2)
            task, = tail["tasks"]
            self.assertEqual((task["signature"], task["end_line"]), ("demo.Extra", 1))
            self.assertNotIn("next_assignment", self.save(call, token, tail))

    def test_file_over_6000_lines_preserves_crlf_unicode_and_empty_middle_part(self):
        # The first method ends on line 3000. The second spans all of part 2
        # and ends in part 3. The last line has no terminator.
        lines = ["package demo;", "class Extra {", "    int first() {"]
        lines += ["// €"] * 2996 + ["        return 1; }"]
        lines += ["    String second() {"] + ["// ñ"] * 2998 + ["// 🍊"]
        lines += ['        return "π"; }', "}"]
        source = "\r\n".join(lines)
        (self.root / EXTRA).write_bytes(source.encode())
        with self.server() as call:
            page = self.dispatch(call, file=EXTRA)
            self.assertEqual(page["assigned"], 3)
            group, = page["assignments"]
            self.assertEqual(group["count"], 1)
            token = group["assignment"]
            first = self.read(call, token)
            self.assertEqual(first["file_context"]["part"], 1)
            task, = first["tasks"]
            self.assertEqual((task["signature"], task["end_line"]), ("demo.Extra#first()", 3000))
            token = self.save(call, token, first)["next_assignment"]
            middle = self.read(call, token)
            self.assertEqual(middle["file_context"]["part"], 2)
            self.assertEqual(middle["tasks"], [])
            self.assertEqual(middle["next_part"], 3)
            last = self.read(call, token, part=middle["next_part"])
            self.assertEqual(last["file_context"]["part"], 3)
            self.assertEqual("".join(p["file_context"]["source"] for p in (first, middle, last)), source)
            self.assertEqual({t["signature"]: (t["start_line"], t["end_line"]) for t in last["tasks"]},
                             {"demo.Extra": (2, 6002), "demo.Extra#second()": (3001, 6001)})
            saved = self.save(call, token, last)
            self.assertEqual(saved["worker_saved"], 3)
            self.assertNotIn("next_assignment", saved)
            self.assertEqual(call("index_status")["enrichment"]["pending"], 4)

    def test_empty_initial_parts_are_read_in_order_and_bound_to_the_snapshot(self):
        path = self.root / EXTRA
        path.write_text("package demo; class Extra {\n" + "\n" * 5999 + "}\n")
        with self.server() as call:
            page = self.dispatch(call, file=EXTRA)
            group, = page["assignments"]
            token = group["assignment"]
            first = self.read(call, token)
            self.assertEqual((first["tasks"], first["next_part"]), ([], 2))
            for invalid in (0, 3, 4, -1, "2", True, None):
                with self.subTest(part=invalid):
                    call("grai_tasks", assignment=token, part=invalid, reject=True)
            middle = self.read(call, token, part=2)
            self.assertEqual((middle["tasks"], middle["next_part"]), ([], 3))
            self.assertEqual(call("index_status")["worker_run"]["saved"], 0)
            path.write_text("package demo; class Other {}\n")
            call("grai_tasks", assignment=token, part=3, reject=True)

    def test_unrelated_edit_keeps_watching_file_workers_running(self):
        with self.server(watch=True) as call:
            page = self.dispatch(call, workers=2)
            tokens = {}
            for group in page["assignments"]:
                reply = call("grai_tasks", assignment=group["assignment"])
                tokens[reply["file_context"]["file"]] = group["assignment"]
            reply = self.read(call, tokens[enrichment.FILE])
            # Save at once, before the watcher's next poll.
            (self.root / "src/Other.java").write_text("package demo; class Other { int one() { return 1; } }\n")
            self.save(call, tokens[enrichment.FILE], reply)
            self.save(call, tokens[EXTRA], self.read(call, tokens[EXTRA]))
            status = call("index_status")
            self.assertEqual((status["stale"], status["enrichment"]["pending"]), (False, 2))
            assigned = page["assigned"]
            self.assertEqual(status["worker_run"], dict(assigned=assigned, saved=assigned, released=0,
                                                        queued_groups=0, remaining_groups=0, expired=False))

    def test_editing_a_files_own_source_releases_only_its_chain(self):
        path = self.root / EXTRA
        with self.server(watch=True) as call:
            page = self.dispatch(call, workers=2)
            packets = {}
            for group in page["assignments"]:
                reply = self.read(call, group["assignment"])
                packets[reply["file_context"]["file"]] = group["assignment"], reply
            path.write_text(path.read_text().replace("void run() {}", "void run() {} void stop() {}"))
            token, reply = packets[EXTRA]
            items = [direct.draft(task) for task in reply["tasks"]]
            released = call("grai_submit", assignment=token, confirm=True, items=items)
            self.assertEqual((released["released"], released["saved"], released["accepted"]), (True, 0, 0))
            self.assertEqual(released["worker_result"], "worker_saved: 0, worker_accepted: 0")
            self.assertNotIn("next_assignment", released)
            self.assertEqual(call("grai_tasks", assignment=token), released)
            self.assertEqual(call("grai_submit", assignment=token, confirm=True, items=items), released)
            self.save(call, *packets[enrichment.FILE])
            run = call("index_status")["worker_run"]
            self.assertEqual((run["released"], run["saved"], run["remaining_groups"]), (2, 4, 0))
            self.assertNotIn(enrichment.SUMMARY, (self.root / f".grai/src/{EXTRA}.grai").read_text())
            again = self.dispatch(call, file=EXTRA)
            group, = again["assignments"]
            reply = self.read(call, group["assignment"])
            self.assertCountEqual([t["signature"] for t in reply["tasks"]],
                                  ["demo.Extra", "demo.Extra#run()", "demo.Extra#stop()"])
            self.save(call, group["assignment"], reply)

    def test_an_edit_between_part_reads_releases_the_window(self):
        path = self.root / EXTRA
        path.write_text("package demo; class Extra {\n" + "\n" * 6000 + "}\n")
        with self.server(watch=True) as call:
            group, = self.dispatch(call, file=EXTRA)["assignments"]
            token = group["assignment"]
            first = self.read(call, token)
            self.assertEqual((first["tasks"], first["next_part"]), ([], 2))
            path.write_text("package demo; class Extra {\n" + "\n" * 6000 + "void stop() {}\n}\n")
            released = call("grai_tasks", assignment=token, part=2)
            self.assertTrue(released["released"])
            self.assertNotIn("file_context", released)
            self.assertEqual(call("grai_tasks", assignment=token, part=3), released)
            run = call("index_status")["worker_run"]
            self.assertEqual((run["assigned"], run["saved"], run["released"], run["remaining_groups"]), (1, 0, 1, 0))

    def test_changed_callee_requests_a_rewrite_of_listed_refs(self):
        (self.root / EXTRA).write_text("package demo; class Extra { int run() { return new Invoice().rate(); } }\n")
        with self.server(watch=True) as call:
            group, = self.dispatch(call, file=EXTRA)["assignments"]
            token = group["assignment"]
            reply = self.read(call, token)
            caller, = [task for task in reply["tasks"] if task["signature"] == "demo.Extra#run()"]
            self.assertIn(enrichment.RATE, [link["target"] for link in caller["links"]])
            self.source.write_text(enrichment.SOURCE.replace("return 12;", "return 13;"))
            items = [direct.draft(task) for task in reply["tasks"]]
            changed = call("grai_submit", assignment=token, confirm=True, items=items, reject=True)
            self.assertEqual((changed["error"], changed["refs"], changed["part"]),
                             ("evidence_changed", [caller["ref"]], 1))
            again = self.read(call, token, part=1)
            self.assertEqual([t["ref"] for t in again["tasks"]], [t["ref"] for t in reply["tasks"]])
            self.save(call, token, again)

    def test_a_window_is_read_in_parts_of_at_most_32_kib(self):
        lines = ["package demo; class Extra {\n", "    int first() { return 1; }\n",
                 *["// " + "x" * 56 + "\n"] * 2996, "    int last() { return 2; }\n", "}\n"]
        self.assertEqual((len(lines), len(lines[2])), (3000, 60))
        (self.root / EXTRA).write_text("".join(lines))
        self.assertEqual(len(windows(lines)), 6)
        with self.server() as call:
            page = self.dispatch(call, workers=1, file=EXTRA)
            self.assertEqual((page["assigned"], page["queued_groups"]), (3, 1))
            group, = page["assignments"]
            token = group["assignment"]
            # The first window ends with part 1, where first() ends.
            reply = self.read(call, token)
            self.assertEqual([t["signature"] for t in reply["tasks"]], ["demo.Extra#first()"])
            source = reply["file_context"]["source"]
            token = self.save(call, token, reply)["next_assignment"]
            reply = self.read(call, token)
            for part in range(3, 7):
                self.assertEqual((reply["tasks"], reply["next_part"]), ([], part))
                source += reply["file_context"]["source"]
                reply = self.read(call, token, part=part)
            source += reply["file_context"]["source"]
            self.assertEqual(source, "".join(lines))
            self.assertEqual(reply["file_context"]["part"], 6)
            self.assertNotIn("next_part", reply)
            self.assertCountEqual([t["signature"] for t in reply["tasks"]], ["demo.Extra", "demo.Extra#last()"])
            saved = self.save(call, token, reply)
            self.assertEqual((saved["worker_saved"], saved["remaining_groups"]), (3, 0))

    def test_a_file_with_a_line_over_32_kib_is_skipped_and_stays_pending(self):
        long = '    String text() { return "' + "x" * 40 * 1024 + '"; }\n'
        (self.root / EXTRA).write_text("package demo; class Extra {\n" + long + "}\n")
        with self.server() as call:
            before = call("index_status")["enrichment"]["pending"]
            page = self.dispatch(call)
            self.assertEqual(page["files_skipped"], [dict(file=EXTRA, line=2, reason="line_too_long")])
            self.assertNotIn("files_skipped_total", page)
            group, = page["assignments"]
            reply = self.read(call, group["assignment"])
            self.assertEqual(reply["file_context"]["file"], enrichment.FILE)
            self.save(call, group["assignment"], reply)
            self.assertEqual(call("index_status")["enrichment"]["pending"], before - 4)
            again = self.dispatch(call)
            self.assertEqual((again["assigned"], again["files_skipped"][0]["file"]), (0, EXTRA))
            # Declaration groups carry each declaration's own source instead.
            page = call("grai_tasks", **dict(direct.DIRECT, file=EXTRA))
            for group in page["assignments"]:
                packet = direct.Direct.packet(self, call, group)
                self.assertEqual(call("grai_submit", **packet)["accepted"], group["count"])
            self.assertEqual(call("index_status")["enrichment"]["pending"], 0)

    def test_changed_evidence_and_invalid_items_are_listed_in_one_reply(self):
        (self.root / EXTRA).write_text("package demo;\nclass Extra {\n    int run() { return new Invoice().rate(); }\n"
                                       "    int other() { return 2; }\n}\n")
        with self.server(watch=True) as call:
            group, = self.dispatch(call, file=EXTRA)["assignments"]
            token = group["assignment"]
            reply = self.read(call, token)
            tasks = {task["signature"]: task for task in reply["tasks"]}
            caller, other, owner = (tasks[f"demo.Extra{name}"] for name in ("#run()", "#other()", ""))
            self.source.write_text(enrichment.SOURCE.replace("return 12;", "return 13;"))
            items = [direct.draft(task) for task in reply["tasks"]]
            for item in items:
                if item["ref"] == other["ref"]:
                    del item["unknown"]
                elif item["ref"] == owner["ref"]:
                    item["facts"][0]["lines"] = [99]
            expected = {caller["ref"]: ("item", "evidence_changed"), other["ref"]: ("unknown", "missing_field"),
                        owner["ref"]: ("facts[0].lines[0]", "line_outside_declaration")}
            # A malformed item, an invalid line and the changed callee arrive in one reply.
            changed = call("grai_submit", assignment=token, confirm=True, items=items, reject=True)
            self.assertEqual((changed["error"], changed["refs"], changed["part"]),
                             ("evidence_changed", [caller["ref"]], 1))
            self.assertEqual([(p["ref"], p["path"], p["reason"]) for p in changed["problems"]],
                             [(item["ref"], *expected[item["ref"]]) for item in items])
            self.assertIn("next", changed)
            # The watcher refreshed the index for the edit. Nothing else is written.
            before = self.artifacts()
            # Without the malformed item, the save itself lists the other two.
            changed = call("grai_submit", assignment=token, confirm=True, reject=True,
                           items=[dict(item, unknown=[]) for item in items])
            self.assertEqual((changed["error"], changed["refs"]), ("evidence_changed", [caller["ref"]]))
            self.assertEqual([(p["ref"], p["path"], p["reason"]) for p in changed["problems"]],
                             [(item["ref"], *expected[item["ref"]]) for item in items if item["ref"] != other["ref"]])
            self.assertEqual(self.artifacts(), before)
            self.assertEqual(call("index_status")["worker_run"]["saved"], 0)
            self.save(call, token, self.read(call, token, part=1))

    def test_a_dispatch_lists_the_long_lines_of_the_files_it_reaches(self):
        long = '    String text() { return "' + "x" * 40 * 1024 + '"; }\n'
        (self.root / "src/Zeta.java").write_text("package demo; class Zeta {\n" + long + "}\n")
        with self.server() as call:
            dispatches, page = 0, self.dispatch(call, workers=1)
            while page["assigned"]:
                # A one-worker dispatch stops after its file, before the later one.
                self.assertNotIn("files_skipped", page)
                group, = page["assignments"]
                self.save(call, group["assignment"], self.read(call, group["assignment"]))
                dispatches, page = dispatches + 1, self.dispatch(call, workers=1)
            self.assertGreater(dispatches, 0)
            self.assertEqual(page["files_skipped"], [dict(file="src/Zeta.java", line=2, reason="line_too_long")])

    def test_writing_rules_travel_once_per_worker_chain(self):
        (self.root / "src/Long.java").write_text("package demo; class Long {\n" + "\n" * 5999 + "}\n")
        self.methods(30)
        with self.server() as call:
            # A head carries the rules on its first part, and on request.
            page = call("grai_tasks", **dict(FILE_RUN, file="src/Long.java"))
            group, = page["assignments"]
            token = group["assignment"]
            first = call("grai_tasks", assignment=token)
            self.assertIn("grai_submit", first["writing_rules"])
            self.assertEqual((first["tasks"], first["next_part"]), ([], 2))
            self.assertNotIn("writing_rules", call("grai_tasks", assignment=token, part=2))
            for options in (dict(part=2, rules=True), dict(part=1), dict(rules=False)):
                with self.subTest(options=options):
                    reply = call("grai_tasks", assignment=token, **options)
                    self.assertEqual(reply["writing_rules"], first["writing_rules"])
            for options in (dict(rules="yes"), dict(rules=1), dict(rules=None), dict(rules=True, limit=5)):
                with self.subTest(options=options):
                    call("grai_tasks", assignment=token, reject=True, **options)
            call("grai_tasks", end_batch=page["batch"])
            # A continuation of the chain omits them unless the worker asks again.
            page = self.dispatch(call, file=EXTRA)
            self.assertEqual(page["assigned"], 31)
            group, = page["assignments"]
            token = group["assignment"]
            saved = self.save(call, token, self.read(call, token))
            replay = call("grai_tasks", assignment=token)
            self.assertTrue(replay["already_saved"])
            # A head replay that hands out the rest of its chain carries them,
            # since a worker can start there after a lost first reply.
            self.assertEqual(replay["writing_rules"], first["writing_rules"])
            successor = saved["next_assignment"]
            reply = self.read(call, successor, reuse=True)
            self.assertEqual(self.read(call, successor, reuse=True, rules=True)["tasks"], reply["tasks"])
            self.assertEqual(self.read(call, successor, part=1)["tasks"], reply["tasks"])
            done = self.save(call, successor, reply)
            self.assertEqual((done["worker_saved"], done["remaining_groups"]), (31, 0))
            # Receipts of a finished chain carry them only on request.
            for receipt in (call("grai_tasks", assignment=token), call("grai_tasks", assignment=successor)):
                self.assertTrue(receipt["already_saved"])
                self.assertNotIn("writing_rules", receipt)
            self.assertIn("grai_submit", call("grai_tasks", assignment=successor, rules=True)["writing_rules"])

    def estimate(self, *paths, declarations):
        size = sum(len((self.root / path).read_bytes()) for path in paths)
        tokens = size + 2560 * len(paths) + 1536 * declarations
        return dict(declarations=declarations, files=len(paths), source_bytes=size,
                    token_range=[tokens // 5, -(-tokens // 2)])

    def test_first_run_stops_at_one_hundred_declarations_and_asks_before_more(self):
        self.methods(150)
        with self.server() as call:
            first = self.dispatch(call)
            self.assertEqual((first["assigned"], first["truncated"], first["budget_left"]), (100, True, 0))
            running = call("index_status")
            self.assertEqual((running["budget_left"], running["worker_run"]["released"]), (0, 0))
            call("grai_tasks", end_batch=first["batch"])
            before, status = self.artifacts(), call("index_status")
            asked = call("grai_tasks", reject=True, **FILE_RUN)
            self.assertEqual(asked["error"], "approval_required")
            self.assertEqual(asked["estimate"], self.estimate(EXTRA, enrichment.FILE, declarations=155))
            self.assertIn("budget", asked["next"])
            # Cancelled work counts too, and index_status no longer lists the run.
            self.assertIn("cancelled", asked["next"])
            self.assertNotIn("worker_run", asked["next"])
            self.assertEqual(self.artifacts(), before)
            after = call("index_status")
            self.assertFalse({"worker_run", "ai_active_ms"} & after.keys())
            self.assertEqual(after["enrichment"], status["enrichment"])
            small = self.dispatch(call, budget=10)
            self.assertEqual((small["assigned"], small["budget_left"]), (10, 0))
            self.assertEqual(call("grai_tasks", reject=True, budget=10, **FILE_RUN)["error"],
                             "Budget applies to the first run of a selection or right after approval_required. "
                             "Omit budget")
            call("grai_tasks", end_batch=small["batch"])
            self.assertEqual(call("grai_tasks", reject=True, **FILE_RUN)["error"], "approval_required")
            rest = self.dispatch(call, budget=500)
            self.assertEqual((rest["assigned"], rest["budget_left"]), (155, 345))

    def test_first_run_budget_replaces_the_default_allowance(self):
        self.methods(150)
        with self.server() as call:
            page = self.dispatch(call, budget=1000)
            self.assertEqual((page["assigned"], page["budget_left"]), (155, 845))
        with self.server() as call:
            page = self.dispatch(call, budget=3)
            self.assertEqual((page["assigned"], page["budget_left"]), (3, 0))
            call("grai_tasks", end_batch=page["batch"])
            self.assertEqual(call("grai_tasks", reject=True, **FILE_RUN)["error"], "approval_required")

    def test_budget_requires_generating_and_a_valid_count(self):
        with self.server() as call:
            before = self.artifacts()
            self.assertEqual(call("grai_tasks", budget=10, reject=True)["error"],
                             "Use budget only with generating=true")
            for value in (0, 1000001, True, 1.5, "10", None):
                with self.subTest(budget=value):
                    error = call("grai_tasks", reject=True, budget=value, **FILE_RUN)["error"]
                    self.assertEqual(error, "Expected budget from 1 to 1000000")
            page = self.dispatch(call)
            call("grai_tasks", assignment=page["assignments"][0]["assignment"], budget=10, reject=True)
            call("grai_tasks", end_batch=page["batch"], budget=10, reject=True)
            call("grai_tasks", end_batch=page["batch"])
            self.assertEqual(self.artifacts(), before)

    def test_approval_yields_to_run_in_progress_and_empty_requests(self):
        self.methods(150)
        with self.server() as call:
            page = self.dispatch(call)
            self.assertEqual(page["budget_left"], 0)
            self.assertEqual(call("grai_tasks", reject=True, **FILE_RUN)["error"], "run_in_progress")
            call("grai_tasks", end_batch=page["batch"])
            empty = call("grai_tasks", symbol="missing", **FILE_RUN)
            self.assertEqual((empty["assigned"], empty["assignments"], empty["budget_left"]), (0, [], 0))
            asked = call("grai_tasks", reject=True, file=EXTRA, **FILE_RUN)
            self.assertEqual(asked["error"], "approval_required")
            self.assertEqual(asked["estimate"], self.estimate(EXTRA, declarations=151))

    def test_new_selection_and_legacy_pages_share_the_allowance(self):
        self.methods(150)
        legacy = dict(generating=True, compact=True, limit=25)
        with self.server() as call:
            for spent in range(1, 5):
                page = call("grai_tasks", **legacy)
                self.assertEqual((len(page["tasks"]), page["budget_left"]), (25, 100 - 25 * spent))
            self.assertEqual(call("grai_tasks", reject=True, **legacy)["error"], "approval_required")
            selection = call("grai_analyze", path=str(self.root), confirm=True)["project_id"]
            renewed = self.dispatch(call, project_id=selection)
            self.assertEqual((renewed["assigned"], renewed["budget_left"]), (100, 0))

    def test_a_head_released_before_its_first_read_passes_on_the_rules(self):
        path = self.root / EXTRA
        with self.server(watch=True) as call:
            page = self.dispatch(call, workers=1, run_limit=6)
            self.assertEqual((page["files_assigned"], page["queued_groups"]), (2, 1))
            token = page["assignments"][0]["assignment"]
            # The head's own file changes before the worker reads it.
            path.write_text(path.read_text().replace("void run() {}", "void run() {} void stop() {}"))
            released = call("grai_tasks", assignment=token)
            self.assertTrue(released["released"])
            self.assertIn("grai_submit", released["writing_rules"])
            self.assertEqual(call("grai_tasks", assignment=token), released)
            # The worker keeps them for the next file, which omits them.
            successor = released["next_assignment"]
            reply = self.read(call, successor)
            self.assertEqual(reply["file_context"]["file"], enrichment.FILE)
            self.assertEqual(self.read(call, successor, rules=True)["tasks"], reply["tasks"])
            done = self.save(call, successor, reply)
            self.assertEqual((done["worker_saved"], done["remaining_groups"]), (4, 0))
            finished = call("grai_tasks", assignment=token)
            self.assertEqual((finished["released"], finished["worker_saved"]), (True, 4))
            self.assertNotIn("writing_rules", finished)
            self.assertEqual(call("grai_tasks", assignment=token, rules=True)["writing_rules"],
                             released["writing_rules"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
