#!/usr/bin/env python3
"""Exercise MCP progress events, the inline app and private offline reports."""

import json
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import unittest

from navigation import TARGET, timeout


URI = "ui://grai/progress.html"
MIME = "text/html;profile=mcp-app"
SOURCE = "class PrivateWidgetProbe { void collectWidgetProbe() { inspectWidgetMarker(); } void inspectWidgetMarker() {} }\n"
FACT = "Invokes inspectWidgetMarker."
METHOD = "PrivateWidgetProbe#collectWidgetProbe()"


def submission(page):
    task, = page["tasks"]
    item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[],
                facts=[dict(text=FACT, lines=[task["start_line"]])])
    return dict(confirm=True, snapshot=page["snapshot"], batch=page["batch"], language=page["language"],
                host="codex", model="gpt-6-luna", items=[item])


class Progress(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=TARGET, prefix="progress-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.home = self.root / "isolated home"
        self.home.mkdir(mode=0o700)
        self.env = dict(PATH="/usr/bin:/bin", HOME=str(self.home), TMPDIR=str(self.root), LANG="en_US.UTF-8")
        self.first, self.second = [self.root / f"checkout-marker-{n}" for n in (1, 2)]
        args = [TARGET / "grai", "serve", "--interactive", "--multi", "--setup"]
        for repo in (self.first, self.second):
            repo.mkdir()
            (repo / "PrivateWidgetProbe.java").write_text(SOURCE)
            args.extend(["--allow-root", repo])
        previous = signal.signal(signal.SIGALRM, timeout)
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        self.server = subprocess.Popen(args, cwd=self.home, env=self.env, encoding="utf-8",
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.serial = 0
        self.hello = self.rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                                  clientInfo=dict(name="progress-test", version="1")))
        self.rpc("notifications/initialized", {}, notify=True)

    def stop(self):
        try:
            self.server.stdin.close()
            self.assertEqual(self.server.wait(timeout=10), 0)
        finally:
            if self.server.poll() is None:
                self.server.kill()
                self.server.wait()
            self.server.stdout.close()

    def rpc(self, method, params, *, token=None, notify=False, reject=False):
        self.serial += 1
        if token is not None:
            params["_meta"] = {"progressToken": token}
        request = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            request["id"] = self.serial
        self.server.stdin.write(json.dumps(request) + "\n")
        self.server.stdin.flush()
        if notify:
            return
        events = []
        signal.alarm(45)
        try:
            while True:
                line = self.server.stdout.readline()
                self.assertTrue(line, "MCP server disconnected")
                reply = json.loads(line)
                self.assertEqual(reply["jsonrpc"], "2.0")
                if "id" in reply:
                    break
                self.assertIsNotNone(token, "Unsolicited or late progress notification")
                self.assertEqual(reply["method"], "notifications/progress")
                event = reply["params"]
                self.assertIs(type(event["progressToken"]), type(token))
                self.assertEqual(event["progressToken"], token)
                value = event["progress"]
                self.assertIn(type(value), (int, float))
                self.assertGreaterEqual(value, 0)
                if events:
                    self.assertGreater(value, events[-1])
                if "total" in event:
                    self.assertLessEqual(value, event["total"])
                events.append(value)
        finally:
            signal.alarm(0)
        self.assertEqual(reply["id"], self.serial)
        if token is not None:
            self.assertGreaterEqual(len(events), 2, "Expected progress before completion")
        if reject:
            self.assertNotIn("result", reply)
            self.assertIsInstance(reply["error"]["code"], int)
            return
        self.assertIn("result", reply, reply.get("error"))
        return reply["result"]

    def call(self, name, *, token=None, reject=False, **arguments):
        reply = self.rpc("tools/call", dict(name=name, arguments=arguments), token=token)
        data = reply["structuredContent"]
        self.assertEqual(reply["isError"], reject, (name, data.get("error")))
        return data

    def check_html(self, html):
        self.assertIn("<", html)
        for marker in (str(self.root), self.root.name, self.first.name, self.second.name, "PrivateWidgetProbe",
                       "collectWidgetProbe", "inspectWidgetMarker", FACT):
            self.assertNotIn(marker, html)

    def report(self, result):
        path = Path(result["progress_path"])
        self.assertEqual(path.resolve(strict=True), path)
        self.assertEqual(path.name, "progress.html")
        self.assertEqual(path.parent.parent, self.home / ".grai/db")
        self.assertEqual(path.parent.stat().st_mode & 0o077, 0)
        self.assertTrue(path.with_name("index.db").is_file())
        html = path.read_text(encoding="utf-8")
        self.check_html(html)
        for key in ("completed", "pending", "eligible", "opted_out"):
            self.assertRegex(html, rf'"{key}"\s*:\s*{result["enrichment"][key]}\b')
        return path, html

    def test_widget_discovery_and_resource_boundary(self):
        self.assertIn("resources", self.hello["capabilities"])
        tools = {t["name"]: t for t in self.rpc("tools/list", {})["tools"]}
        # Reading status or accepting a batch must never mount another widget.
        self.assertEqual({name for name, tool in tools.items()
                          if tool.get("_meta", {}).get("ui", {}).get("resourceUri") == URI},
                         {"grai_analyze", "grai_index"})
        resources = self.rpc("resources/list", {})["resources"]
        self.assertEqual([(r["uri"], r["mimeType"]) for r in resources], [(URI, MIME)])
        content, = self.rpc("resources/read", {"uri": URI})["contents"]
        self.assertEqual((content["uri"], content["mimeType"]), (URI, MIME))
        csp = content["_meta"]["ui"]["csp"]
        self.assertEqual(csp["connectDomains"], [])
        self.assertEqual(csp["resourceDomains"], [])
        self.check_html(content["text"])
        for uri in ((self.first / "PrivateWidgetProbe.java").as_uri(), URI + "?path=/", URI + "/../index.db",
                    "ui://grai/other.html", "ui://other/progress.html"):
            self.rpc("resources/read", {"uri": uri}, reject=True)
        self.call("grai_analyze", path=str(self.first), confirm=False, reject=True)
        self.assertFalse((self.home / ".grai").exists())
        self.assertFalse((self.first / ".grai").exists())

    def test_activity_requires_explicit_live_work_in_the_selected_project(self):
        one, two = [self.call("grai_analyze", path=str(root), confirm=True)["project_id"]
                    for root in (self.first, self.second)]

        def active(project=one):
            status = self.call("index_status", project_id=project)
            return status.get("ai_active_ms", 0)

        self.assertFalse(active())
        preview = self.call("grai_tasks", project_id=one, symbol=METHOD)
        self.assertTrue(preview["tasks"])
        self.assertFalse(active())
        self.call("grai_tasks", project_id=one, generating="yes", reject=True)
        self.call("grai_tasks", project_id=one, symbol="missing", generating=True)
        self.assertFalse(active())
        page = self.call("grai_tasks", project_id=one, symbol=METHOD, generating=True)
        self.assertEqual(preview["batch"], page["batch"])
        remaining = active()
        self.assertTrue(0 < remaining <= 90_000)
        self.assertFalse(active(two))
        self.call("grai_tasks", project_id=one, end_batch="0" * 64)
        self.call("grai_tasks", project_id=one, end_batch=page["batch"], limit=5, reject=True)
        self.assertTrue(0 < active() <= remaining)
        stopped = self.call("grai_tasks", project_id=one, end_batch=page["batch"])
        self.assertEqual(stopped["tasks"], [])
        self.assertFalse(active())
        self.assertEqual(self.call("grai_tasks", project_id=one, symbol=METHOD)["tasks"], preview["tasks"])
        page = self.call("grai_tasks", project_id=one, symbol=METHOD, generating=True)
        self.assertTrue(active())
        self.call("grai_submit", project_id=one, **submission(page))
        self.assertFalse(active())
        self.assertGreater(self.call("index_status", project_id=one)["enrichment"]["pending"], 0)
        self.call("grai_tasks", project_id=one, generating=True)
        self.assertTrue(active())
        self.call("grai_index", project_id=one, confirm=True)
        self.assertFalse(active())
        self.call("grai_tasks", project_id=one, generating=True)
        (self.first / "Extra.java").write_text("class Extra {}")
        self.assertFalse(active())

    def test_invalid_submission_clears_drafting_indicator(self):
        project = self.call("grai_analyze", path=str(self.first), confirm=True)["project_id"]
        page = self.call("grai_tasks", project_id=project, symbol=METHOD, generating=True)
        self.assertGreater(self.call("index_status", project_id=project)["ai_active_ms"], 0)
        batch = submission(page)
        batch["items"][0]["fingerprint"] = "0" * 64
        self.call("grai_submit", project_id=project, reject=True, **batch)
        self.assertNotIn("ai_active_ms", self.call("index_status", project_id=project))

    def test_tokens_private_reports_and_enrichment(self):
        index = self.call("grai_analyze", path=str(self.first), confirm=True, token="analysis-one")
        path, html = self.report(index)
        self.assertEqual(path, Path(index["database_path"]).with_name("progress.html"))
        handle = index["project_id"]
        page = self.call("grai_tasks", project_id=handle, symbol=METHOD)
        invalid = submission(page)
        invalid["items"][0]["fingerprint"] = "0" * 64
        self.call("grai_submit", project_id=handle, reject=True, **invalid)
        self.assertEqual(path.read_text(encoding="utf-8"), html)
        accepted = self.call("grai_submit", project_id=handle, token=0, **submission(page))
        self.assertEqual(accepted["accepted"], 1)
        after, updated = self.report(accepted)
        self.assertEqual(after, path)
        self.assertNotEqual(updated, html)
        # The next two writes have no token. Neither can reuse the prior request's token.
        other = self.call("grai_analyze", path=str(self.second), confirm=True)
        second, _ = self.report(other)
        self.assertNotEqual(second, path)
        self.call("grai_index", project_id=other["project_id"], confirm=True)
        self.assertEqual(path.read_text(encoding="utf-8"), updated)
        self.assertFalse(any(self.first.rglob("progress.html")))
        self.assertFalse(any(self.second.rglob("progress.html")))
        self.rpc("resources/read", {"uri": path.as_uri()}, reject=True)
        self.check_html(self.rpc("resources/read", {"uri": URI})["contents"][0]["text"])

    def test_conflicting_or_redirected_report_does_not_block_indexing(self):
        index = self.call("grai_analyze", path=str(self.first), confirm=True)
        path, _ = self.report(index)
        path.write_text("Unmanaged report")
        outside = self.root / "unrelated.html"
        for linked in (False, True):
            if linked:
                path.rename(outside)
                path.symlink_to(outside)
            result = self.call("grai_index", project_id=index["project_id"], confirm=True)
            self.assertTrue(result["indexed"])
            self.assertNotIn("progress_path", result)
            self.assertEqual(path.is_symlink(), linked)
            self.assertEqual(path.read_text(), "Unmanaged report")

    def test_dry_run_does_not_create_or_refresh_progress(self):
        def preview():
            output = subprocess.check_output([TARGET / "grai", "analyze", self.first, "--dry-run"],
                                             cwd=self.home, env=self.env, timeout=45, text=True)
            self.assertTrue(json.loads(output)["dry_run"])

        preview()
        self.assertFalse((self.home / ".grai").exists())
        self.assertFalse((self.first / ".grai").exists())
        path, original = self.report(self.call("grai_analyze", path=str(self.first), confirm=True, token=0))
        before = path.stat().st_mtime_ns
        describe = [TARGET / "grai", "--repo", self.first, "describe"]
        opts = dict(cwd=self.home, env=self.env, text=True, timeout=45)
        page = json.loads(subprocess.check_output([*describe, "--symbol", METHOD], **opts))
        packet = json.dumps(submission(page))
        dry = subprocess.check_output([*describe, "--submit", "--dry-run"], input=packet, **opts)
        self.assertEqual(json.loads(dry)["would_accept"], 1)
        self.assertEqual(path.stat().st_mtime_ns, before)
        (self.first / "Other.java").write_text("class Other {}\n")
        preview()
        self.assertEqual(path.stat().st_mtime_ns, before)
        self.assertEqual(path.read_text(encoding="utf-8"), original)

    def test_private_report_counts_opted_out_declarations(self):
        # An interface method has no body, so the default switches leave it out.
        (self.first / "Gate.java").write_text("interface Gate { void open(); }\n")
        index = self.call("grai_analyze", path=str(self.first), confirm=True)
        self.assertEqual(index["enrichment"]["opted_out"], 1)
        _, html = self.report(index)
        self.assertRegex(html, r'"opted_out"\s*:\s*1\b')

    def check_isolation(self, html):
        policies = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', html)
        self.assertEqual(len(policies), 1, "Expected one Content-Security-Policy meta element")
        # A meta policy covers only the markup after it.
        lowered = html.lower()
        meta = lowered.index("content-security-policy")
        self.assertLess(meta, lowered.index("<style"))
        self.assertLess(meta, lowered.index("<script"))
        directives = {}
        for part in filter(str.strip, policies[0].split(";")):
            name, *values = part.split()
            self.assertNotIn(name, directives)
            directives[name] = values
        for name in ("default-src", "base-uri", "form-action"):
            self.assertEqual(directives.pop(name, None), ["'none'"], name)
        for name in ("script-src", "style-src"):
            self.assertEqual(directives.pop(name, ["'unsafe-inline'"]), ["'unsafe-inline'"], name)
        for name, values in directives.items():
            self.assertEqual(values, ["'none'"], name)
        # Reloading itself is the widget's only navigation.
        self.assertTrue(re.search(r"\blocation\.reload\(\)", html))
        self.assertEqual(re.findall(r"\blocation\b(?!\.reload\(\))", html), [])
        for pattern in (r"\bopen\s*\(", r"document\s*\.\s*location", r"\.href\s*=", r"(?i)<a\b[^>]*\bhref",
                        r"(?i)http-equiv\s*=\s*[\"']?refresh", r"(?i)<form\b", r"createElement\(\s*['\"]a['\"]"):
            self.assertNotRegex(html, pattern)

    def test_widget_policy_and_navigation_are_pinned(self):
        content, = self.rpc("resources/read", {"uri": URI})["contents"]
        self.check_isolation(content["text"])
        _, html = self.report(self.call("grai_analyze", path=str(self.first), confirm=True))
        self.check_isolation(html)


if __name__ == "__main__":
    unittest.main()
