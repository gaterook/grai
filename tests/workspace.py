#!/usr/bin/env python3
"""Check MCP and CLI discovery on disposable repositories and synthetic worktree metadata."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


TARGET = Path(__file__).resolve().parents[1] / "target"


class Workspace(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=TARGET, prefix="workspace-")
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home), TMPDIR=str(self.home),
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LANG="en_US.UTF-8")
        self.project = self.home / "Project with spaces"
        self.module = self.project / "module"
        self.deep = self.module / "src/main/java"
        self.deep.mkdir(parents=True)
        (self.project / "Outer.java").write_text("class Outer {}\n", encoding="utf-8")
        (self.deep / "Inner.java").write_text("class Inner {}\n", encoding="utf-8")

    def init(self, path, *args):
        subprocess.run(["git", "-C", path, "-c", "core.hooksPath=/dev/null", "init", "-q", *args],
                       env=self.env, check=True, timeout=10)

    def linked_checkout(self, *, detached=False):
        """Reproduce Git's reciprocal metadata without registering a worktree."""
        self.primary = self.home / "Primary checkout"
        common = self.primary / ".git"
        (common / "objects").mkdir(parents=True)
        (common / "refs/heads").mkdir(parents=True)
        (common / "HEAD").write_text("ref: refs/heads/develop\n")
        (self.primary / "Primary.java").write_text("class Primary {}\n")
        admin = common / "worktrees/topic"
        admin.mkdir(parents=True)
        (admin / "HEAD").write_text(("a" * 40 if detached else "ref: refs/heads/update/x") + "\n")
        (admin / "commondir").write_text("../..\n")
        (admin / "gitdir").write_text(f"{self.project}/.git\n")
        (self.project / ".git").write_text(f"gitdir: {admin}\n")
        return [self.primary, self.project]

    def assert_choice(self, report, *, branch="update/x"):
        self.assertIs(report.get("selection_required"), True, report)
        self.assertEqual(report["reason"], "linked_worktree")
        self.assertEqual(report["recommended"], "primary")
        self.assertIs(report["selected"], False)
        self.assertIs(report["indexed"], False)
        self.assertNotIn("project_id", report)
        for key, root, name in (("primary", self.primary, "develop"), ("current", self.project, branch)):
            self.assertEqual(report[key]["path"], str(root))
            self.assertEqual(report[key]["branch"], name)

    def analyze(self, grants, *requests, cwd=None):
        """Unless testing launch-directory discovery, start in an unrelated folder."""
        cmd = [TARGET / "grai", "serve", "--interactive", "--setup", "--threads", "5", "--watch"]
        for root in grants:
            cmd.extend(["--allow-root", root])
        messages = [
            dict(method="initialize", params=dict(protocolVersion="2025-11-25", capabilities={},
                                                  clientInfo=dict(name="workspace-test", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(method="tools/list", params={}),
        ]
        for request in requests:
            messages.append(dict(method="tools/call", params=dict(name="grai_analyze", arguments=request)))
        messages.append(dict(method="tools/call", params=dict(name="index_status", arguments={})))
        for i, message in enumerate(messages):
            message["jsonrpc"] = "2.0"
            if i != 1:
                message["id"] = i
        data = "".join(json.dumps(m, default=str) + "\n" for m in messages)
        result = subprocess.run(cmd, cwd=cwd or self.home, env=self.env, input=data, encoding="utf-8",
                                capture_output=True, timeout=60, check=True)
        replies = {item["id"]: item["result"] for item in map(json.loads, result.stdout.splitlines())}
        schema, = [t["inputSchema"] for t in replies[2]["tools"] if t["name"] == "grai_analyze"]
        self.assertIn("workspace", schema["properties"])
        self.assertNotIn("path", schema["required"])
        answers = []
        for i in range(3, len(messages)):
            reply = replies[i]
            self.assertEqual(reply["isError"], "error" in reply["structuredContent"])
            answers.append(reply["structuredContent"])
        status = answers.pop()
        self.assertNotIn("error", status)
        return answers, status

    def test_current_folder_and_descendant_select_same_checkout(self):
        self.init(self.project)
        answers, status = self.analyze([self.project], dict(workspace=self.project, confirm=True),
                                       dict(workspace=self.deep, confirm=True))
        for report in [*answers, status]:
            self.assertEqual(report.get("project_path"), str(self.project), report)
            self.assertEqual(report["database_path"], status["database_path"])
            self.assertEqual(report["files"], 2)
            self.assertTrue(report["indexed"] and report["watching"])
        self.assertEqual(Path(status["database_path"]).parent.parent, self.home / ".grai/db")
        self.assertFalse(list(self.project.rglob("index.db*")))
        self.assertTrue(answers[-1]["unchanged"])
        self.assertTrue((self.project / ".grai/src/module/src/main/java/Inner.java.grai").is_file())
        self.assertFalse((self.deep / ".grai").exists())

    def test_no_selector_uses_standalone_launch_directory(self):
        self.init(self.project)
        (analysis,), status = self.analyze([self.project], dict(confirm=True), cwd=self.deep)
        self.assertEqual(analysis.get("project_path"), str(self.project), analysis)
        self.assertEqual(status["files"], 2)
        self.assertFalse((self.deep / ".grai").exists())

    def test_git_file_selects_checkout_and_never_metadata_directory(self):
        admin = self.home / "Separate Git metadata"
        self.init(self.project, "--separate-git-dir", admin)
        self.assertTrue((self.project / ".git").is_file())
        (analysis,), status = self.analyze([self.project], dict(workspace=self.deep, confirm=True))
        self.assertEqual(analysis.get("project_path"), str(self.project), analysis)
        self.assertEqual(status["files"], 2)
        self.assertFalse((admin / ".grai").exists())

    def test_linked_worktree_requires_choice_before_any_indexing(self):
        grants = self.linked_checkout()
        before = {p: p.stat().st_mtime_ns for p in self.home.rglob("*")}
        answers, status = self.analyze(grants, dict(workspace=self.deep, confirm=True),
                                       dict(confirm=True), cwd=self.deep)
        for report in answers:
            self.assert_choice(report)
        self.assertFalse(status["selected"])
        self.assertEqual({p: p.stat().st_mtime_ns for p in self.home.rglob("*")}, before)

    def test_detached_worktree_choice_preserves_prior_selection(self):
        grants = self.linked_checkout(detached=True)
        (first, choice), status = self.analyze(grants, dict(path=self.primary, confirm=True),
                                                dict(workspace=self.deep, confirm=True))
        self.assert_choice(choice, branch=None)
        self.assertEqual(first["project_id"], status["project_id"])
        self.assertEqual((status["project_path"], status["files"]), (str(self.primary), 1))
        self.assertTrue(status["watching"])
        self.assertFalse((self.project / ".grai").exists())

    def test_explicit_choice_targets_each_checkout_and_its_own_database(self):
        grants = self.linked_checkout()
        (choice, primary, current), status = self.analyze(
            grants, dict(workspace=self.deep, confirm=True),
            dict(path=self.primary, confirm=True), dict(path=self.project, confirm=True))
        self.assert_choice(choice)
        for report, root, count in ((primary, self.primary, 1), (current, self.project, 2)):
            self.assertEqual((report["project_path"], report["files"]), (str(root), count))
            self.assertTrue(report["indexed"])
        self.assertNotEqual(primary["database_path"], current["database_path"])
        self.assertEqual(current["project_id"], status["project_id"])
        self.assertTrue((self.primary / ".grai/src/Primary.java.grai").is_file())
        self.assertTrue((self.project / ".grai/src/Outer.java.grai").is_file())

    def test_ungranted_primary_is_not_offered_or_disclosed(self):
        self.linked_checkout()
        (report,), status = self.analyze([self.project], dict(workspace=self.deep, confirm=True))
        for result in (report, status):
            self.assertEqual((result["project_path"], result["files"]), (str(self.project), 2))
            self.assertNotIn(str(self.primary), json.dumps(result))
            self.assertNotIn("primary", result)
        self.assertFalse((self.primary / ".grai").exists())

    def test_cli_linked_worktree_awaits_an_explicit_path(self):
        self.linked_checkout()

        def analyze(*args):
            return json.loads(subprocess.check_output([TARGET / "grai", "analyze", *args],
                                                      cwd=self.deep, env=self.env, timeout=45))

        self.assert_choice(analyze())
        self.assert_choice(analyze("--dry-run"))
        self.assertFalse(list(self.home.rglob(".grai")))
        primary = analyze(self.primary)
        self.assertEqual((primary["project_path"], primary["files"]), (str(self.primary), 1))
        self.assertFalse((self.project / ".grai").exists())
        current = analyze(self.project)
        self.assertEqual((current["project_path"], current["files"]), (str(self.project), 2))
        self.assertNotEqual(primary["database_path"], current["database_path"])

    def test_nearest_nested_checkout_wins(self):
        self.init(self.project)
        self.init(self.module)
        # A grant for an ancestor cannot bypass the nested repository's boundary.
        (denied,), status = self.analyze([self.project], dict(workspace=self.deep, confirm=True))
        self.assertIn("error", denied)
        self.assertFalse(status["selected"])
        self.assertFalse(list(self.home.rglob(".grai")))
        (analysis,), status = self.analyze([self.project, self.module], dict(workspace=self.deep, confirm=True))
        self.assertEqual(analysis.get("project_path"), str(self.module), analysis)
        self.assertEqual(status["files"], 1)
        self.assertTrue((self.module / ".grai/src/src/main/java/Inner.java.grai").is_file())
        self.assertFalse((self.project / ".grai").exists())

    def test_discovered_root_needs_its_own_grant(self):
        self.init(self.project)
        (denied,), status = self.analyze([self.module], dict(workspace=self.deep, confirm=True))
        self.assertIn("error", denied)
        self.assertFalse(status["selected"])
        self.assertFalse(list(self.home.rglob(".grai")))
        # An explicit path selects exactly that directory, even inside a larger checkout.
        (analysis,), status = self.analyze([self.module], dict(path=self.module, confirm=True))
        self.assertEqual(analysis.get("project_path"), str(self.module), analysis)
        self.assertEqual(status["files"], 1)
        self.assertFalse((self.project / ".grai").exists())

    def test_plain_folder_requires_explicit_selection(self):
        (denied,), status = self.analyze([self.project], dict(workspace=self.project, confirm=True))
        self.assertIn("error", denied)
        self.assertFalse(status["selected"])
        self.assertFalse(list(self.home.rglob(".grai")))
        (analysis,), status = self.analyze([self.project], dict(path=self.project, confirm=True))
        self.assertEqual(analysis.get("project_path"), str(self.project), analysis)
        self.assertEqual(status["files"], 2)

    def test_failed_workspace_change_does_not_reselect_or_modify_any_folder(self):
        self.init(self.project)
        plain = self.home / "plain"
        plain.mkdir()
        (plain / "Other.java").write_text("class Other {}\n", encoding="utf-8")
        (first, denied), status = self.analyze([self.project, plain],
                                                dict(workspace=self.deep, confirm=True),
                                                dict(workspace=plain, confirm=True))
        self.assertIn("error", denied)
        self.assertEqual(first["project_id"], status["project_id"])
        self.assertEqual(status["project_path"], str(self.project))
        self.assertFalse((plain / ".grai").exists())

    def test_invalid_workspace_cannot_trigger_indexing(self):
        self.init(self.project)
        alias = self.home / "Link"
        alias.symlink_to(self.project)
        # Stop at invalid nested boundaries instead of walking on to the outer grant.
        invalid, linked = self.module / "invalid", self.module / "linked"
        invalid.mkdir()
        linked.mkdir()
        (invalid / ".git").write_text("gitdir: nowhere\n", encoding="utf-8")
        (linked / ".git").symlink_to(self.project / ".git")
        requests = [dict(confirm=True, workspace=p) for p in [
            self.module.relative_to(self.home), self.module / "..", alias, alias / "module",
            self.project / "Outer.java", self.project / "missing", self.project / ".git/refs",
            invalid, linked, self.home, "", None]]
        requests.extend([dict(workspace=self.deep, path=self.project, confirm=True),
                         dict(workspace=self.deep, choose_folder=True, confirm=True),
                         dict(workspace=self.deep, confirm=False), dict(workspace=self.deep)])
        answers, status = self.analyze([self.project], *requests)
        for request, answer in zip(requests, answers, strict=True):
            self.assertIn("error", answer, request)
        self.assertFalse(status["selected"])
        self.assertFalse(list(self.home.rglob(".grai")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
