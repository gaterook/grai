#!/usr/bin/env python3
"""Exercise the installer offline with the local distribution and isolated homes."""

from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".agents/skills/grai-install/scripts/prepare.py"
spec = importlib.util.spec_from_file_location("prepare", SCRIPT)
prepare = importlib.util.module_from_spec(spec)
with patch.object(sys, "dont_write_bytecode", True):
    spec.loader.exec_module(prepare)


class Installation(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="installation-")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.home = self.base / "test home"
        self.home.mkdir(mode=0o700)
        self.root = self.home / ".local/share/grai" / prepare.VERSION
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.home), TMPDIR=str(self.base),
                        LANG="en_US.UTF-8", GIT_ALLOW_PROTOCOL="")

    def offline_build(self, command, cwd):
        if command[0] == "git" and "clone" in command:
            Path(command[-1]).mkdir()
        elif command[0] == "git":
            self.assertEqual(command[-3:], ["checkout", "--detach", prepare.REVISION])
        elif command == ["./build.sh"]:
            shutil.copytree(ROOT / "dist", cwd / "dist")
        else:
            self.assertEqual(command, [str(cwd / prepare.SERVER), "--version"])
            version = subprocess.check_output(command, cwd=cwd, text=True, timeout=10)
            self.assertEqual(version.strip(), f"grai {prepare.VERSION}")

    def invoke(self, *args, build=False):
        output = io.StringIO()
        needs_build = not os.path.lexists(self.root)
        runner = self.offline_build if build else AssertionError("Unexpected build")
        with (patch.dict(os.environ, self.env, clear=True), patch.object(sys, "argv", [str(SCRIPT), *args]),
              patch.object(prepare, "check_tools") as tools,
              patch.object(prepare, "run", side_effect=runner),
              redirect_stdout(output)):
            prepare.main()
            tools.assert_called_once_with(build=needs_build)
        return json.loads(output.getvalue())

    def test_install_and_reuse(self):
        expected = dict(version=prepare.VERSION, destination=str(self.root))
        self.assertEqual(self.invoke("--check"), dict(expected, prepared=False))
        self.assertEqual(list(self.home.iterdir()), [])
        result = self.invoke(build=True)
        receipt = self.root / prepare.RECEIPT
        before = receipt.stat().st_mtime_ns
        (self.root / ".DS_Store").write_bytes(b"Finder metadata")
        self.assertEqual(self.invoke("--check"), dict(expected, prepared=True))
        self.assertEqual(self.invoke(), result)
        self.assertEqual(receipt.stat().st_mtime_ns, before)
        self.assertEqual(result["revision"], prepare.REVISION)
        self.assertEqual(result["marketplace"], str(self.root / "codex"))
        self.assertTrue((Path(result["marketplace"]) / ".agents/plugins/marketplace.json").is_file())
        self.assertEqual(result["bundle"], str(self.root / "grai.mcpb"))
        self.assertTrue(Path(result["bundle"]).is_file())
        server = result["mcpServers"]["grai"]
        self.assertEqual(server, dict(type="stdio", command=str(self.root / prepare.SERVER),
                                      args=["serve", "--interactive", "--threads", "5", "--setup", "--watch"]))
        messages = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25",
                 capabilities={}, clientInfo=dict(name="installation-test", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/call", params=dict(name="index_status", arguments={})),
        ]
        stdin = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
        process = subprocess.run([server["command"], *server["args"]], cwd=self.base, env=self.env,
                                 input=stdin, text=True, capture_output=True, check=True, timeout=15)
        responses = [json.loads(line) for line in process.stdout.splitlines()]
        self.assertEqual([r["id"] for r in responses], [1, 2])
        self.assertIs(responses[1]["result"]["structuredContent"]["selected"], False)

    def reject(self):
        for args in (("--check",), ()):
            with self.assertRaises(ValueError):
                self.invoke(*args)

    def test_project_git_environment_is_not_inherited(self):
        with (patch.dict(os.environ, dict(GIT_DIR="/other/repo", GIT_WORK_TREE="/other")),
              patch.object(subprocess, "run") as run):
            prepare.run(["git", "checkout", "--detach", prepare.REVISION], self.base)
            env = run.call_args.kwargs["env"]
            self.assertNotIn("GIT_DIR", env)
            self.assertNotIn("GIT_WORK_TREE", env)
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_modified_or_linked_payload(self):
        self.invoke(build=True)
        jar = (self.root / prepare.SERVER).with_name("grai.jar")
        original = jar.read_bytes()
        jar.write_bytes(b"modified")
        self.reject()
        self.assertEqual(jar.read_bytes(), b"modified")
        outside = self.base / "external.jar"
        outside.write_bytes(original)
        jar.unlink()
        jar.symlink_to(outside)
        self.reject()
        self.assertTrue(jar.is_symlink())
        self.assertEqual(outside.read_bytes(), original)

    def test_redirected_paths(self):
        self.invoke(build=True)
        for path in (self.root, self.home / ".local"):
            moved = path.rename(self.base / path.name)
            path.symlink_to(moved)
            self.reject()
            self.assertTrue(path.is_symlink())
            path.unlink()
            moved.rename(path)

    def test_unrecognized_directory(self):
        shutil.copytree(ROOT / "dist", self.root)
        note = self.root / "notes.txt"
        note.write_text("keep")
        self.reject()
        self.assertFalse((self.root / prepare.RECEIPT).exists())
        self.assertEqual(note.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
