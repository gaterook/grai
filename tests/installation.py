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
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".agents/skills/grai-install/scripts/prepare.py"
spec = importlib.util.spec_from_file_location("prepare", SCRIPT)
prepare = importlib.util.module_from_spec(spec)
with patch.object(sys, "dont_write_bytecode", True):
    spec.loader.exec_module(prepare)


def release(version):
    return tuple(map(int, version.split(".")))


class Fixture(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="installation-")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.home = self.base / "test home"
        self.home.mkdir(mode=0o700)
        self.root = self.home / ".local/share/grai" / prepare.VERSION
        self.cli = self.home / ".local/bin/grai"
        self.profile = self.home / ".codex"
        self.cache = self.profile / "plugins/cache/grai-local/grai"
        self.env = dict(PATH=str(self.cli.parent) + os.pathsep + os.environ["PATH"],
                        HOME=str(self.home), TMPDIR=str(self.base), CODEX_HOME=str(self.profile),
                        LANG="en_US.UTF-8", GIT_ALLOW_PROTOCOL="", OPENAI_BASE_URL="http://127.0.0.1:1/v1",
                        HTTPS_PROXY="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")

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


class Installation(Fixture):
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
        with zipfile.ZipFile(self.root / "grai-codex.zip") as archive:
            portable = json.loads(archive.read("grai-local/plugins/grai/.mcp.json"))["mcpServers"]["grai"]
        self.assertEqual(portable["command"], "./server/grai")
        self.assertEqual(portable["cwd"], ".")
        self.assertEqual(result["bundle"], str(self.root / "grai.mcpb"))
        self.assertTrue(Path(result["bundle"]).is_file())
        server = result["mcpServers"]["grai"]
        self.assertEqual(server, dict(type="stdio", command=str(self.root / prepare.SERVER),
                                      args=["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"]))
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
        # The Claude Code marketplace stays portable: Claude Code substitutes its plugin folder.
        market = Path(result["claude_code_marketplace"])
        self.assertEqual(market, self.root / "claude-code")
        self.assertTrue((market / ".claude-plugin/marketplace.json").is_file())
        plugin = json.loads((market / "plugins/grai/.mcp.json").read_text())["mcpServers"]["grai"]
        self.assertEqual(plugin, dict(command="${CLAUDE_PLUGIN_ROOT}/server/grai", args=server["args"]))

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

    def test_manifest_cannot_redirect_to_cache_even_with_a_new_inventory(self):
        self.invoke(build=True)
        config = self.root / prepare.MCP
        for field, path in [("command", self.cache / "server/grai"), ("cwd", self.cache)]:
            with self.subTest(field=field):
                data = prepare.codex_manifest(self.root)
                data["mcpServers"]["grai"][field] = str(path)
                config.write_text(json.dumps(data))
                (self.root / prepare.RECEIPT).write_text(json.dumps(prepare.inventory(self.root)))
                self.reject()
        self.assertFalse(self.profile.exists())

    def test_binding_rejects_a_linked_manifest_without_changing_the_target(self):
        outside = self.base / "external.json"
        original = (ROOT / "dist" / prepare.MCP).read_bytes()
        outside.write_bytes(original)
        build = self.offline_build

        def redirected(command, cwd):
            build(command, cwd)
            if command == ["./build.sh"]:
                config = cwd / "dist" / prepare.MCP
                config.unlink()
                config.symlink_to(outside)

        with patch.object(self, "offline_build", redirected), self.assertRaisesRegex(ValueError, "portable Codex"):
            self.invoke("--install", "cli", build=True)
        self.assertEqual(outside.read_bytes(), original)
        self.assertFalse(self.root.exists())
        self.assertFalse(os.path.lexists(self.cli))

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

    def test_cli_only_reuses_the_same_link_and_checks_idle_server(self):
        report = self.invoke("--install", "cli", build=True)
        self.assertEqual(report["cli"], str(self.cli))
        self.assertTrue(report["cli_on_path"])
        self.assertEqual(report["mcp_check"], dict(isolated=True, selected=False, tools=len(prepare.TOOLS),
                                                  version=prepare.VERSION))
        self.assertNotIn("plugin", report)
        self.assertEqual(self.cli.readlink(), self.root / prepare.SERVER)
        before = self.cli.lstat().st_ino
        self.assertEqual(self.invoke("--install", "cli"), report)
        self.assertEqual(self.cli.lstat().st_ino, before)
        self.assertFalse(self.profile.exists())
        self.assertFalse(any(self.home.rglob(".grai")))
        doctor = subprocess.check_output(["grai", "doctor"], env=self.env, text=True, cwd=self.home, timeout=15)
        status = json.loads(doctor)
        self.assertEqual(status["version"], prepare.VERSION)
        self.assertEqual(status["java_worker"], "ready")
        self.assertFalse(status["selected"])

    def test_cli_collision_and_redirects(self):
        self.invoke(build=True)
        self.cli.parent.mkdir()
        self.cli.write_text("keep")
        with self.assertRaises(ValueError):
            self.invoke("--install", "cli", "--upgrade")
        self.assertEqual(self.cli.read_text(), "keep")
        self.cli.unlink()
        self.cli.symlink_to(self.home / "unrelated")
        with self.assertRaises(ValueError):
            self.invoke("--install", "cli", "--upgrade")
        self.assertEqual(self.cli.readlink(), self.home / "unrelated")
        moved = self.cli.parent.rename(self.base / "bin")
        self.cli.parent.symlink_to(moved)
        with self.assertRaises(ValueError):
            self.invoke("--install", "cli", "--upgrade")
        self.assertEqual(self.cli.readlink(), self.home / "unrelated")

    def test_failed_check_leaves_client_untouched(self):
        self.invoke(build=True)
        with patch.object(prepare, "probe", side_effect=ValueError("probe failed")):
            with self.assertRaisesRegex(ValueError, "probe failed"):
                self.invoke("--install", "cli")
        self.assertFalse(os.path.lexists(self.cli))
        self.assertFalse(self.profile.exists())

    def test_claude_code_manifest_stays_portable_even_with_a_new_inventory(self):
        self.invoke(build=True)
        config = self.root / "claude-code/plugins/grai/.mcp.json"
        for command in [str(self.root / prepare.SERVER), "${CLAUDE_PLUGIN_ROOT}/../server/grai"]:
            with self.subTest(command=command):
                data = prepare.claude_code_manifest()
                data["mcpServers"]["grai"]["command"] = command
                config.write_text(json.dumps(data))
                (self.root / prepare.RECEIPT).write_text(json.dumps(prepare.inventory(self.root)))
                with self.assertRaisesRegex(ValueError, "Claude Code MCP"):
                    self.invoke()


@unittest.skipUnless(shutil.which("codex"), "Codex CLI unavailable")
class CodexInstallation(Fixture):
    def prepare_profile(self):
        self.invoke(build=True)
        self.profile.mkdir(mode=0o700)
        self.config = self.profile / "config.toml"
        self.unrelated = '[plugins."example@other"]\nenabled = false\n'
        self.config.write_text(self.unrelated)

    def previous(self, version=None):
        # Simulate the old package metadata with a local test runtime. Never run
        # the prior executable or obtain a release from the network.
        version = version or max(prepare.PREVIOUS_PINS, key=release)
        self.prepare_profile()
        old = self.root.parent / version
        shutil.copytree(self.root, old)
        manifest = prepare.codex_manifest(None if version in ("0.2.1", "0.3.0") else old)
        if version == "0.2.1":
            manifest["mcpServers"]["grai"]["args"] = [a for a in prepare.ARGS if a != "--multi"]
        (old / prepare.MCP).write_text(json.dumps(manifest))
        descriptor = old / "codex/plugins/grai/.codex-plugin/plugin.json"
        descriptor.write_text(json.dumps(dict(json.loads(descriptor.read_text()), version=old.name)))
        (old / prepare.RECEIPT).write_text(json.dumps(prepare.inventory(old, prepare.PREVIOUS_PINS[old.name])))
        self.cli.parent.mkdir()
        self.cli.symlink_to(old / prepare.SERVER)
        with patch.dict(os.environ, self.env, clear=True):
            client = prepare.Codex(self.home)
            client.run("marketplace", "add", old / "codex")
            client.run("add", prepare.PLUGIN)
        return old

    def state(self):
        with patch.dict(os.environ, self.env, clear=True):
            return prepare.Codex(self.home).state()

    def test_install_and_repeat_in_isolated_home(self):
        self.prepare_profile()
        args = ["--install", "codex"]
        result = self.invoke(*args)
        self.assertEqual(result["plugin"], dict(id=prepare.PLUGIN, enabled=True, version=prepare.VERSION,
                                               marketplace=str(self.root / "codex")))
        self.assertNotIn("restart_required", result)
        self.assertNotIn("previous_version", result)
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))
        config = self.config.read_text()
        self.assertIn(self.unrelated, config)
        self.assertEqual(self.invoke(*args), result)
        self.assertEqual(self.config.read_text(), config)
        self.assertFalse(any(self.home.rglob(".grai")))

    def test_live_server_can_start_java_after_codex_clears_its_cache(self):
        self.prepare_profile()
        self.invoke("--install", "codex")
        cached = self.cache / prepare.VERSION
        settings = json.loads((cached / ".mcp.json").read_text())["mcpServers"]["grai"]
        self.assertEqual(settings["command"], str(self.root / prepare.SERVER))
        self.assertEqual(settings["cwd"], str(self.root / "codex/plugins/grai"))
        project = self.base / "Java project"
        project.mkdir()
        (project / "Demo.java").write_text("class Demo { void run() {} }\n")
        messages = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25",
                 capabilities={}, clientInfo=dict(name="upgrade-test", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/list", params={}),
            dict(id=3, method="tools/call", params=dict(name="grai_analyze", arguments=dict(
                path=str(project), confirm=True))),
        ]
        stdin = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
        command = [settings["command"], *settings["args"], "--allow-root", project]
        with subprocess.Popen(command, cwd=settings["cwd"], env=self.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as server:
            try:
                # Simulate plugin replacement before the first worker starts.
                shutil.rmtree(cached)
                stdout, _ = server.communicate(stdin, timeout=45)
            finally:
                server.kill()
        self.assertEqual(server.returncode, 0)
        replies = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual({t["name"] for t in replies[1]["result"]["tools"]}, prepare.TOOLS)
        self.assertTrue(replies[2]["result"]["structuredContent"]["indexed"])
        self.assertTrue((project / ".grai/src/Demo.java.grai").is_file())

    def test_direct_upgrade_from_021(self):
        old = self.previous("0.2.1")
        result = self.invoke("--install", "codex", "--upgrade")
        self.assertIs(result["restart_required"], True)
        self.assertEqual(result["previous_version"], old.name)
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))
        self.assertTrue((old / prepare.SERVER).is_file())

    def test_upgrade_from_030_with_a_relative_manifest(self):
        old = self.previous("0.3.0")
        result = self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(result["previous_version"], old.name)
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))

    def check_upgrade_path(self, version):
        old = self.previous(version)
        result = self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(result["previous_version"], old.name)
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))
        self.assertEqual(json.loads((old / prepare.MCP).read_text()), prepare.codex_manifest(old))

    def test_upgrade_rejects_a_redirected_managed_manifest(self):
        old = self.previous()
        config = old / prepare.MCP
        config.write_text(json.dumps(prepare.codex_manifest()))
        receipt = prepare.inventory(old, prepare.PREVIOUS_PINS[old.name])
        (old / prepare.RECEIPT).write_text(json.dumps(receipt))
        before = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "Unexpected Codex MCP configuration"):
            self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.cli.readlink(), old / prepare.SERVER)

    def test_only_explicit_upgrade_replaces_a_known_version(self):
        old = self.previous()
        with self.assertRaisesRegex(ValueError, "--upgrade"):
            self.invoke("--install", "codex")
        self.assertEqual(self.state(), (old / "codex", old.name))
        result = self.invoke("--install", "codex", "--upgrade")
        self.assertIs(result["restart_required"], True)
        self.assertEqual(result["previous_version"], old.name)
        self.assertEqual(self.cli.readlink(), self.root / prepare.SERVER)
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))
        self.assertIn(self.unrelated, self.config.read_text())
        self.assertTrue((old / prepare.SERVER).exists())
        self.assertEqual(json.loads((old / prepare.MCP).read_text()), prepare.codex_manifest(old))
        self.assertTrue((old / prepare.SERVER).with_name("grai.jar").is_file())
        self.assertNotIn("restart_required", self.invoke("--install", "codex", "--upgrade"))

    def test_modified_cache_and_previous_build_are_preserved(self):
        old = self.previous()
        entry = self.cache / old.name / "notes"
        entry.write_text("local work")
        before = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "Modified Codex cache"):
            self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(entry.read_text(), "local work")
        entry.unlink()
        (old / prepare.SERVER).write_text("modified")
        with self.assertRaisesRegex(ValueError, "modified installation"):
            self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.cli.readlink(), old / prepare.SERVER)

    def test_disabled_registration_remains_disabled(self):
        self.previous()
        self.config.write_text(self.config.read_text().replace("enabled = true", "enabled = false"))
        before = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "disabled"):
            self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(self.config.read_bytes(), before)

    def test_untrusted_marketplace_is_left_alone(self):
        self.prepare_profile()
        outside = self.base / "other"
        shutil.copytree(self.root / "codex", outside)
        with patch.dict(os.environ, self.env, clear=True):
            prepare.Codex(self.home).run("marketplace", "add", outside)
        saved = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "Unmanaged"):
            self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(self.config.read_bytes(), saved)
        self.assertFalse(os.path.lexists(self.cli))

    def test_failure_after_registration_restores_previous_package_and_cache(self):
        old = self.previous()
        with patch.object(prepare, "link_cli", side_effect=OSError("link failed")):
            with self.assertRaisesRegex(OSError, "link failed"):
                self.invoke("--install", "codex", "--upgrade")
        self.assertEqual(self.state(), (old / "codex", old.name))
        self.assertEqual(self.cli.readlink(), old / prepare.SERVER)
        self.assertIn(self.unrelated, self.config.read_text())

    def test_standalone_helper_starts_with_empty_profile(self):
        self.invoke(build=True)
        result = subprocess.check_output([sys.executable, "-I", SCRIPT, "--install", "codex"],
                                         env=self.env, cwd=self.home, text=True, timeout=60)
        self.assertEqual(json.loads(result)["mcp_check"]["tools"], len(prepare.TOOLS))
        self.assertEqual(self.state(), (self.root / "codex", prepare.VERSION))
        self.assertFalse(any(self.home.rglob(".grai")))

    def test_upgrade_failure_restores_previous_registration(self):
        old = self.previous()
        original = prepare.Codex.run
        for action in [("marketplace", "add", self.root / "codex"), ("add", prepare.PLUGIN)]:
            def reject(client, *args):
                if args == action:
                    raise ValueError("simulated failure")
                return original(client, *args)

            with self.subTest(action=action), patch.object(prepare.Codex, "run", reject):
                with self.assertRaisesRegex(ValueError, "simulated failure"):
                    self.invoke("--install", "codex", "--upgrade")
                self.assertEqual(self.state(), (old / "codex", old.name))
                self.assertEqual(self.cli.readlink(), old / prepare.SERVER)
                self.assertIn(self.unrelated, self.config.read_text())


def upgrade_test(version):
    def test(self):
        self.check_upgrade_path(version)
    return test


# Every managed release since 0.3.1 binds its manifest to the original package.
# A new pin adds its test without an edit here.
for pinned in prepare.PREVIOUS_PINS:
    if release(pinned) >= (0, 3, 1):
        name = f"test_upgrade_from_{pinned.replace('.', '')}_preserves_the_original_server_path"
        setattr(CodexInstallation, name, upgrade_test(pinned))


if __name__ == "__main__":
    unittest.main()
