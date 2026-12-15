#!/usr/bin/env python3
"""Check that every file states the release it belongs to, and the release commands on clones."""

import contextlib
import difflib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
with patch.object(sys, "dont_write_bytecode", True):
    import package
    import release
prepare = release.load_prepare(ROOT)


class Scratch(unittest.TestCase):
    def setUp(self):
        (ROOT / "target/tmp").mkdir(parents=True, exist_ok=True)
        scratch = tempfile.TemporaryDirectory(prefix="releases-", dir=ROOT / "target/tmp")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()

    def copy(self, *paths):
        root = self.scratch / "copy"
        for path in paths:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, target)
        return root


class Releases(Scratch):
    def test_code_and_readme_state_the_cargo_version(self):
        self.assertEqual(release.version_problems(ROOT), [])
        version = release.cargo_version(ROOT)
        self.assertEqual(package.version(), version)
        for site in release.VERSION_SITES:
            with self.subTest(site=site.path):
                text = (ROOT / site.path).read_text(encoding="utf-8")
                self.assertEqual({match[1] for match in release.compiled(site).finditer(text)}, {version})

    def test_installer_documents_its_pin(self):
        self.assertEqual(release.installer_problems(ROOT, prepare), [])
        install = (ROOT / "INSTALL.md").read_text(encoding="utf-8")
        self.assertIn(f"/grai/commit/{prepare.REVISION})", install)
        upgrade = re.search(r"from a managed (.*) installation", install)[1]
        self.assertEqual(re.split(r", | or ", upgrade), list(prepare.PREVIOUS_PINS))
        skill = (ROOT / release.SKILL).read_text(encoding="utf-8")
        self.assertIn(f"GRAI {prepare.VERSION} exposes {len(prepare.TOOLS)} tools", skill)

    def test_installer_never_pins_a_newer_version_than_the_code(self):
        self.assertLessEqual(release.release(prepare.VERSION), release.release(release.cargo_version(ROOT)))

    def test_pins_are_release_commits(self):
        try:
            problems = release.pin_problems(ROOT, prepare)
        except release.Unverifiable as error:
            self.skipTest(str(error))
        self.assertEqual(problems, [])

    def test_bump_changes_only_version_sites(self):
        paths = sorted({site.path for site in release.VERSION_SITES})
        copy = self.copy(*paths)
        old = release.cargo_version(copy)
        release.bump(copy, "9.9.9")
        self.assertEqual(release.version_problems(copy), [])
        for path in paths:
            with self.subTest(path=path):
                bumped = (copy / path).read_bytes()
                self.assertNotEqual(bumped, (ROOT / path).read_bytes())
                self.assertEqual(bumped.replace(b"9.9.9", old.encode()), (ROOT / path).read_bytes())
        for version in ("0.0.1", "1.2", "9.9.9"):
            with self.assertRaisesRegex(release.Failure, r"Use a version newer than 9\.9\.9\."):
                release.bump(copy, version)

    def test_pin_rewrites_the_installer(self):
        paths = [str(release.PREPARE), "INSTALL.md", str(release.SKILL)]
        copy = self.copy(*paths)
        revision = "1" * 40
        release.write_pin(copy, "9.9.9", revision, (1, 95))
        pinned = release.load_prepare(copy)
        self.assertEqual((pinned.VERSION, pinned.REVISION, pinned.RUST), ("9.9.9", revision, (1, 95)))
        self.assertEqual(list(pinned.PREVIOUS_PINS.items()),
                         [*prepare.PREVIOUS_PINS.items(), (prepare.VERSION, prepare.REVISION)])
        self.assertEqual(pinned.TOOLS, prepare.TOOLS)
        self.assertEqual(release.installer_problems(copy, pinned), [])
        install = (copy / "INSTALL.md").read_text(encoding="utf-8")
        upgrade = ", ".join(prepare.PREVIOUS_PINS) + " or " + prepare.VERSION
        self.assertIn(f"from a managed {upgrade} installation", install)
        before = (ROOT / release.PREPARE).read_text(encoding="utf-8").splitlines()
        after = (copy / release.PREPARE).read_text(encoding="utf-8").splitlines()
        changed = {line for line in difflib.ndiff(before, after) if line[:2] in ("- ", "+ ")}
        rust = ", ".join(map(str, prepare.RUST))
        self.assertEqual(changed, {
            f'- REVISION = "{prepare.REVISION}"', f'+ REVISION = "{revision}"',
            f'- VERSION = "{prepare.VERSION}"', '+ VERSION = "9.9.9"',
            f"- RUST = ({rust})", "+ RUST = (1, 95)",
            f'+     "{prepare.VERSION}": "{prepare.REVISION}",'})
        with self.assertRaisesRegex(release.Failure, r"Pin a version newer than 9\.9\.9\."):
            release.write_pin(copy, "9.9.9", revision, (1, 95))

    def test_package_refuses_a_stale_manifest(self):
        self.assertEqual(set(package.MANIFESTS), {
            "claude/manifest.json", "codex/.codex-plugin/plugin.json", "claude-code/.claude-plugin/plugin.json",
            "claude-code/marketplace.json"})
        for index, (name, keys) in enumerate(package.MANIFESTS.items()):
            with self.subTest(manifest=name):
                templates = self.scratch / f"stale-{index}/packaging"
                shutil.copytree(package.TEMPLATES, templates)
                manifest = templates / name
                data = json.loads(manifest.read_text(encoding="utf-8"))
                entry = data
                for key in keys[:-1]:
                    entry = entry[key]
                entry[keys[-1]] = "0.0.0"
                manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                with patch.object(package, "TEMPLATES", templates):
                    with self.assertRaisesRegex(ValueError, re.escape(f"{manifest} must declare version "
                                                                      f"{package.version()}")):
                        package.package(ROOT / "target", self.scratch / "dist")
                self.assertFalse((self.scratch / "dist").exists())

    def test_runner_classifies_every_test_file(self):
        spec = importlib.util.spec_from_file_location("grai_test_runner", ROOT / "tests/run.py")
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        modules, problems = runner.classify()
        self.assertEqual(problems, [])
        files = {path.relative_to(ROOT).as_posix() for path in (ROOT / "tests").rglob("*.py")
                 if "node_modules" not in path.parts and "__pycache__" not in path.parts}
        scripts = {script.arguments[0] for script in runner.SCRIPTS}
        modules = {path.relative_to(ROOT).as_posix() for path in modules}
        self.assertEqual(modules | (scripts & files) | (runner.MANUAL & files), files)
        self.assertTrue(scripts <= files and not modules & scripts)
        self.assertIn("tests/release_corpus.py", modules)
        self.assertIn("tests/fixtures/generate.py", runner.MANUAL)
        self.assertEqual({script.name: script.extended for script in runner.SCRIPTS}, {
            "navigation": False, "corpus": False, "branches": False, "worker-speed": True, "scale": True,
            "scale-3001": True, "branches-3000": True, "scale-saves": True, "scale-wide": True})
        saves, = [script for script in runner.SCRIPTS if script.name == "scale-saves"]
        self.assertEqual(saves.arguments, ("tests/scale.py", "--files", "3001", "--saves", "20"))
        wide, = [script for script in runner.SCRIPTS if script.name == "scale-wide"]
        self.assertEqual(wide.arguments, ("tests/scale.py", "--wide"))
        # Strict runs accept one missing client: the pinned clients cannot provide the Claude Code CLI.
        clients = {reason for *_, reason in runner.CLIENTS}
        self.assertEqual(runner.ENVIRONMENT_SKIPS & clients, {"Claude Code CLI unavailable"})
        for reason in runner.ENVIRONMENT_SKIPS - clients:
            self.assertIn(reason, (ROOT / "tests/behavior.py").read_text(encoding="utf-8"))
        stray = self.scratch / "tests"
        stray.mkdir()
        (stray / "measure.py").write_text("print(1)\n", encoding="utf-8")
        with patch.object(runner, "ROOT", self.scratch), patch.object(runner, "TESTS", stray):
            self.assertEqual(runner.classify(), ([], [
                "tests/measure.py has no unittest cases and is not a registered script. "
                "Add it to SCRIPTS or MANUAL in tests/run.py."]))

    def test_installer_sites_cover_every_versioned_path(self):
        # A path that names the pinned release keeps naming it after the next pin
        # unless an installer site rewrites it. Prose may name a release as history.
        for path in sorted({site.path for site in release.INSTALLER_SITES}):
            text = (ROOT / path).read_text(encoding="utf-8")
            spans = [match.span() for site in release.INSTALLER_SITES if site.path == path
                     for match in release.compiled(site).finditer(text)]
            for found in re.finditer(rf"/{re.escape(prepare.VERSION)}\b", text):
                line = text.count("\n", 0, found.start()) + 1
                with self.subTest(path=path, line=line):
                    self.assertTrue(any(start <= found.start() and found.end() <= end for start, end in spans),
                                    f"{path}:{line} names {prepare.VERSION} in a path that no INSTALLER_SITES "
                                    "entry in release.py rewrites")


class ReleaseHistory(Scratch):
    """Runs bump, pin and tags on a clone. Never on this checkout."""

    def setUp(self):
        super().setUp()
        try:
            release.pin_problems(ROOT, prepare)
        except release.Unverifiable as error:
            self.skipTest(str(error))
        self.clone = self.clone_of(ROOT, self.scratch / "clone")

    def clone_of(self, source, clone):
        """A clone of source without its tags, on main with this checkout's release files."""
        # The clone borrows the source's objects and never writes to them. The
        # release tags of the source stay behind, so every test starts untagged.
        release.git(self.scratch, "clone", "-q", "--shared", "--no-tags", "--no-checkout", str(source), str(clone))
        for key, value in (("user.name", "GRAI test"), ("user.email", "test@example.invalid"),
                           ("commit.gpgSign", "false"), ("tag.gpgSign", "false"), ("core.hooksPath", "/dev/null")):
            release.git(clone, "config", key, value)
        release.git(clone, "checkout", "-q", "-B", "main", release.git(ROOT, "rev-parse", "HEAD"))
        # Include uncommitted changes of the files the commands read.
        paths = {site.path for site in release.VERSION_SITES + release.INSTALLER_SITES}
        for path in sorted(paths | {str(release.PREPARE), "VERIFICATION.md"}):
            shutil.copy2(ROOT / path, clone / path)
        self.commit("Current release files", clone)
        # As after a push, origin's main pins what this checkout pins. Later
        # commits of a test stay unpublished.
        release.git(clone, "update-ref", "refs/remotes/origin/main", "HEAD")
        return clone

    def commit(self, message, clone=None):
        clone = clone or self.clone
        release.git(clone, "add", "-A")
        if release.git(clone, "status", "--porcelain"):
            release.git(clone, "commit", "-q", "-m", message)
        return release.git(clone, "rev-parse", "HEAD")

    def test_tags_mark_every_published_pin_and_refuse_a_moved_tag(self):
        pinned = release.pins(prepare)
        # Without origin's main no pin counts as published.
        published = release.git(self.clone, "rev-parse", "refs/remotes/origin/main")
        release.git(self.clone, "update-ref", "-d", "refs/remotes/origin/main")
        self.assertEqual(release.tags(self.clone), [])
        self.assertEqual(release.untagged(self.clone), [version for version, _ in pinned])
        release.git(self.clone, "update-ref", "refs/remotes/origin/main", published)
        self.assertEqual(release.tags(self.clone), [f"v{version}" for version, _ in pinned])
        self.assertEqual(release.untagged(self.clone), [])
        for version, sha in pinned:
            self.assertEqual(release.tag_target(self.clone, version), sha)
            self.assertEqual(release.git(self.clone, "cat-file", "-t", f"v{version}"), "tag")
        self.assertEqual(release.tags(self.clone), [])
        moved = pinned[-2][0]
        release.git(self.clone, "tag", "-f", "-a", "-m", "Moved", f"v{moved}", "HEAD")
        with self.assertRaisesRegex(release.Failure, f"{re.escape(moved)}: tag v{re.escape(moved)} points to"):
            release.tags(self.clone)

    @unittest.skipUnless(sys.platform == "darwin", "Pins are made on macOS")
    def test_pin_commits_checks_and_tags_a_release(self):
        clone = self.clone
        (clone / "notes.txt").write_text("draft\n", encoding="utf-8")
        with self.assertRaisesRegex(release.Failure, "Commit or remove local changes before pinning: notes.txt"):
            release.pin(clone)
        (clone / "notes.txt").unlink()
        release.git(clone, "checkout", "-q", "-b", "topic")
        with self.assertRaisesRegex(release.Failure, "Release from main"):
            release.pin(clone)
        release.git(clone, "checkout", "-q", "main")
        notes = clone / "VERIFICATION.md"
        notes.write_text(notes.read_text(encoding="utf-8") + "\n## Next changes (unreleased)\n", encoding="utf-8")
        self.commit("Start the next notes")
        with self.assertRaisesRegex(release.Failure, "VERIFICATION.md still marks a section unreleased"):
            release.pin(clone)
        text = re.sub(r"^(#+ .*?) \(unreleased\)$", r"\1", notes.read_text(encoding="utf-8"), flags=re.M)
        notes.write_text(text, encoding="utf-8")
        major, minor, fix = release.release(release.cargo_version(clone))
        version = f"{major}.{minor}.{fix + 1}"
        release.bump(clone, version)
        released = self.commit(f"Release GRAI {version}")
        built, checks = [], []

        def verify(root, pinned):
            built.append((pinned.VERSION, pinned.REVISION))
            return self.scratch / "server"

        def corpus(root, version, revision, server):
            output = root / release.FIXTURES / version
            output.mkdir(parents=True)
            (output / "manifest.json").write_text(json.dumps(dict(version=version, revision=revision)) + "\n")

        def broken(root, version, revision, server):
            (root / release.FIXTURES / version).mkdir(parents=True)
            raise ValueError("The corpus failed.")

        with patch.object(release, "verify_release", verify), patch.object(release, "write_corpus", broken):
            with self.assertRaisesRegex(release.Failure, "The corpus failed. The pin was undone. Nothing was"):
                release.pin(clone)
        self.assertEqual(release.git(clone, "status", "--porcelain"), "")
        self.assertEqual(release.git(clone, "rev-parse", "HEAD"), released)
        # A commit hook that refuses the pin leaves nothing staged or written.
        hooks = self.scratch / "hooks"
        hooks.mkdir()
        (hooks / "pre-commit").write_text("#!/bin/sh\necho 'The hook refused.' >&2\nexit 1\n", encoding="utf-8")
        (hooks / "pre-commit").chmod(0o755)
        release.git(clone, "config", "core.hooksPath", str(hooks))
        with patch.object(release, "verify_release", verify), patch.object(release, "write_corpus", corpus):
            with self.assertRaisesRegex(release.Failure, "The hook refused. The pin was undone. Nothing was"):
                release.pin(clone)
        release.git(clone, "config", "core.hooksPath", "/dev/null")
        self.assertEqual(release.git(clone, "status", "--porcelain", "--untracked-files=all"), "")
        self.assertEqual(release.git(clone, "rev-parse", "HEAD"), released)
        self.assertIsNone(release.tag_target(clone, version))
        with patch.object(release, "verify_release", verify), patch.object(release, "write_corpus", corpus), \
                patch.object(release, "run_checks", lambda root: checks.append(root) or False):
            with self.assertRaisesRegex(release.Failure, "Checks failed. Nothing was tagged. The pin commit"):
                release.pin(clone)
        pin_commit = release.git(clone, "rev-parse", "HEAD")
        self.assertEqual(release.git(clone, "rev-parse", "HEAD^"), released)
        self.assertIsNone(release.tag_target(clone, version))
        # The pin is not pushed, so tags leaves it untagged after its failed
        # checks and tags only the published pins.
        self.assertEqual(release.tags(clone), [f"v{v}" for v, _ in release.pins(prepare)])
        self.assertIsNone(release.tag_target(clone, version))
        self.assertEqual(release.untagged(clone), [version])
        self.assertEqual(release.git(clone, "log", "-1", "--format=%s"), f"Pin GRAI {version} for guided installation")
        self.assertEqual(set(release.git(clone, "diff", "--name-only", "HEAD^", "HEAD").splitlines()), {
            str(release.PREPARE), "INSTALL.md", str(release.SKILL), f"tests/fixtures/{version}/manifest.json"})
        pinned = release.load_prepare(clone)
        self.assertEqual((pinned.VERSION, pinned.REVISION), (version, released))
        self.assertEqual(list(pinned.PREVIOUS_PINS.items())[-1], (prepare.VERSION, prepare.REVISION))
        with patch.object(release, "verify_release", verify), \
                patch.object(release, "run_checks", lambda root: checks.append(root) or True):
            self.assertEqual(release.pin(clone), f"v{version}")
        self.assertEqual(built, [(version, released)] * 4)
        self.assertEqual(checks, [clone, clone])
        self.assertEqual(release.git(clone, "rev-parse", "HEAD"), pin_commit)
        self.assertEqual(release.tag_target(clone, version), released)
        self.assertEqual(release.installer_problems(clone, pinned), [])
        self.assertEqual(release.pin_problems(clone, pinned), [])
        readme = clone / "README.md"
        readme.write_text(readme.read_text(encoding="utf-8") + "\nMore.\n", encoding="utf-8")
        self.commit("Change the README")
        with self.assertRaisesRegex(release.Failure, f"GRAI {re.escape(version)} is already pinned"):
            release.pin(clone)

    def test_release_tags_of_the_source_stay_out_of_the_clone(self):
        # After `release.py tags` or a fetch of the published tags, this checkout
        # has every release tag. The tag test must still start untagged.
        tagged = [f"v{version}" for version, _ in release.pins(prepare)]
        self.assertEqual(release.tags(self.clone), tagged)
        other = self.clone_of(self.clone, self.scratch / "other")
        self.assertEqual(release.git(other, "tag", "--list"), "")
        self.assertEqual(release.tags(other), tagged)

    def test_pin_problems_name_each_wrong_pin(self):
        (old, old_sha), (mid, mid_sha), _ = release.pins(prepare)[-3:]
        earlier = dict(prepare.PREVIOUS_PINS)

        def problems(previous=earlier, rust=prepare.RUST):
            pinned = SimpleNamespace(PREVIOUS_PINS=previous, VERSION=prepare.VERSION, REVISION=prepare.REVISION,
                                     RUST=rust)
            return release.pin_problems(self.clone, pinned)

        self.assertEqual(problems(), [])
        # Every pinned site that the earlier release has states that release.
        sites = [site.path for site in release.VERSION_SITES
                 if site.pinned and release.show(self.clone, old_sha, site.path) is not None]
        self.assertLessEqual({"Cargo.toml", "pom.xml", "packaging/claude/manifest.json",
                              "packaging/codex/.codex-plugin/plugin.json", "src/progress.html"}, set(sites))
        self.assertEqual(problems({**earlier, mid: old_sha}),
                         [f"{mid}: {path} at {old_sha[:12]} declares {old}" for path in sites])
        self.assertEqual(problems({**earlier, mid: mid_sha[:39]}), [f"{mid}: {mid_sha[:39]} is not a full commit ID"])
        self.assertEqual(problems({**earlier, mid: "0" * 40}), [f"{mid}: commit {'0' * 12} is missing"])
        # The release's files in a commit that main never reached.
        side = release.git(self.clone, "commit-tree", f"{mid_sha}^{{tree}}", "-p", old_sha, "-m", "Side")
        self.assertEqual(problems({**earlier, mid: side}), [
            f"{mid}: {side[:12]} is not an ancestor of HEAD",
            f"{prepare.VERSION}: {prepare.REVISION[:12]} does not descend from the {mid} pin"])
        swapped = {version: sha for version, sha in earlier.items() if version not in (old, mid)}
        swapped.update({mid: mid_sha, old: old_sha})
        self.assertEqual(problems(swapped), [f"{old}: follows {mid}",
                                             f"{old}: {old_sha[:12]} does not descend from the {mid} pin"])
        rust = ".".join(map(str, prepare.RUST))
        self.assertEqual(problems(rust=(9, 99)), [f"{prepare.VERSION}: Cargo.toml at {prepare.REVISION[:12]} "
                                                  f"requires Rust {rust}, but prepare.RUST is 9.99"])


def load_runner():
    spec = importlib.util.spec_from_file_location("grai_test_runner", ROOT / "tests/run.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


class RunnerVerdicts(Scratch):
    """The runner's verdicts, its build freshness check and its report, on scratch folders."""

    def setUp(self):
        super().setUp()
        self.runner = load_runner()

    def test_strict_runs_also_fail_on_skips_that_are_not_listed(self):
        listed = sorted(self.runner.ENVIRONMENT_SKIPS)[0]

        def suite(status, *reasons):
            return dict(name="suite", status=status, seconds=1.0, tests=2, output=None,
                        skipped=[dict(test=f"test_{index}", reason=reason) for index, reason in enumerate(reasons)])

        for results, loose, strict in (([suite("passed")], True, True),
                                       ([suite("passed", listed)], True, True),
                                       ([suite("passed", listed, "Codex CLI unavailable")], True, False),
                                       ([suite("skipped", "Node.js unavailable")], True, False),
                                       ([suite("passed"), suite("failed")], False, False),
                                       ([suite("timed out")], False, False),
                                       ([], False, False)):
            for mode, verdict in ((False, loose), (True, strict)):
                with self.subTest(results=results, strict=mode), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self.runner.summary(results, mode), verdict)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.runner.summary([suite("passed", listed, "Codex CLI unavailable")], True)
        self.assertIn(f"suite: test_0: {listed}", output.getvalue())
        self.assertIn("suite: test_1: Codex CLI unavailable", output.getvalue())
        self.assertIn("Unexpected skips in strict mode: Codex CLI unavailable", output.getvalue())

    def test_no_build_refuses_outputs_older_than_an_input(self):
        root = self.scratch / "checkout"

        def write(name, text="input"):
            # Every change lands after the outputs of the last build.
            time.sleep(0.02)
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            return path

        def build():
            time.sleep(0.02)
            for name in self.runner.OUTPUTS:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).touch()

        for name in ("src/main.rs", "src/old.rs", "build.sh", "packaging/skills/setup/SKILL.md"):
            write(name)
        write("packaging/check.py")
        build()
        with patch.object(self.runner, "ROOT", root):
            stale = self.runner.stale_build
            self.assertIsNone(stale())
            write("src/main.rs", "edited")
            self.assertEqual(stale(), "target/grai is older than src/main.rs")
            build()
            write("build.sh", "edited")
            self.assertEqual(stale(), "target/grai is older than build.sh")
            build()
            # A copy that keeps an old modification time, as cp -p does.
            copied = write("src/copied.rs")
            os.utime(copied, (0, 0))
            self.assertEqual(stale(), "target/grai is older than src/copied.rs")
            build()
            time.sleep(0.02)
            (root / "src/old.rs").unlink()
            self.assertEqual(stale(), "target/grai is older than src")
            build()
            time.sleep(0.02)
            (root / "src/copied.rs").rename(root / "src/renamed.rs")
            self.assertIn(stale(), {"target/grai is older than src", "target/grai is older than src/renamed.rs"})
            build()
            # The package check is not a build input, even after a safe write
            # that renames a temporary file over it.
            os.replace(write("packaging/check.py.tmp", "edited"), root / "packaging/check.py")
            self.assertIsNone(stale())
            write("packaging/skills/setup/SKILL.md", "edited")
            self.assertEqual(stale(), "target/grai is older than packaging/skills/setup/SKILL.md")
            build()
            (root / "dist/grai.mcpb").unlink()
            self.assertEqual(stale(), "dist/grai.mcpb is missing")

    def test_report_lists_each_suite_and_a_run_without_suites_fails(self):
        root = self.scratch / "checkout"
        (root / "tests").mkdir(parents=True)
        (root / "tests/echo.py").write_text("print('{\"files\": 3}')\n", encoding="utf-8")
        (root / "Cargo.toml").write_text('[package]\nname = "grai"\nversion = "9.9.9"\n', encoding="utf-8")
        for name in self.runner.OUTPUTS:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).touch()
        report = root / "target/test-report.json"

        def run(*args):
            with patch.multiple(self.runner, ROOT=root, TESTS=root / "tests", LOGS=root / "target/test-reports",
                                REPORT=report, SCRIPTS=[self.runner.Script("echo", ("tests/echo.py",))]), \
                    patch.object(sys, "argv", ["run.py", *args]), \
                    contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as exit:
                self.runner.main()
            written = json.loads(report.read_text(encoding="utf-8"))
            report.unlink()
            return exit.exception.code, written, output.getvalue()

        code, written, _ = run("--no-build", "echo")
        self.assertEqual(code, 0)
        self.assertEqual(set(written), {"schema", "commit", "dirty", "version", "strict", "suites", "passed"})
        self.assertEqual((written["schema"], written["version"], written["strict"], written["passed"]),
                         ("grai-test-report/1", "9.9.9", False, True))
        suite, = written["suites"]
        self.assertEqual({key: value for key, value in suite.items() if key != "seconds"},
                         dict(name="echo", status="passed", tests=None, skipped=[], output={"files": 3}))
        code, written, output = run("--no-build", "build")
        self.assertEqual((code, written["suites"], written["passed"]), (1, [], False))
        self.assertIn("No suite ran.", output)
        with patch.object(self.runner.Runner, "run", side_effect=KeyboardInterrupt):
            code, written, output = run("--no-build", "echo")
        self.assertEqual((code, written["suites"], written["passed"]), (1, [], False))
        self.assertIn("Interrupted. Running suites were stopped.", output)


if __name__ == "__main__":
    unittest.main()
