#!/usr/bin/env python3
"""Check that every file states the release it belongs to, and the release commands on clones."""

import difflib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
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
        templates = self.scratch / "packaging"
        shutil.copytree(package.TEMPLATES, templates)
        manifest = templates / "codex/.codex-plugin/plugin.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["version"] = "0.0.0"
        manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        with patch.object(package, "TEMPLATES", templates):
            with self.assertRaisesRegex(ValueError, "must declare version " + re.escape(package.version())):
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
            "scale-3001": True, "branches-3000": True, "scale-saves": True})
        saves, = [script for script in runner.SCRIPTS if script.name == "scale-saves"]
        self.assertEqual(saves.arguments, ("tests/scale.py", "--files", "3001", "--saves", "20"))
        for reason in runner.ENVIRONMENT_SKIPS:
            self.assertIn(reason, (ROOT / "tests/behavior.py").read_text(encoding="utf-8"))
        stray = self.scratch / "tests"
        stray.mkdir()
        (stray / "measure.py").write_text("print(1)\n", encoding="utf-8")
        with patch.object(runner, "ROOT", self.scratch), patch.object(runner, "TESTS", stray):
            self.assertEqual(runner.classify(), ([], [
                "tests/measure.py has no unittest cases and is not a registered script. "
                "Add it to SCRIPTS or MANUAL in tests/run.py."]))


class ReleaseHistory(Scratch):
    """Runs bump, pin and tags on a clone. Never on this checkout."""

    def setUp(self):
        super().setUp()
        try:
            release.pin_problems(ROOT, prepare)
        except release.Unverifiable as error:
            self.skipTest(str(error))
        self.clone = self.scratch / "clone"
        # The clone borrows this checkout's objects and never writes to them.
        release.git(self.scratch, "clone", "-q", "--shared", "--no-checkout", str(ROOT), str(self.clone))
        for key, value in (("user.name", "GRAI test"), ("user.email", "test@example.invalid"),
                           ("commit.gpgSign", "false"), ("tag.gpgSign", "false"), ("core.hooksPath", "/dev/null")):
            release.git(self.clone, "config", key, value)
        release.git(self.clone, "checkout", "-q", "-B", "main", release.git(ROOT, "rev-parse", "HEAD"))
        # Include uncommitted changes of the files the commands read.
        paths = {site.path for site in release.VERSION_SITES + release.INSTALLER_SITES}
        for path in sorted(paths | {str(release.PREPARE), "VERIFICATION.md"}):
            shutil.copy2(ROOT / path, self.clone / path)
        self.commit("Current release files")

    def commit(self, message):
        release.git(self.clone, "add", "-A")
        if release.git(self.clone, "status", "--porcelain"):
            release.git(self.clone, "commit", "-q", "-m", message)
        return release.git(self.clone, "rev-parse", "HEAD")

    def test_tags_mark_every_pin_and_refuse_a_moved_tag(self):
        pinned = release.pins(prepare)
        self.assertEqual(release.tags(self.clone), [f"v{version}" for version, _ in pinned])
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
        with patch.object(release, "verify_release", verify), patch.object(release, "write_corpus", corpus), \
                patch.object(release, "run_checks", lambda root: checks.append(root) or False):
            with self.assertRaisesRegex(release.Failure, "Checks failed. Nothing was tagged. The pin commit"):
                release.pin(clone)
        pin_commit = release.git(clone, "rev-parse", "HEAD")
        self.assertEqual(release.git(clone, "rev-parse", "HEAD^"), released)
        self.assertIsNone(release.tag_target(clone, version))
        self.assertEqual(release.git(clone, "log", "-1", "--format=%s"), f"Pin GRAI {version} for guided installation")
        self.assertEqual(set(release.git(clone, "diff", "--name-only", "HEAD^", "HEAD").splitlines()), {
            str(release.PREPARE), "INSTALL.md", str(release.SKILL), f"tests/fixtures/{version}/manifest.json"})
        pinned = release.load_prepare(clone)
        self.assertEqual((pinned.VERSION, pinned.REVISION), (version, released))
        self.assertEqual(list(pinned.PREVIOUS_PINS.items())[-1], (prepare.VERSION, prepare.REVISION))
        with patch.object(release, "verify_release", verify), \
                patch.object(release, "run_checks", lambda root: checks.append(root) or True):
            self.assertEqual(release.pin(clone), f"v{version}")
        self.assertEqual(built, [(version, released)] * 3)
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


if __name__ == "__main__":
    unittest.main()
