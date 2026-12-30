"""Offline checks for the version file on GRAI's site, with a local bare repository."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from unittest.mock import patch

import site_manifest


def manifest(version):
    return (json.dumps({"version": version, "assets": []}, indent=2) + "\n").encode()


class SiteTests(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[2] / "build"
        build.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=build, prefix="site-test.")
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.remote, self.repo, self.other = root / "site.git", root / "repo", root / "other"
        env = {name: "GRAI test" for name in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")}
        env.update({name: "test@example.com" for name in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL")})
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for mocked in (patch.dict(os.environ, env), patch.object(site_manifest.time, "sleep")):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.run_git(root, "init", "-q", "--bare", "-b", "main", self.remote)
        self.run_git(root, "clone", "-q", self.remote, self.other)
        self.change("index.html", b"<title>GRAI</title>", start=True)
        self.change("assets/app.js", b"1")
        self.run_git(root, "clone", "-q", "--no-checkout", self.remote, self.repo)

    def run_git(self, folder, *args):
        return subprocess.run(["git", "-C", str(folder), *map(str, args)], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def change(self, name, data, start=False):
        """Commit a file to the site from another checkout."""
        if start:
            self.run_git(self.other, "checkout", "-q", "--orphan", "gh-pages")
        else:
            self.run_git(self.other, "pull", "-q", "origin", "gh-pages")
        path = self.other / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.run_git(self.other, "add", "-A")
        self.run_git(self.other, "commit", "-q", "-m", name)
        self.run_git(self.other, "push", "-q", "origin", "gh-pages")

    def head(self):
        return self.run_git(self.remote, "rev-parse", "gh-pages").decode().strip()

    def files(self):
        return set(self.run_git(self.remote, "ls-tree", "-r", "--name-only", "gh-pages").decode().split())

    def served(self):
        return self.run_git(self.remote, "cat-file", "blob", "gh-pages:" + site_manifest.PATH)

    def put(self, version, data=None):
        return site_manifest.put(self.repo, "origin", data or manifest(version), version)

    def test_one_commit_changes_only_the_manifest(self):
        before, files = self.head(), self.files()
        self.assertTrue(self.put("1.2.3"))
        self.assertEqual(self.served(), manifest("1.2.3"))
        self.assertEqual(self.files(), files | {"update/manifest.json"})
        self.assertEqual(self.run_git(self.remote, "rev-parse", "gh-pages^").decode().strip(), before)
        # The checkout that publishes keeps its branch, index and files.
        self.assertEqual(self.run_git(self.repo, "for-each-ref", "refs/heads").strip(), b"")
        self.assertFalse((self.repo / ".git" / "index").exists())
        self.assertFalse((self.repo / "update").exists())

        self.assertTrue(self.put("1.2.4"))
        self.assertEqual(self.served(), manifest("1.2.4"))

    def test_repeating_it_changes_nothing(self):
        self.put("1.2.3")
        before = self.head()
        self.assertTrue(self.put("1.2.3"))
        self.assertEqual(self.head(), before)

    def test_an_older_version_never_replaces_a_newer_one(self):
        self.put("1.10.0")
        before = self.head()
        for version in ("1.9.9", "0.99.0", "1.2.3"):
            self.assertFalse(self.put(version))
        self.assertEqual(self.head(), before)

    def test_a_damaged_file_is_repaired(self):
        for damaged in (b"<html>", b'{"version": "1.2.3"}', b'{"version": "v9.9.9"}'):
            self.change(site_manifest.PATH, damaged)
            self.assertTrue(self.put("1.2.3"))
            self.assertEqual(self.served(), manifest("1.2.3"))

    def test_a_moved_branch_is_read_again(self):
        # Somebody else publishes the site between the fetch and the push.
        write, moves = site_manifest.commit, iter(("one.html", "two.html"))

        def commit(*args):
            new = write(*args)
            for name in moves:
                self.change(name, b"moved")
                break
            return new

        with patch.object(site_manifest, "commit", side_effect=commit) as made:
            self.assertTrue(self.put("1.2.3"))
        self.assertEqual(made.call_count, 3)
        self.assertEqual(self.served(), manifest("1.2.3"))
        self.assertLessEqual({"index.html", "one.html", "two.html"}, self.files())

    def test_a_newer_release_in_between_wins(self):
        write = site_manifest.commit

        def commit(*args):
            new = write(*args)
            self.change(site_manifest.PATH, manifest("1.3.0"))
            return new

        with patch.object(site_manifest, "commit", side_effect=commit):
            self.assertFalse(self.put("1.2.3"))
        self.assertEqual(self.served(), manifest("1.3.0"))

    def test_a_refused_push_is_an_error_and_never_forced(self):
        hook = self.remote / "hooks" / "pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        before, calls, run = self.head(), [], subprocess.run

        def spy(command, **opts):
            calls.append(command)
            return run(command, **opts)

        with patch.object(site_manifest.subprocess, "run", side_effect=spy):
            with self.assertRaisesRegex(ValueError, "could not push"):
                self.put("1.2.3")
        self.assertEqual(self.head(), before)
        pushes = [command for command in calls if "push" in command]
        self.assertEqual(len(pushes), site_manifest.PUSHES)
        for command in pushes:
            self.assertFalse([arg for arg in command if arg.startswith(("-f", "--force", "+"))], command)

    def test_the_manifest_must_name_the_release(self):
        before = self.head()
        for data in (manifest("1.2.4"), b"<html>", b"{}"):
            with self.assertRaisesRegex(ValueError, "another version"):
                self.put("1.2.3", data)
        self.assertEqual(self.head(), before)


class WaitTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        for mocked in (patch.object(site_manifest.time, "monotonic", side_effect=lambda: self.now),
                       patch.object(site_manifest.time, "sleep", side_effect=self.sleep)):
            mocked.start()
            self.addCleanup(mocked.stop)

    def sleep(self, seconds):
        self.now += seconds

    def wait(self, *answers):
        answers = list(answers)

        def read():
            item = answers.pop(0) if len(answers) > 1 else answers[0]
            if isinstance(item, Exception):
                raise item
            return item

        out = io.StringIO()
        with redirect_stdout(out):
            site_manifest.wait(manifest("1.2.3"), "1.2.3", read=read)
        return out.getvalue()

    def test_patience_with_the_cdn(self):
        gone = urllib.error.HTTPError(site_manifest.URL, 404, "Not Found", {}, None)
        self.addCleanup(gone.close)
        out = self.wait(gone, OSError("reset"), b"<html>", manifest("1.2.2"), manifest("1.2.3"))
        self.assertIn("names GRAI 1.2.3", out)
        self.assertEqual(self.now, 4 * site_manifest.PAUSE)

    def test_it_gives_up_with_the_last_answer(self):
        with self.assertRaisesRegex(ValueError, "still answers with GRAI 1.2.2"):
            self.wait(manifest("1.2.2"))
        self.assertGreaterEqual(self.now, site_manifest.PATIENCE)

    def test_the_same_version_with_other_bytes_is_not_enough(self):
        with self.assertRaises(ValueError):
            self.wait(b'{"version": "1.2.3"}')

    def test_a_newer_release_ends_the_wait(self):
        self.assertIn("newer", self.wait(manifest("1.2.4")))


class PublicTests(unittest.TestCase):
    def latest(self, **change):
        data = manifest("1.2.3")
        asset = dict(name="manifest.json", size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest())
        item = dict(tag_name="v1.2.3", draft=False, prerelease=False, assets=[dict(name="cli", size=1, digest="x"), asset])
        item.update(change)
        return patch.object(site_manifest.publish, "api", return_value=item)

    def test_only_the_latest_public_release(self):
        with self.latest() as api:
            site_manifest.check_public(manifest("1.2.3"), "1.2.3")
        api.assert_called_once_with("releases/latest")
        for change in (dict(tag_name="v1.2.4"), dict(draft=True), dict(prerelease=True)):
            with self.latest(**change), self.assertRaisesRegex(ValueError, "not the latest public release"):
                site_manifest.check_public(manifest("1.2.3"), "1.2.3")
        for data, change in ((b"{}", {}), (manifest("1.2.3"), dict(assets=[]))):
            with self.latest(**change), self.assertRaisesRegex(ValueError, "another manifest"):
                site_manifest.check_public(data, "1.2.3")


class CommandTests(unittest.TestCase):
    def test_a_failure_says_what_to_do(self):
        result = subprocess.run(["python3", "-B", str(Path(site_manifest.__file__)), "--assets", "missing", "--version", "1.2.3"],
                                stderr=subprocess.PIPE, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("The release itself is not affected", result.stderr)
        self.assertIn("Run the same publish command again", result.stderr)
        self.assertIn("site_manifest.py --assets missing --version 1.2.3", result.stderr)


if __name__ == "__main__":
    unittest.main()
