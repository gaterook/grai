#!/usr/bin/env python3
"""Read the shared maps that earlier releases wrote, with this build.

Each directory under tests/fixtures/ holds what one released GRAI wrote for a
small Java project, made by tests/fixtures/generate.py. Each check reassembles
it as a committed Git checkout and analyzes it in an isolated home.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
FIXTURES = ROOT / "tests/fixtures"
# Stored without the leading dot, so they never apply inside this repository.
HIDDEN = {"gitignore": ".gitignore", "gitattributes": ".gitattributes"}


def releases():
    return sorted(path for path in FIXTURES.iterdir() if (path / "manifest.json").is_file())


class ReleaseCorpus(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="release-corpus-", dir=TARGET)
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.env = dict(PATH=os.environ["PATH"], TMPDIR=str(self.base), LANG="en_US.UTF-8",
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CEILING_DIRECTORIES=str(self.base), GIT_TERMINAL_PROMPT="0")

    def git(self, cwd, *args):
        command = ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Corpus Test",
                   "-c", "user.email=fixture@example.invalid", *args]
        return subprocess.check_output(command, cwd=cwd, env=self.env, text=True, timeout=30)

    def checkout(self, fixture, name):
        """The release's files as one committed checkout, with a home of its own."""
        project = self.base / fixture.name / name / "project"
        for path in sorted(fixture.rglob("*")):
            if not path.is_file() or path == fixture / "manifest.json":
                continue
            top, *rest = path.relative_to(fixture).parts
            self.assertIn(top, ("java", "grai"))
            if top == "grai":
                rest = [".grai", *rest]
                if len(rest) == 2:
                    rest[1] = HIDDEN.get(rest[1], rest[1])
            target = project.joinpath(*rest)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        self.git(project, "init", "-q", "-b", "main")
        self.git(project, "add", "-A")
        self.git(project, "commit", "-qm", "Release corpus")
        home = self.base / fixture.name / name / "home"
        home.mkdir(mode=0o700)
        return project, home

    def cli(self, project, home, *args):
        result = subprocess.run([TARGET / "grai", "--repo", project, *args], env=dict(self.env, HOME=str(home)),
                                cwd=self.base, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, (args, result.stderr))
        return json.loads(result.stdout)

    def changed(self, project):
        status = self.git(project, "status", "--porcelain", "--untracked-files=all")
        return sorted(line[3:] for line in status.splitlines())

    def test_this_build_imports_every_release(self):
        fixtures = releases()
        self.assertTrue(fixtures, "No release corpus under tests/fixtures")
        for fixture in fixtures:
            manifest = json.loads((fixture / "manifest.json").read_text(encoding="utf-8"))
            with self.subTest(release=manifest["version"]):
                self.assertEqual(fixture.name, manifest["version"])
                project, home = self.checkout(fixture, "imported")
                report = self.cli(project, home, "analyze")
                self.assertNotIn("held_cards", report)
                self.assertEqual({key: report["enrichment"][key] for key in ("completed", "links")},
                                 manifest["enrichment"])
                # Only the rewrites the manifest names, then nothing more.
                self.assertEqual(self.changed(project), sorted(manifest["rewrites"]))
                again = self.cli(project, home, "sync")
                self.assertEqual((again["unchanged"], again["maps_written"]), (True, 0))
                for text in manifest["texts"]:
                    hits = self.cli(project, home, "search", text["summary"])["results"]
                    self.assertIn(text["symbol"], [hit["symbol"] for hit in hits], text["summary"])
                    for reason in text["calls"].values():
                        query = json.dumps({"query": reason, "kinds": ["call"]})
                        edges = self.cli(project, home, "query", "search", query)["results"]
                        self.assertIn(reason, [edge.get("derived_rationale") for edge in edges])

    def test_one_damaged_card_of_a_release_is_held_alone(self):
        for fixture in releases():
            manifest = json.loads((fixture / "manifest.json").read_text(encoding="utf-8"))
            with self.subTest(release=manifest["version"]):
                project, home = self.checkout(fixture, "damaged")
                summary = manifest["texts"][0]["summary"]
                card, = (path for path in (project / ".grai/src").rglob("*.grai") if summary in path.read_text())
                text = card.read_text()
                card.write_text(text.replace(summary, "Edited by hand.", 1))
                damaged = card.read_bytes()
                kept = [entry for entry in manifest["texts"] if entry["summary"] not in text]
                report = self.cli(project, home, "analyze")
                path = card.relative_to(project).as_posix()
                self.assertEqual([(entry["path"], entry["reason"]) for entry in report["held_cards"]["cards"]],
                                 [(path, "unverified")])
                self.assertEqual(report["enrichment"]["completed"], len(kept))
                self.assertEqual(card.read_bytes(), damaged)
                for entry in kept:
                    hits = self.cli(project, home, "search", entry["summary"])["results"]
                    self.assertIn(entry["symbol"], [hit["symbol"] for hit in hits])

    def test_two_releases_check_out_side_by_side(self):
        # A pin adds the corpus of its release beside the earlier ones.
        fixture = releases()[-1]
        corpora = self.base / "corpora"
        shutil.copytree(fixture, corpora / fixture.name)
        shutil.copytree(fixture, corpora / "99.0.0")
        manifest = corpora / "99.0.0/manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        manifest.write_text(json.dumps(dict(data, version="99.0.0"), indent=1) + "\n", encoding="utf-8")
        with patch.dict(globals(), FIXTURES=corpora):
            self.assertEqual([path.name for path in releases()], [fixture.name, "99.0.0"])
            self.test_this_build_imports_every_release()
            self.test_one_damaged_card_of_a_release_is_held_alone()


if __name__ == "__main__":
    unittest.main(verbosity=2)
