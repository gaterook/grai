"""Offline checks for stale GitHub reads during publication."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import publish


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.args = SimpleNamespace(version="1.2.3", commit=self.commit[:7],
                                    assets=Mock(), notes=Mock())
        self.args.notes.read_text.return_value = "Notes"
        self.draft = dict(id=42, tag_name="v1.2.3", draft=True, prerelease=False,
                          target_commitish=self.commit, body="Notes")
        self.writes = []
        self.visible = False
        self.keep_previous_latest = False
        self.reads = []
        self.asset = dict(name="cli", size=1, digest="sha256:test", state="uploaded")
        self.assets = []
        for obj, name, opts in [
            (publish.time, "sleep", {}),
            (publish.subprocess, "check_output", dict(return_value=self.commit)),
            (publish, "notarize", {}),
            (publish, "local_assets", dict(return_value={"cli": (1, "sha256:test")})),
            (publish, "api", dict(side_effect=self.api)),
            (publish, "gh", dict(side_effect=self.mutate)),
        ]:
            mocked = patch.object(obj, name, **opts)
            mocked.start()
            self.addCleanup(mocked.stop)

    def mutate(self, command, operation, *args, **kwargs):
        self.assertEqual(command, "release")
        self.writes.append(operation)
        if operation == "upload":
            self.assets.append(self.asset.copy())

    def api(self, path):
        self.reads.append(path)
        if path == "git/ref/tags/v1.2.3":
            return dict(ref="refs/tags/v1.2.3", object=dict(type="commit", sha=self.commit))
        if path.startswith("releases?"):
            return [self.draft] if self.visible or self.reads.count(path) > 3 else []
        if path == "releases/42":
            return self.draft
        if path.startswith("releases/42/assets?"):
            return self.assets
        if path == "releases/latest":
            return dict(id=42 if not self.keep_previous_latest and self.reads.count(path) > 1 else 41)
        if path == "releases/tags/v1.2.3":
            return dict(self.draft, draft=self.reads.count(path) == 1)
        self.fail(path)

    def test_missing_notarization_prevents_all_github_operations(self):
        publish.notarize.side_effect = ValueError("not accepted")
        with self.assertRaisesRegex(ValueError, "not accepted"):
            publish.publish(self.args)
        publish.notarize.assert_called_once_with(self.args.assets, self.args.version, submit=False)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reads, [])

    def test_delayed_draft_and_latest_do_not_repeat_writes(self):
        publish.publish(self.args)
        self.assertEqual(self.writes, ["create", "upload", "edit"])

    def test_existing_draft_is_resumed(self):
        self.visible = True
        self.assets = [self.asset]
        publish.publish(self.args)
        self.assertEqual(self.writes, ["edit"])

    def test_published_release_is_checked_again_and_left_alone(self):
        # A run after a failed later step, such as the version file on the site.
        self.visible = True
        self.draft["draft"] = False
        self.assets = [self.asset]
        self.reads = ["releases/latest", "releases/tags/v1.2.3"]
        publish.publish(self.args)
        self.assertEqual(self.writes, [])
        self.assertIn("releases/42/assets?per_page=100&page=1", self.reads)

    def test_published_release_must_be_complete_and_the_latest(self):
        self.visible = True
        self.draft["draft"] = False
        with self.assertRaisesRegex(ValueError, "not the complete latest"):
            publish.publish(self.args)
        self.assets = [self.asset]
        self.keep_previous_latest = True
        with self.assertRaisesRegex(ValueError, "not the complete latest"):
            publish.publish(self.args)
        self.assertEqual(self.writes, [])

    def test_draft_never_visible(self):
        with patch.object(publish, "lookup", return_value=None):
            with self.assertRaisesRegex(ValueError, "draft is not visible"):
                publish.publish(self.args)
        self.assertEqual(self.writes, ["create"])

    def test_previous_latest_persists(self):
        self.keep_previous_latest = True
        with self.assertRaisesRegex(ValueError, "could not verify"):
            publish.publish(self.args)
        self.assertEqual(self.writes, ["create", "upload", "edit"])

    def test_wrong_target_is_rejected(self):
        self.draft["target_commitish"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "expected draft"):
            publish.publish(self.args)
        self.assertEqual(self.writes, ["create"])

    def test_mismatched_asset_stops_publication(self):
        self.assets = [dict(self.asset, digest="sha256:wrong")]
        with self.assertRaisesRegex(ValueError, "asset differs"):
            publish.publish(self.args)
        self.assertEqual(self.writes, ["create"])

    def test_verification_is_repeated_before_promoting_the_draft(self):
        publish.local_assets.side_effect = [publish.local_assets.return_value, ValueError("bad signature")]
        with self.assertRaisesRegex(ValueError, "bad signature"):
            publish.publish(self.args)
        self.assertEqual(self.writes, ["create", "upload"])


if __name__ == "__main__":
    unittest.main()
