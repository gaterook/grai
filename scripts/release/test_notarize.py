"""Exercise the Apple publication gate offline, without credentials or uploads."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import notarize
import verify


class NotaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.job = "12345678-abcd-1234-abcd-123456789abc"
        self.archive = self.root / "grai.zip"
        self.archive.write_bytes(b"signed code")
        self.digest = verify.sha(self.archive.read_bytes())
        self.hashes = {"grai": "a" * 40, "go-redis": "b" * 40, "duckdb": "c" * 40}
        self.log = dict(jobId=self.job, status="Accepted", statusCode=0, sha256=self.digest,
                        ticketContents=[{"cdhash": h, "digestAlgorithm": "SHA-256"} for h in self.hashes.values()])

    def submit(self, submit=True):
        notarize.submission([], self.archive, self.hashes, self.root, submit)

    @patch.object(notarize, "apple")
    def test_other_developer_team_is_blocked_before_submission(self, apple):
        with patch.object(notarize, "payloads", return_value=[("grai", b"other team")]), \
             patch.object(verify, "output", return_value="arm64"), \
             patch.object(verify, "check_signature", return_value="a" * 40):
            with self.assertRaisesRegex(ValueError, "unexpected Developer ID team"):
                notarize.stage(self.root, "0.7.1", "arm64", self.root, {"OTHERTEAM1"})
        apple.assert_not_called()

    def test_wrong_archive_job_or_status_never_qualifies(self):
        for key, value in [("sha256", "0" * 64), ("jobId", "wrong"), ("statusCode", 1),
                           ("status", "Invalid"), ("status", "In Progress")]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                notarize.check_log(dict(self.log, **{key: value}), self.job, self.digest, self.hashes)

    def test_accepted_archive_must_include_every_code_hash(self):
        self.log["ticketContents"][-1] = self.log["ticketContents"][0]
        with self.assertRaisesRegex(ValueError, "duckdb"):
            notarize.check_log(self.log, self.job, self.digest, self.hashes)

    @patch.object(notarize, "apple")
    def test_timeout_resumes_same_job_and_publisher_checks_it_again(self, apple):
        apple.side_effect = [{"id": self.job}, TimeoutError(), {}, self.log, self.log]
        with self.assertRaises(TimeoutError):
            self.submit()
        self.submit()
        self.submit(submit=False)
        self.assertEqual([c.args[1] for c in apple.call_args_list],
                         ["submit", "wait", "wait", "log", "log"])
        self.assertEqual(apple.call_args.args[2], self.job)

    @patch.object(notarize, "apple")
    def test_new_archive_cannot_reuse_a_submission(self, apple):
        apple.side_effect = [{"id": self.job}, {}, self.log]
        self.submit()
        self.archive.write_bytes(b"different signed code")
        with self.assertRaisesRegex(ValueError, "missing Apple submission"):
            self.submit(submit=False)
        self.assertEqual(apple.call_count, 3)

    @patch.object(notarize, "apple")
    def test_modified_tested_checksums_stop_before_upload(self, apple):
        assets = self.root / "assets"
        assets.mkdir()
        (assets / "checksums.txt").write_bytes(b"changed")
        (self.root / "tested").write_bytes(b"wrong\n")
        with self.assertRaisesRegex(ValueError, "release tests"):
            notarize.notarize(assets, "0.7.1", submit=True)
        apple.assert_not_called()
