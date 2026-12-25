"""Check what the signed CLI may ask macOS for, without the release certificate."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import verify


@unittest.skipUnless(sys.platform == "darwin", "needs codesign")
class EntitlementTests(unittest.TestCase):
    def test_signature_without_the_file_is_noticed(self):
        file = Path(verify.__file__).with_name("grai.entitlements")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grai"
            shutil.copyfile("/usr/bin/true", path)
            for expected, args in ((verify.CLI_ENTITLEMENTS, ["--entitlements", file]), ({}, [])):
                subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime", *args, path],
                               check=True, stderr=subprocess.DEVNULL)
                self.assertEqual(verify.entitlements(path), expected)
