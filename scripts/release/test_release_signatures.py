"""Exercise the detached signature gate with offline release fixtures."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import check_notarization
import publish


def write_assets(folder, version):
    def put(name, data):
        (folder / name).write_bytes(data)
        sums[name] = hashlib.sha256(data).hexdigest()

    sums = {}
    archives = []
    for system in ("darwin", "linux", "windows"):
        for arch in ("arm64", "amd64"):
            stem = f"grai-{version}-{system}-{arch}"
            name = stem + (".zip" if system == "windows" else ".tar.gz")
            put(name, b"cli")
            put(stem + ".mcpb", b"bundle")
            archives.append(dict(os=system, arch=arch, name=name, size=3, sha256=sums[name],
                                 url=f"https://github.com/{publish.REPO}/releases/download/v{version}/{name}"))
    put("manifest.json", json.dumps(dict(version=version, assets=archives)).encode())
    for key in ["duckdb", "h2", "msaccess", "plugin-host"] + [f"go-{n}" for n in range(23)]:
        for n in range(6 if key.startswith("go-") else 1):
            data = f"{key}-{n}".encode()
            put(f"grai-runtime-{key}-{hashlib.sha256(data).hexdigest()[:20]}.gz", data)
    (folder / "checksums.txt").write_bytes("".join(f"{sums[k]}  {k}\n" for k in sorted(sums)).encode())


class ReleaseSignatureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.sig = self.folder / "checksums.txt.sig"
        self.sums = self.folder / "checksums.txt"
        self.version = "0.7.3"

    @patch.object(publish.subprocess, "run")
    def test_detached_signature_is_verified_and_reconciled(self, run):
        write_assets(self.folder, self.version)
        self.sig.write_bytes(b"signature")
        files = publish.local_assets(self.folder, self.version)
        self.assertEqual(run.call_args.args[0], ["go", "run", "./scripts/release-key", "verify",
                                                "-sums", str(self.sums), "-sig", str(self.sig)])
        options = run.call_args.kwargs
        self.assertTrue(options["check"])
        self.assertEqual(options["cwd"], Path(__file__).resolve().parents[2])
        self.assertEqual(options["env"]["GOWORK"], "off")
        self.assertEqual(options["env"]["GOPROXY"], "off")
        self.assertEqual(len(files), 157)
        sha = hashlib.sha256(self.sig.read_bytes()).hexdigest()
        self.assertEqual(files[self.sig.name], (9, "sha256:" + sha))
        remote = [dict(name=k, size=v[0], digest=v[1], state="uploaded")
                  for k, v in files.items() if k != self.sig.name]
        with patch.object(publish, "pages", return_value=remote):
            self.assertEqual(publish.missing(42, files), [self.sig.name])
            remote.append(dict(name=self.sig.name, size=9, digest="sha256:wrong", state="uploaded"))
            with self.assertRaisesRegex(ValueError, "remote asset differs"):
                publish.missing(42, files)
        with self.sums.open("ab") as stream:
            stream.write(f"{sha}  checksums.txt.sig\n".encode())
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            publish.local_assets(self.folder, self.version)

    @patch.object(publish.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "go"))
    def test_bad_signature_stops_before_apple_and_github(self, run):
        write_assets(self.folder, self.version)
        self.sig.write_bytes(b"invalid")
        args = SimpleNamespace(assets=self.folder, version=self.version)
        with patch.object(publish, "notarize") as apple, patch.object(publish, "gh") as github:
            with self.assertRaises(subprocess.CalledProcessError):
                publish.publish(args)
            apple.assert_not_called()
            github.assert_not_called()
            run.assert_called_once()

    def test_only_historical_apple_checks_accept_unsigned_files(self):
        write_assets(self.folder, "0.7.2")
        with self.assertRaisesRegex(ValueError, "missing checksums.txt.sig"):
            publish.local_assets(self.folder, "0.7.2")
        with patch.object(check_notarization, "extract", return_value={"grai": "hash"}), \
                patch.object(check_notarization.subprocess, "run") as run:
            check_notarization.check(self.folder, "0.7.2")
            self.assertEqual(run.call_count, 2)
            for version in ("0.7.3", "0.7.10", "1.0.0"):
                with self.assertRaisesRegex(ValueError, "missing checksums.txt.sig"):
                    check_notarization.check(self.folder, version)
            self.assertEqual(run.call_count, 2)

    def test_oversized_or_symlinked_signature_is_rejected(self):
        self.sig.write_bytes(b"x" * 65537)
        with self.assertRaisesRegex(ValueError, "oversized checksums.txt.sig"):
            publish.local_assets(self.folder, self.version)
        self.sig.unlink()
        self.sig.symlink_to(self.sums)
        with self.assertRaisesRegex(ValueError, "invalid local asset"):
            publish.local_assets(self.folder, self.version)
