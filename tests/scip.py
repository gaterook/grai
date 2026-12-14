#!/usr/bin/env python3
"""Exercise the SCIP wire protocol through the CLI without a target build or third-party Python modules."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "target/grai"
PATH = "app/Module.java"
CODE = """package shop;
class Module {
    Module() {}
    static int pay(int n) { return n; }
    static int pay(String s) { return 0; }
    void start() { /* 🚀é */ pay(pay(1)); new Module(); java.util.function.IntUnaryOperator f = Module::pay; }
}
""".replace("\n", "\r\n")
SYMBOL = "scip-java maven shop 1 shop/Module#"
INT = SYMBOL + "pay()."
OTHER = SYMBOL + "pay(+1)."
CTOR = SYMBOL + "`<init>`()."


def varint(n):
    out = bytearray()
    while n > 127:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    return bytes(out)


def field(tag, value):
    if isinstance(value, int):
        return varint(tag << 3) + varint(value)
    data = value.encode() if isinstance(value, str) else value
    return varint(tag << 3 | 2) + varint(len(data)) + data


def point(line, word, encoding, index=0):
    prefix = CODE.splitlines()[line].split(word)
    n = len(word.join(prefix[:index + 1]).encode({1: "utf-8", 2: "utf-16le", 3: "utf-32le"}[encoding]))
    start = n // {1: 1, 2: 2, 3: 4}[encoding]
    return line, start, start + len(word)


def occurrence(symbol, position, role=0, variant=1):
    line, start, end = position
    coords = [line, start, line, end] if variant == 9 else [line, start, end]
    data = b"".join(varint(n) if variant == 1 else field(i + 1, n) for i, n in enumerate(coords))
    return field(2, field(variant, data) + field(2, symbol) + field(3, role))


class Scip(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="scip-", dir=BIN.parent)
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.root = self.home / "Demo"
        self.index = self.home / "index.scip"
        self.manifest = self.home / "manifest.json"
        self.env = dict(HOME=str(self.home), TMPDIR=str(self.home), PATH=os.environ["PATH"], LANG="en_US.UTF-8")
        self.files = {PATH: CODE, "shadow/Module.java": "package shop; class Module {}"}
        for path, text in self.files.items():
            f = self.root / path
            f.parent.mkdir(parents=True)
            f.write_bytes(text.encode())
        self.uri = self.root.as_uri()

    def cli(self, *args, fail=False):
        r = subprocess.run([BIN, "--repo", self.root, *args], env=self.env, capture_output=True,
                           cwd=self.home, text=True, timeout=45)
        if fail:
            self.assertNotEqual(r.returncode, 0, r.stdout)
            return r.stderr
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def prepare(self, encoding=2, *, path=PATH, extra=b"", fallback=False, overrides=None,
                suffix=b"", occurrences=None):
        tool = field(1, "scip-java") + field(2, "1.2.3") + field(3, "index")
        meta = field(1, field(2, tool) + field(3, self.uri) + field(4, 1))
        if occurrences is None:
            occurrences = b"".join([
                occurrence(CTOR, point(2, "Module", encoding), 1),
                occurrence(INT, point(3, "pay", encoding), 1, 8),
                occurrence(OTHER, point(4, "pay", encoding), 1),
                occurrence(INT, point(5, "pay", encoding), 0, 9),
                occurrence(INT, point(5, "pay", encoding, 1)),
                occurrence(CTOR, point(5, "Module", encoding)),
                occurrence(INT, point(5, "pay", encoding, 2)),
            ])
        doc = field(1, path) + field(4, "java") + occurrences + extra
        if not fallback:
            doc += field(6, encoding)
        data = meta + field(2, doc) + suffix
        self.index.write_bytes(data)
        pin = dict(version=1, project_root=self.uri, tool=dict(name="scip-java", version="1.2.3", arguments=["index"]),
                   build_profile_sha256=sha256(b"JDK 21, test profile").hexdigest(),
                   scip_sha256=sha256(data).hexdigest(),
                   sources={p: sha256(text.encode()).hexdigest() for p, text in self.files.items()})
        if fallback:
            pin["position_encoding"] = encoding
        self.manifest.write_text(json.dumps({**pin, **(overrides or {})}))
        return ["index", "--scip", self.index, "--scip-manifest", self.manifest,
                "--scip-trust", sha256(self.manifest.read_bytes()).hexdigest()]

    def calls(self):
        return self.cli("query", "get_calls", '{"symbol":"start","direction":"out","max_tokens":8000}')["results"]

    def test_encodings_and_verified_reuse(self):
        database = self.cli("index")["database_path"]
        self.assertIn("ambiguous", {s["resolution"] for s in self.calls()})
        for encoding in (1, 2, 3):
            with self.subTest(encoding=encoding):
                args = self.prepare(encoding, fallback=encoding == 2)
                result = self.cli(*args)
                self.assertEqual(result["database_path"], database)
                proof = result["scip"]
                self.assertTrue(proof["verified"])
                self.assertEqual(proof["manifest_sha256"], args[-1])
                self.assertEqual(proof["upgraded"], 4, proof)
                self.assertEqual(self.cli("check")["scip"], proof)
                calls = self.calls()
                self.assertEqual([s["operation"] for s in calls], ["CALL", "CALL", "CONSTRUCT", "REFERENCE"])
                self.assertTrue(all(s["resolution"] == "resolved" for s in calls))
                self.assertEqual(calls[0]["target"], "shop.Module#pay(int)")
                self.assertEqual(calls[0]["span"][0], CODE.encode().index(b"pay(pay"))
        (self.root / PATH).write_bytes((CODE + " ").encode())
        self.cli(*args, fail=True)
        self.cli("sync")
        self.assertIsNone(self.cli("status").get("scip"))
        self.assertIn("ambiguous", {s["resolution"] for s in self.calls()})

    def test_mismatches_are_atomic(self):
        db = Path(self.cli("index")["database_path"])
        self.assertEqual(db.parent.parent, self.home / ".grai/db")
        self.assertEqual(db.name, "index.db")
        self.assertFalse((self.root / ".grai/index.db").exists())
        before = db.read_bytes()
        bad = self.prepare()
        self.cli(*bad[:-1], "0" * 64, fail=True)
        self.manifest.write_text(self.manifest.read_text().replace('"sources": {', '"sources": {"app/Module.java":"bad",'))
        self.cli(*bad[:-1], sha256(self.manifest.read_bytes()).hexdigest(), fail=True)
        bad = self.prepare()
        self.index.write_bytes(b"tampered")
        self.cli(*bad, fail=True)
        prefix = CODE.splitlines()[5].index("🚀")
        for case in [
                dict(path="../app/Module.java"), dict(overrides=dict(sources={})),
                dict(overrides=dict(project_root="file:///elsewhere")),
                dict(overrides=dict(position_encoding=1)), dict(extra=field(5, "different")),
                dict(extra=occurrence(INT, (5, prefix + 1, prefix + 2))),
                dict(extra=occurrence(INT, (8, 0, 1))), dict(suffix=b"\x12\x7f"),
                dict(suffix=field(2, field(1, PATH) + field(4, "java") + field(6, 2)))]:
            with self.subTest(case=case):
                self.cli(*self.prepare(**case), fail=True)
                self.assertEqual(db.read_bytes(), before)

    def test_javac_binding_survives_contradictory_scip(self):
        stable = "class Stable { void pay() {} void checked() { pay(); } }"
        self.files["Stable.java"] = stable
        (self.root / "Stable.java").write_text(stable)
        offset = stable.rindex("pay")
        other = field(2, field(1, "Stable.java") + field(4, "java") + field(6, 1)
                      + occurrence(INT, (0, offset, offset + 3)))
        self.assertEqual(self.cli(*self.prepare(suffix=other))["scip"]["conflicts"], 1)
        calls = self.cli("query", "get_calls", '{"symbol":"checked","direction":"out"}')["results"]
        self.assertEqual([(s["target"], s["resolution"]) for s in calls], [("Stable#pay()", "resolved")])

    def test_conflicting_or_missing_evidence_never_invents_a_target(self):
        conflict = occurrence(OTHER, point(5, "pay", 2))
        proof = self.cli(*self.prepare(extra=conflict))["scip"]
        self.assertEqual((proof["conflicts"], proof["upgraded"]), (1, 3))
        self.assertEqual(self.calls()[0]["resolution"], "ambiguous")
        only_inner = occurrence(INT, point(3, "pay", 2), 1) + occurrence(INT, point(5, "pay", 2, 1))
        self.assertEqual(self.cli(*self.prepare(occurrences=only_inner))["scip"]["upgraded"], 1)
        self.assertEqual(self.calls()[0]["resolution"], "ambiguous")
        no_def = occurrence(INT, point(5, "pay", 2))
        self.assertEqual(self.cli(*self.prepare(occurrences=no_def))["scip"]["upgraded"], 0)


if __name__ == "__main__":
    unittest.main()
