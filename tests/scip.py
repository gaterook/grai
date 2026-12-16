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


TS_SOURCE = """export function pay(n: number) { return n; }
export const fee = () => 1;
export class Bank { pay(n: number) { return n; } }
"""
TS_VIEW = """import { fee, pay } from './Bank';
export function checkout(service: any) {
  return <div>{/* 🚀 pay */ service.pay(fee()) + pay(3)}</div>;
}
"""
TS_PREFIX = "scip-typescript npm shop 1.0.0 app/`Bank.ts`/"
TS_METHOD = TS_PREFIX + "Bank#pay()."
TS_CALL = TS_PREFIX + "pay()."
TS_FEE = TS_PREFIX + "fee."
TS_CONFIG = '{"compilerOptions":{"jsx":"preserve"}}'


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


def point(line, word, encoding, index=0, code=CODE):
    prefix = code.splitlines()[line].split(word)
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
        settings = {"position_encoding": encoding} if fallback else {}
        return self.write_index(field(2, doc) + suffix, "scip-java", "1.2.3", ["index"],
                                overrides, **settings)

    def write_index(self, docs, name, version, arguments, overrides, **settings):
        tool = field(1, name) + field(2, version) + b"".join(field(3, arg) for arg in arguments)
        data = field(1, field(2, tool) + field(3, self.uri) + field(4, 1)) + docs
        self.index.write_bytes(data)
        pin = dict(version=1, project_root=self.uri, tool=dict(name=name, version=version, arguments=arguments),
                   build_profile_sha256=sha256(b"test profile").hexdigest(),
                   scip_sha256=sha256(data).hexdigest(),
                   sources={p: sha256(text.encode()).hexdigest() for p, text in self.files.items()},
                   **settings)
        self.manifest.write_text(json.dumps({**pin, **(overrides or {})}))
        return ["index", "--scip", self.index, "--scip-manifest", self.manifest,
                "--scip-trust", sha256(self.manifest.read_bytes()).hexdigest()]

    def typescript_files(self):
        self.files.update({"app/Bank.ts": TS_SOURCE, "app/Start.tsx": TS_VIEW})
        for path, text in self.files.items():
            (self.root / path).write_bytes(text.encode())
        (self.root / "tsconfig.json").write_text(TS_CONFIG)

    def prepare_typescript(self, *, language="TypeScriptReact", path="app/Start.tsx",
                           name="scip-typescript", version="0.6.2", overrides=None, refs=None):
        definitions = b"".join(occurrence(symbol, point(i, word, 2, code=TS_SOURCE), 1)
                               for i, (word, symbol) in enumerate([
                                   ("pay", TS_CALL), ("fee", TS_FEE), ("pay", TS_METHOD)]))
        if refs is None:
            refs = (occurrence(TS_METHOD, point(2, "pay", 2, 1, TS_VIEW), 0, 8)
                    + occurrence(TS_FEE, point(2, "fee", 2, 0, TS_VIEW))
                    + occurrence(TS_CALL, point(2, "pay", 2, 2, TS_VIEW)))
        docs = (field(2, field(1, "app/Bank.ts") + field(4, "TypeScript") + field(6, 2) + definitions)
                + field(2, field(1, path) + field(4, language) + field(6, 2) + refs))
        return self.write_index(docs, name, version, [], overrides,
                                configs={"tsconfig.json": sha256(TS_CONFIG.encode()).hexdigest()})

    def test_typescript_exact_tokens_and_compiler_bindings(self):
        self.typescript_files()
        query = ("query", "get_calls", '{"symbol":"checkout","direction":"out","max_tokens":8000}')
        self.cli("index")
        self.assertEqual(self.cli(*query)["results"][0]["resolution"], "unresolved")
        result = self.cli(*self.prepare_typescript())["scip"]
        self.assertEqual(result["tool"], "scip-typescript")
        self.assertEqual((result["definitions"], result["upgraded"], result["confirmed"]), (3, 1, 2), result)
        self.assertEqual(self.cli("check")["scip"], result)
        self.assertEqual(self.cli(*query)["results"][0]["target"], "app.Bank.Bank#pay(number)")

        # A comment, partial token and conflicting binding must not
        # capture the call or redirect the compiler-resolved free function.
        line, start, end = point(2, "pay", 2, 1, TS_VIEW)
        refs = (occurrence(TS_METHOD, point(2, "pay", 2, 0, TS_VIEW))
                + occurrence(TS_METHOD, (line, start + 1, end))
                + occurrence(TS_METHOD, point(2, "pay", 2, 2, TS_VIEW)))
        result = self.cli(*self.prepare_typescript(refs=refs))["scip"]
        self.assertEqual((result["conflicts"], result["upgraded"]), (1, 0))
        calls = self.cli(*query)["results"]
        self.assertEqual(calls[0]["resolution"], "unresolved")
        self.assertEqual(calls[-1]["target"], "app.Bank#pay(number)")

    def test_typescript_rejects_mismatches_before_publication(self):
        self.typescript_files()
        args = self.prepare_typescript()
        db = Path(self.cli(*args)["database_path"])
        before = db.read_bytes()
        for case in [
                dict(language="TypeScript"), dict(language="JavaScriptReact"), dict(language=""),
                dict(path=PATH), dict(path="../app/Start.tsx"), dict(name="unknown"),
                dict(version=""), dict(version="development"),
                dict(overrides=dict(tool=dict(name="scip-typescript", version="9.0.0", arguments=[]))),
                dict(overrides=dict(configs={})), dict(overrides=dict(sources={}))]:
            with self.subTest(case=case):
                self.cli(*self.prepare_typescript(**case), fail=True)
                self.assertEqual(db.read_bytes(), before)
        (self.root / "tsconfig.json").write_text(TS_CONFIG + " ")
        self.cli(*self.prepare_typescript(), fail=True)
        self.assertEqual(db.read_bytes(), before)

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
