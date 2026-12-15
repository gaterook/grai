#!/usr/bin/env python3
"""Check the local CLI against GRAI's Java sources in a disposable workspace."""

from bisect import bisect_right
from collections import Counter
from contextlib import closing
import ctypes
import sys
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tempfile
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
SOURCE_ROOTS = ("src/main/java/", "src/test/java/")
CHAINS = (
    ("JavaAnalyzer#analyze(java.util.List,int)",
     "JavaAnalyzer#scan(com.grai.JavaCompilerSession,java.util.List,boolean)",
     "JavaFacts#overrides(javax.lang.model.util.Elements,javax.lang.model.util.Types)"),
    ("Queries#source(com.grai.QueryInput,com.grai.Queries.Reply)",
     "QueryInput#sources()"),
    ("QueryLocate#verified(com.grai.QueryGraph,com.grai.Model.Reader,java.lang.String,com.grai.Queries.Reply)",
     "Queries#sha256(byte[])"),
)


def copy_sources(project):
    """Copy only the working tree's Java files, without requiring Git or a commit."""
    sources = {}
    for prefix in SOURCE_ROOTS:
        root = ROOT / prefix
        if root.resolve(strict=True) != root:
            raise ValueError(f"Redirected source root: {prefix}")
        for directory, _, files, fd in os.fwalk(root, follow_symlinks=False):
            for name in files:
                if not name.endswith(".java"):
                    continue
                relative = (Path(directory) / name).relative_to(ROOT)
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError(f"Expected a regular single-link source: {relative}")
                    data = stream.read()
                dest = project / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                sources[relative.as_posix()] = data
        assert any(name.startswith(prefix) for name in sources), f"Missing Java sources under {prefix}"
    return sources


def decode_snapshot(blob):
    """Use an independent block decoder to check the large-graph wire format."""
    magic = b"GRAI-LZ4-1\0"
    if not blob.startswith(magic):
        return json.loads(blob)
    size = int.from_bytes(blob[len(magic):len(magic) + 4], "little")
    assert 0 < size < 768 * 1024 * 1024
    compressed = blob[len(magic) + 4:]
    dest = ctypes.create_string_buffer(size + 1)
    if sys.platform == "darwin":
        decode = ctypes.CDLL("/usr/lib/libcompression.dylib").compression_decode_buffer
        decode.restype = ctypes.c_size_t
        decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                           ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
        actual = decode(dest, len(dest), compressed, len(compressed), None, 0x101)  # COMPRESSION_LZ4_RAW
    else:
        decode = ctypes.CDLL("liblz4.so.1").LZ4_decompress_safe
        decode.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        actual = decode(compressed, dest, len(compressed), len(dest))
    assert actual == size
    return json.loads(dest.raw[:size])


def verify_graph(db, sources, status):
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        snapshot = decode_snapshot(conn.execute("SELECT graph FROM snapshots WHERE slot=0").fetchone()[0])
    assert snapshot["id"] == status["snapshot"]
    assert snapshot["hashes"] == {name: sha256(data).hexdigest() for name, data in sources.items()}
    graph = snapshot["analysis"]
    symbols = {s["id"]: s for s in graph["symbols"]}
    assert len(symbols) == len(graph["symbols"]) == status["symbols"]
    assert len(graph["sites"]) == status["sites"]
    assert Counter(site["resolution"] for site in graph["sites"]) == status["resolution"]
    lines = {name: [0] + [m.end() for m in re.finditer(rb"\r\n?|\n", data)] for name, data in sources.items()}

    def span(item, path, line):
        start, end = item["startByte"], item["endByte"]
        assert 0 <= start < end <= len(sources[path])
        sources[path][start:end].decode("utf-8")
        assert bisect_right(lines[path], start) == line
        if "endLine" in item:
            assert bisect_right(lines[path], end - 1) == item["endLine"]

    for symbol in symbols.values():
        span(symbol, symbol["file"], symbol["startLine"])
    for site in graph["sites"]:
        span(site, symbols[site["owner"]]["file"], site["line"])
        assert site["target"] is None or site["target"] in symbols
        assert all(candidate in symbols for candidate in site["candidates"])
    for relation in graph["relations"]:
        assert relation["from"] in symbols and relation["to"] in symbols
    return graph


def verify_paths(cli, sources, status, graph):
    declared = {}
    for symbol in graph["symbols"]:
        declared.setdefault(symbol["signature"], []).append(symbol)
    checked = []
    for chain in CHAINS:
        names = ["com.grai." + name for name in chain]
        request = {"from": names[0], "to": names[-1], "k": 1}
        answer = cli("query", "find_path", json.dumps(request))
        assert answer["snapshot"] == status["snapshot"] and answer["freshness"]["source"] == "verified"
        path = answer["results"][0]
        steps = path["steps"]
        # The path's from and each step's target name the callers.
        assert path["from"] == names[0] and not any("caller" in step for step in steps)
        assert [step["target"] for step in steps] == names[1:]
        for caller, step in zip(names, steps):
            assert step["operation"] == "CALL" and step["resolution"] == "resolved"
            owner, = declared[caller]
            target, = declared[step["target"]]
            # verify_graph checked each indexed site's bytes and line against the source.
            sites = [site for site in graph["sites"] if site["owner"] == owner["id"] and site["op"] == "CALL"
                     and site["target"] == target["id"] and site["line"] == step["line"]]
            data = sources[owner["file"]]
            method = step["target"].split("#")[1].split("(")[0].encode()
            assert any(re.search(rb"\b" + re.escape(method) + rb"\s*\(", data[site["startByte"]:site["endByte"]])
                       for site in sites), step
            checked.append(f"{Path(owner['file']).name}:{step['line']}")
    return checked


def assess(scratch):
    home, project = scratch / "home", scratch / "project"
    home.mkdir(mode=0o700)
    project.mkdir(mode=0o700)
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "TMPDIR": str(scratch), "LANG": "en_US.UTF-8"}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    sources = copy_sources(project)

    def cli(*args):
        cmd = [TARGET / "grai", "--repo", project, "--threads", "5", *args]
        return json.loads(subprocess.check_output(cmd, cwd=scratch, env=env, timeout=320))

    start = perf_counter()
    result = cli("index")
    first_ms = round((perf_counter() - start) * 1000)
    start = perf_counter()
    repeat = cli("index")
    repeat_ms = round((perf_counter() - start) * 1000)
    assert result["threads"] == 5 and result["files"] == len(sources) and not result["skipped"]
    assert repeat["unchanged"] and repeat["maps_written"] == 0
    assert repeat["snapshot"] == result["snapshot"]
    db = Path(result["database_path"])
    assert db.parent.parent == home / ".grai/db" and db.name == "index.db"
    assert db.resolve(strict=True) == db and not (project / ".grai/index.db").exists()
    status = cli("status")
    assert repeat["database_path"] == str(db)
    for report in (status, cli("check")):
        assert report["database_path"] == str(db)
        assert report["indexed"] and not report["stale"] and report["snapshot"] == result["snapshot"]
    mirror = project / ".grai/src"
    assert {p.relative_to(mirror).as_posix() for p in mirror.rglob("*.java.grai")} == {
        name + ".grai" for name in sources}
    assert result["maps_written"] == len(list((project / ".grai").rglob("*.grai")))
    graph = verify_graph(db, sources, status)
    checked = verify_paths(cli, sources, status, graph)
    calls = [s for s in graph["sites"] if s["op"] == "CALL"]
    test_ids = {s["id"] for s in graph["symbols"] if s["file"].startswith(SOURCE_ROOTS[1])}
    return {
        "snapshot": status["snapshot"], "threads": result["threads"], "first_wall_ms": first_ms,
        "analysis_and_index_ms": result["elapsed_ms"], "unchanged_wall_ms": repeat_ms,
        "files": result["files"], "test_files": sum(name.startswith(SOURCE_ROOTS[1]) for name in sources),
        "maps": result["maps_written"], "symbols": status["symbols"], "sites": status["sites"],
        "site_resolution": Counter(s["resolution"] for s in graph["sites"]),
        "calls": len(calls), "call_resolution": Counter(s["resolution"] for s in calls),
        "unresolved_test_calls": sum(s["owner"] in test_ids and s["resolution"] == "unresolved" for s in calls),
        "checked_chain_locations": checked, "limitations": status["limitations"],
    }


def current_snapshot(db):
    """The current graph of a private image, as the Java worker receives it."""
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        return decode_snapshot(conn.execute("SELECT graph FROM snapshots WHERE slot=0").fetchone()[0])


def site_counts(snapshot):
    """Count a snapshot's sites by operation, such as READ, WRITE and CALL, and then by resolution."""
    counts = {}
    for site in snapshot["analysis"]["sites"]:
        counts.setdefault(site["op"], Counter())[site["resolution"]] += 1
    return counts


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization so all assertions are checked.")
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="corpus-") as temp:
        print(json.dumps(assess(Path(temp)), indent=2, sort_keys=True))
