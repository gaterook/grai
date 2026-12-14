#!/usr/bin/env python3
"""Switch two clones between branches A and B and compare GRAI with and without its analysis cache.

Both clones repeat A, B, A, B with tracked maps. One home keeps the content-keyed
cache. The other deletes it before every sync, so each step runs Java. Returning
to a branch must reuse the cached analysis and publish byte-identical maps,
reports and query answers.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
from time import perf_counter

from navigation import TARGET, timeout

GIT = ["/usr/bin/git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
       "-c", "user.name=Branch Test", "-c", "user.email=fixture@example.invalid", "-c", "maintenance.auto=false"]
# Report fields that must not depend on the cache.
SAME = ("snapshot", "previous", "files", "skipped", "symbols", "sites", "limitations", "enrichment", "changes")


def source(n, variant):
    """One class of a call chain across packages. Branch B changes every tenth class."""
    callee = "x" if n == 0 else f"sample.p{(n - 1) // 100}.C{n - 1}.step(x + {2 if variant else 1})"
    extra = f"  public static int extra(int x) {{ return step(x) * {n}; }}\n" if variant else ""
    return (f"package sample.p{n // 100};\n\npublic class C{n} {{\n"
            f"  public static int step(int x) {{ return {callee}; }}\n"
            f"  public int value() {{ return step({n}); }}\n{extra}}}\n")


def measure(base, size):
    env = dict(TMPDIR=str(base), LANG="en_US.UTF-8", PATH=os.environ["PATH"])

    def git(cwd, *args):
        return subprocess.check_output([*GIT, *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                       text=True, timeout=120).strip()

    def grai(root, home, *args):
        start = perf_counter()
        out = subprocess.check_output([TARGET / "grai", "--repo", root, *args], cwd=base,
                                      env=dict(env, HOME=str(home)), stdin=subprocess.DEVNULL,
                                      text=True, timeout=600)
        return json.loads(out), round((perf_counter() - start) * 1000)

    def write(root, variant):
        for n in range(size):
            path = root / f"src/main/java/sample/p{n // 100}/C{n}.java"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source(n, variant and n % 10 == 0), encoding="utf-8")

    origin, home = base / "origin", base / "origin-home"
    home.mkdir(mode=0o700)
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    write(origin, False)
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "Branch A")
    grai(origin, home, "analyze")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "Maps of branch A")
    git(origin, "checkout", "-q", "-b", "b")
    write(origin, True)
    grai(origin, home, "sync")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "Branch B and its maps")
    git(origin, "checkout", "-q", "main")

    clones = {}
    for name in ("cached", "control"):
        root, profile = base / name, base / f"{name}-home"
        profile.mkdir(mode=0o700)
        git(base, "clone", "-q", "--no-hardlinks", origin, root)
        clones[name] = (root, profile)

    def maps(root):
        return {p.relative_to(root).as_posix(): p.read_bytes()
                for p in sorted((root / ".grai").rglob("*")) if p.is_file()}

    def answers(root, home):
        out = {}
        queries = [("get_calls", {"symbol": "sample.p0.C1#step(int)", "direction": "both"}),
                   ("get_calls", {"symbol": f"sample.p{(size - 1) // 100}.C{size - 1}#value()", "direction": "out"}),
                   ("outline", {"target": "src/main/java/sample/p0/C0.java"}),
                   ("search", {"query": "extra"}),
                   ("impact", {"symbol": "sample.p0.C0#step(int)"})]
        for tool, args in queries:
            answer, _ = grai(root, home, "query", tool, json.dumps(args))
            # A cursor names its checkout and the time it was issued.
            answer.pop("cursor", None)
            out[f"{tool} {json.dumps(args)}"] = json.dumps(answer, sort_keys=True).replace(str(root), "<root>")
        return out

    steps = []
    for number, branch in enumerate(("main", "b", "main", "b")):
        step = dict(branch="A" if branch == "main" else "B")
        results = {}
        for name, (root, profile) in clones.items():
            git(root, "checkout", "-q", branch)
            if name == "control":
                shutil.rmtree(profile / ".grai/cache", ignore_errors=True)
            report, elapsed = grai(root, profile, "analyze" if number == 0 else "sync")
            assert git(root, "status", "--porcelain") == "", (name, branch)
            results[name] = (report, maps(root), answers(root, profile))
            step[f"{name}_ms"] = elapsed
            step[f"{name}_cache"] = report["graph_cache"]
        (cached, cached_maps, cached_answers), (control, control_maps, control_answers) = results.values()
        assert {k: cached.get(k) for k in SAME} == {k: control.get(k) for k in SAME}, step
        assert cached_maps == control_maps, step
        assert cached_answers == control_answers, step
        assert control["graph_cache"] == "stored", step
        assert cached["graph_cache"] == ("stored" if number < 2 else "hit"), step
        steps.append(step)

    doctor, _ = grai(base, clones["cached"][1], "doctor")
    cache = doctor["graph_cache"]
    assert cache["entries"] == 2 and cache["limit_bytes"] == 10_000_000_000, cache
    returns = steps[2:]
    return dict(files=size, steps=steps, cache_entries=cache["entries"], cache_bytes=cache["bytes"],
                return_speedup=round(sum(s["control_ms"] for s in returns) / sum(s["cached_ms"] for s in returns), 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=300)
    args = parser.parse_args()
    if not __debug__ or not 10 <= args.files <= 12_000:
        parser.error("Use assertions and between 10 and 12,000 files")
    signal.signal(signal.SIGALRM, timeout)
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="branches-") as tmp:
        print(json.dumps(measure(Path(tmp).resolve(), args.files), indent=2))


if __name__ == "__main__":
    main()
