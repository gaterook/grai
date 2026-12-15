#!/usr/bin/env python3
"""Write the shared maps that a released GRAI build produces for a small Java project.

    python3 tests/fixtures/generate.py --grai DIR --version X.Y.Z

DIR holds the executable `grai` of that release and its `grai.jar`. The version
must be pinned in the installer, so the corpus names the exact revision. The
script copies examples/shop into a scratch Git repository under target/tmp,
analyzes it with that build in an isolated home and describes fixed
declarations through `describe --symbol` and `describe --submit`. It makes no
model call and uses no network.

It writes tests/fixtures/X.Y.Z/: the Java sources under java/, the files Git
shares under .grai/ in grai/, and manifest.json. The ignore and attribute files
are stored without their leading dot, so they never apply inside this
repository. The manifest lists the release, its card layout, its coverage and
every text it wrote. Its `rewrites` lists the shared files that the current
build rewrites on its first sync of the corpus. The generator cannot know them:
it keeps the list of an existing manifest, and a change of the writer that
causes rewrites updates it deliberately.
"""

import argparse
import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / ".agents/skills/grai-install/scripts/prepare.py"
EXAMPLE = ROOT / "examples/shop"
# Main-code declarations only, so a change to the eligibility of tests cannot
# change the corpus. Every call a task lists gets an explanation.
DESCRIPTIONS = [
    ("shop.Checkout", "Accepts orders while stock remains.", {}),
    ("shop.Checkout#addOrder(shop.Order)", "Rejects an empty or oversized order. Otherwise reserves its quantity.",
     {"shop.Checkout#reserve(int)": "Holds the requested quantity."}),
    ("shop.Checkout#reserve(int)", "Subtracts the quantity from the available stock.", {}),
    # Sorted evidence keys put this method before reserve, while the card lists
    # it after reserve. The corpus therefore shows the order a release wrote.
    ("shop.Checkout#remaining()", "Reports the stock left for new orders.", {}),
    ("shop.Basket#buy(shop.Order)", "Ignores a missing order and passes the rest to the order manager.",
     {"shop.OrderManager#addOrder(shop.Order)": "Hands the order to the configured manager."}),
]
HIDDEN = {".gitignore": "gitignore", ".gitattributes": "gitattributes"}


def pinned(version):
    """The revision the installer pins for this version, read without running the installer."""
    values = {}
    for node in ast.parse(PINS.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ("VERSION", "REVISION", "PREVIOUS_PINS"):
                values[node.targets[0].id] = ast.literal_eval(node.value)
    if values.get("VERSION") == version:
        return values["REVISION"]
    if version in values.get("PREVIOUS_PINS", {}):
        return values["PREVIOUS_PINS"][version]
    raise SystemExit(f"Version {version} is not pinned in {PINS.relative_to(ROOT)}")


class Build:
    def __init__(self, directory, scratch):
        self.grai = directory / "grai"
        for path in (self.grai, directory / "grai.jar"):
            if not path.is_file():
                raise SystemExit(f"Missing {path.name} in the release directory")
        self.scratch = scratch
        self.home = scratch / "home"
        self.home.mkdir(mode=0o700)
        self.env = dict(HOME=str(self.home), PATH=os.environ["PATH"], TMPDIR=str(scratch), LANG="en_US.UTF-8",
                        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CEILING_DIRECTORIES=str(scratch), GIT_TERMINAL_PROMPT="0")

    def run(self, *args, packet=None):
        result = subprocess.run([self.grai, *args], env=self.env, cwd=self.scratch, capture_output=True,
                                text=True, input=json.dumps(packet) if packet else "", timeout=120)
        if result.returncode != 0:
            raise SystemExit(f"grai {args[0]} failed: {result.stderr.strip()}")
        return json.loads(result.stdout)

    def git(self, project, *args):
        command = ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
                   "-c", "user.email=fixture@example.invalid", *args]
        return subprocess.check_output(command, cwd=project, env=self.env, text=True, timeout=60)


def describe(build, project):
    for symbol, summary, calls in DESCRIPTIONS:
        page = build.run("--repo", project, "describe", "--symbol", symbol)
        task, = page["tasks"]
        listed = {link["target"]: link for link in task["links"]}
        if set(listed) != set(calls):
            raise SystemExit(f"Unexpected calls of {symbol}: {sorted(listed)}")
        facts = [dict(text=summary, lines=[task["start_line"]])]
        facts += [dict(text=reason, sites=[listed[target]["site_id"]]) for target, reason in sorted(calls.items())]
        item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[], facts=facts)
        packet = dict(snapshot=page["snapshot"], batch=page["batch"], language=page["language"], items=[item],
                      host="codex", model="gpt-6-luna", confirm=True)
        if build.run("--repo", project, "describe", "--submit", packet=packet)["accepted"] != 1:
            raise SystemExit(f"The release did not accept the description of {symbol}")


def collect(build, project):
    """Every Java source and every shared map file, by path relative to the project."""
    build.git(project, "add", "-A")
    tracked = build.git(project, "ls-files", "-z").split("\0")
    files = {path: (project / path).read_bytes() for path in tracked if path}
    private = [os.fsencode(p) for p in (build.scratch, build.home, os.environ.get("HOME", ""), ROOT) if str(p)]
    for path, data in files.items():
        for text in private:
            if text in data:
                raise SystemExit(f"Refusing output that names a local path: {path}")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--grai", type=Path, required=True, help="directory with grai and grai.jar of the release")
    parser.add_argument("--version", required=True, help="the release version, pinned in the installer")
    options = parser.parse_args()
    revision = pinned(options.version)
    output = ROOT / "tests/fixtures" / options.version
    (ROOT / "target/tmp").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fixture-", dir=ROOT / "target/tmp") as scratch:
        scratch = Path(scratch).resolve()
        build = Build(options.grai.resolve(), scratch)
        doctor = build.run("doctor")
        if not doctor["ok"] or doctor["version"] != options.version:
            raise SystemExit(f"The release directory holds GRAI {doctor['version']}, not {options.version}")
        project = scratch / "shop"
        shutil.copytree(EXAMPLE, project)
        build.git(project, "init", "-q", "-b", "main")
        build.git(project, "add", "-A")
        build.git(project, "commit", "-qm", "Shop sources")
        build.run("--repo", project, "analyze")
        describe(build, project)
        report = build.run("--repo", project, "check")
        files = collect(build, project)
    trailer = files[".grai/src/src/main/java/shop/Checkout.java.grai"].decode().rstrip("\n").rsplit("\n", 1)[1]
    rewrites = []
    if (output / "manifest.json").is_file():
        rewrites = json.loads((output / "manifest.json").read_text(encoding="utf-8"))["rewrites"]
        shutil.rmtree(output)
    for path, data in files.items():
        if path.startswith(".grai/"):
            parts = path.removeprefix(".grai/")
            target = output / "grai" / HIDDEN.get(parts, parts)
        else:
            target = output / "java" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    manifest = dict(
        version=options.version, revision=revision, layout=trailer.removeprefix("<!-- ").split()[0],
        enrichment={key: report["enrichment"][key] for key in ("completed", "links")},
        texts=[dict(symbol=symbol, summary=summary, calls=calls) for symbol, summary, calls in DESCRIPTIONS],
        rewrites=rewrites)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"Wrote {len(files)} files and the manifest to {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
