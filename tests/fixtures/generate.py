#!/usr/bin/env python3
"""Write the shared maps that a released GRAI build produces for a small Java project.

    python3 tests/fixtures/generate.py --grai DIR --version X.Y.Z

DIR holds the executable `grai` of that release and its `grai.jar`. The version
must be pinned in the installer, so the corpus names the exact revision. The
script copies examples/shop into a scratch Git repository under target/tmp,
analyzes it with that build in an isolated home and describes fixed
declarations through `describe --symbol` and `describe --submit`. It makes no
model call and uses no network.

The profile of the release decides which declarations it describes and how its
CLI takes a description: the fields of the task page that the submission
repeats, the host and the model. When the release reports a worker policy, the
model is the example that policy gives for the host. A profile can describe
single declarations with another host and model, and add the worker families
they need to the isolated home's private ~/.grai/workers.json. `release.py pin`
runs this script with the build of the release it pins.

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
# From 0.3.8 descriptions may cite code symbols, which cards escape. 0.3.7 refused them.
SYMBOLS = [
    ("shop.Basket", "Passes each non-null `Order` to the `OrderManager` it was built with.", {}),
    ("shop.Order", "Pairs a `sku` with a quantity that checkout refuses when it is <= 0.", {}),
]
# A private worker family for host `other`, which the built-in policy refuses.
LOCAL_MINI = dict(host="other", name="Local Mini", pattern="^local-mini-(?P<major>[0-9]+)$", minimum="2",
                  example="local-mini-2")
# What the corpus of a release describes and how that release takes it. A
# profile applies from its version until the next one. Add a profile when a
# release changes the submit packet, the worker policy or what a card can hold,
# so every pinned release can still regenerate its own corpus. An optional
# `workers` entry {symbol: (host, model)} describes single declarations with
# another host and model. An optional `families` entry lists the worker families
# that the writer's private ~/.grai/workers.json adds for them.
PROFILES = [
    dict(since="0.3.7", texts=DESCRIPTIONS, page=("snapshot", "batch", "language"), host="codex",
         model="gpt-6-luna"),
    # From 0.3.8 a card may hold descriptions from host `other` and a model ID
    # in a provider's form, which 0.3.7 refused.
    dict(since="0.3.8", texts=DESCRIPTIONS + SYMBOLS, page=("snapshot", "batch", "language"), host="codex",
         model="gpt-6-luna", families=[LOCAL_MINI],
         workers={"shop.Basket": ("other", "local-mini-2"), "shop.Order": ("claude", "claude-haiku-5-5@20261001")}),
]
HIDDEN = {".gitignore": "gitignore", ".gitattributes": "gitattributes"}


def release(version):
    return tuple(map(int, version.split(".")))


def profile(version):
    """The newest profile that applies to the version."""
    known = [entry for entry in PROFILES if release(entry["since"]) <= release(version)]
    if not known:
        raise SystemExit(f"No corpus profile covers GRAI {version}")
    return max(known, key=lambda entry: release(entry["since"]))


def worker(doctor, chosen):
    """The host and model the release accepts: its policy's example for the host, or the profile's."""
    for family in (doctor.get("worker_policy") or {}).get("families", []):
        if family.get("host") == chosen["host"] and family.get("example"):
            return chosen["host"], family["example"]
    return chosen["host"], chosen["model"]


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


def describe(build, project, chosen, host, model):
    for symbol, summary, calls in chosen["texts"]:
        page = build.run("--repo", project, "describe", "--symbol", symbol)
        task, = page["tasks"]
        listed = {link["target"]: link for link in task["links"]}
        if set(listed) != set(calls):
            raise SystemExit(f"Unexpected calls of {symbol}: {sorted(listed)}")
        facts = [dict(text=summary, lines=[task["start_line"]])]
        facts += [dict(text=reason, sites=[listed[target]["site_id"]]) for target, reason in sorted(calls.items())]
        item = dict(id=task["id"], fingerprint=task["fingerprint"], purpose=None, unknown=[], facts=facts)
        packet = {key: page[key] for key in chosen["page"]}
        worker_host, worker_model = chosen.get("workers", {}).get(symbol, (host, model))
        packet.update(items=[item], host=worker_host, model=worker_model, confirm=True)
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


def generate(directory, version, revision, output, chosen):
    """Write the corpus of the release in `directory` to `output` and return the number of files."""
    (ROOT / "target/tmp").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fixture-", dir=ROOT / "target/tmp") as scratch:
        scratch = Path(scratch).resolve()
        build = Build(directory.resolve(), scratch)
        if chosen.get("families"):
            # The writer's own policy, private as GRAI requires.
            policy = build.home / ".grai"
            policy.mkdir(mode=0o700)
            (policy / "workers.json").write_text(json.dumps(dict(version=1, families=chosen["families"])),
                                                 encoding="utf-8")
            (policy / "workers.json").chmod(0o600)
        doctor = build.run("doctor")
        if not doctor["ok"] or doctor["version"] != version:
            raise SystemExit(f"The release directory holds GRAI {doctor['version']}, not {version}")
        host, model = worker(doctor, chosen)
        project = scratch / "shop"
        shutil.copytree(EXAMPLE, project)
        build.git(project, "init", "-q", "-b", "main")
        build.git(project, "add", "-A")
        build.git(project, "commit", "-qm", "Shop sources")
        build.run("--repo", project, "analyze")
        describe(build, project, chosen, host, model)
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
        version=version, revision=revision, layout=trailer.removeprefix("<!-- ").split()[0],
        enrichment={key: report["enrichment"][key] for key in ("completed", "links")},
        texts=[dict(symbol=symbol, summary=summary, calls=calls) for symbol, summary, calls in chosen["texts"]],
        rewrites=rewrites)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--grai", type=Path, required=True, help="directory with grai and grai.jar of the release")
    parser.add_argument("--version", required=True, help="the release version, pinned in the installer")
    options = parser.parse_args()
    output = ROOT / "tests/fixtures" / options.version
    count = generate(options.grai, options.version, pinned(options.version), output, profile(options.version))
    print(f"Wrote {count} files and the manifest to {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
