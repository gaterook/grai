#!/usr/bin/env python3
"""Bump, check, tag and pin a GRAI release. Never pushes, publishes or uploads.

    python3 release.py bump X.Y.Z
    python3 release.py pin [--message TEXT] [--sign] [--no-checks]
    python3 release.py tags [--sign]

`bump` rewrites the version that the code, the package manifests and the
README state. Finish the release notes and commit the release on main. `pin`
then points the guided installer at that commit: it builds the commit from a
clean clone, checks the build, writes its card corpus to tests/fixtures/,
commits the pin, runs every check and tags the release. A rerun on the pin
commit resumes at the checks. `tags` adds the missing tags of the pins that
origin's main states, so a pin that was not pushed, such as one whose checks
failed, stays untagged. Each command prints the push that publishes its
result instead of running it.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parent
PREPARE = Path(".agents/skills/grai-install/scripts/prepare.py")
SKILL = Path(".agents/skills/grai-install/SKILL.md")
GENERATOR = Path("tests/fixtures/generate.py")
FIXTURES = Path("tests/fixtures")
CHECK = Path("target/release-check")
# Each placeholder of a site pattern becomes a group that matches any value of its kind.
GROUPS = {
    "version": r"(\d+\.\d+\.\d+)",
    "revision": r"([0-9a-f]{40})",
    "previous": r"(\d+\.\d+\.\d+(?:(?:, | or )\d+\.\d+\.\d+)*)",
    "tools": r"(\d+)",
}


class Site(NamedTuple):
    path: str
    pattern: str
    # Also checked at every pinned release commit that has the file.
    pinned: bool = False


# Lines that state the version of the code. `bump` rewrites them.
VERSION_SITES = [
    Site("Cargo.toml", r'^version = "{version}"$', pinned=True),
    Site("Cargo.lock", r'^name = "grai"\nversion = "{version}"$'),
    Site("pom.xml", r"<artifactId>grai-java-worker</artifactId>\n  <version>{version}</version>", pinned=True),
    Site("packaging/claude/manifest.json", r'^  "version": "{version}",$', pinned=True),
    Site("packaging/codex/.codex-plugin/plugin.json", r'^  "version": "{version}",$', pinned=True),
    Site("packaging/claude-code/.claude-plugin/plugin.json", r'^  "version": "{version}",$', pinned=True),
    Site("packaging/claude-code/marketplace.json", r'^      "version": "{version}",$', pinned=True),
    Site("src/progress.html", r"appInfo:\{name:'GRAI progress',version:'{version}'\}", pinned=True),
    Site("README.md", r"^GRAI {version} helps"),
]
# Lines that state the release the guided installer pins. `pin` rewrites them.
# Prose that mentions an earlier release is history, not a site.
INSTALLER_SITES = [
    Site("INSTALL.md", r"^GRAI {version} indexes Java"),
    Site("INSTALL.md", r"/grai/commit/{revision}\)"),
    Site("INSTALL.md", r"`~/\.local/share/grai/{version}/`"),
    Site("INSTALL.md", r"\$HOME/\.local/share/grai/{version}/codex"),
    Site("INSTALL.md", r'"\$packages/{version}"'),
    Site("INSTALL.md", r"grai-manual/{version}/grai-local"),
    Site("INSTALL.md", r'"\$packages/{version}-claude-code"'),
    Site("INSTALL.md", r"grai-manual/{version}-claude-code/grai-claude-code"),
    Site("INSTALL.md", r"enabled at version `{version}`"),
    Site("INSTALL.md", r"GRAI plugin to {version} and keep"),
    Site("INSTALL.md", r"from a managed {previous} installation"),
    Site("INSTALL.md", r"`index_status` reports {version}\."),
    Site(str(SKILL), r"^GRAI {version} exposes {tools} tools"),
]


class Failure(Exception):
    """A release step refused or failed. Its message says what to do."""


class Unverifiable(Failure):
    """The checkout cannot show its release history."""


def release(version):
    return tuple(map(int, version.split(".")))


def names(site):
    return re.findall(r"\{(" + "|".join(GROUPS) + r")\}", site.pattern)


def compiled(site):
    expression = site.pattern
    for name, group in GROUPS.items():
        expression = expression.replace("{" + name + "}", group)
    return re.compile(expression, re.M)


def read(path):
    # Bytes in and out, so a rewrite keeps every other byte of the file.
    return path.read_bytes().decode("utf-8")


def stated(text, site, expected, where):
    """Problems of one site in a text: no match, or a match that states another value."""
    found = list(compiled(site).finditer(text))
    if not found:
        values = ", ".join(expected[name] for name in names(site))
        return [f"{where}: no line states {values}"]
    problems = []
    for match in found:
        for name, value in zip(names(site), match.groups()):
            if value != expected[name]:
                line = text.count("\n", 0, match.start()) + 1
                problems.append(f"{where}:{line}: states {value} instead of {expected[name]}")
    return problems


def site_problems(root, sites, expected):
    problems = []
    for site in sites:
        path = root / site.path
        if not path.is_file():
            problems.append(f"{site.path}: missing")
            continue
        problems += stated(read(path), site, expected, site.path)
    return problems


def rewrite(root, sites, values):
    """Replace the placeholder values of every site match and keep all other bytes."""
    texts = {}
    for site in sites:
        path = root / site.path
        text = texts[path] if path in texts else read(path)
        spans = []
        for match in compiled(site).finditer(text):
            for index, name in enumerate(names(site), 1):
                if name in values:
                    spans.append((match.start(index), match.end(index), values[name]))
        if not spans:
            raise Failure(f"{site.path}: no line matches {site.pattern}")
        for start, end, value in sorted(spans, reverse=True):
            text = text[:start] + value + text[end:]
        texts[path] = text
    for path, text in texts.items():
        path.write_bytes(text.encode("utf-8"))


def cargo_version(root):
    found = re.search(r'^version = "(\d+\.\d+\.\d+)"$', read(root / "Cargo.toml"), re.M)
    if not found:
        raise Failure("Cargo.toml declares no package version")
    return found[1]


def cargo_rust(text):
    found = re.search(r'^rust-version = "(\d+)\.(\d+)(?:\.\d+)?"$', text, re.M)
    return (int(found[1]), int(found[2])) if found else None


def load_prepare(root):
    """Load the installer helper of a checkout without writing bytecode into it."""
    spec = importlib.util.spec_from_file_location("grai_prepare", root / PREPARE)
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def joined(versions):
    versions = list(versions)
    return versions[0] if len(versions) == 1 else ", ".join(versions[:-1]) + " or " + versions[-1]


def installer_values(prepare):
    return dict(version=prepare.VERSION, revision=prepare.REVISION, previous=joined(prepare.PREVIOUS_PINS),
                tools=str(len(prepare.TOOLS)))


def version_problems(root):
    """Version sites that do not state the version of Cargo.toml."""
    return site_problems(root, VERSION_SITES, dict(version=cargo_version(root)))


def installer_problems(root, prepare):
    """Installer sites that do not state the pin of prepare.py."""
    return site_problems(root, INSTALLER_SITES, installer_values(prepare))


def git(root, *args):
    """Run Git in root without inherited repository overrides and return its output."""
    result = run_git(root, *args)
    if result.returncode:
        raise Failure(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def run_git(root, *args):
    # An IDE may have inherited a project-specific Git worktree or index.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL)


def succeeds(root, *args):
    return run_git(root, *args).returncode == 0


def show(root, sha, path):
    result = run_git(root, "show", f"{sha}:{path}")
    return result.stdout if result.returncode == 0 else None


def tag_target(root, version):
    result = run_git(root, "rev-parse", "-q", "--verify", f"refs/tags/v{version}^{{commit}}")
    return result.stdout.strip() if result.returncode == 0 else None


def pins(prepare):
    return [*prepare.PREVIOUS_PINS.items(), (prepare.VERSION, prepare.REVISION)]


def pin_problems(root, prepare):
    """Pins that are not release commits of this history, in release order."""
    top = run_git(root, "rev-parse", "--show-toplevel")
    if top.returncode or Path(top.stdout.strip()).resolve() != root.resolve():
        raise Unverifiable("Release pins need the full Git history")
    if git(root, "rev-parse", "--is-shallow-repository") == "true":
        raise Unverifiable("Release pins need the full Git history")
    problems = []
    previous = None
    for version, sha in pins(prepare):
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            problems.append(f"{version}: {sha} is not a full commit ID")
            continue
        if not succeeds(root, "cat-file", "-e", f"{sha}^{{commit}}"):
            problems.append(f"{version}: commit {sha[:12]} is missing")
            continue
        if not succeeds(root, "merge-base", "--is-ancestor", sha, "HEAD"):
            problems.append(f"{version}: {sha[:12]} is not an ancestor of HEAD")
        if previous:
            if release(version) <= release(previous[0]):
                problems.append(f"{version}: follows {previous[0]}")
            if not succeeds(root, "merge-base", "--is-ancestor", previous[1], sha):
                problems.append(f"{version}: {sha[:12]} does not descend from the {previous[0]} pin")
        for site in VERSION_SITES:
            text = show(root, sha, site.path) if site.pinned else None
            if text is None:
                continue
            declared = sorted({match[1] for match in compiled(site).finditer(text)} - {version})
            if declared or not compiled(site).search(text):
                problems.append(f"{version}: {site.path} at {sha[:12]} declares {', '.join(declared) or 'no version'}")
        tagged = tag_target(root, version)
        if tagged and tagged != sha:
            problems.append(f"{version}: tag v{version} points to {tagged[:12]}, not the pin {sha[:12]}")
        previous = version, sha
    rust = cargo_rust(show(root, prepare.REVISION, "Cargo.toml") or "")
    if rust != tuple(prepare.RUST):
        required = ".".join(map(str, rust)) if rust else "no version"
        problems.append(f"{prepare.VERSION}: Cargo.toml at {prepare.REVISION[:12]} requires Rust {required}, "
                        f"but prepare.RUST is {'.'.join(map(str, prepare.RUST))}")
    if release(prepare.VERSION) > release(cargo_version(root)):
        problems.append(f"The installer pins {prepare.VERSION}, newer than the code's {cargo_version(root)}")
    return problems


def bump(root, version):
    """Rewrite the version sites to a newer version. No Git operations."""
    current = cargo_version(root)
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or release(version) <= release(current):
        raise Failure(f"Use a version newer than {current}.")
    problems = version_problems(root)
    if problems:
        raise Failure("Fix the version sites first: " + "; ".join(problems))
    rewrite(root, VERSION_SITES, dict(version=version))


def write_pin(root, version, revision, rust):
    """Point prepare.py, INSTALL.md and SKILL.md at a newer release commit."""
    prepare = load_prepare(root)
    if release(version) <= release(prepare.VERSION):
        raise Failure(f"Pin a version newer than {prepare.VERSION}.")
    path = root / PREPARE
    text = read(path)
    entry = f'    "{prepare.VERSION}": "{prepare.REVISION}",\n'
    for pattern, value in ((r'^REVISION = "([0-9a-f]{40})"$', revision),
                           (r'^VERSION = "(\d+\.\d+\.\d+)"$', version),
                           (r"^RUST = (\(\d+, \d+\))$", f"({rust[0]}, {rust[1]})"),
                           (r"^PREVIOUS_PINS = \{\n(?:    .*\n)*()\}$", entry)):
        found = list(re.finditer(pattern, text, re.M))
        if len(found) != 1:
            raise Failure(f"{PREPARE}: expected one line matching {pattern}")
        text = text[:found[0].start(1)] + value + text[found[0].end(1):]
    path.write_bytes(text.encode("utf-8"))
    pinned = load_prepare(root)
    rewrite(root, INSTALLER_SITES, installer_values(pinned))
    problems = installer_problems(root, pinned)
    if problems:
        raise Failure("The pin left stale lines: " + "; ".join(problems))
    return pinned


def served_tools(binary, args):
    """The tool names an isolated GRAI server lists."""
    with tempfile.TemporaryDirectory(prefix="grai-tools-", dir=os.environ.get("TMPDIR")) as home:
        env = dict(PATH="/usr/bin:/bin", LANG="en_US.UTF-8", HOME=home, TMPDIR=home)
        requests = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25", capabilities={},
                 clientInfo=dict(name="grai-release", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/list", params={}),
        ]
        payload = "".join(json.dumps(dict(jsonrpc="2.0", **request)) + "\n" for request in requests)
        result = subprocess.run([str(binary), *args], env=env, cwd=home, input=payload, timeout=45,
                                capture_output=True, check=True, text=True)
    for line in result.stdout.splitlines():
        reply = json.loads(line)
        if reply.get("id") == 2:
            return {tool["name"] for tool in reply.get("result", {}).get("tools", [])}
    raise Failure("The release build listed no tools")


def verify_release(root, prepare):
    """Build the pinned commit from a clean clone as the installer does, check it and return its server folder."""
    destination = root / CHECK / prepare.VERSION
    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    prepare.REPOSITORY = str(root)
    prepare.build(destination)
    prepare.verify(destination, prepare.REVISION)
    served = served_tools(destination / prepare.SERVER, prepare.ARGS)
    if served != set(prepare.TOOLS):
        added = ", ".join(sorted(served - set(prepare.TOOLS))) or "none"
        removed = ", ".join(sorted(set(prepare.TOOLS) - served)) or "none"
        raise Failure(f"prepare.TOOLS does not match GRAI {prepare.VERSION}. Added: {added}. Removed: {removed}. "
                      "Update TOOLS and the tool count in SKILL.md on main, then pin again.")
    prepare.probe(destination / prepare.SERVER)
    return (destination / prepare.SERVER).parent


def write_corpus(root, version, revision, server):
    """Write the card corpus of the release with its own build."""
    spec = importlib.util.spec_from_file_location("grai_corpus", root / GENERATOR)
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    generator.generate(server, version, revision, root / FIXTURES / version, generator.profile(version))


def run_checks(root):
    return subprocess.run([sys.executable, "-B", "tests/run.py", "--all", "--strict"], cwd=root).returncode == 0


def undo_pin(root, version):
    paths = [str(PREPARE), "INSTALL.md", str(SKILL)]
    # A refused commit leaves the pin staged, and checkout restores the index.
    git(root, "reset", "-q", "--", *paths, str(FIXTURES / version))
    git(root, "checkout", "--", *paths)
    corpus = root / FIXTURES / version
    if corpus.exists() and not git(root, "ls-files", "--", str(FIXTURES / version)):
        shutil.rmtree(corpus)


def tag(root, version, sha, sign):
    tagged = tag_target(root, version)
    if tagged == sha:
        return False
    if tagged:
        raise Failure(f"Tag v{version} points to {tagged[:12]}, not the release {sha[:12]}.")
    git(root, "tag", "-s" if sign else "-a", f"v{version}", "-m", f"GRAI {version}", sha)
    return True


def pin(root, message=None, sign=False, checks=True):
    """Pin the release at HEAD, check it and tag it. Returns the tag."""
    if sys.platform != "darwin":
        raise Failure("Pin releases on macOS. The installer builds and checks a macOS package.")
    dirty = git(root, "status", "--porcelain", "--untracked-files=all").splitlines()
    if dirty:
        listed = ", ".join(line[3:] for line in dirty[:5]) + (", ..." if len(dirty) > 5 else "")
        raise Failure(f"Commit or remove local changes before pinning: {listed}")
    if run_git(root, "symbolic-ref", "--short", "-q", "HEAD").stdout.strip() != "main":
        raise Failure("Release from main. The installer clones only main.")
    if re.search(r"^#+ .*\(unreleased\)", read(root / "VERIFICATION.md"), re.M):
        raise Failure("VERIFICATION.md still marks a section unreleased. Name the release in its heading first.")
    prepare = load_prepare(root)
    problems = version_problems(root) + installer_problems(root, prepare) + pin_problems(root, prepare)
    if problems:
        raise Failure("Fix these first: " + "; ".join(problems))
    version = cargo_version(root)
    head = git(root, "rev-parse", "HEAD")
    resume = prepare.VERSION == version and run_git(root, "rev-parse", "HEAD^").stdout.strip() == prepare.REVISION
    if prepare.VERSION == version and not resume:
        raise Failure(f"GRAI {version} is already pinned at {prepare.REVISION[:12]}. Bump the version first.")
    tagged = tag_target(root, version)
    if tagged and tagged != (prepare.REVISION if resume else head):
        raise Failure(f"Tag v{version} already points to {tagged[:12]}.")
    if resume:
        if not (root / FIXTURES / version / "manifest.json").is_file():
            raise Failure(f"The pin commit has no {FIXTURES / version}. Undo it and pin again.")
        verify_release(root, prepare)
        commit, revision = head, prepare.REVISION
    else:
        rust = cargo_rust(read(root / "Cargo.toml"))
        if not rust:
            raise Failure("Cargo.toml declares no rust-version")
        try:
            pinned = write_pin(root, version, head, rust)
            server = verify_release(root, pinned)
            write_corpus(root, version, head, server)
            git(root, "add", "--", str(PREPARE), "INSTALL.md", str(SKILL), str(FIXTURES / version))
            git(root, "commit", "-q", "-m", message or f"Pin GRAI {version} for guided installation")
        except BaseException as error:
            # Once the pin commit exists, a rerun resumes at the checks.
            if git(root, "rev-parse", "HEAD") != head:
                raise
            undo_pin(root, version)
            if isinstance(error, KeyboardInterrupt):
                raise
            raise Failure(f"{str(error) or type(error).__name__} The pin was undone. "
                          "Nothing was committed or tagged.") from error
        commit, revision = git(root, "rev-parse", "HEAD"), head
    if checks and not run_checks(root):
        raise Failure(f"Checks failed. Nothing was tagged. The pin commit {commit} stays local.")
    tag(root, version, revision, sign)
    return f"v{version}"


def published(root):
    """The pins that the installer on origin's main states, by version. Empty
    without that branch."""
    text = show(root, "refs/remotes/origin/main", str(PREPARE)) or ""
    states = dict(re.findall(r'^    "(\d+\.\d+\.\d+)": "([0-9a-f]{40})",$', text, re.M))
    version = re.search(r'^VERSION = "(\d+\.\d+\.\d+)"$', text, re.M)
    revision = re.search(r'^REVISION = "([0-9a-f]{40})"$', text, re.M)
    if version and revision:
        states[version[1]] = revision[1]
    return states


def tags(root, sign=False):
    """Tag every pinned release that origin's main also pins and that has no
    tag yet. A pin that was not pushed, such as one whose checks failed,
    stays untagged. Returns the new tags."""
    prepare = load_prepare(root)
    problems = pin_problems(root, prepare)
    if problems:
        raise Failure("Fix these first: " + "; ".join(problems))
    states = published(root)
    return [f"v{version}" for version, sha in pins(prepare)
            if states.get(version) == sha and tag(root, version, sha, sign)]


def untagged(root):
    """The versions of pins without a tag that origin's main does not pin."""
    states = published(root)
    return [version for version, sha in pins(load_prepare(root))
            if states.get(version) != sha and tag_target(root, version) != sha]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    bumping = commands.add_parser("bump", help="rewrite the version the code, manifests and README state")
    bumping.add_argument("version", help="the new version, X.Y.Z")
    pinning = commands.add_parser("pin", help="pin, check and tag the release committed at HEAD on main")
    pinning.add_argument("--message", help="message of the pin commit")
    pinning.add_argument("--sign", action="store_true", help="sign the tag with the maintainer's key")
    pinning.add_argument("--no-checks", action="store_true", help="tag without running tests/run.py")
    tagging = commands.add_parser("tags", help="tag every pinned release that has no tag")
    tagging.add_argument("--sign", action="store_true", help="sign the tags with the maintainer's key")
    options = parser.parse_args()
    try:
        if options.command == "bump":
            bump(ROOT, options.version)
            print("Commit the release, then run python3 release.py pin.")
        elif options.command == "pin":
            name = pin(ROOT, options.message, options.sign, not options.no_checks)
            print(f"Nothing was pushed. Publish the release, its pin and the tag together: git push origin main {name}")
        else:
            created = tags(ROOT, options.sign)
            waiting = untagged(ROOT)
            if created:
                print(f"Created {', '.join(created)}. Nothing was pushed. Publish them with: "
                      f"git push origin {' '.join(created)}")
            elif not waiting:
                print("Every pinned release has its tag.")
            if waiting:
                print(f"Left {', '.join(waiting)} untagged: origin/main does not pin it yet. "
                      "release.py pin tags a release once its checks pass. Fetch origin if it was pushed.")
    except Failure as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
