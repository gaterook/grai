#!/usr/bin/env python3
"""Prepare GRAI and optionally install the CLI or the CLI with the Codex plugin."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPOSITORY = "https://github.com/gaterook/grai.git"
REVISION = "da147d8282ef8ce46e7efc901f9f0e1bfac6cce7"
VERSION = "0.5.0"
RUST = (1, 91)
PREVIOUS_PINS = {
    "0.2.1": "c6151a33785838323507b9130765270e23573f11",
    "0.3.0": "3bfb3fed2cd1be25d916a917bcdedc348b8ae339",
    "0.3.1": "bf4d1693ec4e3f459da9e125eab1491d0b0947de",
    "0.3.2": "56a253695ab3e40d4c48e413a05ab4f204313add",
    "0.3.3": "49d299f70241a5a34864a84243b4d53bb6ad6451",
    "0.3.4": "621cf4df39b451dbb325ca0853e39f1ac6275a76",
    "0.3.5": "cfd4deec5d644c8e1c9ba3ac2365d7b6b1c0186d",
    "0.3.6": "5dd644bebd46e45d399e7f90c5d94cbbc927ceba",
    "0.3.7": "ed1c498d420cc9920a1bd3205fa67b59301c614b",
    "0.4.0": "07de63d28b914bcd516d816342cd6be318b7f547",
}
MARKET = "grai-local"
PLUGIN = "grai@grai-local"
ARGS = ["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"]
TEST_TOOLS = {"grai_test_plan", "grai_test_record"}
TOOLS = {"index_status", "grai_projects", "grai_analyze", "grai_close", "grai_index", "grai_tasks",
         "grai_submit", "get_symbol", "get_calls", "get_hierarchy", "outline", "get_source", "find_path",
         "impact", "search", "locate"} | TEST_TOOLS
RECEIPT = ".grai-build.json"
SERVER = Path("codex/plugins/grai/server/grai")
MCP = Path("codex/plugins/grai/.mcp.json")
# Releases after 0.3.7 also ship a Claude Code marketplace.
CLAUDE_CODE = Path("claude-code")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_tools(build):
    require(sys.platform == "darwin", "GRAI desktop packages require macOS.")
    require(sys.version_info >= (3, 10), "Use Python 3.10 or newer.")
    javac = subprocess.check_output(
        ["/usr/libexec/java_home", "--exec", "javac", "-version"],
        stderr=subprocess.STDOUT, text=True,
    )
    major = re.search(r"javac (\d+)", javac)
    require(major and int(major[1]) >= 21, "The default macOS JDK must be 21 or newer.")
    if build:
        missing = [x for x in ("git", "mvn", "cargo", "rustc", "cc", "python3", "node", "npm") if not shutil.which(x)]
        require(not missing, "Missing build tools: " + ", ".join(missing))
        version = subprocess.check_output(["rustc", "--version"], text=True).split()[1]
        require(tuple(map(int, version.split(".")[:2])) >= RUST, f"Use Rust {RUST[0]}.{RUST[1]} or newer.")


def contents(root, *, package=False):
    result = {}
    for item in sorted(root.rglob("*")):
        mode = item.lstat().st_mode
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode), f"Unexpected package entry: {item}")
        if stat.S_ISREG(mode) and not (package and item == root / RECEIPT) and item.name != ".DS_Store":
            digest = hashlib.sha256()
            with item.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            result[str(item.relative_to(root))] = digest.hexdigest()
        elif stat.S_ISDIR(mode) and not package:
            result[str(item.relative_to(root))] = None
    return result


def inventory(root, revision=REVISION):
    result = contents(root, package=True)
    require(os.access(root / SERVER, os.X_OK) and (root / SERVER).is_file(), "Missing executable")
    return {"revision": revision, "files": result}


def codex_manifest(root=None):
    # Codex deletes the old cache on upgrade. Long-lived servers still need
    # their own executable directory when they start another Java worker.
    return {"mcpServers": {"grai": {
        "command": str(root / SERVER) if root else "./server/grai",
        "cwd": str(root / MCP.parent) if root else ".",
        "args": ARGS,
        "startup_timeout_sec": 30,
        "tool_timeout_sec": 600,
    }}}


def claude_code_manifest():
    # Claude Code copies the plugin into its own cache and substitutes that
    # folder. A running server keeps grai.jar open after an update.
    return {"mcpServers": {"grai": {"command": "${CLAUDE_PLUGIN_ROOT}/server/grai", "args": ARGS}}}


def verify(root, revision=REVISION):
    require(not root.is_symlink() and root.is_dir(), f"Unsafe install directory: {root}")
    receipt = root / RECEIPT
    error = f"Unrecognized or modified installation. Inspect and move it aside first: {root}"
    require(not receipt.is_symlink() and receipt.is_file(), error)
    require(json.loads(receipt.read_text()) == inventory(root, revision), error)
    # Legacy releases ran from the cache. Since 0.3.1 the command and cwd
    # must stay bound to the original package, including during rollback.
    expected = codex_manifest(None if root.name in ("0.2.1", "0.3.0") else root)
    if root.name == "0.2.1":
        expected["mcpServers"]["grai"]["args"] = [arg for arg in ARGS if arg != "--multi"]
    require(json.loads((root / MCP).read_text()) == expected, "Unexpected Codex MCP configuration")
    claude_code = root / CLAUDE_CODE / "plugins/grai/.mcp.json"
    if claude_code.exists():
        require(json.loads(claude_code.read_text()) == claude_code_manifest(),
                "Unexpected Claude Code MCP configuration")


def run(command, cwd):
    # An IDE may have inherited a project-specific Git worktree or index.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    subprocess.run(command, cwd=cwd, env=env, check=True, stdout=sys.stderr, stdin=subprocess.DEVNULL)


def build(destination):
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        # Never execute build scripts from the active project or a moving branch tip.
        checkout = Path(tmp) / "source"
        git = ["git", "-c", "core.hooksPath=/dev/null", "--no-replace-objects"]
        run([*git, "clone", "--no-checkout", "--no-tags", "--single-branch",
             "--branch", "main", REPOSITORY, str(checkout)], tmp)
        run([*git, "checkout", "--detach", REVISION], checkout)
        run(["./build.sh"], checkout)
        dist = checkout / "dist"
        run([str(dist / SERVER), "--version"], dist)
        # Bind only the private marketplace. Keep the portable ZIP relocatable.
        config = dist / MCP
        require(config.resolve() == config and json.loads(config.read_text()) == codex_manifest(),
                "Unexpected portable Codex MCP configuration")
        config.write_text(json.dumps(codex_manifest(destination), indent=2) + "\n", encoding="utf-8")
        (dist / RECEIPT).write_text(json.dumps(inventory(dist), sort_keys=True))
        require(not os.path.lexists(destination), "Another installation appeared. Retry.")
        dist.rename(destination)


def probe(binary, *, expected=TOOLS):
    """Check an isolated process. No host chat, model, project selection or persistent state."""
    with tempfile.TemporaryDirectory(prefix="grai-idle-", dir=os.environ.get("TMPDIR")) as tmp:
        env = dict(PATH="/usr/bin:/bin", LANG="en_US.UTF-8", HOME=tmp, TMPDIR=tmp)
        # Check the same symlink launch path users get in ~/.local/bin.
        executable = Path(tmp).resolve() / "grai"
        executable.symlink_to(binary)
        version = subprocess.check_output([executable, "--version"], cwd=tmp, env=env, timeout=10, text=True)
        require(version.strip() == f"grai {VERSION}", "Unexpected GRAI version")
        requests = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25",
                 capabilities={}, clientInfo=dict(name="grai-install", version=VERSION))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/list", params={}),
            dict(id=3, method="tools/call", params=dict(name="index_status", arguments={})),
        ]
        payload = "".join(json.dumps(dict(jsonrpc="2.0", **r)) + "\n" for r in requests)
        result = subprocess.run([executable, *ARGS], env=env, cwd=tmp, input=payload, timeout=45,
                                capture_output=True, check=True, text=True)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        require([r.get("id") for r in replies] == [1, 2, 3], "Missing MCP response")
        info, catalog, status = (r.get("result", {}) for r in replies)
        server = info.get("serverInfo", {})
        require(server.get("name") == "grai" and server.get("version") == VERSION, "Wrong MCP version")
        names = [tool.get("name") for tool in catalog.get("tools", [])]
        require(len(names) == len(expected) and set(names) == expected, "Unexpected MCP tool inventory")
        tasks = next(t for t in catalog["tools"] if t["name"] == "grai_tasks")
        props = tasks.get("inputSchema", {}).get("properties", {})
        require("file" in props.get("group_by", {}).get("enum", []) and "part" in props,
                "GRAI does not support file assignments")
        idle = status.get("structuredContent", {})
        require(not status.get("isError") and idle.get("selected") is False and
                idle.get("watching") is False and idle.get("indexed") is False, "MCP did not start idle")
        return dict(isolated=True, tools=len(names), selected=False, version=VERSION)


def managed(home, version):
    """Authorize only a versioned package owned by this installer's known revisions."""
    require(version in PREVIOUS_PINS or version == VERSION, "Unrecognized GRAI version")
    root = home / ".local/share/grai" / version
    require(root.resolve() == root, "Redirected GRAI package")
    verify(root, PREVIOUS_PINS.get(version, REVISION))
    catalog = json.loads((root / "codex/.agents/plugins/marketplace.json").read_text())
    plugin = json.loads((root / "codex/plugins/grai/.codex-plugin/plugin.json").read_text())
    entries = catalog.get("plugins", [])
    require(catalog.get("name") == MARKET and len(entries) == 1 and entries[0].get("name") == "grai"
            and entries[0].get("source") == {"source": "local", "path": "./plugins/grai"}
            and plugin.get("name") == "grai" and plugin.get("version") == version,
            "Expected a dedicated GRAI marketplace with a matching version")
    return root


def prior_version(home, path, suffix):
    for version in [VERSION, *PREVIOUS_PINS]:
        if path == home / ".local/share/grai" / version / suffix:
            managed(home, version)
            return version
    raise ValueError(f"Unmanaged GRAI path. Existing installation left intact: {path}")


def cli_target(link):
    require(link.parent.resolve() == link.parent, f"Redirected CLI directory: {link.parent}")
    if not os.path.lexists(link):
        return None
    require(link.is_symlink(), f"Preserving existing CLI at {link}")
    return link.readlink()


def link_cli(link, original, binary):
    if original == binary:
        return
    link.parent.mkdir(parents=True, exist_ok=True)
    if original is None:
        link.symlink_to(binary)
    else:
        with tempfile.TemporaryDirectory(dir=link.parent) as tmp:
            pending = Path(tmp) / "grai"
            pending.symlink_to(binary)
            require(cli_target(link) == original, "CLI changed during installation")
            pending.replace(link)


class Codex:
    """Change a single dedicated marketplace through the host CLI, preserving user configuration."""

    def __init__(self, home):
        self.home = home
        self.command = shutil.which("codex")
        require(self.command, "Install the Codex CLI with plugin support first")
        profile = Path(os.environ.get("CODEX_HOME") or home / ".codex")
        require(profile.is_absolute(), "CODEX_HOME must be absolute")
        self.cache = profile / "plugins/cache" / MARKET / "grai"
        self.config = profile / "config.toml"
        require(self.cache.resolve() == self.cache and not self.config.is_symlink(),
                "Redirected Codex plugin cache or configuration")
        profile.mkdir(mode=0o700, parents=True, exist_ok=True)

    def run(self, *args):
        result = subprocess.run([self.command, "plugin", *args], cwd=self.home, check=True, timeout=60,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
        return json.loads(result.stdout) if "--json" in args else None

    def source(self):
        markets = self.run("marketplace", "list", "--json")["marketplaces"]
        found = [m for m in markets if m.get("name") == MARKET]
        if not found:
            return None
        require(len(found) == 1, "Multiple grai-local marketplaces")
        path = Path(found[0]["root"])
        require(found[0].get("marketplaceSource") == {"sourceType": "local", "source": str(path)},
                "Refusing to replace a nonlocal or redirected grai-local marketplace")
        prior_version(self.home, path, "codex")
        return path

    def state(self):
        source = self.source()
        plugins = self.run("list", "--marketplace", MARKET, "--json")["installed"]
        require(len(plugins) <= 1, "Other plugins use grai-local")
        version = None
        if plugins:
            plugin = plugins[0]
            require(source and plugin.get("pluginId") == PLUGIN and plugin.get("installed") is True
                    and plugin.get("enabled") is True and plugin.get("version")
                    and plugin.get("source") == {"source": "local", "path": str(source / "plugins/grai")},
                    "Preserving a disabled or unexpected Codex plugin")
            version = plugin["version"]
        elif self.config.exists():
            # A disabled or orphaned entry can be omitted by the plugin list command.
            require(PLUGIN not in self.config.read_text(), "Preserving an unlisted Codex registration")
        # 'plugin add' can clear the entire version subtree, including local edits.
        require(self.cache.resolve() == self.cache, "Redirected plugin cache")
        cached = list(self.cache.iterdir()) if self.cache.exists() else []
        require(len(cached) == int(version is not None), "Unrecognized or missing Codex plugin cache")
        if version:
            package = managed(self.home, version) / "codex/plugins/grai"
            require(cached == [self.cache / version] and not cached[0].is_symlink()
                    and cached[0].is_dir() and os.access(cached[0] / "server/grai", os.X_OK)
                    and contents(cached[0]) == contents(package), "Modified Codex cache. Preserving local files")
        return source, version

    def switch(self, before, after):
        """Keep per-plugin settings while replacing the dedicated marketplace source."""
        old, previous = before
        new, version = after
        if previous and not version:
            self.run("remove", PLUGIN)
        if old != new:
            if old:
                self.run("marketplace", "remove", MARKET)
            if new:
                self.run("marketplace", "add", new)
        if version and previous != version:
            self.run("add", PLUGIN)
        require(self.state() == after, "Codex registration check failed")


def install(home, root, client, upgrade):
    binary = root / SERVER
    link = home / ".local/bin/grai"
    previous = cli_target(link)
    if previous is not None and previous != binary:
        prior_version(home, previous, SERVER)
        require(upgrade, "Existing GRAI CLI. Use --upgrade only for an explicitly requested upgrade")
    # The original 0.3.7 package predates both the Claude Code marketplace
    # and test planning. A development package can share its version string.
    original = VERSION == "0.3.7" and not (root / CLAUDE_CODE).is_dir()
    check = probe(binary, expected=TOOLS - TEST_TOOLS if original else TOOLS)
    codex = Codex(home) if client == "codex" else None
    if codex:
        before = codex.state()
        after = (root / "codex", VERSION)
        require(not before[0] or before[0] == after[0] or upgrade,
                "Existing GRAI marketplace. Use --upgrade only for an explicitly requested upgrade")
        require(not before[1] or before[1] == before[0].parent.name, "Codex source and plugin version disagree")
    try:
        if codex and before != after:
            codex.switch(before, after)
        link_cli(link, previous, binary)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, KeyboardInterrupt):
        if codex and before != after:
            try:
                source = codex.source()
                require(source in (None, before[0], after[0]), "Marketplace changed during installation")
                if source is None and before[0]:
                    # A failed marketplace add leaves the previous plugin and its cache
                    # present but invisible to plugin list until its source is restored.
                    codex.run("marketplace", "add", before[0])
                current = codex.state()
                if current != before:
                    codex.switch(current, before)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as rollback:
                raise ValueError("Could not safely restore Codex. Inspect the grai-local registration. "
                                 "Versioned packages were retained.") from rollback
        raise
    result = dict(cli=str(link), cli_on_path=shutil.which("grai") == str(link), mcp_check=check)
    if codex:
        result["plugin"] = dict(id=PLUGIN, version=VERSION, enabled=True, marketplace=str(root / "codex"))
        if before[1] and before[1] != VERSION:
            # Existing client sessions may still hold the previous MCP process.
            result.update(restart_required=True, previous_version=before[1])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check prerequisites without installing")
    mode.add_argument("--install", choices=["cli", "codex"], help="Install the CLI, optionally with the Codex plugin")
    parser.add_argument("--upgrade", action="store_true", help="Replace a verified earlier GRAI installation")
    args = parser.parse_args()
    if args.upgrade and not args.install:
        parser.error("--upgrade requires --install")
    home = Path.home().resolve(strict=True)
    parent = home / ".local/share/grai"
    require(parent.resolve() == parent, f"Refusing a redirected install directory: {parent}")
    root = parent / VERSION
    exists = os.path.lexists(root)
    check_tools(build=not exists)
    if exists:
        verify(root)
    if args.check:
        print(json.dumps({"version": VERSION, "prepared": exists, "destination": str(root)}))
        return
    if not exists:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        build(root)
        verify(root)
    output = {
        "version": VERSION, "revision": REVISION, "marketplace": str(root / "codex"),
        "bundle": str(root / "grai.mcpb"),
        "mcpServers": {"grai": {"type": "stdio", "command": str(root / SERVER), "args": ARGS}},
    }
    if (root / CLAUDE_CODE).is_dir():
        output["claude_code_marketplace"] = str(root / CLAUDE_CODE)
    if args.install:
        managed(home, VERSION)
        output.update(install(home, root, args.install, args.upgrade))
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"GRAI preparation failed: {error}")
