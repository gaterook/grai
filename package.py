#!/usr/bin/env python3
"""Assemble local Codex, Claude Code and Claude Desktop packages that start with no project selected."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
TEMPLATES = ROOT / "packaging"
RUNTIME = ("grai", "grai.jar")
SKILLS = ("setup", "analyze", "projects", "enrich", "explore", "locate")
# Every plugin starts the same multi-project server.
SERVER_ARGS = ["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"]
# Host values for the shared skill templates. Longer host text lives in
# packaging/<host>/fragments and the shared text in packaging/fragments.
HOSTS = {
    "codex": {"command": "$grai:", "client": "Codex", "restart": "fully quit and reopen Codex", "host": "codex"},
    "claude-code": {"command": "/grai:", "client": "Claude Code", "restart": "fully quit and restart Claude Code",
                    "host": "claude"},
}
PLACEHOLDER = re.compile(r"\{\{([a-z]+)\}\}")
# Package manifests under TEMPLATES and the JSON keys that hold their version.
MANIFESTS = {
    "claude/manifest.json": ("version",),
    "codex/.codex-plugin/plugin.json": ("version",),
    "claude-code/.claude-plugin/plugin.json": ("version",),
    "claude-code/marketplace.json": ("plugins", 0, "version"),
}


def version() -> str:
    """The release version that Cargo.toml declares for the package."""
    found = re.search(r'^version = "(.*)"$', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.M)
    if not found:
        raise ValueError("Cargo.toml declares no package version")
    return found[1]


def check_manifests() -> None:
    """Refuse a half-bumped release before packaging it."""
    expected = version()
    for name, keys in MANIFESTS.items():
        path = TEMPLATES / name
        value = json.loads(path.read_text(encoding="utf-8"))
        try:
            for key in keys:
                value = value[key]
        except (KeyError, IndexError, TypeError):
            value = None
        if value != expected:
            raise ValueError(f"{path} must declare version {expected}")


class Renderer:
    """Fill the shared templates for one host. Unknown placeholders, leftover
    braces and unused values or fragments fail packaging."""

    def __init__(self, host: str) -> None:
        self.values = dict(HOSTS[host])
        self.fragments: dict[str, str] = {}
        for folder in (TEMPLATES / "fragments", TEMPLATES / host / "fragments"):
            for path in sorted(folder.glob("*.md")):
                if path.stem in self.values or path.stem in self.fragments:
                    raise ValueError(f"Duplicate placeholder {path.stem} for {host}")
                self.fragments[path.stem] = path.read_text(encoding="utf-8").rstrip("\n")
        self.used: set[str] = set()

    def render(self, text: str, depth: int = 0) -> str:
        def replace(match: re.Match) -> str:
            name = match.group(1)
            self.used.add(name)
            if name in self.values:
                return self.values[name]
            if name in self.fragments and depth < 2:
                return self.render(self.fragments[name], depth + 1)
            raise ValueError(f"Unknown or nested placeholder {name}")

        result = PLACEHOLDER.sub(replace, text)
        if "{{" in result or "}}" in result:
            raise ValueError("A packaged file keeps unrendered braces")
        return result

    def finish(self) -> None:
        unused = (set(self.values) | set(self.fragments)) - self.used
        if unused:
            raise ValueError(f"Unused template values or fragments: {', '.join(sorted(unused))}")


def check_output(directory: Path, staged: Path, catalog: str) -> None:
    """Keep unrelated files out of the directory replaced during a rebuild."""
    if directory.is_symlink():
        raise ValueError(f"Refusing to replace a symlinked output folder: {directory.name}")
    if not directory.exists():
        return
    for path in directory.rglob("*"):
        expected = staged / path.relative_to(directory)
        known_file = path.is_file() and (path.name == ".DS_Store" or expected.is_file())
        known_folder = path.is_dir() and expected.is_dir()
        if path.is_symlink() or not (known_file or known_folder):
            raise ValueError(f"Unexpected file in the generated marketplace: {path}")
    manifest = directory / catalog
    content = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else None
    if not isinstance(content, dict) or content.get("name") != "grai-local":
        raise ValueError(f"Refusing to replace an unrecognized output folder: {directory.name}")


def write_skills(renderer: Renderer, plugin: Path) -> None:
    for name in SKILLS:
        target = plugin / "skills" / name / "SKILL.md"
        target.parent.mkdir(parents=True)
        text = (TEMPLATES / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        target.write_text(renderer.render(text), encoding="utf-8")


def write_runtime(plugin: Path, runtime: Path) -> None:
    (plugin / "server").mkdir()
    for name in RUNTIME:
        shutil.copy(runtime / name, plugin / "server" / name)


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def write_codex(staging: Path, runtime: Path) -> None:
    source = TEMPLATES / "codex"
    catalog = staging / ".agents/plugins"
    catalog.mkdir(parents=True)
    shutil.copyfile(source / "marketplace.json", catalog / "marketplace.json")
    plugin = staging / "plugins/grai"
    (plugin / ".codex-plugin").mkdir(parents=True)
    shutil.copyfile(source / ".codex-plugin/plugin.json", plugin / ".codex-plugin/plugin.json")
    renderer = Renderer("codex")
    write_skills(renderer, plugin)
    renderer.finish()
    write_runtime(plugin, runtime)
    # Codex resolves the plugin server's relative cwd against the installed plugin.
    server = {
        "command": "./server/grai",
        "cwd": ".",
        "args": SERVER_ARGS,
        "startup_timeout_sec": 30,
        "tool_timeout_sec": 600,
    }
    write_json(plugin / ".mcp.json", {"mcpServers": {"grai": server}})


def write_claude_code(staging: Path, runtime: Path) -> None:
    source = TEMPLATES / "claude-code"
    (staging / ".claude-plugin").mkdir(parents=True)
    shutil.copyfile(source / "marketplace.json", staging / ".claude-plugin/marketplace.json")
    plugin = staging / "plugins/grai"
    (plugin / ".claude-plugin").mkdir(parents=True)
    shutil.copyfile(source / ".claude-plugin/plugin.json", plugin / ".claude-plugin/plugin.json")
    renderer = Renderer("claude-code")
    write_skills(renderer, plugin)
    (plugin / "agents").mkdir()
    agent = (source / "agents/grai-worker.md").read_text(encoding="utf-8")
    (plugin / "agents/grai-worker.md").write_text(renderer.render(agent), encoding="utf-8")
    renderer.finish()
    write_runtime(plugin, runtime)
    # Claude Code substitutes the installed plugin folder. It has no cwd or
    # per-server timeout keys.
    server = {"command": "${CLAUDE_PLUGIN_ROOT}/server/grai", "args": SERVER_ARGS}
    write_json(plugin / ".mcp.json", {"mcpServers": {"grai": server}})


def write_bundle(bundle: Path, files: dict[str, Path]) -> None:
    with zipfile.ZipFile(bundle, "x") as archive:
        for name, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file():
                raise ValueError("Only regular runtime and manifest files may be bundled")
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            mode = 0o755 if name.endswith("server/grai") else 0o644
            info.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)


def replace_folder(stage: Path, name: str, target: Path) -> None:
    """Swap a freshly staged marketplace into place, restoring the old one on failure."""
    old = stage / f"old-{name}"
    if target.exists():
        target.rename(old)
    try:
        (stage / name).rename(target)
    except OSError:
        if old.exists():
            old.rename(target)
        raise


def package(runtime: Path, output: Path) -> None:
    check_manifests()
    if runtime.is_symlink() or output.is_symlink():
        raise ValueError("Build and output folders must be local directories")
    for name in RUNTIME:
        path = runtime / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Build {path} before packaging")
    if not os.access(runtime / "grai", os.X_OK):
        raise ValueError("The native grai server must be executable")
    output.mkdir(mode=0o700, exist_ok=True)
    # Each marketplace folder, its catalog and its standalone archive.
    markets = {
        "codex": (".agents/plugins/marketplace.json", "grai-codex.zip", "grai-local", write_codex),
        "claude-code": (".claude-plugin/marketplace.json", "grai-claude-code.zip", "grai-claude-code",
                        write_claude_code),
    }
    bundle = output / "grai.mcpb"
    archives = [bundle] + [output / archive for _, archive, _, _ in markets.values()]
    for archive in archives:
        if archive.is_symlink() or (archive.exists() and not archive.is_file()):
            raise ValueError("Refusing to replace an unsafe bundle destination")
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        files = {"manifest.json": TEMPLATES / "claude/manifest.json"}
        files.update({f"server/{name}": runtime / name for name in RUNTIME})
        write_bundle(stage / bundle.name, files)
        for name, (catalog, archive, prefix, write) in markets.items():
            write(stage / name, runtime)
            # Archive only the clean, freshly assembled marketplace, including dotfiles.
            market = stage / name
            write_bundle(stage / archive, {
                f"{prefix}/" + p.relative_to(market).as_posix(): p
                for p in market.rglob("*") if p.is_file()
            })
            check_output(output / name, market, catalog)
        for name in markets:
            replace_folder(stage, name, output / name)
        for archive in archives:
            (stage / archive.name).replace(archive)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if sys.platform != "darwin":
        parser.error("This desktop bundle targets a local macOS build")
    try:
        package(ROOT / "target", ROOT / "dist")
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(f"Codex marketplace: {ROOT / 'dist/codex'}")
    print(f"Standalone Codex archive: {ROOT / 'dist/grai-codex.zip'}")
    print(f"Claude Code marketplace: {ROOT / 'dist/claude-code'}")
    print(f"Standalone Claude Code archive: {ROOT / 'dist/grai-claude-code.zip'}")
    print(f"Claude Desktop extension: {ROOT / 'dist/grai.mcpb'}")
    print("After installation, use $grai:analyze in Codex, /grai:analyze in Claude Code, "
          "or ask Claude Desktop to run grai_analyze.")


if __name__ == "__main__":
    main()
