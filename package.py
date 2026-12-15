#!/usr/bin/env python3
"""Assemble local Codex and Claude Desktop packages that start with no project selected."""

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
# Package manifests under TEMPLATES and the JSON keys that hold their version.
MANIFESTS = {
    "claude/manifest.json": ("version",),
    "codex/.codex-plugin/plugin.json": ("version",),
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


def check_output(directory: Path, staged: Path) -> None:
    """Keep unrelated files out of the directory replaced during a rebuild."""
    if directory.is_symlink():
        raise ValueError("Refusing to replace a symlinked Codex output folder")
    if not directory.exists():
        return
    for path in directory.rglob("*"):
        expected = staged / path.relative_to(directory)
        known_file = path.is_file() and (path.name == ".DS_Store" or expected.is_file())
        known_folder = path.is_dir() and expected.is_dir()
        if path.is_symlink() or not (known_file or known_folder):
            raise ValueError(f"Unexpected file in the generated marketplace: {path}")
    catalog = directory / ".agents/plugins/marketplace.json"
    content = json.loads(catalog.read_text(encoding="utf-8")) if catalog.is_file() else None
    if not isinstance(content, dict) or content.get("name") != "grai-local":
        raise ValueError("Refusing to replace an unrecognized Codex output folder")


def write_codex(staging: Path, runtime: Path) -> None:
    source = TEMPLATES / "codex"
    catalog = staging / ".agents/plugins"
    catalog.mkdir(parents=True)
    shutil.copyfile(source / "marketplace.json", catalog / "marketplace.json")
    plugin = staging / "plugins/grai"
    for name in [".codex-plugin/plugin.json", "skills/setup/SKILL.md",
                 "skills/analyze/SKILL.md", "skills/projects/SKILL.md", "skills/enrich/SKILL.md", "skills/explore/SKILL.md",
                 "skills/locate/SKILL.md"]:
        (plugin / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, plugin / name)
    (plugin / "server").mkdir()
    for name in RUNTIME:
        shutil.copy(runtime / name, plugin / "server" / name)
    # Codex resolves the plugin server's relative cwd against the installed plugin.
    server = {
        "command": "./server/grai",
        "cwd": ".",
        "args": ["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"],
        "startup_timeout_sec": 30,
        "tool_timeout_sec": 600,
    }
    (plugin / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"grai": server}}, indent=2) + "\n", encoding="utf-8"
    )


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
    codex = output / "codex"
    bundle = output / "grai.mcpb"
    portable = output / "grai-codex.zip"
    for archive in [bundle, portable]:
        if archive.is_symlink() or (archive.exists() and not archive.is_file()):
            raise ValueError("Refusing to replace an unsafe bundle destination")
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        write_codex(stage / "codex", runtime)
        files = {"manifest.json": TEMPLATES / "claude/manifest.json"}
        files.update({f"server/{name}": runtime / name for name in RUNTIME})
        write_bundle(stage / bundle.name, files)
        # Archive only the clean, freshly assembled marketplace, including dotfiles.
        market = stage / "codex"
        write_bundle(stage / portable.name, {
            "grai-local/" + p.relative_to(market).as_posix(): p
            for p in market.rglob("*") if p.is_file()
        })
        check_output(codex, stage / "codex")
        if codex.exists():
            codex.rename(stage / "old-codex")
        try:
            (stage / "codex").rename(codex)
        except OSError:
            if (stage / "old-codex").exists():
                (stage / "old-codex").rename(codex)
            raise
        (stage / "grai.mcpb").replace(bundle)
        (stage / portable.name).replace(portable)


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
    print(f"Claude Desktop extension: {ROOT / 'dist/grai.mcpb'}")
    print("After installation, use $grai:analyze in Codex or ask Claude to run grai_analyze.")


if __name__ == "__main__":
    main()
