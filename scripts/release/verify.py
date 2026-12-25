#!/usr/bin/env python3
"""Verify all six local builds and stage a flat release for publication."""

import argparse
import datetime
import hashlib
import io
import json
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tarfile
import tempfile
import zipfile
import zlib


JAVA = {"plugin-host", "h2", "msaccess", "duckdb"}
TARGETS = [(osname, arch) for osname in ("darwin", "linux", "windows")
           for arch in ("arm64", "amd64")]
LIMIT = 256 << 20
# The daemon answers to macOS for the MCP servers that it starts. Without this entitlement the
# hardened runtime makes macOS refuse them the control of other apps without a question.
CLI_ENTITLEMENTS = {"com.apple.security.automation.apple-events": True}


def require(ok, message):
    if not ok:
        raise ValueError(str(message))


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def load(data):
    return json.loads(data, object_pairs_hook=unique)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=LIMIT):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, path)
    return path.read_bytes()


def directory(path):
    require(path.is_dir() and not path.is_symlink(), path)
    return {p.name for p in path.iterdir()}


def gunzip(data, limit):
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(data, limit + 1)
    require(len(raw) <= limit and decoder.eof and not decoder.unused_data,
            "oversized, incomplete or concatenated gzip")
    return raw


def embedded(binary):
    indexes = []
    for match in re.finditer(b"\x1f\x8b\x08\x00", binary):
        decoder = zlib.decompressobj(31)
        try:
            raw = decoder.decompress(binary[match.start():match.start() + (4 << 20)], 16 << 20)
            if not decoder.eof or not raw.startswith(b"{"):
                continue
            obj = load(raw)
        except (zlib.error, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict) and "Assets" in obj:
            indexes.append(obj)
    require(len(indexes) == 1, "expected one embedded connector index")
    return indexes[0]


def output(*command, **kwargs):
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, timeout=45, **kwargs)


def inspect_exe(path, system, arch, teams, cli=False, jni=False):
    fmt, cpu = {"darwin": ("Mach-O", ["arm64", "x86_64"]),
                "linux": ("ELF", ["aarch64", "x86-64"]),
                "windows": ("PE32+", ["Aarch64", "x86-64"])}[system]
    description = output("/usr/bin/file", "-b", path)
    require(fmt in description and cpu[1 if arch == "amd64" else 0] in description, description)
    if jni:
        check_signature(path, teams)
        return
    info = output("go", "version", "-m", path)
    settings = dict(re.findall(r"^\s*build\t([^=]+)=(.*)$", info, re.M))
    cgo = "1" if cli and system == "darwin" else "0"
    require(settings["GOOS"] == system and settings["GOARCH"] == arch
            and settings["CGO_ENABLED"] == cgo, f"incorrect Go target or cgo mode in {path}")
    if system == "darwin":
        check_signature(path, teams)
    return settings


def check_signature(path, teams):
    output("/usr/bin/codesign", "--verify", "--strict",
           "-R=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists", path)
    details = output("/usr/bin/codesign", "-dvvv", path)
    team = re.search(r"^TeamIdentifier=([A-Z0-9]{10})$", details, re.M)
    require(team and "Authority=Developer ID Application:" in details
            and "Timestamp=" in details and "(runtime)" in details, f"invalid signing identity: {path}")
    teams.add(team.group(1))
    require(len(teams) == 1, f"Developer ID team mismatch: {path}")
    digest = re.search(r"^CDHash=([0-9a-f]{40})$", details, re.M)
    require(digest, f"missing CDHash: {path}")
    return digest.group(1)


def entitlements(path):
    data = subprocess.check_output(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path],
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    return plistlib.loads(data) if data else {}


def unzip(data, expected):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(sorted(archive.namelist()) == sorted(expected), "unexpected ZIP members")
        result = {}
        for item in archive.infolist():
            require(item.orig_filename == item.filename
                    and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                    and item.file_size <= expected[item.filename], item.filename)
            result[item.filename] = archive.read(item)
        return result


def archives(target, exe, binary, stem, version):
    windows = exe.endswith(".exe")
    name = stem + (".zip" if windows else ".tar.gz")
    folder = target / "cli"
    require(directory(folder) == {name, "checksums.txt"}, folder)
    data = read(folder / name)
    require(read(folder / "checksums.txt") == f"{sha(data)}  {name}\n".encode(), name)
    mcpb = read(target / "grai.mcpb")
    check_archives(name, data, mcpb, exe, binary, version)
    return name, data, mcpb


def check_archives(name, data, mcpb, exe, binary, version):
    if exe.endswith(".exe"):
        require(unzip(data, {exe: len(binary)})[exe] == binary, name)
    else:
        raw = gunzip(data, len(binary) + (1 << 20))
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            members = tar.getmembers()
            require(len(members) == 1, name)
            item = members[0]
            require(item.name == exe and item.isfile() and item.mode == 0o755
                    and item.size == len(binary) and tar.extractfile(item).read() == binary
                    and not any(raw[item.offset_data + item.size:]), name)
    entry = "server/" + exe
    bundle = unzip(mcpb, {entry: len(binary), "manifest.json": 1 << 20})
    manifest = load(bundle["manifest.json"])
    server = manifest["server"]
    config = server["mcp_config"]
    require(bundle[entry] == binary and manifest["version"] == version
            and server["type"] == "binary" and server["entry_point"] == entry
            and config["command"] == "${__dirname}/" + entry
            and config["args"] == ["mcp", "--client", "claude-desktop"]
            and config["env"] == {"GRAI_MCPB_INSTALL_CLI": "${user_config.install_cli}"},
            f"invalid extension for {name}")


def package_bytes(folder, key, asset):
    require(key in JAVA or re.fullmatch(r"go-[a-z0-9-]+", key), key)
    digest = asset["SHA256"]
    name = f"grai-runtime-{key}-{digest[:20]}.gz"
    require(re.fullmatch("[0-9a-f]{64}", digest) and name == asset["File"], key)
    data = read(folder / name)
    require(len(data) == asset["Size"] and sha(data) == digest, name)
    raw = gunzip(data, LIMIT)
    require(len(raw) == asset["RawSize"] and sha(raw) == asset["RawSHA256"], name)
    return name, data, raw


def packages(folder, index, system, arch, version, teams, tmp, put):
    assets = index["Assets"]
    require(index["Version"] == version and len(assets) == 27, folder)
    by_id = {a["ID"]: a for a in assets}
    require(len(by_id) == 27 and JAVA <= by_id.keys(), "missing or duplicate package IDs")
    names = directory(folder)
    files = {a["File"] for a in assets}
    require(files <= names and names - files <= {"_release.go", "overlay.json"}, folder)
    types, tools = set(), set()
    for key, asset in by_id.items():
        name, data, raw = package_bytes(folder, key, asset)
        if key in JAVA:
            require(not asset.get("Platform") and re.fullmatch(r"[a-z0-9.-]+[.]jar", asset["Name"]), key)
            with zipfile.ZipFile(io.BytesIO(raw)) as jar:
                members = jar.namelist()
                require(len(members) == len(set(members))
                        and all(not n.startswith("/") and ".." not in n.split("/") and "\\" not in n
                                for n in members), f"unsafe or duplicate JAR entry: {key}")
                if key == "duckdb" and system == "darwin":
                    lib = "libduckdb_java.so_macos_" + arch
                    require(lib in members and jar.getinfo(lib).file_size <= LIMIT, lib)
                    path = tmp / lib
                    path.write_bytes(jar.read(lib))
                    inspect_exe(path, system, arch, teams, jni=True)
                    path.unlink()
                if key == "plugin-host":
                    require(asset["Name"] == "plugin-host.jar" and not asset.get("Manifest"), key)
                else:
                    require(jar.namelist().count("mcp-gateway-plugin.json") == 1
                            and load(jar.read("mcp-gateway-plugin.json")) == asset["Manifest"]
                            and [t["id"] for t in asset["Manifest"]["types"]] == [key], key)
        else:
            require(asset["Name"] == ("grai-worker.exe" if system == "windows" else "grai-worker"), key)
            require(asset["Platform"] == f"{system}-{arch}" and asset["Manifest"]["version"] == version, key)
            path = tmp / (key + (".exe" if system == "windows" else ""))
            path.write_bytes(raw)
            inspect_exe(path, system, arch, teams)
            path.unlink()
        if key != "plugin-host":
            require(asset["Manifest"]["id"] == key and asset["Manifest"]["types"], key)
            for connector in asset["Manifest"]["types"]:
                kind = connector["id"]
                require(kind and kind not in types and connector["tools"], kind)
                types.add(kind)
                for tool in connector["tools"]:
                    pair = (kind, tool["name"])
                    require(pair not in tools and pair[1], pair)
                    tools.add(pair)
        put(name, data)
    require(len(types) == 52 and len(tools) == 469
            and sum(kind in JAVA for kind, _ in tools) == 12, folder)
    return tools


def verify(args, stage, tmp):
    hashes = {}
    teams = set()
    tools = None
    manifest = {"version": args.version, "assets": []}

    def put(name, data):
        digest = sha(data)
        if name in hashes:
            require(hashes[name] == digest, f"conflicting package {name}")
            return
        with (stage / name).open("xb") as dest:
            dest.write(data)
        hashes[name] = digest

    require(directory(args.targets) == {f"{s}-{a}" for s, a in TARGETS}, args.targets)
    for system, arch in TARGETS:
        platform = f"{system}-{arch}"
        target = args.targets / platform
        exe = "grai.exe" if system == "windows" else "grai"
        require(not target.is_symlink(), target)
        binary = read(target / exe)
        settings = inspect_exe(target / exe, system, arch, teams, cli=True)
        require(settings.get("vcs.revision", args.commit).startswith(args.commit)
                and (args.commit + "\0").encode() in binary and (args.version + "\0").encode() in binary,
                f"CLI version or commit mismatch: {platform}")
        if system == "darwin":
            require(entitlements(target / exe) == CLI_ENTITLEMENTS, f"wrong CLI entitlements: {platform}")
            env = dict(HOME=str(tmp), GRAI_HOME=str(tmp), GRAI_NO_AUTO_UPDATE="1", PATH="/usr/bin:/bin")
            info = load(output(target / exe, "version", "--json", env=env, cwd=tmp))
            require(info["version"] == args.version and info["commit"] == args.commit
                    and not info.get("extraUpdateKeys"), f"wrong signed CLI metadata: {platform}")
            datetime.datetime.strptime(info["buildDate"], "%Y-%m-%dT%H:%M:%SZ")
            require(info["buildDate"] == manifest.setdefault("releasedAt", info["buildDate"]),
                    "inconsistent build dates")
        require((manifest["releasedAt"] + "\0").encode() in binary, f"wrong build date: {platform}")
        stem = f"grai-{args.version}-{platform}"
        name, data, bundle = archives(target, exe, binary, stem, args.version)
        put(name, data)
        put(stem + ".mcpb", bundle)
        manifest["assets"].append({
            "os": system, "arch": arch, "name": name, "size": len(data), "sha256": hashes[name],
            "url": f"https://github.com/gaterook/grai/releases/download/v{args.version}/{name}",
        })
        current = packages(target / "packages", embedded(binary), system, arch,
                           args.version, teams, tmp, put)
        require(tools is None or tools == current, "tool sets differ across platforms")
        tools = current
        print(f"Verified {platform}: {sha(binary)}", flush=True)
    require(len(hashes) == 154, "expected 142 runtime archives and twelve CLI and MCPB files")
    put("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
    checksums = "".join(f"{hashes[key]}  {key}\n" for key in sorted(hashes))
    put("checksums.txt", checksums.encode())
    for name, digest in hashes.items():
        require(sha(read(stage / name)) == digest, name)
    print(f"Verified {len(hashes)} files, Developer ID team {teams.pop()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version), "expected X.Y.Z")
    require(re.fullmatch("[0-9a-f]{7,40}", args.commit), "expected a Git commit ID")
    args.targets = args.targets.absolute()
    out = args.out.absolute()
    require(not out.is_symlink() and (not out.exists() or not directory(out)),
            "output directory must be empty")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as staging, tempfile.TemporaryDirectory() as tmp:
        stage = Path(staging) / "assets"
        stage.mkdir()
        verify(args, stage, Path(tmp))
        stage.rename(out)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"{exc}: {exc.output}") from exc
    except (ValueError, OSError, KeyError, TypeError, zlib.error, zipfile.BadZipFile,
            tarfile.TarError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"release verification failed: {exc}") from exc
