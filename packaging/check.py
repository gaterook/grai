#!/usr/bin/env python3
"""Exercise the desktop packages using only throwaway projects and client profiles."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import package

TOOLS = {"grai_projects", "grai_tasks", "grai_submit", "grai_analyze", "grai_close", "grai_index", "index_status", "get_symbol",
         "get_hierarchy", "get_calls", "search", "locate", "find_path", "outline", "impact", "get_source",
         "grai_test_plan", "grai_test_record"}
ARGS = ["serve", "--interactive", "--multi", "--threads", "5", "--setup", "--watch"]
# The only tools of the Claude Code worker agent.
WORKER_TOOLS = ["mcp__plugin_grai_grai__grai_tasks", "mcp__plugin_grai_grai__grai_submit"]
PROJECT = "class Demo { void checkout() { reserve(); } void reserve() {} }\n"


def run(args, cwd, env):
    return subprocess.check_output(args, cwd=cwd, env=env, timeout=45, text=True)


@contextmanager
def connection(args, cwd, env):
    """Send JSON-RPC over stdio without credentials, UI interaction or model requests."""
    with subprocess.Popen(args, cwd=cwd, env=env, text=True, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        request_id = 0

        def rpc(method, params, notify=False):
            nonlocal request_id
            msg = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                request_id += 1
                msg["id"] = request_id
            child.stdin.write(json.dumps(msg) + "\n")
            child.stdin.flush()
            if not notify:
                signal.alarm(45)
                try:
                    for line in child.stdout:
                        response = json.loads(line)
                        if response.get("id") == request_id:
                            assert "error" not in response, response
                            return response["result"]
                finally:
                    signal.alarm(0)
                raise RuntimeError(f"Server exited during {method}")

        try:
            yield rpc
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGTERM)


def answer(response):
    assert not response.get("isError"), response
    value = json.loads(response["content"][0]["text"])
    assert response.get("structuredContent") == value, response
    return value


def check_packaging(base, claude):
    output = base / "dist"
    bundle = output / "grai.mcpb"
    plugin = output / "codex/plugins/grai"
    package.package(ROOT / "target", output)
    first = bundle.read_bytes()
    portable = output / "grai-codex.zip"
    original_codex = portable.read_bytes()
    claude_code = output / "grai-claude-code.zip"
    original_claude_code = claude_code.read_bytes()
    package.package(ROOT / "target", output)
    assert first == bundle.read_bytes(), "Repeated packaging changed the Claude bundle"
    assert original_codex == portable.read_bytes(), "Repeated packaging changed the Codex archive"
    assert original_claude_code == claude_code.read_bytes(), "Repeated packaging changed the Claude Code archive"
    with zipfile.ZipFile(portable) as archive:
        market = output / "codex"
        assert set(archive.namelist()) == {"grai-local/" + p.relative_to(market).as_posix()
                                          for p in market.rglob("*") if p.is_file()}
        assert archive.getinfo("grai-local/plugins/grai/server/grai").external_attr >> 16 & 0o111
    config = json.loads((plugin / ".mcp.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["grai"]["args"] == ARGS
    assert str(base) not in json.dumps(config) and str(ROOT) not in json.dumps(config)
    assert json.loads((plugin / ".codex-plugin/plugin.json").read_text())["version"] == package.version()
    assert {p.name for p in (plugin / "server").iterdir()} == {"grai", "grai.jar"}
    check_claude_code_package(output)
    check_rendered(output)
    check_renderer()
    target = claude / "src/Demo.java"
    for folder in (plugin, output / "claude-code/plugins/grai"):
        extra = folder / "extra"
        extra.symlink_to(target)
        try:
            package.package(ROOT / "target", output)
        except ValueError:
            assert target.read_text(encoding="utf-8") == PROJECT and extra.is_symlink()
            extra.unlink()
        else:
            raise AssertionError("The builder replaced a modified output directory")


def check_claude_code_package(output):
    """The Claude Code marketplace, its plugin and the standalone archive."""
    market = output / "claude-code"
    plugin = market / "plugins/grai"
    files = {p.relative_to(market).as_posix() for p in market.rglob("*") if p.is_file()}
    expected = {".claude-plugin/marketplace.json"} | {"plugins/grai/" + name for name in [
        ".claude-plugin/plugin.json", ".mcp.json", "agents/grai-worker.md", "server/grai", "server/grai.jar",
        *[f"skills/{skill}/SKILL.md" for skill in package.SKILLS]]}
    assert files == expected, files ^ expected
    with zipfile.ZipFile(output / "grai-claude-code.zip") as archive:
        assert set(archive.namelist()) == {"grai-claude-code/" + name for name in files}
        assert archive.getinfo("grai-claude-code/plugins/grai/server/grai").external_attr >> 16 & 0o777 == 0o755
    assert (plugin / "server/grai").stat().st_mode & 0o777 == 0o755
    version = package.version()
    manifest = json.loads((plugin / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    assert (manifest["name"], manifest["version"]) == ("grai", version), manifest
    catalog = json.loads((market / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
    entry, = catalog["plugins"]
    assert catalog["name"] == "grai-local" and catalog["owner"]["name"] == "GRAI", catalog
    assert (entry["name"], entry["source"], entry["version"]) == ("grai", "./plugins/grai", version), entry
    # A portable server entry: the plugin root is substituted at launch.
    config = json.loads((plugin / ".mcp.json").read_text(encoding="utf-8"))
    assert config == {"mcpServers": {"grai": {"command": "${CLAUDE_PLUGIN_ROOT}/server/grai", "args": ARGS}}}
    fields, body = frontmatter(plugin / "agents/grai-worker.md")
    assert set(fields) == {"name", "description", "tools", "model"}, fields
    assert (fields["name"], fields["model"]) == ("grai-worker", "haiku"), fields
    assert [tool.strip() for tool in fields["tools"].split(",")] == WORKER_TOOLS, fields
    assert "GRAI worker." in body and "exact model ID" in body


def frontmatter(path):
    """Read simple one-line `key: value` frontmatter without a YAML dependency."""
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), path
    head, body = text[4:].split("\n---\n", 1)
    fields = {}
    for line in head.splitlines():
        key, separator, value = line.partition(":")
        assert separator and key == key.strip() and key not in fields, line
        fields[key] = value.strip()
    return fields, body


def check_rendered(output):
    """Each plugin gets the shared skills in its own words and nothing of the other host."""
    foreign = {"codex": ["/grai:", "grai-worker", "CLAUDE_PLUGIN_ROOT"],
               "claude-code": ["$grai:", "spawn_agent", "list_agent_models", "Luna"]}
    for host, words in foreign.items():
        plugin = output / host / "plugins/grai"
        explore = (plugin / "skills/explore/SKILL.md").read_text(encoding="utf-8")
        for name in ("grai_test_plan", "grai_test_record"):
            assert f"`{name}`" in explore, (host, name)
        texts = [*(plugin / "skills").rglob("SKILL.md"), *(plugin / "agents").glob("*.md")]
        assert len(texts) == len(package.SKILLS) + (host == "claude-code"), texts
        for path in texts:
            text = path.read_text(encoding="utf-8")
            assert "{{" not in text and "}}" not in text, path
            for word in words:
                assert word not in text, (path, word)
            for name in re.findall(r"`(grai_[a-z_]+)`", text):
                assert name in TOOLS, (path, name)
    # Workers share the coordinator's session, so it checks project totals,
    # and Codex asks before full-access workers read untrusted files.
    compare = "Compare `enrichment.completed` with the status read before the dispatch"
    required = {"codex": [compare, "ask before the first dispatch"], "claude-code": [compare]}
    for host, phrases in required.items():
        text = (output / host / "plugins/grai/skills/enrich/SKILL.md").read_text(encoding="utf-8")
        for phrase in phrases:
            assert phrase in text, (host, phrase)
    # The analysis workflow can dispatch the first run itself.
    analyze = (output / "codex/plugins/grai/skills/analyze/SKILL.md").read_text(encoding="utf-8")
    assert "ask before the first dispatch" in analyze


def check_renderer():
    """Packaging refuses unknown placeholders, leftover braces and unused fragments."""
    for text in ["{{unknown}}", "{{ command }}", "{{Command}}", "}} {{"]:
        try:
            package.Renderer("codex").render(text)
        except ValueError:
            continue
        raise AssertionError(f"Rendered {text!r}")
    renderer = package.Renderer("claude-code")
    renderer.render("{{command}}")
    try:
        renderer.finish()
    except ValueError as error:
        assert "select" in str(error) and "command" not in str(error), error
    else:
        raise AssertionError("Packaging accepted unused fragments")


def check_unbound(call, project):
    """Use the shipped launch settings. Never open the native approval dialog in CI."""
    before = answer(call("index_status", {}))
    assert not before["selected"] and not before["indexed"] and not before["watching"], before
    assert not before.get("project_path") and not before.get("project_id"), before
    assert not before.get("database_path"), before
    assert call("grai_analyze", {"confirm": False, "path": str(project)}).get("isError")
    assert call("grai_index", {"confirm": True}).get("isError")
    assert call("search", {"query": "reserve"}).get("isError")
    assert call("locate", {"query": "reserve"}).get("isError")
    assert not (project / ".grai").exists(), "Unbound server changed a project"


def headless_args(project, other):
    # Only the temporary test configuration names these two exact directories.
    return [*ARGS, "--allow-root", str(project), "--allow-root", str(other)]


def exercise(call, project, other, env, host):
    check_unbound(call, project)
    output = project / ".grai"
    denied = project.parent / "Unauthorized"
    denied.mkdir()
    (denied / "Demo.java").write_text(PROJECT, encoding="utf-8")
    for request in [
        {"confirm": True, "path": str(denied)},
        {"confirm": True, "path": str(project / "src")},
        {"confirm": True, "path": "./shop"},
        {"confirm": True, "path": f"{project}/../shop"},
        {"confirm": True, "path": str(project), "repo": str(denied)},
        {"confirm": "true", "path": str(project)},
        {"path": str(project)},
    ]:
        assert call("grai_analyze", request).get("isError"), request
    assert not (denied / ".grai").exists()
    assert not output.exists() and not (project / "src/.grai").exists()
    assert not answer(call("index_status", {}))["selected"]
    # The analysis skill sends the active chat directory. The server owns
    # discovery, so launching inside src/ must still index the whole checkout.
    indexed = answer(call("grai_analyze", {"workspace": str(project / "src"), "confirm": True}))
    assert not (project / "src/.grai").exists()
    assert indexed["selected"] and indexed["project_path"] == str(project), indexed
    assert indexed["indexed"] and indexed["threads"] == 5 and indexed["watching"], indexed
    db = Path(indexed["database_path"])
    assert db.parent.parent == Path(env["HOME"]) / ".grai/db", db
    assert db.name == "index.db" and db.is_file() and not list(output.rglob("index.db*"))
    first_id = indexed["project_id"]
    assert first_id and not (other / ".grai").exists()
    status = answer(call("index_status", {}))
    assert status["project_path"] == str(project) and status["project_id"] == first_id, status
    assert status["database_path"] == str(db), status
    assert status["files"] == 1 and status["watching"], status
    assert call("grai_analyze", {"confirm": True, "path": str(denied)}).get("isError")
    assert answer(call("index_status", {}))["project_id"] == first_id
    assert call("grai_index", {"project_id": first_id, "confirm": False}).get("isError")
    assert call("grai_index", {"project_id": first_id, "confirm": True, "repo": ".."}).get("isError")
    refresh = answer(call("grai_index", {"project_id": first_id, "confirm": True}))
    assert refresh["project_id"] == first_id and refresh["watching"], refresh
    assert refresh["database_path"] == str(db), refresh
    assert refresh["unchanged"] and refresh["maps_written"] == 0, refresh
    assert call("search", {"query": "reserve"}).get("isError")
    card = output / "src/src/Demo.java.grai"
    assert card.is_file() and (output / "_index.grai").is_file()
    assert not list((project / "src").glob("*.grai"))
    result = answer(call("search", {"project_id": first_id, "query": "reserve"}))
    hit = next(row for row in result["results"] if row.get("symbol") == "Demo#reserve()")
    candidate, = answer(call("locate", {"project_id": first_id, "query": "reserve", "limit": 1}))["results"]
    assert candidate["symbol"] == hit["symbol"] and candidate["file"] == "src/Demo.java"
    assert any(c["symbol"] == "Demo#checkout()" for c in candidate["callers"])
    evidence = {k: hit[k] for k in ["source_id", "snapshot", "source_sha256"]}
    evidence["project_id"] = first_id
    assert "void reserve()" in answer(call("get_source", evidence))["results"][0]["source"]
    page = answer(call("grai_tasks", {"project_id": first_id, "symbol": "Demo#checkout()"}))
    assert page["snapshot"] == result["snapshot"] and len(page["tasks"]) == 1
    task, = [t for t in page["tasks"] if t["signature"] == "Demo#checkout()"]
    note = "Delegates checkout to the reservation step."
    receipt = answer(call("grai_submit", {"project_id": first_id, "snapshot": page["snapshot"],
        "confirm": True, "batch": page["batch"], "language": page["language"], "host": host,
        "model": "gpt-6-luna" if host == "codex" else "claude-haiku-5-5", "items": [{
            "id": task["id"], "fingerprint": task["fingerprint"], "purpose": None, "unknown": [],
            "facts": [{"text": note, "lines": [task["start_line"]]},
                      {"sites": [task["links"][0]["site_id"]], "text": "Invokes the reservation hook."}]
        }]}))
    assert receipt["accepted"] == receipt["enrichment"]["links"] == 1 and note in card.read_text()
    assert answer(call("search", {"project_id": first_id, "query": "delegates"}))["results"][0]["derived_summary"] == note
    body = PROJECT.replace("reserve", "reserveLater")
    (project / "src/Demo.java").write_text(body, encoding="utf-8")
    deadline = time.monotonic() + 30
    while "reserveLater" not in card.read_text(encoding="utf-8"):
        if time.monotonic() >= deadline:
            raise RuntimeError("No automatic Markdown refresh after changing the fixture")
        time.sleep(0.2)
    status = answer(call("index_status", {}))
    assert status["watching"] and not status["stale"] and not status["watch_error"], status
    assert status["enrichment"]["completed"] == 0 and note not in card.read_text()
    assert status["snapshot"] != indexed["snapshot"] and status["previous"] == indexed["snapshot"]
    assert call("get_source", evidence).get("isError"), "Stale source lookup succeeded"
    updated = answer(call("search", {"project_id": first_id, "query": "reserveLater"}))
    assert any(row.get("symbol") == "Demo#reserveLater()" for row in updated["results"]), updated

    extra = output / "src/src/Excluded.java.grai"
    assert not extra.exists()
    (project / ".graiignore").unlink()
    time.sleep(6)  # An automatic refresh must not enlarge the approved scope.
    blocked = answer(call("index_status", {}))
    assert blocked["policy_changed"] and blocked["stale"] and not blocked["watching"], blocked
    assert blocked["snapshot"] == status["snapshot"] and not extra.exists()
    assert call("search", {"project_id": first_id, "query": "reserveLater"}).get("isError")
    assert call("grai_index", {"project_id": first_id, "confirm": True}).get("isError")
    assert not extra.exists(), "Refresh granted access to a newly included file"
    renewed = answer(call("grai_analyze", {"path": str(project), "confirm": True}))
    assert renewed["watching"] and renewed["project_id"] != first_id, renewed
    assert call("search", {"project_id": first_id, "query": "Excluded"}).get("isError")
    assert extra.is_file()

    check_switch(call, project, other, renewed["project_id"])
    # A CLI refresh keeps the grant. Opt out through the CLI while the packaged client remains connected.
    cli = json.loads(run([ROOT / "target/grai", "index", "--repo", project], project.parent, env))
    assert not cli["watching"] and cli["watch_approved"] and cli["database_path"] == str(db), cli
    assert answer(call("index_status", {}))["watching"], "A CLI refresh revoked watch approval"
    revoked = json.loads(run([ROOT / "target/grai", "unwatch", "--repo", project], project.parent, env))
    assert revoked["revoked"] and not revoked["watch_approved"], revoked
    inactive = answer(call("index_status", {}))
    assert not inactive["watching"], inactive
    assert call("grai_index", {"project_id": inactive["project_id"], "confirm": True}).get("isError")
    assert not answer(call("index_status", {}))["watching"], "Refresh silently restored watch approval"
    (project / "src/Demo.java").write_text(PROJECT, encoding="utf-8")
    time.sleep(6)  # Let one entire auto-refresh interval pass.
    stopped = answer(call("index_status", {}))
    assert stopped["stale"] and not stopped["watching"], stopped
    assert "reserveLater" in card.read_text(encoding="utf-8")
    other_card = other / ".grai/src/src/Demo.java.grai"
    assert "alternateOnly" in other_card.read_text(encoding="utf-8"), "Closed project still watched"
    # A directory replacement cannot inherit an existing process grant.
    other.rename(other.with_name("old-shop"))
    other.mkdir()
    (other / "Demo.java").write_text(PROJECT, encoding="utf-8")
    assert call("grai_analyze", {"confirm": True, "path": str(other)}).get("isError")
    assert not (other / ".grai").exists()
    assert answer(call("index_status", {}))["project_id"] == stopped["project_id"]


def check_switch(call, project, other, first_id):
    """Both folders have the same name. Only a current selection ID may access a graph."""
    second = answer(call("grai_analyze", {"path": str(other), "confirm": True}))
    second_id = second["project_id"]
    assert second["project_path"] == str(other) and second_id != first_id, second
    info = answer(call("grai_projects", {}))
    assert {p["project_id"] for p in info["projects"]} == {first_id, second_id}
    assert not answer(call("search", {"project_id": first_id, "query": "alternateOnly"}))["results"]
    assert answer(call("index_status", {"project_id": first_id}))["project_path"] == str(project)
    alternate = answer(call("search", {"project_id": second_id, "query": "alternateOnly"}))
    assert alternate["results"][0]["symbol"] == "Demo#alternateOnly()", alternate
    assert call("get_symbol", {"project_id": second_id, "symbol": "reserveLater"}).get("isError")
    answer(call("grai_close", {"project_id": second_id}))
    assert answer(call("index_status", {}))["project_id"] == first_id
    assert call("outline", {"project_id": second_id}).get("isError")
    (other / "src/Demo.java").write_text(PROJECT, encoding="utf-8")
    reopened = answer(call("grai_analyze", {"path": str(project), "confirm": True}))
    assert reopened["project_id"] not in (first_id, second_id)
    assert call("search", {"project_id": first_id, "query": "reserveLater"}).get("isError")
    answer(call("get_symbol", {"project_id": reopened["project_id"], "symbol": "reserveLater"}))


def check_claude(base, env, mcpb, project, other):
    bundle = base / "dist/grai.mcpb"
    root = base / "Claude extension"
    with zipfile.ZipFile(bundle) as archive:
        members = ["manifest.json", "server/grai", "server/grai.jar"]
        assert sorted(archive.namelist()) == sorted(members)
        assert (archive.getinfo("server/grai").external_attr >> 16) & 0o111
        assert str(base) not in archive.read("manifest.json").decode()
        if not mcpb:
            archive.extractall(root)
            (root / "server/grai").chmod(0o755)
    if mcpb:
        run([mcpb, "unpack", bundle, root], base, env)
        run([mcpb, "validate", root / "manifest.json"], base, env)
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["version"] == package.version() and not manifest.get("user_config")
    conf = manifest["server"]["mcp_config"]
    assert conf["command"] == "${__dirname}/server/grai"
    assert conf["args"] == ARGS
    for args in [conf["args"], headless_args(project, other)]:
        with connection([root / "server/grai", *args], root, env) as rpc:
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "grai-check", "version": "1"}})
            rpc("notifications/initialized", {}, notify=True)
            tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
            assert TOOLS <= tools.keys()
            assert tools["locate"]["annotations"]["readOnlyHint"]
            assert tools["grai_test_plan"]["annotations"]["readOnlyHint"]
            assert not tools["grai_test_record"]["annotations"]["readOnlyHint"]
            assert "confirm" in tools["grai_test_record"]["inputSchema"]["required"]
            for name in TOOLS - {"index_status", "grai_analyze", "grai_projects"}:
                assert "project_id" in tools[name]["inputSchema"]["required"], name
            assert "path" not in tools["grai_analyze"]["inputSchema"]["required"]

            def call(tool, arg):
                return rpc("tools/call", {"name": tool, "arguments": arg})

            if args == ARGS:
                check_unbound(call, project)
            else:
                exercise(call, project, other, env, "claude")
    print("Claude bundle passed unbound startup and headless selection, switching, watch and close checks")


def check_claude_code(base, env, project, other, validate):
    """Start the server exactly as the Claude Code plugin declares it."""
    plugin = base / "dist/claude-code/plugins/grai"
    server = json.loads((plugin / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["grai"]
    command = [part.replace("${CLAUDE_PLUGIN_ROOT}", str(plugin)) for part in [server["command"], *server["args"]]]
    # Claude Code starts the server in the open project; it must not bind it.
    with connection(command, project, env) as rpc:
        rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                           "clientInfo": {"name": "grai-check", "version": "1"}})
        rpc("notifications/initialized", {}, notify=True)
        tools = {t["name"] for t in rpc("tools/list", {})["tools"]}
        assert TOOLS <= tools, tools
        # The worker agent names this plugin's server tools by suffix.
        assert {name.removeprefix("mcp__plugin_grai_grai__") for name in WORKER_TOOLS} <= tools

        def call(tool, arg):
            return rpc("tools/call", {"name": tool, "arguments": arg})

        check_unbound(call, project)
        policy = answer(call("index_status", {}))["worker_policy"]
        assert {(f["host"], f["source"]) for f in policy["families"]} == {("codex", "built-in"), ("claude", "built-in")}
    assert not (other / ".grai").exists()
    if not validate:
        print("Claude Code plugin passed package and unbound startup checks")
    elif shutil.which("claude"):
        for target in [base / "dist/claude-code", plugin]:
            run(["claude", "plugin", "validate", target, "--strict"], base, env)
        print("Claude Code plugin passed package, unbound startup and claude plugin validate checks")
    else:
        print("Claude Code plugin passed package and unbound startup checks; claude plugin validate skipped: no claude CLI")


def check_codex(base, env, market, project, other, headless):
    # Keep app-server's speculative model connection local, even with no turn/start.
    (Path(env["CODEX_HOME"]) / "config.toml").write_text(
        'model_provider = "grai-test"\n'
        'check_for_update_on_startup = false\n'
        '[model_providers.grai-test]\n'
        'name = "Local smoke test"\n'
        'base_url = "http://127.0.0.1:1/v1"\n'
        'wire_api = "responses"\n'
        'supports_websockets = false\n'
        '[analytics]\nenabled = false\n', encoding="utf-8"
    )
    for cmd in [["marketplace", "add", market], ["add", "grai@grai-local"]]:
        run(["codex", "plugin", *cmd, "--json"], base, env)
    # Confirm these launch flags reached the installed copy before any positive call.
    cached, = Path(env["CODEX_HOME"]).rglob(".mcp.json")
    installed_args = json.loads(cached.read_text(encoding="utf-8"))["mcpServers"]["grai"]["args"]
    assert installed_args == (headless_args(project, other) if headless else ARGS)
    with connection(["codex", "app-server", "--stdio"], base, env) as rpc:
        init = rpc("initialize", {"clientInfo": {"name": "grai-check", "version": "1"}})
        assert Path(init["codexHome"]).resolve() == Path(env["CODEX_HOME"])
        rpc("initialized", {}, notify=True)
        plugin = rpc("plugin/read", {
            "marketplacePath": str(market / ".agents/plugins/marketplace.json"), "pluginName": "grai"
        })["plugin"]
        assert plugin["summary"]["enabled"] and plugin["onboardingSkill"]["name"] == "grai:setup"
        assert {s["name"] for s in plugin["skills"]} == {
            "grai:setup", "grai:projects", "grai:analyze", "grai:enrich", "grai:explore", "grai:locate"}
        servers = rpc("mcpServerStatus/list", {"serverName": "grai"})["data"]
        assert len(servers) == 1 and TOOLS <= set(servers[0]["tools"]), servers
        thread = rpc("thread/start", {"ephemeral": True, "cwd": str(project / "src"), "sandbox": "read-only"})

        def call(tool, arg):
            return rpc("mcpServer/tool/call", {
                "threadId": thread["thread"]["id"], "server": "grai", "tool": tool, "arguments": arg
            })

        if headless:
            exercise(call, project, other, env, "codex")
        else:
            check_unbound(call, project)
    run(["codex", "plugin", "remove", "grai@grai-local"], base, env)
    run(["codex", "plugin", "marketplace", "remove", "grai-local"], base, env)


def check_codex_packages(base, env, project, other):
    run(["/usr/bin/ditto", "-x", "-k", base / "dist/grai-codex.zip", base / "local plugins"], base, env)
    market = base / "local plugins/grai-local"
    assert os.access(market / "plugins/grai/server/grai", os.X_OK)
    check_codex(base, env, market, project, other, headless=False)
    # Launch a new isolated client using a copy. Never persist test grants in the distribution.
    controlled = base / "test marketplace"
    shutil.copytree(market, controlled)
    config = controlled / "plugins/grai/.mcp.json"
    data = json.loads(config.read_text(encoding="utf-8"))
    data["mcpServers"]["grai"]["args"] = headless_args(project, other)
    config.write_text(json.dumps(data), encoding="utf-8")
    home = base / "headless-codex"
    home.mkdir(mode=0o700)
    check_codex(base, dict(env, CODEX_HOME=str(home)), controlled, project, other, headless=True)
    print("Codex passed unbound installation, onboarding and headless selection, switching, watch and close checks")


def fixtures(base):
    project, alternate = base / "shop", base / 'Alternate "folder"/shop'
    (project / "src").mkdir(parents=True)
    subprocess.run(["git", "-C", project, "-c", "core.hooksPath=/dev/null", "init", "-q"],
                   env={"PATH":os.environ["PATH"],"HOME":str(base),"GIT_CONFIG_NOSYSTEM":"1"},
                   check=True, timeout=10)
    (project / "src/Demo.java").write_text(PROJECT, encoding="utf-8")
    (project / "src/Excluded.java").write_text("class Excluded {}\n", encoding="utf-8")
    (project / ".graiignore").write_text("src/Excluded.java\n", encoding="utf-8")
    (alternate / "src").mkdir(parents=True)
    (alternate / "src/Demo.java").write_text(PROJECT.replace("reserve", "alternateOnly"), encoding="utf-8")
    return project, alternate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex", action="store_true", help="Install into a temporary Codex profile")
    parser.add_argument("--claude-code", action="store_true",
                        help="Also run claude plugin validate when the claude CLI is installed")
    parser.add_argument("--mcpb", type=Path, help="Use the official mcpb CLI for unpacking and validation")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run checks with Python assertions enabled")
    signal.signal(signal.SIGALRM, timeout)
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="package-check-") as tmp:
        base = Path(tmp).resolve()
        env = {k: os.environ[k] for k in ("PATH", "JAVA_HOME", "LANG") if k in os.environ}
        for key in ["HOME", "CODEX_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR"]:
            path = base / key
            path.mkdir(mode=0o700)
            env[key] = str(path)
        claude, alternate = fixtures(base / "Claude project")
        check_packaging(base, claude)
        check_claude(base, env, args.mcpb.resolve() if args.mcpb else None, claude, alternate)
        check_claude_code(base, env, *fixtures(base / "Claude Code project"), args.claude_code)
        if args.codex:
            check_codex_packages(base, env, *fixtures(base / "Codex project"))


def timeout(signum, frame):
    raise TimeoutError("No response from the packaged server")


if __name__ == "__main__":
    main()
