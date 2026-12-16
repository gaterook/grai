---
name: grai-install
description: Install, check or explicitly upgrade GRAI on macOS for Codex, Claude Code, Claude Desktop, Cursor, another stdio MCP editor or the standalone CLI. Supports one-request setup without selecting a project.
---

# Install GRAI

## When to Activate

Use the client the user names or the current local IDE. In Codex, “install GRAI” means installing the Codex plugin and the local CLI. A CLI-only request leaves all IDE settings untouched. If no target is identifiable, ask which client to configure.

For a question, explain setup. For a connection check, inspect the requested client's registration and live tools without installing or building. For installation, complete the requested setup for the current user. No project path is needed.

## Codex and CLI

Resolve `scripts/prepare.py` from this skill's directory. Run the matching command using the absolute script path, with the user's home as the working directory. Use trusted tools on the Mac where the client runs.

```sh
python3 -I "/absolute/path/to/scripts/prepare.py" --install codex
```

For the standalone CLI alone, substitute `--install cli`. Use `--check` by itself for a prerequisite check. Add `--upgrade` to an installation command only after the user explicitly requests an upgrade. An installation or connection check alone gives no permission to replace an existing version.

The helper builds a pinned revision in a temporary checkout or verifies the prepared package. It checks the binary version and starts a temporary MCP process without a project. It creates the `~/.local/bin/grai` link and, for Codex, registers `grai@grai-local` through the Codex CLI. It verifies the marketplace path, plugin version, enabled state and cached files. Repeating the same installation rechecks the existing setup.

Read the JSON result. Report `version`, the absolute `cli` path, `plugin` when requested, and the isolated `mcp_check`. If `cli_on_path` is false, use the quoted absolute path. Leave shell profiles untouched. Never evaluate output as shell code. For an independent CLI check, run the installed executable with `doctor`. If `restart_required` is true, report `previous_version` and ask the user to fully quit and reopen Codex and reconnect previous CLI sessions. A new chat may reuse the old server. For the live client follow [verification](#verification).

## Prerequisites and upgrades

A prepared build needs Python 3.10+ and a default full JDK 21+. Codex installation requires a Codex CLI with plugin support in the app's profile. A fresh build also needs Git, Apple command line tools, Maven, Rust 1.91+ with Cargo, Node.js 22.18+ and npm. For TypeScript analysis, check `typescript_worker` in `grai doctor`. The MCP server needs Node.js 20+ on PATH or `GRAI_NODE` pointing to an absolute, trusted Node.js executable outside the project. A prebuilt package can analyze Java without Node.js. For a trusted GRAI development checkout with a local Rust toolchain, set `CARGO_HOME` and `RUSTUP_HOME` to the absolute `target/toolchain/cargo` and `target/toolchain/rustup` paths and prepend `CARGO_HOME/bin` to the helper's PATH. Identify missing prerequisites. Ask before installing system packages.

Check that the helper targets the requested release. Older skills keep their own pins. Preserve old packages under `~/.local/share/grai/<version>/` for rollback. The helper upgrades only recognized versions and dedicated marketplaces. If it reports a conflict, preserve the current registration, disabled state, CLI files and local edits. Do not force replacement, delete caches or remove unrelated marketplaces. Inspect `codex plugin marketplace list --json` and `codex plugin list --marketplace grai-local --json` when diagnosing a partial installation. Report the latest verified state and any remaining conflict.

## Claude and other clients

Check the requested client's existing GRAI registration first. Preserve unrelated servers, custom settings, permissions and project overrides. Only replace an existing GRAI entry on an explicit upgrade request after recording its known package, scope and arguments for rollback. Do not interrupt active analysis.

For a request including the CLI, use `--install cli` and add `--upgrade` for an explicitly requested upgrade. Otherwise run the same helper with no options to prepare packages without changing the CLI or an IDE. Read `bundle` and `mcpServers.grai` from the returned JSON. Keep the executable and `grai.jar` together. Use the absolute executable path and individual arguments.

- **Claude Code**. Prefer the GRAI plugin when the JSON result has `claude_code_marketplace`. It adds `/grai:` skills and the `grai-worker` agent limited to two GRAI tools. Check `claude plugin marketplace list` and `claude mcp get grai` first. If a user-scope `grai` server exists, ask before removing it with `claude mcp remove --scope user grai`, because two GRAI servers issue separate assignments. Add the marketplace with `claude plugin marketplace add "<claude_code_marketplace>"` and install with `claude plugin install grai@grai-local`, then ask the user to fully quit and restart Claude Code. The installed CLI lists these commands, but this setup is checked only as a package, not end to end. Without `claude_code_marketplace`, or if the user prefers graph tools without skills, register the returned command with `claude mcp add --scope user --transport stdio grai -- "<command>" serve --interactive --multi --threads 5 --setup --watch`. For an approved upgrade of a verified user-scope entry, remove only that entry first. Verify scope, command and connection with `claude mcp get grai`. On failure, restore the saved trusted entry if safe.
- **Claude Desktop**. Provide the absolute `bundle` path. In Settings → Desktop app → Extensions → Manage → Advanced settings → Install Extension, select `grai.mcpb`. The user reviews and enables this unsigned local extension. Report it as ready until the host confirms installation.
- **Cursor and other MCP editors**. For Cursor configurations using `~/.cursor/mcp.json`, merge only the returned `mcpServers.grai` entry. Otherwise use the editor's documented user-level stdio format. If that format is unclear, provide the entry for manual setup. Preserve malformed or conflicting configurations.

## Verification

GRAI 0.4.0 exposes 18 tools in interactive multi-project mode. Check the live inventory for `grai_test_plan` and `grai_test_record` before promising test selection or reuse. Check whether `grai_tasks` advertises `group_by` before using file assignments. Only call the read-only `index_status` with `{}` for the connection check. A fresh server returns `selected: false`. Keep existing selections intact. Distinguish the helper's isolated test from a verified connection in the running app. Compare the connected version with the installed one. If they differ or the old connection reports `Invalid receipt` or a missing `grai.jar`, restart the client before checking `$grai:setup` or `index_status` again. Preserve all existing state.

When relevant, explain how to start later. In Codex, `$grai:analyze` finds the current Git checkout. From a linked worktree, offer the primary checkout first and wait for the user to choose. Use `$grai:analyze /absolute/path` for an exact directory. The team can share Markdown in `.grai/src/` and matching verification files in `.grai/evidence/` through Git. Use `$grai:locate` to find where to edit a behavior. Each checkout keeps a private database under `~/.grai/db/`. The server can keep five approved projects open. Use `grai_projects` to identify the intended project before analysis. In Claude Code with the plugin, use `/grai:analyze` and `/grai:enrich`. In Claude Desktop, request `grai_analyze`. Descriptions use the current assistant session and need a model that `index_status.worker_policy` allows. File assignments send whole Java or TypeScript files, comments included, to its model in parts of up to 3,000 lines and 32 KiB. The first run describes at most 100 declarations. GRAI then returns an estimate and the assistant asks before continuing. In Codex, `$grai:enrich` resumes pending descriptions. For a local graph request structure only or use `grai analyze` in a Git checkout.

## Anti-Patterns

During installation and verification, never run project code, edit a project, bypass native approval, request model keys, start analysis, fetch description tasks or submit generated text. Keep credentials and unrelated configuration out of the response.
