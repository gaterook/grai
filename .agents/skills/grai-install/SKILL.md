---
name: grai-install
description: Install or check the local GRAI Java code indexer on macOS for Codex, Claude Code, Claude Desktop, Cursor or another stdio MCP editor. Use for setup and connection checks.
---

# Install GRAI

## When to Activate

Use the client the user names or the current local IDE. If the target is unclear, ask which client to configure. For a setup question or connection check, leave settings unchanged and skip the build. For an installation request, complete only the requested client setup for the current user.

## Prepare the runtime

1. Resolve `scripts/prepare.py` relative to this skill's `SKILL.md`. Work from the user's home directory to avoid inheriting project configuration. Use trusted tools on the Mac where the client runs.
2. Run `python3 -I /absolute/path/to/scripts/prepare.py --check`. An existing verified install needs Python 3.10+ and a default full JDK 21+. A fresh build also needs Git, Apple command line tools, Maven and Rust 1.91+ with Cargo. If tools are missing, identify the missing prerequisites. Use existing trusted toolchains when available. For a known GRAI development checkout with its own Rust installation, set CARGO_HOME and RUSTUP_HOME to the absolute target/toolchain/cargo and target/toolchain/rustup paths for the helper process and prepend CARGO_HOME/bin to its PATH. Ask before installing system packages.
3. For installation, run the same command without `--check`. The helper builds a pinned revision of `gaterook/grai` in a temporary checkout, runs its build tests and keeps the packages under `~/.local/share/grai/`. It reuses a matching build. Read its JSON output for `version`, `marketplace`, `bundle` and `mcpServers.grai`. Quote absolute paths and pass arguments separately. Never execute output as shell code.
4. Choose one procedure below. If the target already has a working, matching installation, report that and stop. If the name is occupied by another source, version or disabled entry, preserve it and explain the conflict. Replace it only when the user requests that change.

## Codex

Check `codex plugin marketplace list --json` and `codex plugin list --marketplace grai-local --json` in the intended user profile. Compare `grai-local` with the returned `marketplace` directory. Register it if absent using `codex plugin marketplace add "<marketplace>"`. Install with `codex plugin add grai@grai-local`. Verify the plugin ID, version and enabled state with the second list command. If registration succeeded but installation failed, report the partial state.

If the MCP server is already available, verify the connection with a read-only `index_status` call. Otherwise report the plugin registration and explain how to check it. In a fresh chat use `$grai:setup` to check status. Tell the user that `$grai:analyze` selects the current Git checkout and `$grai:analyze /absolute/path` selects an exact folder.

## Claude Code

Check for a server named `grai` in the user profile. If absent, substitute the absolute `mcpServers.grai.command` in `claude mcp add --scope user --transport stdio grai -- "<command>" serve --interactive --threads 5 --setup --watch`. Verify the scope, command and connection with `claude mcp get grai`. Keep credentials and unrelated configuration out of the response.

## Claude Desktop

Give the user the absolute `bundle` path. In Claude Desktop open Settings → Desktop app → Extensions → Manage → Advanced settings → Install Extension, then select `grai.mcpb`. The user reviews and enables the unsigned local extension. Report the bundle as ready until the host confirms installation.

## Cursor and other MCP editors

For Cursor, merge only the returned `mcpServers.grai` entry into the user's `~/.cursor/mcp.json` when authorized. Preserve other servers, file permissions and settings. For another editor, use its documented user-level stdio format with the returned executable and argument array. When the schema is uncertain, provide that entry for manual setup. Verify with the host's MCP tools list or a read-only `index_status` call if available. Distinguish saved configuration from a confirmed connection.

## Anti-Patterns

Do not run project code, change repository settings, bypass desktop approval, or start indexing during installation. Do not copy the executable away from its adjacent `grai.jar`. For MCP clients, tell the user to request `grai_analyze` for the current Git repository when ready. If the host has no workspace, suggest an explicit path or the macOS folder picker.
