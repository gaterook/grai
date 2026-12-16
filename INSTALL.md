# Install GRAI on macOS

GRAI 0.5.0 indexes Java and TypeScript through a local Rust CLI and MCP server. Choose [guided installation](#guided-installation) for a local AI agent with shell access or [build from source](#build-from-source) and follow the steps for your client. Each installation works across projects. GRAI needs no account or API key of its own.

Installation leaves projects untouched. For descriptions, a normal analysis in Codex or Claude Code sends whole Java or TypeScript files, comments included, to your signed-in assistant's model and consumes host usage. The first run stops at 100 declarations and the assistant asks you before describing more. For a local graph without generated descriptions, request **structure only** or use the [CLI](#cli).

| Client | Install | Graph and locate | Descriptions | Verified |
| --- | --- | --- | --- | --- |
| [Codex](#codex) | Local plugin marketplace | `$grai:analyze` | Native small-model workers through `$grai:enrich` | Isolated app-server checks and one Luna worker through a test adapter |
| [Claude Code](#claude-code) | Local plugin marketplace | `/grai:analyze` | `grai-worker` agents on Haiku, limited to `grai_tasks` and `grai_submit`, through `/grai:enrich` | Package checks only, not end to end |
| [Claude Desktop](#claude-desktop) | Local `.mcpb` extension | Ask Claude to run `grai_analyze` | In the chat only when its model is allowed. No workers | Bundle checks only, not in the app |
| [Cursor and other MCP editors](#cursor-and-other-mcp-editors) | User-level stdio MCP entry | Ask the agent to run `grai_analyze` | Only after you add a family for host `other` | Unverified |

For [TypeScript](TYPESCRIPT.md), the package embeds the compiler and standard library. The MCP process needs Node.js 20+ on PATH or an absolute `GRAI_NODE` pointing to a trusted Node.js executable outside the project. Check `typescript_worker` in `grai doctor`. Java-only projects can use a prebuilt package without Node.js.

## Prerequisites

- **Runtime** — macOS, a full JDK 21+ and a build for your Mac's CPU architecture. Local checks used Apple Silicon. Check the JDK the server will use with `/usr/libexec/java_home --exec javac -version`.
- **First build** — Git, Apple command line tools, Maven, Rust 1.91+ with Cargo, Python 3.10+, Node.js 22.18+ and npm. The build downloads dependencies unless already cached. If `JAVA_HOME` is set for Maven, it must point to a compatible JDK.
- **Codex** — a CLI with `codex plugin add` and `codex plugin marketplace add` in the same profile as your app. The installation checks used Codex CLI 0.173.0.
- **Claude Code** — a version with `claude plugin marketplace add` and `claude plugin install`. The package checks validated the plugin with Claude Code 2.1.332.

If you already have a trusted, compatible `grai-codex.zip`, `grai-claude-code.zip` or `grai.mcpb`, go directly to your client's section. The repository contains source code. GitHub's **Download ZIP** contains the source tree and cannot be installed as any of these packages.

## Guided installation

Paste this message into the IDE where you want GRAI.

```text
Install GRAI for this IDE and my CLI using the grai-install skill from https://github.com/gaterook/grai/tree/main/.agents/skills/grai-install. Read the skill and run its installer now. Verify the connection without indexing any project.
```

The editor can fetch the [installer skill](.agents/skills/grai-install/SKILL.md) into a temporary directory and follow it immediately, even before plugin or skill discovery refreshes. If the skill is already installed, use `$grai-install Install GRAI for this IDE and my CLI and verify it.` For an upgrade, explicitly say “Upgrade my existing GRAI plugin and CLI”. The installer checks the local runtime without opening a project or contacting a model.

From a trusted checkout with prerequisites installed, one command installs the CLI and registers Codex. Repeat it to verify the installation. Use `--install cli` instead to leave IDE settings alone.

```sh
python3 -I .agents/skills/grai-install/scripts/prepare.py --install codex
```

The helper builds the [pinned sources](https://github.com/gaterook/grai/commit/da147d8282ef8ce46e7efc901f9f0e1bfac6cce7) in a temporary checkout. It keeps the output in `~/.local/share/grai/0.5.0/` and checks local file hashes before reuse. The skill uses the paths it returns to register the selected client. For an existing installation, see [upgrade and removal](#upgrade-and-removal). Keep that directory in place. Claude Desktop still requires you to install the bundle through Settings.

To check prerequisites from a clone without installing, run `python3 -I .agents/skills/grai-install/scripts/prepare.py --check`. Without options the helper prepares the packages and prints their locations and MCP configuration as JSON. It reports `claude_code_marketplace` when the pinned release includes the Claude Code plugin. With `--install cli` or `--install codex` it also creates a verified symlink under `~/.local/bin/`. If `cli_on_path` is false, use `"$HOME/.local/bin/grai"` or add that directory to your shell's PATH. Shell startup files stay untouched.

## Build from source

Run these commands in Terminal. If you already have the checkout, run only `./build.sh` from its root.

```sh
git clone https://github.com/gaterook/grai.git
cd grai
./build.sh
```

The script runs the Java and Rust tests, then creates the Codex and Claude Code marketplaces, their standalone archives and the Claude Desktop extension. It accepts no target repository argument. It builds into `target/` and copies the binary Cargo built, whatever `CARGO_TARGET_DIR` or `build.target` say, then checks that the binary reports the version in `Cargo.toml`. Keep `target/grai` and `target/grai.jar` together. Run `python3 package.py` to repackage a current build.

For [hybrid test selection](TEST_SELECTION.md), check that the connected server offers the read-only `grai_test_plan` and, with `--setup`, the confirmed `grai_test_record`. Your test runner executes the tests and supplies results. GRAI never runs project code.

## CLI

Run `grai doctor` to check the CLI and Java worker. Run `grai analyze` inside a Java or TypeScript Git checkout and then `grai search "checkout" --text`. Neither command needs a running server.

The CLI works independently of any chat client. From a manual build use `binary="$PWD/target/grai"`. After guided installation use `binary="$HOME/.local/share/grai/0.5.0/codex/plugins/grai/server/grai"`. Check the installation with `"$binary" --version` before selecting a project.

When ready, choose an exact project directory and run the commands you need. The CLI uses the supplied directory directly. The chat skills handle discovery of the nearest Git checkout.

```sh
project="/absolute/path/to/project"
"$binary" --repo "$project" estimate
"$binary" --repo "$project" index --structure --dry-run
"$binary" --repo "$project" index --structure
"$binary" --repo "$project" check
"$binary" --repo "$project" query outline '{}'
"$binary" --repo "$project" describe --limit 5
```

The first two commands preview the work. The third publishes the local index and Markdown maps. `describe` reads pending tasks and can print source excerpts. It makes no model requests. Use the [assistant workflow](#assistant-descriptions) for reviewed descriptions.

Use `sync` to refresh saved changes or `sync --staged` at the checkout root for a separate view of Git's staged contents. See [verified SCIP import](SCIP.md) to add an external Java index without running the target build. CLI refreshes keep an existing watch grant. `grai unwatch` revokes it. See [stop automatic updates](#stop-automatic-updates).

## Extract a manual package

Skip this step for guided installation. For a manual Codex installation, extract a trusted `dist/grai-codex.zip` once into a fresh, persistent directory. The archive contains both the Codex marketplace and the standalone MCP runtime. Claude Code has [its own archive](#claude-code). Substitute the path to your ZIP as needed.

```sh
packages="$HOME/.local/share/grai-manual"
mkdir -p "$packages" &&
  mkdir "$packages/0.5.0" &&
  ditto -x -k dist/grai-codex.zip "$packages/0.5.0"
```

If the version directory already exists, inspect and reuse a verified copy or choose a fresh destination. Leave older versions in place for rollback. The extracted package stays usable after moving the source checkout.

## Codex

For a manual installation, [extract the package](#extract-a-manual-package) and check the [local marketplace](https://developers.openai.com/plugins/build/plugins#add-a-marketplace-from-the-cli) in the app's profile.

```sh
codex plugin marketplace list --json
codex plugin list --marketplace grai-local --json
```

For a fresh installation with no `grai-local` entry, register the following source. If the same marketplace is already registered, skip the first command. For an existing plugin or a different source, see [upgrade and removal](#upgrade-and-removal).

```sh
codex plugin marketplace add "$HOME/.local/share/grai-manual/0.5.0/grai-local"
codex plugin add grai@grai-local
codex plugin list --marketplace grai-local --json
```

Verify `grai@grai-local` is installed and enabled at version `0.5.0`. For a development installation you can register `"$PWD/dist/codex"` instead. In that case keep the checkout in place. Use `$grai:setup` in a fresh chat to confirm that the server answers `index_status`. A new server reports `selected: false`.

Start a new chat in the project you want to analyze. Send the commands as chat messages.

| Goal | Message |
| --- | --- |
| List all open projects | `$grai:projects` |
| Check the current selection | `$grai:setup` |
| Index the Git checkout containing the current directory | `$grai:analyze` |
| Build a local graph without generating descriptions | `$grai:analyze structure only` |
| Resume pending descriptions in the selected project | `$grai:enrich` |
| Select an exact directory or switch projects | `$grai:analyze /absolute/path/to/project` |
| Open the native chooser | `$grai:analyze Let me choose the folder in macOS.` |
| Find where to change a behavior | `$grai:locate Where is the insufficient stock error raised?` |
| Explore the shop example after selecting it | `$grai:explore Who calls shop.Checkout#reserve(int)? Show the source locations.` |
| Stop watching in this server | `$grai:analyze Close the active project.` |

For example, a chat in `/projects/shop/src/main/java` selects `/projects/shop` if that is the nearest Git checkout. If the current directory is outside Git, specify a path or request the chooser. GRAI never searches child repositories to choose one.

## Claude Desktop

1. Open **Settings → Desktop app → Extensions → Manage → Advanced settings → Install Extension**. Older layouts start at **Settings → Extensions**. See [Claude's local extension guide](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop).
2. Select `dist/grai.mcpb` from a manual build or the `bundle` path returned by the skill. Review and enable the unsigned local extension. Managed installations may restrict it.
3. In a new chat ask “Run `index_status` for GRAI.” A fresh server should report `selected: false`.
4. Ask “Run `grai_analyze` for the current repository.” If the host has no workspace, ask to choose a folder in macOS or provide an absolute path. Review the folder before approving. For descriptions, use the [assistant workflow](#assistant-descriptions).

## Claude Code

The GRAI plugin adds the server, the `/grai:` skills and the `grai-worker` agent, which can call only `grai_tasks` and `grai_submit`. It is checked as a package only, not yet end to end in Claude Code. For a manual installation, extract a trusted `dist/grai-claude-code.zip` once into a fresh, persistent directory.

```sh
packages="$HOME/.local/share/grai-manual"
mkdir -p "$packages" &&
  mkdir "$packages/0.5.0-claude-code" &&
  ditto -x -k dist/grai-claude-code.zip "$packages/0.5.0-claude-code"
```

Check `claude mcp get grai` and `claude plugin marketplace list` first. If they show an earlier manual registration of GRAI, remove it, so two servers do not hand out separate assignments: `claude mcp remove --scope user grai`. Then add the marketplace and install the plugin, or use the `/plugin` menu in Claude Code.

```sh
claude plugin marketplace add "$HOME/.local/share/grai-manual/0.5.0-claude-code/grai-claude-code"
claude plugin install grai@grai-local
```

For a development installation you can add `"$PWD/dist/claude-code"` instead and keep the checkout in place. Fully quit and restart Claude Code. In a fresh session run `/grai:setup` to confirm that the server answers `index_status`, then `/grai:analyze` in your Java repository. `/grai:enrich` resumes pending descriptions. If Claude Code asks permission for the worker's tools, allow `mcp__plugin_grai_grai__grai_tasks` and `mcp__plugin_grai_grai__grai_submit` in `/permissions`. The agent uses the `haiku` alias, and the skill asks one worker for its exact model ID. GRAI accepts it only when `index_status.worker_policy` allows it, Claude Haiku 5.5 or newer by default. If an older Claude Code resolves the alias below that, the descriptions stay pending.

Without the plugin, register the executable at [user scope](https://code.claude.com/docs/en/mcp#user-scope) as a graph-only fallback. It has no skills or worker agent. For a skill-prepared installation use the returned `mcpServers.grai.command` as the executable path.

```sh
binary="$HOME/.local/share/grai-manual/0.5.0-claude-code/grai-claude-code/plugins/grai/server/grai"
claude mcp add --scope user --transport stdio grai -- "$binary" serve --interactive --multi --threads 5 --setup --watch
claude mcp get grai
```

Confirm that the server is connected at user scope. In Claude, ask for `index_status` first. Request `grai_analyze` for your current Git repository when ready.

## Cursor and other MCP editors

Run `python3 -I .agents/skills/grai-install/scripts/prepare.py` from a clone, or use the JSON returned by the installation skill. Copy only the `grai` entry inside `mcpServers` to the editor's user settings. For Cursor versions using JSON settings, merge it under `mcpServers` in `~/.cursor/mcp.json`. Preserve other servers. For an editor with a different settings format, use the returned absolute executable as the stdio command and the individual `args` as its arguments.

Reload the client, verify that `index_status` is available and ask the agent to run `grai_analyze` when ready. These clients get the graph tools, search and `locate`. Their descriptions use host `other`, which GRAI refuses until you add a family for it to the [worker policy](ENRICHMENT.md#worker-policy). The skills ship in the Codex and Claude Code plugins.

## Upgrade and removal

An installation or connection check keeps an existing version in place. Request an upgrade explicitly. For example, use `$grai-install Upgrade my existing Codex GRAI plugin to 0.5.0 and keep the previous package for rollback.` Ensure the installer skill itself is current. Its helper reports the target version with `--check`. An older helper stays pinned to its own revision.

For a guided upgrade from a managed 0.2.1, 0.3.0, 0.3.1, 0.3.2, 0.3.3, 0.3.4, 0.3.5, 0.3.6, 0.3.7 or 0.4.0 installation, use the current helper from this checkout.

```sh
python3 -I .agents/skills/grai-install/scripts/prepare.py --install codex --upgrade
```

Let existing workers finish before restarting the client. In the fresh session verify that `index_status` reports 0.5.0. Update every client that writes to a shared checkout together. In mixed projects, review the files selected by default and use `languages: [java]` in `.grai/config.yaml` to retain a Java-only index. GRAI 0.3.7 cannot read `grai-md/3` cards or import an earlier card layout written by another checkout. Approve a new analysis or run `grai sync` once to rewrite this checkout's cards. Use `$grai:enrich` to resume pending work. Direct delivery requires native workers that share the active MCP session.

The helper preserves prior version directories and checks for a modified cache, disabled plugin or unrelated CLI. It attempts to restore the existing registration on failure. When the helper returns `restart_required` and `previous_version`, fully quit and reopen Codex and reconnect any older CLI sessions. A new chat can reuse a running MCP process. Check `grai doctor` and verify the live `index_status.version`. The managed marketplace launches from the persistent version directory. Portable archives retain relative paths. Each running server holds its matching Java worker archive across cache replacement. Version 0.2.1 cannot read migrated receipts and older builds cannot read compressed snapshots. A binary rollback does not downgrade that project’s private index. Keep a backup of any descriptions you need.

After upgrading all clients that write to a checkout, run `grai sync` in that checkout or approve a new analysis. The first sync rewrites the cards this checkout published in the `grai-md/3` layout and preserves descriptions that still match the code. A card in an earlier or a newer layout from another checkout is held: sync leaves it and its evidence untouched, lists it under `held_cards` and indexes everything else. Remove an earlier-layout card with its evidence and describe its declarations again. For a newer layout, upgrade GRAI. GRAI 0.3.7 still stops the whole sync on such a card, on a card whose descriptions cite `<`, backticks or a leading `>`, and on a card with descriptions from host `other` or a model ID that contains `@`, so upgrade all writers together. Review the changes before committing them. For enriched maps, include the matching files under `.grai/evidence/` in Git alongside the cards under `.grai/src/` so collaborators can verify the descriptions after cloning.

For a manual switch, follow these steps.

1. Prepare the new version alongside the existing package. Verify its version before changing the client. Record the prior version and marketplace root, bundle or executable and arguments. Preserve those files outside the client's cache. Close active GRAI sessions before switching.
2. Change only the requested client. Preserve custom settings and unrelated plugins. If the source or ownership is unclear, inspect it before proceeding.
3. Open a fresh session, check the registered version and call `index_status` before opening a project. To roll back, use the same procedure with the saved prior package. This restores the integration. Project maps and descriptions have a separate lifecycle.

**Codex.** Confirm the current source with both list commands above. Only remove `grai-local` if it is the dedicated GRAI marketplace and no unrelated plugins use it. Removing the plugin clears its local cache. Keep the versioned source directory intact. For an approved replacement of that dedicated installation, run the commands in order and stop on any failure.

```sh
marketplace="$HOME/.local/share/grai/0.5.0/codex"
codex plugin remove grai@grai-local &&
  codex plugin marketplace remove grai-local &&
  codex plugin marketplace add "$marketplace" &&
  codex plugin add grai@grai-local
codex plugin list --marketplace grai-local --json
```

For a manual upgrade set `marketplace` to the [extracted directory](#codex) ending in `grai-local`. If a step fails, inspect the current registrations before restoring the old source. For removal alone, uninstall only the plugin and optionally its dedicated marketplace.

**CLI.** Inspect `readlink "$HOME/.local/bin/grai"`. To remove only the command, unlink that file only if it still points to the expected managed runtime. Keep any packages that are still referenced by an editor.

**Claude Desktop.** Keep the prior `.mcpb` available. Remove the old extension in Settings and install the selected bundle for an upgrade. Review and enable it locally.

**Claude Code.** To remove the plugin, run `claude plugin uninstall grai@grai-local` and, if no other plugin uses the dedicated marketplace, `claude plugin marketplace remove grai-local`. For an upgrade, remove both, then [add and install](#claude-code) the new marketplace directory and restart Claude Code. For a manual registration, after confirming a GRAI user-scope entry, remove only that entry with `claude mcp remove --scope user grai`, and for an upgrade repeat the registration with the new executable. For another editor, change only its matching `grai` entry.

Removing a client integration leaves project maps and stored receipts on disk. Keep packages used by other clients.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No `$grai:analyze` in Codex | Check `codex plugin list --marketplace grai-local` in the app's profile. Installing only `grai-install` prepares the installer skill. Run the installation skill and open a new chat. |
| No `/grai:analyze` in Claude Code | Check `claude plugin list` and restart Claude Code after installing the plugin. The marketplace directory must contain `.claude-plugin/marketplace.json`. |
| No marketplace found | Check `codex plugin marketplace list`. The marketplace directory must contain `.agents/plugins/marketplace.json`. Register the generated marketplace directory. |
| `Invalid receipt` or a missing `grai.jar` after an upgrade | Run `grai doctor`. If it reports stale cache processes or a different version from the connected client, fully quit and reopen the client and reconnect existing CLI sessions. Preserve the database, backup and receipts. If the same version still fails, inspect the private state before recovery. |
| Missing inline progress | Run `grai progress --text` in the checkout and open the resulting local file after approval. For a picker or module use the exact directory returned by the server. |
| Java worker fails to start | Check `/usr/libexec/java_home --exec javac -version` and confirm that `grai.jar` is next to the executable. |
| A client selects the wrong folder | Check `index_status` and request `grai_analyze` with an explicit absolute path. A failed switch keeps the previous project active. |
| The helper reports a modified installation | Inspect the reported directory, preserve local changes and move it aside before rebuilding. |

## What happens on first use

Every package starts `grai serve --interactive --multi --threads 5 --setup --watch`. For a custom stdio client, the shorter `grai mcp` is equivalent. Use `grai mcp --no-watch` for manual refresh. The client manages the process. No background daemon is installed. A new server has no active project. Installation alone triggers no indexing, folder selection or monitoring. An unbound `index_status` works before any project is selected.

The assistant calls `grai_analyze` with `{"confirm":true,"workspace":"/current/chat/directory"}` to discover a checkout, `{"confirm":true,"choose_folder":true}` for a folder chooser, or `{"confirm":true,"path":"/absolute/path/to/project"}` for a specific directory. When the host supports MCP roots, a call without a selector can discover a single local workspace. Review the path in macOS and approve only the intended directory. The dialog states that descriptions send whole Java or TypeScript files, comments included, and that the first run stops at 100 declarations. Search results and source snippets can reach the host model. Direct file assignments for AI descriptions send whole eligible Java or TypeScript files, comments included, to the model in parts of up to 3,000 lines and 32 KiB. A file with a longer single line is listed in `files_skipped` and is not assigned. Each worker read stays under about 60 KiB, about 20,000 tokens, within Claude Code's default `MAX_MCP_OUTPUT_TOKENS` of 25,000. Choose a project you are allowed to share. Exclude sensitive paths with `.graiignore` before indexing. When launched from a linked worktree, choose between the primary checkout and the current one. Confirm the actual branch. Review and commit the shared source maps and project policy alongside the matching code. Only a reviewed Git commit makes the descriptions part of the branch. Indexes, locks, private database files and progress pages stay local.

After approval, up to five workers index the selected project. GRAI writes Markdown maps under `.grai/src/` and the navigation index to `.grai/_index.grai`. It creates the SQLite database under `~/.grai/db/<id>/index.db`. The checkout identity determines the directory. Missing databases are rebuilt on the next approved analysis. See [local storage and Git](README.md#local-storage-and-git) for recovery and older installations. For example, `src/main/java/Shop.java` maps to `.grai/src/src/main/java/Shop.java.grai`. Open the maps as Markdown.

One server can keep five authorized projects open. Use `grai_projects` to match their physical paths and `index_status` with a `project_id` for a specific one. Without an ID, status describes the most recently opened project. Each approved path has its own SQLite database and description queue. Chats sharing that server can see the same projects. Every interactive tool except `index_status`, `grai_projects` and `grai_analyze` requires the intended ID. Close one project with `grai_close` before adding a sixth. Discard IDs, source evidence, draft batches and cursors after closing or reselecting their project. If a request times out or a dialog is canceled, check status before retrying.

While connected, GRAI checks saved changes on disk, including uncommitted edits, roughly every five seconds, and refreshes after saved edits settle for about two seconds. A refresh also takes analysis time. A failed refresh shows its cause in `index_status` and is retried after changes or after a pause that grows to ten minutes. Ask for `grai_index` to retry now. Unsaved editor buffers are invisible. For a manual refresh, ask the assistant to run `grai_index` with the verified `project_id` and `confirm: true`. Changes to ignore rules or revocation of the watch grant require renewed selection through `grai_analyze`. Require tool approval in the host for additional control over writes. Verify important results against current source.

### Assistant descriptions

The interactive server built from this checkout exposes 18 MCP tools. Use `grai_projects`, `index_status`, `grai_analyze`, `grai_index` and `grai_close` for project management. Query code with `locate`, `outline`, `search`, `get_symbol`, `get_calls`, `get_hierarchy`, `find_path`, `impact` and `get_source`. Use `grai_tasks` and `grai_submit` for descriptions. Plan tests with `grai_test_plan` and save external runner results with `grai_test_record`.

Codex normally continues from `$grai:analyze` into enrichment, and Claude Code from `/grai:analyze`. In Claude Desktop, ask “Analyze the current Java repository with GRAI, then describe pending types, methods and significant calls using grai_tasks and grai_submit. Report remaining work.” For a local graph alone, ask for structure only. The analysis result reports an `estimate` of the pending work: declarations, files, source bytes and a rough range of host tokens. The first run of each approved selection describes at most 100 declarations. Then `grai_tasks` returns `approval_required` with a fresh estimate, and the assistant asks whether to describe all, a smaller count or stop. See [estimate and approval](ENRICHMENT.md#estimate-and-approval). A direct `grai_analyze` tool call builds the graph. Creating descriptions requires the host assistant to continue.

For whole-file assignments, verify that `grai_tasks` advertises `group_by`. The assistant dispatches each file to one of up to five native workers on the newest small model that `index_status.worker_policy` allows, by default GPT Luna 6 or newer in Codex and Claude Haiku 5.5 or newer in Claude. If the host cannot confirm an allowed model, keep the queue pending. See [worker selection](ENRICHMENT.md#pick-the-checkout-and-the-drafting-model) and the [worker policy](ENRICHMENT.md#worker-policy). These requests count against host usage. GRAI makes no direct model calls. Other MCP clients declare host `other`, which needs a family in `~/.grai/workers.json`. Check `index_status.enrichment` for completed, pending, eligible and opted-out counts. `descriptions.tests` and `descriptions.bodyless` in `.grai/config.yaml` choose which declarations are offered. Verify generated descriptions against the source.

In compatible hosts, the visible analysis widget updates in place while work is pending. Status checks and submissions return data without mounting additional widgets. Use `grai progress --text` in the selected checkout for a local view. The watcher can invalidate descriptions after edits. It cannot start a new model turn. Resume with `$grai:enrich` or `/grai:enrich`, or ask Claude Desktop to finish pending GRAI descriptions for the verified project.

### Stop automatic updates

Ask for `grai_close` to detach from the active project in this server without deleting its index. Other server processes can still watch the same folder. To stop all activity, disconnect the project in each active host or disable the integrations. Server sessions start unbound even when an approval and integrity receipt exists in `~/.grai/`.

To revoke the project's stored watch grant, run the command below from a built GRAI checkout with the same local account as the desktop client. For a guided installation, substitute the executable path returned by the helper for `target/grai`. Confirm that the result includes `"revoked": true`, or `"watch_approved": false` when no grant was stored. Connected servers stop refreshing the project, and outstanding worker saves in watching servers fail. The command does not index the project.

```sh
target/grai unwatch --repo /absolute/path/to/project
```

Another approved `grai_analyze` in a watch-enabled installation enables automatic updates again. For a fixed read-only integration launch `grai serve --repo <absolute-project-path>` without write flags.

## Verify locally

The smoke test builds the distributions under `target/` and checks the initial unbound state. It uses temporary projects in isolated profiles for indexing, Markdown placement, verified source access, switching and refresh checks. Automated analysis uses explicitly allowed test roots to avoid native prompts. The test uses no model and leaves the existing installation and `dist/` alone.

```sh
python3 packaging/check.py --codex --claude-code
```

The Claude Code checks compare the plugin's files, archive and agent definition and start its server as its `.mcp.json` declares. With `--claude-code` and the `claude` CLI installed, they also run `claude plugin validate --strict` on the marketplace and the plugin. They install nothing into Claude Code. The default bundle test extracts the archive and starts the server using the manifest settings. For [official MCPB](https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md) extraction and schema validation as well, install the pinned test clients from `tests/tools/package-lock.json`. They go to the ignored `tests/tools/node_modules/`, and no install script runs. The Claude Code CLI is not among them, because its package installs its program through an install script.

```sh
npm --cache "$PWD/target/npm-cache" ci --prefix tests/tools --ignore-scripts --no-audit --no-fund
python3 packaging/check.py --codex --claude-code --mcpb tests/tools/node_modules/.bin/mcpb
```

Omit `--codex` to skip the Codex profile. The checks cover the Codex CLI and app-server protocol, the Claude Code plugin package and the Claude extension payload. They do not automate native dialogs, test enterprise policies or exercise a model's wording of consent.

`python3 tests/run.py` runs this check with every other one and uses the pinned clients when they are installed. See [engineering verification](VERIFICATION.md#reproducing-the-checks).
