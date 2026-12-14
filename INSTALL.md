# Install GRAI on macOS

Choose [guided installation](#guided-installation) for a local AI agent with shell access or [build from source](#build-from-source) and follow the steps for your client. Each installation works across projects. GRAI needs no account or API key of its own.

| Client | Install | Start analysis in chat |
| --- | --- | --- |
| [Codex](#codex) | Local plugin marketplace | `$grai:analyze` |
| [Claude Desktop](#claude-desktop) | Local `.mcpb` extension | Ask Claude to run `grai_analyze` |
| [Claude Code](#claude-code) | User-scoped stdio MCP server | Ask Claude to run `grai_analyze` |
| [Cursor and other MCP editors](#cursor-and-other-mcp-editors) | User-level stdio MCP entry | Ask the agent to run `grai_analyze` |

## Prerequisites

- **Runtime** — macOS, a full JDK 21+ and a build for your Mac's CPU architecture. Local checks used Apple Silicon. Check the JDK the server will use with `/usr/libexec/java_home --exec javac -version`.
- **First build** — Git, Apple command line tools, Maven, Rust 1.91+ with Cargo and Python 3.10+. The build downloads dependencies unless already cached. If `JAVA_HOME` is set for Maven, it must point to a compatible JDK.
- **Codex** — a CLI with `codex plugin add` and `codex plugin marketplace add` in the same profile as your app. The installation checks used Codex CLI 0.173.0.

If you already have a trusted, compatible `grai-codex.zip` or `grai.mcpb`, go directly to your client's section. The repository contains source code. GitHub's **Download ZIP** contains the source tree and cannot be installed as either package.

## Guided installation

The standalone [grai-install skill](.agents/skills/grai-install/SKILL.md) works before the GRAI plugin is installed. In a Codex chat outside this repository, first use the [built-in skill installer](https://developers.openai.com/codex/skills/).

```text
$skill-installer Install https://github.com/gaterook/grai/tree/main/.agents/skills/grai-install
```

On the next turn, send the following message. Restart Codex if the skill has not appeared.

```text
$grai-install Install GRAI in Codex and verify it.
```

If you have the repository open, Codex can discover `.agents/skills/grai-install` directly. In another local AI IDE, point the agent to the skill file in this checkout. For example, ask “Use `.agents/skills/grai-install/SKILL.md` to install GRAI in Claude Code for my user account.” Specify the client you want to change.

The helper builds the [pinned 0.2.1 sources](https://github.com/gaterook/grai/commit/c6151a33785838323507b9130765270e23573f11) in a temporary checkout. It keeps the output in `~/.local/share/grai/0.2.1/` and checks local file hashes before reuse. The skill uses the paths it returns to register the selected client. Keep that directory in place. Claude Desktop still requires you to install the bundle through Settings.

To check prerequisites from a clone without installing, run `python3 -I .agents/skills/grai-install/scripts/prepare.py --check`. Without `--check`, the helper prepares the packages and prints their locations and MCP configuration as JSON. The helper alone leaves client settings unchanged.

## Build from source

Run these commands in Terminal. If you already have the checkout, run only `./build.sh` from its root.

```sh
git clone https://github.com/gaterook/grai.git
cd grai
./build.sh
```

The script runs the Java and Rust tests, then creates both desktop packages. It accepts no target repository argument. Keep `target/grai` and `target/grai.jar` together when trying the [CLI example](README.md#try-the-cli-on-the-shop-example). Run `python3 package.py` to repackage a current build.

## Codex

From the GRAI checkout, extract the [local marketplace](https://developers.openai.com/plugins/build/plugins#add-a-marketplace-from-the-cli) to a persistent folder. If you received a standalone archive, substitute its path for `dist/grai-codex.zip`. For existing installations see [upgrade and removal](#upgrade-and-removal) first.

```sh
mkdir -p "$HOME/.local/share"
ditto -x -k dist/grai-codex.zip "$HOME/.local/share"
codex plugin marketplace add "$HOME/.local/share/grai-local"
codex plugin add grai@grai-local
codex plugin list --marketplace grai-local
```

Look for `grai@grai-local` with `installed, enabled`. Keep the extracted `grai-local` folder. You can move the original source checkout after this installation. For a development installation you can register `"$PWD/dist/codex"` instead of extracting the ZIP. In that case keep the checkout in place.

Start a new chat in the project you want to analyze. Send the commands as chat messages.

| Goal | Message |
| --- | --- |
| Check the current selection | `$grai:setup` |
| Index the Git checkout containing the current directory | `$grai:analyze` |
| Select an exact directory or switch projects | `$grai:analyze /absolute/path/to/project` |
| Open the native chooser | `$grai:analyze Let me choose the folder in macOS.` |
| Explore the shop example after selecting it | `$grai:explore Who calls shop.Checkout#reserve(int)? Show the source locations.` |
| Stop watching in this server | `$grai:analyze Close the active project.` |

For example, a chat in `/projects/shop/src/main/java` selects `/projects/shop` if that is the nearest Git checkout. If the current directory is outside Git, specify a path or request the chooser. GRAI never searches child repositories to choose one.

## Claude Desktop

1. Open **Settings → Desktop app → Extensions → Manage → Advanced settings → Install Extension**. Older layouts start at **Settings → Extensions**. See [Claude's local extension guide](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop).
2. Select `dist/grai.mcpb` from a manual build or the `bundle` path returned by the skill. Review and enable the unsigned local extension. Managed installations may restrict it.
3. In a new chat ask “Run `index_status` for GRAI.” A fresh server should report `selected: false`.
4. Ask “Run `grai_analyze` for the current repository.” If the host has no workspace, ask to choose a folder in macOS or provide an absolute path. Review the folder before approving.

## Claude Code

For a manual installation, first extract `dist/grai-codex.zip` with the two shell commands below. This archive includes the standalone MCP runtime. You do not need Codex. Skip extraction if the same build is already there.

```sh
mkdir -p "$HOME/.local/share"
ditto -x -k dist/grai-codex.zip "$HOME/.local/share"
```

Register the executable at [user scope](https://code.claude.com/docs/en/mcp#user-scope). For a skill-prepared installation use the returned `mcpServers.grai.command` as the executable path.

```sh
binary="$HOME/.local/share/grai-local/plugins/grai/server/grai"
claude mcp add --scope user --transport stdio grai -- "$binary" serve --interactive --threads 5 --setup --watch
claude mcp get grai
```

Confirm that the server is connected at user scope. Ask Claude to run `grai_analyze` for your current Git repository.

## Cursor and other MCP editors

Run `python3 -I .agents/skills/grai-install/scripts/prepare.py` from a clone, or use the JSON returned by the installation skill. Copy only the `grai` entry inside `mcpServers` to the editor's user settings. For [Cursor](https://cursor.com/docs/context/mcp), merge it under `mcpServers` in `~/.cursor/mcp.json`. Preserve other servers. For an editor with a different settings format, use the returned absolute executable as the stdio command and the individual `args` as its arguments.

Reload the client, verify that `index_status` is available and ask the agent to run `grai_analyze` when ready. The `$grai:…` skills belong to the Codex plugin.

## Upgrade and removal

Close active sessions before replacing a build. Keep the previous packages until the new ones work. Removing a plugin leaves project maps on disk.

- **Codex** — run the following commands, then repeat either installation path to upgrade. For a manual upgrade, move your old `grai-local` directory aside before extracting a new archive. Check whether another client still uses it.
- **Claude Desktop** — remove the old extension in Settings, then select the new `.mcpb` to upgrade.
- **Claude Code** — run `claude mcp remove --scope user grai`. Use the new executable path to register again.
- **Other editors** — remove or replace only the `grai` server entry. Keep runtime files used by any other client.

```sh
codex plugin remove grai@grai-local
codex plugin marketplace remove grai-local
```

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No `$grai:analyze` in Codex | Check `codex plugin list --marketplace grai-local` in the app's profile. Installing only `grai-install` prepares the installer skill. Run the installation skill and open a new chat. |
| No marketplace found | Check `codex plugin marketplace list`. The marketplace directory must contain `.agents/plugins/marketplace.json`. Register the generated marketplace directory. |
| Java worker fails to start | Check `/usr/libexec/java_home --exec javac -version` and confirm that `grai.jar` is next to the executable. |
| A client selects the wrong folder | Check `index_status` and request `grai_analyze` with an explicit absolute path. A failed switch keeps the previous project active. |
| The helper reports a modified installation | Inspect the reported directory, preserve local changes and move it aside before rebuilding. |

## What happens on first use

Both packages start `grai serve --interactive --threads 5 --setup --watch`. A new server has no active project. Installation alone triggers no indexing, folder selection or monitoring. An unbound `index_status` works before any project is selected.

The assistant calls `grai_analyze` with `{"confirm":true,"workspace":"/current/chat/directory"}` to discover a checkout, `{"confirm":true,"choose_folder":true}` for a folder chooser, or `{"confirm":true,"path":"/absolute/path/to/project"}` for a specific directory. When the host supports MCP roots, a call without a selector can discover a single local workspace. Review the path in macOS and approve only the intended directory. Source snippets and search results can reach the host's model. Choose a project you are allowed to share. Exclude sensitive paths with `.graiignore` before indexing. Keep generated `.grai/` data out of version control.

After approval, up to five workers index the selected project. GRAI writes Markdown maps under `.grai/src/` and project-wide files such as `.grai/_index.grai` and `.grai/index.db` at the root of `.grai/`. For example, `src/main/java/Shop.java` maps to `.grai/src/src/main/java/Shop.java.grai`. Open the maps as Markdown.

One server has one active project. Chats sharing that server can see the same selection. Opening another workspace does not automatically switch projects. Check the full `project_path` in `index_status`. Interactive graph queries and `grai_close` require the current `project_id`. The assistant obtains it from the analysis result or status. After switching, discard previous IDs, source evidence and cursors. If a request times out or a dialog is canceled, check status before retrying.

While connected, GRAI checks saved changes on disk, including uncommitted edits, roughly every five seconds. A refresh also takes analysis time. Unsaved editor buffers are invisible. For a manual refresh, ask the assistant to run `grai_index` with the verified `project_id` and `confirm: true`. Changes to ignore rules or revocation of the watch grant require renewed selection through `grai_analyze`. Require tool approval in the host for additional control over writes. Verify important results against current source.

### Stop automatic updates

Ask for `grai_close` to detach from the active project in this server without deleting its index. Other server processes can still watch the same folder. To stop all activity, disconnect the project in each active host or disable the integrations. Server sessions start unbound even when an approval and integrity receipt exists in `~/.local/state/grai/`.

For a final synchronization that also revokes the project's stored watch grant, run the command below from a built GRAI checkout with the same local account as the desktop client. For a guided installation, substitute the executable path returned by the helper for `target/grai`. Confirm that the result includes `"watching": false`.

```sh
target/grai index --repo /absolute/path/to/project
```

Another approved `grai_analyze` in a watch-enabled installation enables automatic updates again. For a fixed read-only integration launch `grai serve --repo <absolute-project-path>` without write flags.

## Verify locally

The smoke test builds both distributions under `target/` and checks the initial unbound state. It uses temporary projects in isolated profiles for indexing, Markdown placement, verified source access, switching and refresh checks. Automated analysis uses explicitly allowed test roots to avoid native prompts. The test uses no model and leaves the existing installation and `dist/` alone.

```sh
python3 packaging/check.py --codex
```

The default bundle test extracts the archive and starts the server using the manifest settings. For [official MCPB](https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md) extraction and schema validation as well, install the optional test CLI under the ignored build directory.

```sh
npm --cache "$PWD/target/npm-cache" install --prefix target/package-check \
  --no-save --ignore-scripts --no-audit --no-fund @anthropic-ai/mcpb@2.1.2
python3 packaging/check.py --codex --mcpb target/package-check/node_modules/.bin/mcpb
```

Omit `--codex` to test only the Claude bundle. The checks cover the Codex CLI and app-server protocol and the Claude extension payload. They do not automate native dialogs, test enterprise policies or exercise a model's wording of consent.
