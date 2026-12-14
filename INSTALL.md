# Install GRAI locally

These packages target macOS and the CPU architecture of the build. Use a full JDK 21 or newer. Check the JDK selected by the macOS launcher with `/usr/libexec/java_home --exec javac -version`. The Rust server and its Java analyzer run locally over standard input and output. Installation requires no GRAI account or API key.

## Install once, choose the project in chat

With the ready-made `grai-codex.zip` or `grai.mcpb` you can skip the build and go directly to the client installation. For a local [build from source](README.md), run the following command from the GRAI repository root.

```sh
./build.sh
```

If you already built the current `target/grai` and `target/grai.jar`, `python3 package.py` repackages them. Neither package stores a selected project. Keep the local builds private. Keep the Codex marketplace directory in place while it is registered.

### Upgrading from an earlier build

Replace the cached plugin and server together to pick up the new analysis skill and workspace argument. Close sessions using the old server. For an existing Codex installation remove the cached plugin and marketplace, then follow the Codex installation steps below. For Claude Desktop remove the old extension in settings and install the new bundle. Existing project maps remain on disk. Subsequent project changes only require a chat command.

```sh
codex plugin remove grai@grai-local
codex plugin marketplace remove grai-local
```

## Codex

Use a Codex CLI with [local plugin marketplace support](https://developers.openai.com/plugins/build/plugins#add-a-marketplace-from-the-cli), sharing the same Codex profile as the app.

From the folder containing `grai-codex.zip`, extract the marketplace into a permanent local directory. The extracted files are independent of the source checkout.

```sh
ditto -x -k grai-codex.zip "$HOME/.local/share"
codex plugin marketplace add "$HOME/.local/share/grai-local"
codex plugin add grai@grai-local
```

For a development installation, you can instead register the unpacked build directly from the source checkout.

```sh
codex plugin marketplace add "$PWD/dist/codex"
codex plugin add grai@grai-local
```

Start a new conversation. The [onboarding skill](https://developers.openai.com/plugins/build/plugins#add-an-onboarding-skill) checks status. Use the following commands in chat.

| Goal | Message |
| --- | --- |
| Show the current selection | `$grai:setup` |
| Index the Git repository containing the current directory | `$grai:analyze` |
| Analyze a particular project or switch projects | `$grai:analyze /absolute/path/to/project` |
| Choose a folder locally | `$grai:analyze Let me choose the folder in macOS.` |
| Explore the shop example after selecting it | `$grai:explore Who calls shop.Checkout#reserve(int)? Show the source locations.` |
| Stop watching in this server | `$grai:analyze Close the active project.` |

With no path, the skill reads the chat's current directory and the server checks for a Git working tree there or in its parents. For example, running it from `/projects/shop/src/main/java` selects `/projects/shop` if that is the nearest Git checkout. Check the proposed directory in macOS. When the current folder is outside Git, specify an exact folder or request the picker. The server never scans child repositories to choose one for you.

## Claude Desktop

1. Open **Settings → Desktop app → Extensions → Manage → Advanced settings → Install Extension**. See [Claude's instructions for local extensions](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop).
2. Select `dist/grai.mcpb`. Review the unsigned local extension and enable it. There is no project setting to fill in. A managed workspace may restrict unsigned extensions.
3. In chat, ask “Run `grai_analyze` and let me choose the project folder.” Alternatively, ask “Run `grai_analyze` for `/absolute/path/to/project`.” These are tool requests in ordinary chat. Claude Desktop does not require the Codex skills.
4. Ask a question such as “Use GRAI to show the entry points and tests for this project.” To switch folders, ask for `grai_analyze` again. To disconnect, ask for `grai_close`.

## What happens on first use

Both packages start `grai serve --interactive --threads 5 --setup --watch`. A new server has no active project. Installation alone triggers no indexing, folder selection or monitoring. An unbound `index_status` works before any project is selected.

The assistant calls `grai_analyze` with `{"confirm":true,"workspace":"/current/chat/directory"}` to discover a checkout, `{"confirm":true,"choose_folder":true}` for a folder chooser, or `{"confirm":true,"path":"/absolute/path/to/project"}` for a specific directory. When the host supports MCP roots, a call without a selector can discover a single local workspace. Review the path in macOS and approve only the intended directory. Source snippets and search results can reach the host's model. Choose a project you are allowed to share. Exclude sensitive paths with `.graiignore` before indexing. Keep generated `.grai/` data out of version control.

After approval, up to five workers index the selected project. GRAI writes Markdown maps under `.grai/src/` and project-wide files such as `.grai/_index.grai` and `.grai/index.db` at the root of `.grai/`. For example, `src/main/java/Shop.java` maps to `.grai/src/src/main/java/Shop.java.grai`. Open the maps as Markdown.

One server has one active project. Chats sharing that server can see the same selection. Opening another workspace does not automatically switch projects. Check the full `project_path` in `index_status`. Interactive graph queries and `grai_close` require the current `project_id`. The assistant obtains it from the analysis result or status. After switching, discard previous IDs, source evidence and cursors. If a request times out or a dialog is canceled, check status before retrying.

While connected, GRAI checks saved changes on disk, including uncommitted edits, roughly every five seconds. A refresh also takes analysis time. Unsaved editor buffers are invisible. For a manual refresh, ask the assistant to run `grai_index` with the verified `project_id` and `confirm: true`. Changes to ignore rules or revocation of the watch grant require renewed selection through `grai_analyze`. Require tool approval in the host for additional control over writes. Verify important results against current source.

### Stop automatic updates

Ask for `grai_close` to detach from the active project in this server without deleting its index. Other server processes can still watch the same folder. To stop all activity, disconnect the project in each active host or disable the integrations. Server sessions start unbound even when an approval and integrity receipt exists in `~/.local/state/grai/`.

For a final synchronization that also revokes the project's stored watch grant, run the command below with the same local account as the desktop client. Confirm that the result includes `"watching": false`.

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
