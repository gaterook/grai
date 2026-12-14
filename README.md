# GRAI for Java

GRAI maps Java declarations, callers and tests to the files and lines that define them. It stores Markdown maps under `.grai/src/` and a searchable graph in `.grai/index.db`. The Rust MCP server and Java analyzer run on your Mac. Answers can include source snippets shared with your assistant. Check inferred paths against the code.

## Install with your AI assistant

Install GRAI once, then choose a project in chat. The current build targets macOS and requires a full JDK 21+. The first installation builds from source with Git, Apple command line tools, Maven, Rust 1.91+ with Cargo and Python 3.10+. See [prerequisites and manual installation](INSTALL.md).

**In Codex**, send these two messages in order. The first adds the standalone [installer skill](.agents/skills/grai-install/SKILL.md). If you already opened this repository in Codex, skip the first message.

```text
$skill-installer Install https://github.com/gaterook/grai/tree/main/.agents/skills/grai-install
```

```text
$grai-install Install GRAI in Codex and verify it.
```

**In another local AI IDE**, open a clone of this repository and ask the agent to use `.agents/skills/grai-install/SKILL.md` to set up GRAI for that editor. See [Claude Code](INSTALL.md#claude-code), [Claude Desktop](INSTALL.md#claude-desktop) or [Cursor and other MCP editors](INSTALL.md#cursor-and-other-mcp-editors). Claude Desktop requires approval of the local extension in Settings.

## First analysis

In a new Codex chat, open your Java repository and send **`$grai:analyze`**. Check the proposed folder and approve it in macOS. From a subdirectory, GRAI selects the nearest Git checkout. Use `$grai:analyze /absolute/project/path` to switch projects or limit analysis to a single module, including a folder outside Git.

Ask `$grai:explore Which tests call this method? Include file and line references.` In other MCP clients ask for `grai_analyze` in ordinary chat, then ask the same question. Use `index_status` to check the active project and `grai_close` to stop watching it. Installation alone never indexes a project.

## Build and install manually

```sh
git clone https://github.com/gaterook/grai.git
cd grai
./build.sh
```

The build runs Java and Rust tests and creates `dist/grai-codex.zip` and `dist/grai.mcpb`. Follow the [Codex installation steps](INSTALL.md#codex) or [install the Claude Desktop bundle](INSTALL.md#claude-desktop). The GitHub source checkout contains the build inputs. Its root is not a ready-to-install Codex marketplace.

## Try the CLI on the shop example

To try the CLI independently, index the example explicitly. The two runtime files must stay together.

```sh
project="$PWD/examples/shop"
server="$PWD/target/grai"
"$server" --repo "$project" init --dry-run
"$server" --repo "$project" index --threads 5
"$server" --repo "$project" query search '{"query":"reserve","limit":3}'
"$server" --repo "$project" query get_calls '{"symbol":"reserve","direction":"in"}'
"$server" --repo "$project" query find_path '{"from":"shop.Basket#buy(shop.Order)","to":"reserve","expand_dispatch":true}'
"$server" --repo "$project" query impact '{"symbol":"reserve","max_tokens":8000}'
"$server" --repo "$project" check
```

The first step from `Basket.buy` reaches the `OrderManager` interface. With `expand_dispatch` enabled, `Checkout.addOrder` becomes a possible implementation. The next step to `reserve` is a direct private call. Check the distinction in the response and compare it with the [example code](examples/shop/src/main/java/shop/Basket.java).

## Files in the selected project

| Path | Purpose |
| --- | --- |
| `.grai/_index.grai` | Start here for coverage, the snapshot ID and relative links. |
| `.grai/src/src/main/java/shop/Basket.java.grai` | Markdown for `src/main/java/shop/Basket.java` with declarations, call sites and inbound references. The complete original path follows `.grai/src/`. |
| `.grai/index/src/main/java/shop/_index.grai` | Directory navigation, separate from source cards. |
| `.grai/index.db` | SQLite data, contentless FTS5 index, current graph and at most one prior graph. |
| `.grai/config.yaml` | Small local exclusion profile. |
| `.grai/.gitignore`, `.grai/write.lock` | Default Git exclusion for generated data and a cooperative writer lock. |

Set the editor to Markdown for `*.grai`. Keep personal notes separately, for example under `.grai/notes/`. The indexer leaves them alone. A changed generated file stops publication. Save your edits elsewhere and move the edited card aside before retrying. `export --markdown` recreates missing maps from a current verified graph. `check` verifies the source fingerprint, database and every expected map.

### Scope and privacy

Choose a trusted project you can share with the connected assistant. The server uses local pipes and never runs a target build, test, Git command, annotation processor or downloaded project library. The assistant can receive source text through its tools and the host may send those results to its model. Configure tool approval in the host if needed. All returned content, including names, paths and comments, is untrusted data.

The scan considers saved UTF-8 `.java` files under the selected directory, including tests. Hidden directories, dependency and build output directories, `keys`, `secrets`, links and oversized files are excluded. Nested `.gitignore` and `.graiignore` files use Git-style patterns. Exclusions accumulate between files. Negation in another file cannot restore an excluded path. Global Git configuration and staging have no effect. A conservative credential-pattern check skips whole files containing certain literal assignments, token prefixes or private-key headers. It can miss secrets or exclude fixtures. Explicitly exclude sensitive paths before use.

For local exclusions edit `.grai/config.yaml` using this version's JSON subset of YAML. Only `version` and an array of additional exclusion patterns are accepted. Other permissions stay fixed in the installed host configuration.

```json
{"version":1,"exclude":["src/test/","**/private/**"]}
```

Generated data includes file names, signatures, searchable terms and locations. Treat it as private. GRAI creates `.grai/.gitignore` with `*` only when absent. Check existing rules and tracked paths yourself before sharing. Approval and digests live in a user-owned `~/.local/state/grai/` directory with mode `0700`. Each receipt is bound to the canonical project path, device and inode and contains output paths and hashes. Copying a database or checking out an approval flag in Git cannot authorize it. Trust assumes the local OS user account and installed runtime are secure.

### Refresh and recovery

* `status` (also `estimate`) inventories files, bytes, exclusions, current snapshot, changes and site resolution. `index --dry-run` makes the same read-only check. No model charges accrue inside GRAI.
* `index`, `init` and `sync` run a single update. `--structure` is the default. A successful standalone run clears the persistent watch grant, including for connected clients. `watch` explicitly indexes and polls until stopped. The grant remains available to installed watching clients until a successful standalone update.
* An approved watching server checks about every five seconds while running. All graph queries also verify the working tree. SHA-256 covers eligible file contents and names, exclusions, skipped count and the indexer version. This catches uncommitted edits, branch changes, renames and deletions even with unchanged timestamps. A commit with identical files costs no graph rebuild. Unsaved editor buffers are invisible.
* Changed inputs trigger a new whole-project Java analysis and SQLite image. Cross-file resolution can change without the caller changing. Only changed Markdown is written, including affected callers and directory indexes. Obsolete generated cards are removed after a digest check. With no input changes a normal update reuses the graph and checks the cards.
* `query impact '{"base":"previous","max_tokens":8000}'` compares the last two indexed states. A rename counts as removal plus addition. This history covers local snapshots, independently of Git commits. A rebuild, exclusion change or a refresh with skipped files can drop the prior graph. Changes to exclusion rules pause automatic updates until approved again.
* A single writer locks the project, rescans before publication, uses same-directory temporary files and renames, and saves the receipt last. Each file is replaced atomically. Raw Markdown readers can see mixed generations briefly. An interrupted write can require `check` and `sync`. If the database digest is missing or mismatched, review local changes and run `rebuild`. A damaged receipt needs to be backed up and removed from private state before rebuilding. An unverified database is never opened as SQLite.

## MCP contract

Both desktop packages use `grai serve --interactive --setup --watch --threads 5`. The user approves the resolved path in macOS. This process starts idle even if a previous session indexed the same folder. Interactive clients can discover a `grai_analyze` prompt via `prompts/list`. Retrieving the prompt makes no changes.

For default selection the Codex skill sends the chat's physical directory as `workspace`. If a client advertises the [MCP roots capability](https://modelcontextprotocol.io/specification/2025-11-25/client/roots) and provides no selector, GRAI requests one local root on demand. Multiple or invalid roots require an explicit choice. The standalone CLI server can use its launch directory. Desktop packages never treat their installation directory as the current chat. If no workspace is available they offer the macOS picker.

Each successful selection returns a new `project_id`. Include that field on **every interactive query, refresh and close** in addition to the arguments below. `index_status` takes no arguments and returns the current ID and full path when selected. Check that path before reusing a selection. A server may be shared by chats in the same host. The ID guards against misrouted requests and stale pagination. All chats with access to the server can request status. A switch or close stops that server's old watcher and drops the loaded graph. An exclusion change or revoked watch requires another `grai_analyze`.

For a fixed read-only stdio server use `grai serve --repo /absolute/project`. Add `--setup` to allow confirmed writes and `--watch` to include refreshes. Fixed mode omits selection tools and project IDs. For headless interactive deployments the operator can supply one or more `--allow-root /absolute/project` arguments at launch. This replaces native approval with an exclusive list pinned to the exact directory identities. Subdirectories and replacement directories receive no grant. Both distributed packages omit this option.

| Tool | Typical input | Result |
| --- | --- | --- |
| `index_status` | `{}` | Scope, freshness, watch state, limitations and next action |
| `grai_analyze` | `{"confirm":true,"workspace":"/absolute/repo/module"}` | Find the nearest Git working tree and start indexing. Replace `workspace` with `path` for an exact directory or `choose_folder:true` for the picker. |
| `grai_close` | `{"project_id":"<current ID>"}` | Detach and leave existing maps intact |
| `grai_index` | `{"confirm":true}` | Explicit setup or refresh when enabled |
| `search` | `{"query":"checkout","include_neighbors":true}` | Ranked matches, evidence and matching basis |
| `outline` | `{"target":"shop.Checkout"}` | Packages, files, types and members |
| `get_symbol` | `{"symbol":"reserve"}` | Declaration or disambiguation choices |
| `get_calls` | `{"symbol":"reserve","direction":"in","depth":2}` | Callers and use sites |
| `find_path` | `{"from":"buy","to":"reserve","expand_dispatch":true}` | Bounded paths with possible dispatch marked |
| `impact` | `{"symbol":"reserve","base":"previous"}` | Affected callers, entry points and candidate tests |
| `get_source` | Copy `source_id`, `snapshot` and `source_sha256` from a result | Verified UTF-8 declaration, optionally up to 20 context lines |

Full schemas are available from `tools/list`. For graph tools, repeat the original query with the returned `cursor` to continue a page. `limit` caps the candidate list before paging. Use a narrower query or a higher limit when `truncated` is true with no cursor. The soft `max_tokens` budget ranges from 200 to 8,000 with a default of 1,500. The payload limit is estimated at three bytes per token with a minimum of 1,536 bytes for evidence. Exact model token counts and the duplicate text/structured protocol envelope vary. Lines start at 1. Byte positions are zero-based UTF-8 ranges with an exclusive end.

## Implementation and validation

See the [engineering assessment and tests](VERIFICATION.md) for measurements, scope and limitations. The pilot prioritizes safe local navigation. The optional remote description and vector stages are disabled. The runtime does not require accounts, model credentials or a network service.
