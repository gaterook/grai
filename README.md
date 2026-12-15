# GRAI for Java

GRAI 0.3.7 helps Codex and Claude find Java declarations, trace callers and identify tests worth running. The **Rust MCP server** handles selection, storage, local behavior and full-text search, description jobs and validation. A local Java worker parses sources, resolves references and answers graph queries. Keep a JDK installed for navigation as well as indexing. It stores a searchable graph under `~/.grai/db/` and Markdown maps in `.grai/src/`. Your signed-in assistant can add descriptions with source references. GRAI needs no separate account or model API key.

## Install

Paste **one message** into a local AI editor with shell access on macOS.

```text
Install GRAI for this IDE and my CLI using the grai-install skill from https://github.com/gaterook/grai/tree/main/.agents/skills/grai-install. Read the skill and run its installer now. Verify the connection without indexing any project.
```

The [installer skill](.agents/skills/grai-install/SKILL.md) works from any directory. It builds a pinned revision, installs `~/.local/bin/grai` and checks the local MCP server. In Codex it also registers and verifies the plugin for your user. Claude Desktop requires a final extension approval in Settings. See [prerequisites and other clients](INSTALL.md). An existing installation requires an explicit upgrade request. Stop older GRAI watchers before switching.

In a fresh Codex chat inside a Java repository, run **`$grai:analyze`**. Use **`$grai:analyze structure only`** for a local graph without sending source to the assistant's model. Repeat with another repository path to open up to five independent local databases in one server.

From a terminal with `~/.local/bin` on `PATH`, try the following commands.

```sh
grai doctor
grai analyze
grai search "reserve" --text
```

`grai analyze` finds the Git checkout containing your current folder. `grai analyze /path/to/project` indexes an exact folder. For other clients, configure the absolute executable with the single argument `mcp`. The client starts this stdio process on demand. No service, TCP port or login token is needed.

### Build and install manually

Use macOS with a full JDK 21 or newer. Building requires Git, Apple command line tools, Maven, Rust 1.91+ with Cargo and Python 3.10+. For an existing trusted checkout, start at `./build.sh`.

```sh
git clone https://github.com/gaterook/grai.git
cd grai
./build.sh
target/grai --version
```

The build runs Java and Rust tests and creates the packages below. Follow the installation instructions for your client.

| Client | Package |
| --- | --- |
| [Codex](INSTALL.md#codex) | Install the local marketplace from `dist/grai-codex.zip`. |
| [Claude Code](INSTALL.md#claude-code) | Install the local plugin marketplace from `dist/claude-code` or `dist/grai-claude-code.zip`. |
| [Claude Desktop](INSTALL.md#claude-desktop) | Review and enable `dist/grai.mcpb` in Settings. |
| [Another MCP editor](INSTALL.md#cursor-and-other-mcp-editors) | Register the executable as a user-scoped stdio server. Keep the matching `grai.jar` beside it. |

Each host gets the same graph tools. Descriptions depend on what the host lets GRAI's workers do.

| Host | Install | Graph and locate | Descriptions | Verified |
| --- | --- | --- | --- | --- |
| Codex | Plugin | `$grai:analyze`, `$grai:locate` and the other `$grai:` skills | Native small-model workers through `$grai:enrich` | Isolated app-server checks and one Luna worker through a test adapter |
| Claude Code | Plugin | `/grai:analyze`, `/grai:locate` and the other `/grai:` skills | `grai-worker` agents on Haiku, limited to `grai_tasks` and `grai_submit`, through `/grai:enrich` | Package checks only, not end to end |
| Claude Desktop | MCPB extension | Ask for `grai_analyze`, `locate` and the graph tools | In the chat only when its model is allowed. No workers | Bundle checks only, not in the app |
| Cursor and other MCP clients | Stdio entry | All 16 tools | Only after you add a family for host `other` | Unverified |

## First analysis

Open a Codex chat in a Java repository and send **`$grai:analyze`**. Verify the folder in the macOS approval dialog. From a subdirectory the skill selects the nearest enclosing Git working tree. Outside Git, specify an exact path or request the folder picker.

**From a linked worktree**, GRAI offers the primary checkout first and shows both paths and branches before indexing. Choose the primary checkout to prepare shared maps for its branch. Choose the current worktree to include its local changes. A primary checkout may be on any branch. The CLI returns `selection_required: true` and both options. Repeat `grai analyze /absolute/chosen/path` to proceed. An explicit path always wins. A server restricted to one authorized checkout stays there.

| Codex message | What happens |
| --- | --- |
| `$grai:projects` | List open repositories, watch states and description queues. |
| `$grai:setup` | Check the active folder, watch state and pending descriptions. |
| `$grai:analyze` | Choose a checkout if needed, index it with five local workers and report an estimate, then use this Codex session to describe up to 100 pending Java types, methods and significant calls before asking for more. |
| `$grai:analyze /absolute/path/to/project` | Select that exact directory, including a single module or a project outside Git. |
| `$grai:analyze structure only` | Build the graph and maps without generating descriptions. |
| `$grai:enrich` | Resume pending descriptions after edits, interruption or a session limit. |
| `$grai:locate Where do we reject orders that exceed the available quantity?` | Locate candidate methods, related calls and tests. |
| `$grai:explore Which tests call this method? Cite files and lines.` | Follow the graph and inspect source evidence. |
| `$grai:analyze Close the active project.` | Stop watching in this server and keep the maps on disk. |

**In Claude Code** with the plugin, send `/grai:analyze` and use `/grai:enrich` to resume pending descriptions. The `/grai:` skills match the Codex messages above. **In Claude Desktop**, ask “Run `grai_analyze` for the current Git repository.” Its chat can describe pending declarations with `grai_tasks` and `grai_submit` only when its model is allowed by the [worker policy](ENRICHMENT.md#worker-policy). GRAI describes at most 100 declarations in the first run. The assistant then reports the estimate and asks you before describing more. If there is no workspace, supply a path or ask for the macOS folder picker. Ask for `index_status` to see progress and `grai_close` to disconnect.

### Follow progress

The MCP app shows two indicators. Code analysis reports scanning, compiler work, SQLite preparation and publication. AI coverage counts only verified descriptions saved by the assistant, with pending tasks, opted-out declarations and explained calls shown separately. On [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview) clients, analysis opens a progress view. A small spinner marks the active stage. An unfinished queue, a status refresh and a running file watcher do not indicate active analysis. Neither `index_status` nor `grai_submit` opens another view. If the host supports widget tool calls, the visible view checks the selected project every 12 seconds while descriptions remain pending. It pauses after 30 minutes without progress. Use **Refresh** to resume. Other clients can use the private page below. Hosts that send a progress token also receive stage notifications during each write.

For a browser view, run `grai progress --text` in the repository or `grai progress /absolute/path --text` for an explicit directory. Open the printed HTML file after indexing starts. This private page refreshes from disk while work is pending. It requires no local port. Check the update time and use `index_status` to verify freshness. A waiting queue consumes no model time.

For a measured run on 9,238 indexed Java files from Spring Framework, see [large-project verification](VERIFICATION.md#large-project-verification).

### What uses your subscription

Local indexing makes no remote model requests. The Codex and Claude Code analysis skills continue with a first [enrichment](ENRICHMENT.md) run of at most 100 declarations unless you request structure only. A direct run on a shared interactive MCP session assigns one pending Java file to each of up to five workers. The same worker reads the entire file in order, in parts of up to 3,000 lines and 32 KiB. It saves descriptions in groups of up to 25 declarations. A file with a single line over 32 KiB is listed in `files_skipped` and stays pending. The coordinator receives counts only. Completed groups survive interruptions. Use `$grai:enrich` or `/grai:enrich` to resume pending work.

**Sharing source with the host.** Direct file assignments send whole Java files, comments included, to the host model, together with code outside the pending declarations. Exclude private files before indexing. The host's usage limits and data policies apply. Workers use the newest small model that the [worker policy](ENRICHMENT.md#worker-policy) allows: by default GPT Luna 6 or newer in Codex and Claude Haiku 5.5 or newer in Claude. `index_status.worker_policy` lists the allowed families, and only your private `~/.grai/workers.json` can add more. When the host cannot confirm an allowed model, the queue stays pending. GRAI checks the model ID that the host reports at dispatch and on every save and records it as provenance. The host controls the model that actually runs.

**Estimate and approval.** Every analysis and refresh result reports `estimate` for the pending descriptions: `declarations`, `files`, `source_bytes` and `token_range`, a rough range of host tokens. The formula reads each file with pending declarations once. It adds 2,560 bytes per file for the worker rules and the read envelope and 1,536 bytes per declaration for task metadata and the written description, at 2 to 5 bytes per token. It excludes host prompts, tool definitions, reasoning and retries, so real usage can be several times higher. It is a formula, not a measurement. The first run of each approved selection assigns at most 100 declarations. Then `grai_tasks` returns `approval_required` with a fresh estimate, and the assistant asks you: all, a smaller count or stop. It repeats the request once with your count as `budget`. Assigned declarations count even when a run is cancelled or an edit releases them. A new approved selection starts again at 100. Previews and CLI `describe` are not limited.

Check `index_status.enrichment` for completed and pending declarations, the `opted_out` declarations that the [description switches](#scope-and-privacy) leave undescribed, and saved link explanations. `eligible` is completed plus pending. A watcher can invalidate descriptions when evidence changes. It cannot initiate another model turn. Resume in chat when ready. Use generated text as a search aid. Verify important claims against source, especially statements about runtime behavior.

## Find the code to change

Describe the decision in your own language. For example, ask Codex `$grai:locate Where do we refuse an order if there is not enough inventory?` or ask Claude to use GRAI to find that behavior. No Java identifiers are required.

1. The assistant checks the selected project and `index_status.description_language`. It expresses the action, condition and result in that language, with up to three short paraphrases. A short verb and object pair often helps.
2. `locate` in `behavior` mode ranks only validated AI descriptions of types and methods and explanations of individual calls. Names, variable names, source text and paths do not contribute to that ranking. For English, forms such as add, adds, added and adding count as one word, so imperative requests match third-person descriptions. The assistant reads the best matches and checks whether they explain the decision. A wrapper or a getter may point to the actual producer.
3. Each result includes the matched text, declaration, file, line and related callers, dependencies and tests where available. A matching call also identifies its line and target. An initializer block is its own edit point. A description of an anonymous class leads to the declaration that creates it, and `match_symbol` names the described class. Callers and tests that reach a method only through an interface or base method follow the direct ones with `binding` `possible_dispatch` and their `declared_target`. `get_symbol` neighbors mark them the same way. A static index cannot tell which implementation runs. The Java worker checks the exact text and call site against the current snapshot.
4. Verify the chosen method with `get_source` using its `source_id`, `source_sha256` and `snapshot`. Follow callers and inspect tests before editing. In the [shop example](examples/shop), [addOrder](examples/shop/src/main/java/shop/Checkout.java#L7) rejects an excessive quantity. [reserve](examples/shop/src/main/java/shop/Checkout.java#L14) deducts stock.
5. If the question is about location, report that evidence and stop. For a fix, reproduce the symptom, change the decision, run the relevant tests and check its impact.

For an enriched checkout with English descriptions, try this command.

```sh
grai locate "Refuse an order when inventory is insufficient" --mode behavior \
  --alternative "Reject orders above available stock" --text
```

The CLI uses the supplied language. The signed-in assistant handles translation in chat. The strict mode returns an empty list if no suitable description is available. Check `coverage` and `limitations` before inferring that code is absent. Use `--mode code` for known names, literals and routes. For example, `grai locate "Insufficient stock" --mode code --text` works on a structure-only shop index. The default mode `auto` lists exact names, full signatures, string literals and file names first, then description matches. While descriptions cover only part of the project, a strong code match can take the last slot. `strategy` is `behavior`, `code` or `mixed`, and each row names its `basis`. A code-only answer after no usable description is labeled a fallback. Use `--path-prefix` for a known module and `--limit` for one to ten candidates.

### Local behavior index

On a Mac with an installed sentence model for the description language, GRAI combines local vector similarity with matches in the prose, including distinctive words, leading actions and agreement across paraphrases. A result's `match_kind` is `semantic`, `lexical` or `hybrid`. Similarity can confuse related operations or opposite conditions. Treat descriptions as untrusted hints. Static relationships can miss runtime behavior.

After upgrading an older checkout, run `grai sync` once from the repository root. Approved writes build or reuse the local vector cache by text, language and model revision. This requires no new AI descriptions for unchanged evidence. Reads never generate missing document vectors. The private SQLite file holds up to 96 MiB of quantized vector data. No vectors enter Git. GRAI requests no model downloads. If a model is missing, the project sets `search: {vectors: false}` in `.grai/config.yaml`, or coverage is partial, matching by description text and paraphrases remains available. Check `freshness.vectors`, `coverage.vector_passages` and `coverage.passages` in a behavior result.

## Try the CLI on the shop example

Run these commands from the GRAI checkout. They index the example locally and preview pending description tasks.

```sh
project="$PWD/examples/shop"
server="$PWD/target/grai"
"$server" --repo "$project" estimate
"$server" --repo "$project" init --dry-run
"$server" --repo "$project" index --structure --threads 5
"$server" --repo "$project" query search '{"query":"reserve","limit":3}'
"$server" --repo "$project" query get_calls '{"symbol":"reserve","direction":"in"}'
"$server" --repo "$project" query find_path '{"from":"shop.Basket#buy(shop.Order)","to":"reserve","expand_dispatch":true}'
"$server" --repo "$project" query impact '{"symbol":"reserve","max_tokens":8000}'
"$server" --repo "$project" describe --limit 5
"$server" --repo "$project" check
```

[Basket.buy](examples/shop/src/main/java/shop/Basket.java) calls the `OrderManager` interface. With `expand_dispatch` enabled, `Checkout.addOrder` appears as a possible implementation. It calls `reserve` directly. A static path cannot establish which implementation ran. Missing paths can also indicate incomplete analysis. `find_path` and `get_calls` do not follow the creation of an anonymous class or a type's initializer block to the code that runs later, and `expand_dispatch` does not treat lambdas as implementations. `impact` does: it reaches the methods that create an anonymous class and the dependents of a type whose initializer block changed, with operation `CONTAINS`.

### CLI reference

Use `grai --repo /absolute/project COMMAND` or run a project command in the intended directory. The `analyze`, `locate` and `search` shortcuts discover the enclosing Git checkout. Other CLI project commands default to the current directory. Reports use JSON by default. Add `--text` for a terminal view. Local analysis accepts `--threads 1` through `--threads 32` and defaults to five.

| Command | Behavior |
| --- | --- |
| `doctor` | Check the CLI and Java worker without opening a project. |
| `analyze [path]` | Run one structural pass on an exact path or discover the nearest Git checkout. Add `--dry-run` to preview it. |
| `locate QUERY` | Use `--mode behavior` with optional repeatable `--alternative TEXT` for prose, `--mode code` for technical clues or `auto` to list exact code matches before description matches. Rank edit locations with call context, related tests and source evidence. Use `--no-tests` to exclude tests. |
| `search QUERY` | Look up code using the verified local index. |
| `mcp` | Start a multi-project stdio server. Add `--no-watch` for manual updates. |
| `estimate` | Inventory saved sources, skipped files, bytes, a rough raw token range and `descriptions`, the estimate for pending descriptions. Both exclude host prompts, tool definitions, reasoning and retries. |
| `init` or `index --structure` | Index saved Java files and create missing defaults. A [verified SCIP import](SCIP.md) can supply additional static bindings. |
| `sync [paths...]` | Refresh the working tree. Relative paths are hints. Resolution includes other files whose bindings may change. Keeps a stored watch approval. |
| `sync --staged [paths...]` | Inspect the Git index separately and return a [private staged snapshot](STAGED.md) with its own sources and maps. |
| `watch` | Index once and poll for saved changes until stopped. |
| `unwatch` | Revoke the stored watch approval. Connected servers stop automatic refreshes until a new approved selection. |
| `progress [path]` | Print the location of the private, auto-refreshing progress page without scanning the project. |
| `status` or `check` | Inspect freshness, changes and coverage, and list held cards. `check` also requires a verified current database, checks each expected map against its receipt and fails while a card is held. |
| `describe` | Preview pending tasks. Filter by `--file` or `--symbol` and request 1–25 items with `--limit`. `--tests` and `--bodyless` with `true` or `false` override the description switches for one preview. |
| `describe --submit` | Read one reviewed [JSON batch](ENRICHMENT.md) from stdin. Its `host` and `model` must pass the [worker policy](ENRICHMENT.md#worker-policy), also with `--dry-run`. GRAI never makes a billable model call and cannot meter or cap your host subscription. |
| `export --markdown` | Recreate missing maps from a current verified graph. Held cards and their evidence stay untouched. |
| `rebuild` | Reanalyze locally, dropping the previous graph and imported bindings. Revalidate descriptions present in source maps. Preserve local edits before recovery. |
| `query TOOL 'JSON'` | Run a local read-only query using the tool arguments below. |
| `serve` | Start a stdio MCP server with a fixed absolute `--repo` or interactive selection. |
| `eval SUITE` | Run an isolated Java control for `graph`, `markdown`, `describe`, `search`, `agent` or `security`. |

Use `--dry-run` with `init`, `index`, `sync`, `export --markdown`, `rebuild` or `describe --submit` to preview the operation without publishing changes.

The exit code is 0 on success, 2 for invalid arguments or input, including a worker model that the policy refuses and an invalid `~/.grai/workers.json`, 4 when a budget, size, time or memory limit is exceeded, such as the Java worker's five-minute limit, its 768 MiB response limit, heap exhaustion or a `traversal_timeout` result, 5 for an integrity problem such as a digest mismatch, an unverified database, a conflicting edit or a held card, 6 when the only held cards were written by a newer GRAI, which this build cannot read (upgrade GRAI), and 3 for any other failure, including a result that reports another error.

## Local storage and Git

Share Markdown through Git. Each checkout keeps its own SQLite database.

1. Run `$grai:analyze` on the intended branch. If `.grai/.gitignore` holds exactly `*`, an explicitly approved index or sync replaces it with rules for sharing source maps and reports `maps_sharing_enabled`. A watcher or session never does. Custom ignore rules stay intact.
2. Review `git status --short -uall -- .grai` and the generated text for private content. The shareable paths are `.grai/src/**/*.java.grai`, `.grai/evidence/**/*.java.json`, `.grai/config.yaml`, `.grai/.gitignore` and `.grai/.gitattributes`. Review the matching source changes too. Check a missing map with `git check-ignore -v -- .grai/src/path/Type.java.grai`. A repository or global ignore rule can override discovery.
3. Commit the reviewed paths with the corresponding sources and push the branch using your normal Git workflow. GRAI never stages, commits or pushes automatically. A teammate can read the Markdown immediately.
4. After cloning, run `grai analyze` or approve `$grai:analyze`. Rust rebuilds the graph and search index locally, checks each map against allowed source files, and validates declaration fingerprints, line ranges and call sites. Valid descriptions and call explanations need no new model request. Stale entries return to the queue. Claim hashes detect accidental edits. They do not authenticate the author or establish factual accuracy.

After a merge or checkout, run `grai sync` to refresh immediately. It keeps the watch approval and outstanding worker assignments. Descriptions follow identical code across branches. After a branch switch, sync keeps each description whose declaration and direct callees are unchanged and adds it to the new branch's card and evidence, so `git status` shows those files. Commit them to share the descriptions on that branch, or discard them. On the same branch a changed card is authoritative: a description removed from it by a pull or a discarded edit stays removed. The sync result counts imported cards, new or changed descriptions and such removals under `card_import`. A private pool keeps descriptions whose code changed and restores one when the same code returns on any branch. A description that explains no call also stays when the analysis first resolves calls of its code, for example once a duplicate type that left the file to the syntax scan is removed or a missing callee is added. From then on a callee change invalidates it like any other description. `grai rebuild` trusts only the cards and empties the pool. An approved watcher also detects changes to the shared maps about once a minute by comparing their file stamps. It reads and hashes the cards when a stamp changed, when a change timestamp is coarse, or at least every ten minutes. After a failed check it reads them again only when a stamp changes or a change timestamp is coarse. New exclusions require renewed approval. Each checkout remembers up to 16 approved sets of exclusions, so a watcher or session follows a return to a branch whose exclusions were approved before. A session accepts only the sets this checkout remembered when it was selected and those approved in it, so another session's approval never widens it. A CLI command approves the exclusions it runs with. GRAI marks cards and evidence `merge=union` in `.grai/.gitattributes`, so merges, rebases, cherry-picks and stash pops combine both sides without stopping. A merged card can hold both sides' lines and two trailers until `grai sync` or the watcher verifies it and rewrites the canonical files. Commit them. Only described lines have evidence, so when one branch adds, removes or renames an undescribed method next to a description that the other branch dropped with its evidence, the merged card can keep that description. Sync never imports such prose without evidence and leaves its declaration pending. When both branches described the same declaration, the current branch's description is kept, and during a rebase the upstream's. If Git still reports a conflict in a card or its evidence, for example with customized attributes or a hosting service's web merge, resolve any Java source conflict first, then run `grai sync` without editing the markers. Sync verifies the prose of both sides against their evidence and rewrites both files with every description whose declaration still matches. Stage both files and finish the merge. Modify/delete conflicts still stop Git. Apart from such prose in a merged card, sync never imports a card it cannot verify, such as one with a hand-edited line, missing or mismatched evidence, an unfinished conflict or another layout. It holds that card and its evidence untouched, keeps this checkout's descriptions of that file, lists the card under `held_cards` with a reason and a detail, and publishes the rest. `check` fails while a card is held. Every `grai sync` or `grai_index` retries held cards. The watcher retries one after the card or its evidence changes. Restore a matching card and evidence from Git history, or remove both files and run `grai sync` to regenerate them from this checkout's descriptions. When a held card imports later, this checkout keeps the descriptions the card lacks. This is the only exception to the same-branch authority above. A held card stays on disk even after its Java file is deleted. Remove both files then. Local coverage and navigation indexes are regenerated in each checkout, avoiding a shared counter conflict on every batch.

| Private user path | Purpose |
| --- | --- |
| `~/.grai/db/<id>/index.db` | SQLite graph, private sentence vectors, lexical FTS5 index, descriptions and at most one previous graph. |
| `~/.grai/db/<id>/descriptions.json` | Verified description recovery data with source-relative evidence. |
| `~/.grai/db/<id>/descriptions.log` | Hash-chained description records saved since the last full publication. |
| `~/.grai/db/<id>/pool.json` | Up to 20,000 descriptions whose code left the current snapshot, keyed by that code's fingerprint. |
| `~/.grai/<id>.json` | Publication receipt, hashes, watch approval, up to 16 approved sets of exclusions and a digest of the checked-out Git branch. |
| `~/.grai/cache/graphs/` | Java analyses shared by all checkouts of this user, keyed by content. At most 10 GB. |
| `~/.grai/db/<id>/progress.html` | Local view of the last operation and aggregate coverage. Excludes source text and project paths. |
| `~/.grai/staged/<snapshot>/` | Private Java copies for the optional [staged view](STAGED.md). |

The ID hashes the canonical path and directory identity. A different clone or replacement folder cannot inherit the original approval. Use `grai status --repo /absolute/path` to see `database_path`. A plugin upgrade leaves this directory in place.

When you open a project with `grai_analyze` or `grai analyze`, GRAI builds a missing database from permitted sources and rechecks saved descriptions. It can also repair a missing database during an approved watch. A read-only client never creates one. If an existing database fails verification, inspect local state before choosing `grai rebuild`. A rebuild revalidates the shared Markdown against a new graph and discards imported bindings. Keep the private state directory out of source control.

Upgrading from 0.2.1 rebuilds the graph independently. The earlier private receipt can authenticate existing map hashes. GRAI leaves any legacy `.grai/index.db` or sidecars untouched and never queries them. After checking the replacement, archive any known local remnants outside the checkout. If already tracked, remove them from Git's index in a reviewed change. Ignoring a tracked file alone cannot stop future merges.

### Files in the selected project

Set the editor to Markdown for `*.grai`. Each source path follows `.grai/src/` in full, retaining the original extension. A Java file at the project root also stays under the mirror.

| Path | Purpose |
| --- | --- |
| `.grai/_index.grai` | Starting point for coverage, snapshot and directory links. |
| `.grai/src/src/main/java/shop/Basket.java.grai` | Markdown for `src/main/java/shop/Basket.java`, including types, explicit methods, constructors and explained calls. |
| `.grai/evidence/src/main/java/shop/Basket.java.json` | Claim hashes, citations and provenance for the enriched card, one line per declaration. Keep this file with its matching Markdown in Git. |
| `.grai/index/src/main/java/shop/_index.grai` | Directory navigation outside the source mirror. |
| `.grai/config.yaml` | Project scope, preferred description language and which declarations are offered for descriptions. |
| `.grai/.gitignore`, `.grai/.gitattributes` | Share the project profile and per-source Markdown with LF line endings and Git's union merge. Exclude local data, conflict copies, temporary files and navigation indexes. |
| `.grai/write.lock` | Local writer lock. |

### Compact source cards

Each line of a card holds one fact, so each search hit is one declaration or one explained call:

```markdown
# `shop.Checkout` class implements [`shop.OrderManager`](OrderManager.java.grai)
Accepts orders while stock remains.
- `addOrder(Order)` — Rejects an empty or oversized order. Otherwise reserves its quantity.
  - `addOrder` -> `Checkout.reserve(int)` — Holds the requested quantity.
- `reserve(int)` — Subtracts the quantity from the available stock.
- `remaining()`

<!-- grai-md/3 3f2a9c1b7d04 -->
```

A type heading names the type, its kind and its project supertypes. The type description follows on the next line. Each constructor and method is one list item with its description. Each explained call is a nested item that names the caller, the callee and the explanation. A call inside a lambda belongs to the enclosing method, and a method reference counts as a call. Cards contain no unexplained calls or caller lists, because the source already shows them. `get_calls` returns every indexed site, field access, caller and uncertainty, up to its depth and result limits. `impact` returns the affected declarations, tests first, each with one call chain, then the dependents it could not follow. Headings name types in full. Parameter and callee types use simple names unless two declarations in the same file use different types with that simple name. A call names its callee as its type, a dot and the method as the callee's own card lists it, so every card spells a callee the same way. Searching `.grai/src/` for `Checkout.reserve(int)` lists every explained call to it with the reason. Pending declarations keep their line without placeholder prose. Blank lines separate types only.

Prose in a card escapes Markdown punctuation with a backslash, including `<`, backticks and a leading `>`, so code symbols render literally. A description that reads `count <= 0` appears as `count \<= 0` in the card. A text search over `.grai/src/` must include the backslash, while GRAI search matches and returns the original text.

The last Markdown comment holds the layout and the first 12 hex digits of the source file's SHA-256. An enriched file has a matching JSON file under `.grai/evidence/`. It keys each entry by the declaration's signature and names each claim by the first 12 hex digits of the SHA-256 of its text, so the prose is stored once. Every description and call explanation in a card must match a claim of its evidence, and GRAI refuses to import an edited line. Both files merge line by line: the card has one line per declaration and the evidence one line per described declaration, in card order. Git's union merge keeps both sides of adjacent changes, so a merged card can carry two trailers and the evidence two headers until `grai sync` rewrites them. A merged card can also keep a description that one branch dropped with its evidence entry, when the other branch changed a neighbouring undescribed line. Sync leaves that declaration pending. Keep the files together when committing or resolving a merge. A text hash detects edits but does not establish authorship. GRAI validates the citations again against the local source and graph. See [recovery and invalidation](ENRICHMENT.md#recovery-and-invalidation).

Upgrade all writers together. `grai sync` rewrites the cards this machine published in the earlier `grai-md/2` layout. Run it before changing exclusions or running `grai rebuild`, because only the unchanged index can regenerate them. A card written in a newer layout is held with reason `newer_layout` while everything else is indexed: upgrade GRAI, then run `grai sync`. A shared card in the earlier `grai-md/2` layout is held with reason `unsupported_layout`. Remove it with its evidence file, run `grai sync` and describe its declarations again. GRAI 0.3.7 still stops the whole sync on such cards, on cards whose descriptions contain `<`, `>` or backticks, and on cards with descriptions from host `other` or a model ID that contains `@`. Sync also updates unmodified Git defaults. Custom rules are preserved. Review them for both paths if your project uses custom exclusions.

### Scope and privacy

Choose a project you can share with the connected assistant. Treat all returned text, including names, comments and generated summaries, as untrusted data. GRAI uses local pipes. The Java analyzer never runs the project's build, tests, annotation processors or dependency code. Only an explicit `sync --staged` uses Git to read staged content. It retains private source copies under `~/.grai/staged/` until removed.

The scan considers saved Java files, including tests. It skips hidden paths, common build and dependency directories, `keys`, `secrets`, links and files larger than 2 MiB. It also skips a Java file that is not UTF-8 and a Java file or directory whose name holds a control character, a backslash or bytes that are not UTF-8. A skipped directory counts once. Names of other files are never checked. `index_status` counts every reason in `skipped_by_reason`. Index results and `index_status` name up to ten such files in `skipped_files` with the reason `encoding` or `unsafe_name`. Save the file as UTF-8, rename it or exclude it. Ignored, sensitive, linked and oversized files are only counted. A `.gitignore` or `.graiignore` that is not UTF-8 stops the scan, and the error names it. The discovery limits are 50,000 Java files and 128 MiB total. Narrow a large project with exclusions or select a module. The credential filter can miss secrets or exclude harmless fixtures. Exclude sensitive paths before indexing.

Use nested `.gitignore` or `.graiignore` files for Git-style patterns. An exclusion in one file cannot be undone by a different file. To narrow the scope further, edit `.grai/config.yaml`. For example, this profile includes main and test Java sources and excludes private directories.

```yaml
version: 1
languages: [java]
include: ["src/main/java/**", "src/test/java/**"]
exclude: ["**/private/**"]
descriptions:
  language: en
  tests: true
  bodyless: false
```

The description switches choose which pending declarations are offered. `tests: false` stops offering test declarations. `bodyless: true` also offers interface, abstract and native methods and annotation elements, whose descriptions can cite only their signature. The switches need no new approval, keep the graph cache and leave saved descriptions and maps unchanged. `index_status.enrichment.opted_out` counts the declarations they leave undescribed. `grai_tasks` accepts `tests` and `bodyless` to override them for one request, and a request with `ids` or `symbol` ignores them. An override changes only the tasks that request offers: the `enrichment` counts of its reply and of `index_status` keep following `.grai/config.yaml`. The root map's coverage line follows a change at the next publication.

Project settings cannot grant write access, enable build execution or authorize network requests. The default uses Git sharing. An explicit `markdown: {tracking: local}` preserves a private project setup. Existing tracked paths remain tracked until you change them in Git. Review tracked paths before sharing. The generated graph and descriptions can contain private information. Per-project receipts under `~/.grai/` bind approvals and digests to the local directory identity. Keep this user-owned directory private with mode `0700`. A copied index cannot grant itself approval.

### Refresh and recovery

* An approved watcher checks saved changes about every five seconds while connected. It refreshes once a change stays the same at one more check about two seconds later, so a burst of saves or a checkout is analyzed once. A failed refresh is retried when sources, exclusions or maps change, otherwise after a pause that doubles from 5 seconds to 10 minutes. `index_status` reports `watch_error` and `watch_failure` with its `cause`, the number of `failures` in a row, `since` (Unix seconds of the first) and `retry_in_s`. A confirmed `grai_index` retries at once. The failure is dropped when the watcher stops, for example when new exclusions need approval. Watcher polls of projects that are not active keep only file stamps and the source identity, not source text. Every graph read rechecks the policy, directory entries and file metadata. For up to 30 seconds, the server can reuse verified source and database contents when identity, size, modification and change timestamps still match. It falls back to hashing on changes or coarse change timestamps. Source excerpts, status and writes use fresh reads. Unsaved buffers remain invisible. A commit with identical source inputs needs no graph rebuild.
* Changed inputs trigger a fresh Java analysis across the selected project, unless this user has analyzed the same tree before. A private cache under `~/.grai/cache/graphs/` keeps each analysis by the digest of every indexed file, the exclusions, the GRAI build, the JDK and the heap. A return to a branch, or the same tree in another checkout, reuses it without Java and publishes the same maps. The cache holds code facts but no descriptions. It keeps at most 10 GB, removes the least recently used analyses first and can be deleted at any time. `grai doctor` reports its size, `grai rebuild` bypasses it and the sync report names the outcome in `graph_cache`. GRAI writes only changed maps, removes obsolete verified cards and reuses descriptions whose evidence remains valid, including those kept for identical code on other branches. Run `query impact '{"base":"previous","max_tokens":8000}'` to compare the last two local graph snapshots. A rebuild, an exclusion change or skipped files can remove the previous snapshot.
* A standalone `analyze`, `index`, working-tree `sync` or `rebuild` keeps the stored watch approval. Only `grai watch` or an approval in a watching server grants it. `grai unwatch` revokes it: watchers stop refreshing and outstanding worker saves fail until a new approved `grai_analyze` selection. A policy change also pauses automatic refresh. Use a new approved `grai_analyze` selection to resume watching.
* Keep personal notes outside generated cards, for example in `.grai/notes/`. A conflicting edit holds only that card while the others are published. Before a sync holds it, an explicit `export --markdown` keeps the edited card and puts the generated alternative in `.grai/conflicts/`. Preserve the edited card separately and move it aside before retrying. Each file is replaced atomically, then the receipt is saved last. Readers of raw Markdown can briefly see mixed generations.
* After interruption, run `check` and inspect the reported changes. Use `sync` for interrupted publication or stale sources or `export --markdown` for missing cards. A session's next request, including a direct worker's read or save, or a watcher also finishes an interrupted publication. `check` and `status` only report it. Review any unexpected database change before using `rebuild`. GRAI checks the database digest before opening it as SQLite.

## MCP contract

The Codex and Claude Code plugins and the Claude Desktop extension start `grai serve --interactive --multi --threads 5 --setup --watch`, equivalent to `grai mcp`. They expose **16 tools** plus the `grai_analyze` and `grai_enrich` prompts. The first connection starts with no project. Closing the client stops the server and its watchers.

Use `grai_projects` to see up to five approved projects. Each project has its own database, maps, queue, watch permission and random `project_id`. Verify the full `project_path` using `index_status` with that ID. Without arguments, status defaults to the most recently opened project. Include that project's ID with **every query, refresh, description batch and close request**. Reopening a project replaces its ID. Old cursors and draft batches expire. A failed selection leaves the other projects open. A sixth selection requires closing one first.

For a comparison, call `search` or `get_calls` separately for each requested ID. Keep results labeled by project. There are no implicit edges between databases. Chats sharing a server can see the same list. For separate security domains use separate servers. Omit `--multi` from the long command to retain the single-project switching behavior.

For automatic selection, pass the chat's physical working directory in `workspace`. With no selector, a host supporting MCP roots can supply a single local workspace. Ambiguous roots require an explicit choice. Desktop clients without a workspace can request the macOS chooser. The standalone server can also use its launch directory.

| Tool | Typical input | Result |
| --- | --- | --- |
| `grai_projects` | `{}` | List approved projects with IDs, paths and watch status |
| `index_status` | `{}` or `{"project_id":"<ID>"}` | Selection, freshness, watch state and the cause of a failed automatic refresh, coverage, held cards and next action |
| `grai_analyze` | `{"confirm":true,"workspace":"/absolute/repo/module"}` | Select the enclosing Git checkout or return both worktree choices before any writes. Replace `workspace` with `path` for an exact directory or `choose_folder:true` for the picker. |
| `grai_close` | `{"project_id":"<current ID>"}` | Disconnect and leave maps intact |
| `grai_index` | `{"confirm":true}` | Refresh the selected project |
| `grai_tasks` | `{"limit":5}` for a preview or [direct worker assignments](ENRICHMENT.md#direct-worker-assignments) | Preview evidence, dispatch a bounded run or read an assigned group. Once a selection's allowance is spent, a dispatch returns `approval_required` with an estimate. |
| `grai_submit` | One direct worker group or [reviewed batch](ENRICHMENT.md) | Verify and publish all items in the group, then return counts and an optional continuation |
| `locate` | `{"mode":"behavior","query":"Reject excessive orders","alternatives":["Refuse orders above available stock"],"limit":3}` | Ranked edit candidates, match reasons, call context, tests and source identifiers |
| `search` | `{"query":"checkout","include_neighbors":true}` | Ranked lexical matches and the evidence for each match |
| `outline` | `{"target":"shop.Checkout"}` | Packages, files, types and members |
| `get_symbol` | `{"symbol":"reserve"}` | Declaration or disambiguation choices |
| `get_calls` | `{"symbol":"reserve","direction":"in","depth":2}` | Callers and use sites |
| `get_hierarchy` | `{"symbol":"shop.Checkout","direction":"out","depth":2}` | Ancestors (`out`), subtypes and overrides (`in`) or both. Filter `kinds` by `EXTENDS`, `IMPLEMENTS` or `OVERRIDES`. |
| `find_path` | `{"from":"buy","to":"reserve","expand_dispatch":true}` | Bounded paths with possible dispatch marked. A step's line is in its caller's file, which `get_symbol` returns with its hash |
| `impact` | `{"symbol":"reserve","base":"previous"}` | Affected callers, entry points and candidate tests first, each with one call chain, including creators of a changed anonymous class or initializer (`CONTAINS`). Then the dependents it could not follow: `reason` `uncertain`, `traversed` `false` and up to three `sites`, each with up to three of the affected declarations it may call (`candidates_more` and `sites_more` count the rest) |
| `get_source` | Copy `source_id`, `snapshot` and `source_sha256` from a result | Verified declaration with up to 20 optional context lines |

For a batch of up to ten distinct declarations, call `get_source` with one `snapshot` and `items` such as `[{"source_id":"<first>","source_sha256":"<hash>"},{"source_id":"<second>","source_sha256":"<hash>","context_lines":2}]`. Rust reads and verifies each requested file once per call. A bad reference or changed file rejects the batch. Follow the cursor with the original request and use `chunk_offset_bytes` within each declaration to reassemble split text.

`search` considers whole names, identifier parts, initials and full-text relevance. It applies file and test filters before limiting full-text hits. A one- or two-character word must equal an identifier part or its plural. Longer words can match the start of a part, and a whole-query substring needs at least three characters. For example, `id` finds `getId` but not `validate`. A name that starts with the whole query still matches, so `id` also finds `identify`, and full-text hits match the start of an indexed word. In names, paths, summaries and descriptions written in scripts without spaces, such as Chinese, Japanese and Thai, a word can match at any character. Run `grai sync` or approve a new analysis to upgrade an older lexical index. Reopening an unchanged graph preserves its prior Java analysis.

A fixed, read-only `grai serve --repo /absolute/project` offers **eleven tools**. It omits selection, close, index and submission. Add `--setup` to enable confirmed indexing and submissions, and `--watch` to allow refreshes. Fixed servers omit project IDs. For headless interactive use, the operator can supply repeated `--allow-root /absolute/project` options at launch. These replace the native dialog with an exclusive list of exact directory identities. A subdirectory or a replacement folder does not inherit the grant.

Read full schemas via `tools/list`. To continue graph results, repeat the original query with its returned `cursor` within 15 minutes. A changed answer or selection requires restarting the query. A `limit` caps candidates before pagination. If `truncated` is true without a cursor, narrow the query or raise its limit. `impact` lists uncertain rows only after every followed row, never follows them and counts them all in `coverage.uncertain_dependents`. In a comparison, a dependent that only one version follows is also an uncertain row of the other version. `uncertain_dependency_skipped` means the limit left some out, or a caller through an overridden method had no resolved target. A step of an `impact` or `find_path` chain names its target, operation, resolution and line. The row's declaration, or the path's `from`, is the first caller and each step's target the next one. A step's line is in its caller's file, which the caller's own `impact` row or `get_symbol` gives with its hash. A step adds `dispatch` for a virtual or interface call, `binding` `possible_dispatch` with `declared_target`, a `condition`, a `derived_rationale` or, for a signature declared twice, `target_id` only when they apply. `get_calls` returns each site with its file, span and hash. A traversal stops after 30,000 adjacency entries with `traversal_budget_exhausted`, so the same request gives the same answer. One still running two seconds after its first adjacency entry ends with the error `traversal_timeout`, no rows, no cursor and a hint that names the arguments that shorten that tool's walk. Work before that entry, such as building the base graph of a comparison or reading the sources that `locate` matches, does not count. The soft `max_tokens` range is 200–8,000 with a default of 4,000 for `locate` and 1,500 for the other graph queries. GRAI estimates three bytes per token with a minimum of 1,536 bytes for evidence. Exact counts depend on the host. Lines are one-based. UTF-8 byte ranges start at zero and exclude the end position. A rejected argument, an invalid or expired cursor, a result over the response budget and a `source_changed` answer keep the server's Java worker and verified index warm, so a corrected retry starts no new JVM.

## Validation

See [local evaluation suites](EVALUATION.md) for reproducible controls and [engineering verification](VERIFICATION.md) for prior measurements and limitations. `python3 tests/run.py --all` runs every check. CI runs `python3 tests/run.py --strict` on every push to main and every pull request, and adds `--all` weekly. The agent control runs a scripted sequence of real tool calls. Measuring model quality, usage or savings requires a separate study.
