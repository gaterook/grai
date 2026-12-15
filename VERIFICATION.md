# GRAI Java pilot verification

## Decision

Use this build to locate declarations, inspect references, follow small call chains and identify tests to review. A matching path is a useful starting point when each hop has a file, line, source hash and resolution label. Absence of a path is weak evidence. The measured coverage below is insufficient to approve a change, select the only tests to run or claim all implementations have been found. Inspect the underlying source and run the project's normal checks.

## Implementation choices

1. **Local authority.** A native Rust process checks exclusions and the private receipt, publishes maps and exposes CLI and stdio MCP. Fixed read-only mode has eleven tools. Each desktop package offers sixteen tools across up to five independently authorized projects. A new process starts idle. Desktop selection requires local approval. An operator can separately preauthorize specific directory identities for a headless launch. Graph calls are scoped to a fresh selection ID. Only the current query worker stays warm. It also stays warm, with its verified image, after rejected arguments, cursors or budgets and after `source_changed` answers. Worker, integrity and I/O failures stop it. Reselecting or closing a project invalidates its IDs, cursors and pending submissions.
2. **Java analysis.** The process passes UTF-8 source bytes to a separate JVM. Up to five workers by default parse independent batches. One common javac task attributes declarations and references to keep cross-file types consistent. It uses only the supplied sources and JDK platform APIs. No target classpath, Maven or Gradle execution, code generation or annotation processing is required. The runtime does not execute indexed Java. External dependencies can be unresolved.
3. **Evidence.** File-scoped IDs include declaration kind and signature. An ID can change on rename. Each site has its own position, operation and resolution. Field reads/writes, constructors, references and calls stay distinct. Inferred and ambiguous edges remain distinguishable. A compiler error inside a call's arguments, an argument type with a missing part or supertype, or an erroneous parameter type keeps javac's target when no other overload could apply. Otherwise the call is ambiguous with its overloads. When the class javac searched, or an enclosing class it passed over, has a missing supertype, the target is inferred. Method references and possible interface implementations are not evidence of observed runtime calls. An implicit record accessor points to the record component.
4. **Persistence.** A private per-checkout SQLite image under `~/.grai/db/` contains normalized lookup tables, the current serialized graph, an optional prior graph and contentless FTS5 terms. Text search indexes names, paths, summaries and prefixes of the declaration bodies (180 characters for types, 8,192 for methods, 1,800 otherwise). It cannot replace an unrestricted source-text search. Rust verifies the image before deserialization. The server caches by database digest, so an A → B → A sequence cannot reuse the wrong comparison graph. A separate per-user cache keeps each Java analysis by its scan ID and the analyzer's identity, never by checkout or branch. Each entry is digest-checked before use and the cache keeps at most 10 GB.
5. **Freshness.** Graph queries and warm watcher polls rewalk inputs and policy, comparing device, inode, size, mtime and ctime at nanosecond precision. Reuse requires a precise ctime and lasts at most 30 seconds after verification. Watcher polls of projects that are not active keep only stamps and the source identity. Map checks compare one digest of the stamps of all outputs and of held cards and their evidence. They read and hash every output when a stamp changed, a change time is coarse or ten minutes passed since the last full check. After a failed check they read again only when a stamp changes or a change time is coarse. Database reuse also checks the private file mode, owner, link count, snapshot and receipt digest. Status, writes and enrichment use full verification. No project hooks run. Changed snapshots pay for a fresh graph to catch downstream binding changes. Independent card writes run in the same bounded worker pool and only changed cards are written. A cooperative lock serializes writers. A source rescan precedes publication. The reader verifies the receipt after traversal and rechecks the requested file for source excerpts. New edits can always arrive after verification.
6. **Operating limits.** The desktop worker uses a memory-dependent heap limit, an isolated process environment and a five-minute request watchdog. The watchdog timeout, an oversized worker response and heap exhaustion are reported as distinct causes. Worker errors carry only the exception class, never its message. Commands are serialized within a server. Long refreshes can delay other queries. Limits include 2 MiB per input file, 128 MiB total eligible bytes, 50,000 files, 32 MiB per card, a 768 MiB SQLite image and a 16 MiB integrity receipt. These are refusal thresholds. Memory use includes both the native process and the JVM and can exceed the size of the index several times. The Mac runtime uses a 2 GiB heap cap by default, 4 GiB with at least 24 GiB physical memory, and 8 GiB with at least 48 GiB. The corresponding javac budgets are 3,000/6,000/12,000 eligible files and 20/44/80 million UTF-16 units. Exceeding either budget enables syntax-only navigation. `grai doctor` reports the selected heap cap. Select a smaller module when attribution matters.

## Reproducing the checks

Run from the GRAI repository root. The corpus check copies this checkout's Java implementation and test sources into a disposable project. It needs no Git history or external source repository. The synthetic tests generate their own projects. All integration tests use isolated homes and workspaces under `target/`.

```sh
./build.sh
python3 tests/commands.py
python3 tests/quick.py
python3 tests/progress.py
node --test tests/progress-widget.mjs
python3 tests/git_storage.py
python3 tests/release_corpus.py
python3 tests/enrichment.py
python3 tests/file_workers.py
python3 tests/query_cache.py
python3 tests/direct.py
python3 tests/pool.py
python3 tests/worker_speed.py
python3 tests/behavior.py
python3 tests/multi.py
python3 tests/staged.py
python3 tests/scip.py
python3 tests/eval.py
python3 tests/navigation.py
python3 tests/updates.py
python3 tests/sessions.py
python3 tests/installation.py
python3 tests/workspace.py
python3 tests/host_roots.py
python3 tests/corpus.py
python3 tests/scale.py
python3 tests/scale.py --files 3001
python3 tests/branches.py
python3 tests/branches.py --files 3000
python3 packaging/check.py --codex
```

[INSTALL.md](INSTALL.md) gives the additional MCPB validator command. With rustfmt and Clippy installed, run `cargo fmt --check` and `cargo clippy --release --all-targets --locked -- -D warnings` from the repository root. The build already runs Maven tests and Cargo release tests. The Maven tests include `BindingAccuracyTest`, which compiles GRAI's own sources with javac and compares every call, constructor call and method reference with GRAI's target. No target project compilation or cloud model request enters the measurements.

## Branch switches and recovery after 0.3.7 (unreleased)

- `tests/branches.py` builds a synthetic Java chain on two branches, where the second changes every tenth class. Two clones with separate homes switch A → B → A → B, and the control clone deletes its analysis cache before each sync. After every step both clones have a clean Git status, byte-identical `.grai` trees, equal reports and equal answers from `get_calls`, `outline`, `search` and `impact`. The cached clone reuses both analyses on the way back. On the test machine, with 300 files, the two returns took 365 ms and 297 ms instead of 887 ms and 767 ms. With 3,000 files they took 1.5 s and 1.6 s instead of 2.3 s and 3.7 s. The remaining time goes to the scan, description reuse and publication. Timings depend on the machine.
- Unit tests round-trip cache entries, reject a damaged entry and one stored under another key, and remove the least recently used entries over budget. `grai doctor` reports the cache's entries, bytes and the 10 GB limit.
- The storage checks approve two sets of exclusions on two branches and switch between them without a new approval or a reported policy change. A third set still needs approval. An MCP session follows a return to exclusions this checkout approved before the session started and pauses for a set it never approved. A peer session's approval never widens an existing selection.
- The storage checks describe a method on one branch. A switch to a branch with identical code adds the description to that branch's card and evidence. Discarding the change on the same branch removes it, and it stays removed after a round trip. After the method changes on another branch, the description returns from the pool on a branch with the original code. A rebuild empties the pool. Descriptions made on two branches in separate worktrees merge as in 0.3.7.
- The update checks simulate a full disk after the database replacement. `check` reports the interrupted publication and changes nothing. The next request of a session finishes it under the writer lock, keeps the root index left on disk, and a later `check` passes
- A watch session keeps a private `*` ignore policy while it reindexes a saved change. An explicitly approved `sync` then replaces it with the sharing rules and reports `maps_sharing_enabled`
- The stdio checks send a 200 KiB frame. The server answers -32600 and keeps serving the next request. The CLI rejects the removed `--max-spend` option
- The progress page is written without a flush. Each stage is written at once and progress within a stage at most once a second. The progress checks still read each final state
- The update checks save a source seven times, one second apart. The watcher publishes once, after the saves settle, so the previous snapshot is the one from before the burst
- With the writer lock held, a saved change fails to refresh. `index_status` reports `watch_error` and `watch_failure` with a cause naming the lock. After the second failure on the same input, `retry_in_s` is 10 seconds instead of 5 and the input is not retried earlier. Each retry also settles for two seconds. A save after the lock is released publishes and clears the failure. In a multi-project session the blocked project's `grai_projects` row shows the failure while the other project keeps publishing
- In the update checks, a blocked refresh's failure is dropped when new exclusions need approval, and again when a CLI `index` ends the watch grant
- Unit tests cover the backoff from 5 seconds to 10 minutes, retries on new input, a watcher that stops refreshing and drops its failure and any change waiting to settle, one-line causes, the parallel credential screen with unchanged source ids and skip counts, map stamps and the worker's timeout, response size, heap and exception class causes
- The update checks skip a Latin-1 Java file and a Java file with a backslash in its name, count them in `skipped_by_reason` and name them in `skipped_files`. Ignored names and other files with unusual names are neither counted nor named. Restoring the files brings their cards back. A `.graiignore` that is not UTF-8 stops the scan with exit code 2 and is named
- The staged checks skip and count the same files in the Git index
- The query cache checks send rejected arguments, cursors and budgets, then a `source_changed` answer. The same Java worker answers the next query. A changed database still stops it
- The command checks exit with code 2 for a response budget below 200 tokens, a broken cursor, a query over 4,096 characters and an empty `alternatives` list
- Calls whose compiler diagnostics lie only in their arguments or in an anonymous class body, and calls to a method with an erroneous parameter type, keep javac's target when no other overload applies. `tests/corpus.py` on the previous commit's 21 files counted 680 resolved, 727 inferred, 1,462 external and 1,504 unresolved method calls before the change and 757, 727, 1,463 and 1,426 after it. All 6,007 sites went from 2,108 resolved and 1,557 unresolved to 2,187 and 1,477. On this change's 22 files and 5,852 calls, the previous analysis resolves 946 and leaves 2,019 unresolved. This one resolves 1,096 and leaves 1,867. An argument of type `Missing[]` or `List<Missing>`, or of a class with a missing supertype, also makes the call uncertain. An enclosing class with a missing supertype between the call and the class whose member it calls makes the target inferred. These two rules change no site label on GRAI's own code.
- `BindingAccuracyTest` compiles GRAI's own sources with javac and the test classpath and compares each call, constructor call and method reference with GRAI's target. Before the change, on the previous sources plus the new test, 80 of 1,721 calls to GRAI's own declarations were unresolved (recall 0.9535). After it: `binding-accuracy {"project_calls":2279,"resolved":1287,"inferred":991,"ambiguous":0,"unresolved":1,"external":0,"missing":0,"wrong":0,"recall":0.9996,"dependency_calls":4014,"dependency_unresolved":1919}`. The remaining call has a receiver returned by a generic Gson method. The analysis has no classpath, so most dependency calls into Gson and JUnit stay unresolved. The test fails on any wrong target, any missing site or a recall below 0.995. Analyzer tests cover argument and anonymous-body diagnostics, erroneous parameter types, ambiguous overloads, arrays, type arguments and classes with missing parts as arguments, an incomplete supertype of the searched or an enclosing class and an inferred implicit constructor in syntax mode.
- `locate` context and `get_symbol` neighbors list callers and tests that reach a method only through an interface or base method after the direct ones, with `binding` `possible_dispatch` and the `declared_target`. In the shop example, `Checkout.addOrder` now shows `Basket.buy` and the test that reaches it. `impact` follows an initializer block or an anonymous class member to its type with operation `CONTAINS`, and so reaches the creators and their callers. `find_path` from the creator stays empty. The possible-dispatch pass reads only the callers of the overridden declarations. A method with 40,000 direct callers still shows its caller through the interface without `traversal_budget_exhausted`.
- `locate` in `auto` mode always runs the code pass. Unit and CLI checks cover a full signature, a camelCase name used in a call explanation, a literal, a strong code match filling the last row while description coverage is partial, a description row the code pass also found keeping its slot, exact matches that fill the page counted once, and the fallback when no description is grounded. Part matching keeps `user id` on `getId`, `file io` on `FileIO` and `order not found` on the method that throws it, without `UserValidator`, `FileConfiguration` or `notifyOwner`. In Chinese, Japanese and Thai text every character can start a word, so `库存` finds `检查库存` and a literal `订单库存不足`.
- A Rust unit test checks one stem for add, adds, added and adding and for other inflections, and that ad, string, need and status stay whole. With vectors off, `add item to cart` ranks `Adds the item to the cart.` above an earlier `Removes the item from the cart.`
- A described static initializer is its own result. A described anonymous class leads to the method that creates it with `match_symbol`. Two descriptions with one edit point fill one row without `behavior_evidence_mismatch`. Rust ranks five spare rows, so a duplicate or a rejected row leaves its slot to the next description.
- `.grai/.gitattributes` marks cards and evidence `merge=union`, and sync upgrades the exact 0.3.7 default. Evidence lists its entries in card order, so changes to adjacent described declarations conflict in both files. A change to an undescribed line touches the card only, so the merged card can keep a description that the other branch dropped with its evidence entry. Sync never imports such prose and leaves its declaration pending. The storage checks merge branches that change one Java file, that describe a method next to another branch's callee change and that describe one method twice. They also merge a branch that changes a described method with branches that add or remove an undescribed method next to it, in both directions. Git never stops, and sync imports the current branch's text once and rewrites canonical files. With `merge=text` forced through `.git/info/attributes`, the card and its evidence conflict together and sync resolves both, and where only the card conflicts sync resolves it as well. Unit tests read a card with two trailers and evidence with repeated lines or two headers, refuse headers in two languages, and leave prose without evidence pending only in a card with two trailers or a declaration listed twice. The command checks report `merge: union` for a card and an evidence file.
- Sync holds a card it cannot verify instead of stopping: a hand-edited line, missing or mismatched evidence, an unfinished conflict, or an earlier or a newer layout. The card and its evidence stay byte-identical, the rest is indexed, and results and `index_status` list `held_cards` with a reason and a sanitized detail. `check` exits 5 while a card is held, or 6 when only cards from a newer GRAI are held. The map check stays quiet until a held card or its evidence changes, the watcher's map stamps include both files, and every explicit sync retries. Descriptions made while a card was held stay when it imports. Sync results count imported cards, descriptions and removals in `card_import`. The storage, update and unit checks cover these cases.
- `tests/release_corpus.py` checks out `tests/fixtures/0.3.7/`, the shared maps that a build of the 0.3.7 release wrote for the shop example with five descriptions and two call explanations. This build imports all of them, and its first sync rewrites only the files the manifest lists: `.grai/.gitattributes` and the evidence whose order changes. A second sync changes nothing, and search finds every text. A damaged card of that corpus is held alone. To write the corpus of a release, build its pinned revision in a temporary clone under `target/` with `mvn -B -q package -DskipTests` and `cargo build --release --locked`, copy `target/release/grai` next to `target/grai.jar`, and run `python3 tests/fixtures/generate.py --grai <that target directory> --version <version>`.
- An attributed analysis keeps descriptions written while the same code was analyzed syntax-only. Attributed symbols record the signature a syntax-only scan gives them, and reconcile, the pool and card import accept a description by that key and fingerprint when it explains no call. The storage checks describe a method while a duplicate type keeps its file syntax-only, remove the duplicate and find the description in the same checkout and a fresh clone under its attributed key. The carry also keeps a description written before its call resolved when the callee is added. A carried description then invalidates normally: the storage checks remove it on the same branch, in the carrying sync and later, and change its callee, and neither the next sync nor a later analysis brings it back. Without the callee, the description written for exactly that code returns. A JUnit test and a unit test cover the recorded signatures, the carry and the pool.

## Merge-friendly cards in 0.3.7

- The storage checks merge two branches that describe methods of one file separated by unchanged lines. Git merges the card and its evidence without conflicts, sync leaves the merged files unchanged and a fresh clone imports all three descriptions. Branches that describe adjacent methods conflict in both files. Sync resolves those conflicts with both descriptions and a clean status after commit. A conflict with a missing closing marker is held and left in place while the other cards are published. Hand-written prose in a conflict has no evidence, so sync never imports it and rewrites the card. In 0.3.7 both conflicts stopped the sync.
- They check that the trailer names only the source digest, that the evidence keeps one entry per line keyed by the declaration, sorted in 0.3.7 and in card order now, and that each claim hash matches the card's text. An edited description, an edited call explanation, a damaged claim hash, invalid line citations, missing evidence and a card in the first layout leave the card and its evidence unchanged. 0.3.7 refused them without creating a database. Now sync holds the card and indexes the rest.
- The Markdown checks cover type headings for every Java type kind with their project supertypes, nested classes, overloaded methods, constructors, record accessors, repeated calls and explained edges only. Unexplained calls stay in the graph queries. Explained calls in lambdas and method references keep their reasons in the caller's card, `get_calls`, `impact`, a fresh clone and a branch round trip. A search for a callee as callers' cards name it lists each explained call to it.
- Unit tests split a description line into claims by their hashes, including a claim that is a prefix of another, and reject Markdown that the writer would have escaped.

## File assignments and cached reads in 0.3.6

- `tests/file_workers.py` verifies one worker per file, explicit budgets, 3,000-line boundaries, CRLF and Unicode, a method spanning parts, empty parts, context reuse, saved receipts and resuming pending declarations after cancellation.
- `tests/query_cache.py` changes files and the database while preserving size and mtime. It also exercises policy changes and file permissions. `tests/navigation.py` checks batched source verification, UTF-8 pagination, hierarchy traversal and argument errors.
- `tests/direct.py`, `tests/pool.py` and `tests/worker_speed.py` explicitly exercise the compatible `group_by: "declaration"` mode. Their timing and payload results describe that mode.

## Direct workers and behavior retrieval in 0.3.5

- The direct worker tests compare coordinator payload sizes for the same 25 tasks. These are serialized structured responses. They exclude the MCP envelope, host prompts and worker context. They cannot measure provider token billing.
- The pool tests check that the first worker to finish can claim another group while a sibling remains active. They also cover run limits, assignment scope and retries. `tests/worker_speed.py` exercises a real local MCP session and disk writes for 100 synthetic declarations. It simulates uneven model latency, with one slow group in five. Compare the three runs on the same machine. Results do not predict provider throughput.
- A native Luna worker used an isolated test adapter to read one synthetic assignment and submit it through MCP. The server verified and saved a declaration and an explained call. The worker returned only counts. Host tool permissions and shared sessions still need verification in the target desktop client.
- Behavior checks include competing names and descriptions, explained sites, path and test filters, stale source, receipt checks, old cache migration, disabled vectors and a pair of disjoint-word queries for the installed English revision 1 model. These controls do not estimate general semantic accuracy.

## Compact maps and edit locations in 0.3.4

- The storage checks verify that a previous-format card imports on a new machine, that the second sync does not rewrite it and that missing, changed and incorrectly cited verification files are rejected. They recheck digests on manual edits and rebuild the local search index from a fresh clone.
- The Markdown checks cover nested classes, overloaded methods, constructors, record accessors, repeated calls, a bounded list of direct calls and replacement of that list with explained edges. The full graph remains available through queries.
- The navigation check starts with the shop example's error message. It verifies the selected declaration, its outgoing call and its current source bytes using the returned source identifiers. Additional Java and CLI tests exercise paths, low-confidence matches, test filtering, related callers, pagination and stale source handling.
- The Spring check also requests the fully qualified signature of a known method through `locate` and compares its result with the independently selected file and declaration.

## Activity and worker handoff in 0.3.3

- The MCP tests exercise compact batches, filtered evidence, cancellation, retries and stale input. They check partitions of up to five groups, invalid tokens, cross-session reads and the original full submission format. These tests drive the server directly. They do not measure model generation or require a subscription.
- Widget tests use a controlled clock for activity expiration. A sandboxed Chrome iframe also exercised code analysis, an idle queue, active drafting, reduced motion, a narrow dark layout and cancellation. A desktop host must deliver the tool events and support widget refresh for live updates.
- The Spring check requests a compact page, reads the groups through the worker interface, compares each reference and source excerpt with the coordinator page and ends the batch. It verifies that pending and completed counts are unchanged.

## Shared maps and worktrees in 0.3.2

- Two independent local Git clones committed and merged Java and Markdown changes. A clean home recovered a description and its call rationale from a committed source card. Another checkout pulled a map-only commit and refreshed search without changing the Java snapshot. The checks cover modified prose, recalculated checksums with invalid line evidence, changed callees and policy renewal.
- CLI and MCP tests use reciprocal Git metadata for a primary checkout and a linked worktree. They verify path and branch selection before writes, detached HEAD, restricted roots, existing selection continuity and separate private databases.
- The widget tests simulate host calls and time. A separate sandboxed Chromium iframe received one initial result and refreshed it after 12 seconds using the original project ID. Desktop host rendering still depends on MCP Apps capabilities.
- A native Codex `gpt-6-luna` worker drafted one synthetic method description with a call rationale. The CLI accepted the reviewed batch and verified its saved map. Claude worker selection was checked with fixture requests only. The smoke test measures the submission workflow only.
- On a disposable copy of the Spring checkout below, a new empty user home rebuilt SQLite from 9,238 Java files and existing Markdown in about 62 seconds. It recovered the one saved description and its call explanation, reported 115,358 pending jobs and rewrote zero maps. Git saw 9,238 maps and three configuration files. This measurement includes local graph construction and excludes model time.

## Large-project verification

GRAI 0.3.1 was exercised on a disposable [Spring Framework checkout](https://github.com/spring-projects/spring-framework/tree/0f5917c1f22796e71dfaba6b81f2afd563e2c64c) on a 64 GiB Apple Silicon Mac with JDK 26 and five workers. No Gradle task, repository hook or annotation processor ran. The optional test below writes local maps into the disposable checkout. Use one dedicated private home across runs. The sample assertion binds to a specific method and source span in this revision.

```sh
scratch="$(mktemp -d)"
git clone --filter=blob:none --no-checkout https://github.com/spring-projects/spring-framework.git "$scratch/spring-framework"
git -C "$scratch/spring-framework" checkout --detach 0f5917c1f22796e71dfaba6b81f2afd563e2c64c
python3 -B tests/spring.py --repo "$scratch/spring-framework" --home "$scratch/home" --require-resolved
```

| Check | Result |
| --- | --- |
| Scope | 9,302 Java files present, 9,238 indexed in 24 top-level directories. Directory and ignore rules excluded 60 before counting. Four additional files were skipped. |
| Static graph | 153,691 symbols and 904,343 sites. 628,364 resolved, 192,971 unresolved, 80,953 external, 769 inferred and 1,286 ambiguous. The compiler reported duplicate signatures, duplicate types and attribution errors. |
| Publication | A cold CLI run took 162 seconds including 10,952 Markdown writes while a synthetic test also ran. The private SQLite image used about 385 MB. A later MCP selection verified the existing index in 12 seconds with zero rewritten maps. |
| Evidence | Search ranked `StringUtils.delete` first for the scoped query. Its outgoing `replace` call matched the source bytes, line 475, the declaration ID and the offered AI task site. A separate query crossed from `spring-aop` into `spring-core`. |
| Invalidation | A test description and site explanation were saved. A method edit changed two maps, invalidated the description and rejected the old submission. Restoring the test source restored its initial snapshot. Full source synchronization still reanalyzes the selected scope. |
| Enrichment | One reviewed submission out of 115,359 eligible jobs changed nine 16 KiB blocks between the SQLite images. A replay accepted zero new claims. Search and graph reads still verify the worktree. The image difference measures logical changes, not physical SSD traffic. |
| Capacity controls | On the same machine 3,001 synthetic files produced 3,000 resolved calls. The 12,001-file control surfaced the syntax-only warning with 12,000 inferred calls. |
| Progress and upgrades | Isolated tests exercised MCP progress tokens, the sandbox resource, private dashboards and cache removal during an active session. A Chromium iframe harness exercised the widget handshake and project-scoped refresh. Actual inline rendering depends on the host. |

These are local samples under concurrent load. They do not establish full project binding accuracy, host throughput or complete AI coverage. Run `grai check` and review unresolved sites before relying on the graph.

## Historical observations on macOS arm64

The GRAI 0.3.0 check used Rust 1.100.1, Maven 3.8.1 on JDK 21, a JDK 26 runtime, Codex CLI 0.173.0 and MCPB 2.1.2. Durations are individual local samples. Disk conditions, concurrent processes and JDK warm-up affect them.

| Check | Observed result |
| --- | --- |
| Analyzer and graph queries | 23 JUnit tests passed. Coverage includes overloads, references, inheritance, generated accessors, invalid syntax, duplicate declarations, UTF-8 offsets, ambiguity and previous snapshots. |
| Native checks | Five Rust unit tests passed, including simulated chooser results, cancellation, invalid paths and a directory replacement during approval. The macOS script compiled with osacompile. Formatting and strict Clippy checks passed. |
| Selection lifecycle | Six stdio cases cover exact grants, fixed mode, swapped directories, stale selection IDs, cursors, simultaneous sessions, prompt discovery, failed switches, close and watcher shutdown. |
| Current directory | Eight workspace cases cover selection from the root and a subdirectory, a nested checkout, a separate Git directory, explicit selection outside Git, standalone startup, exact grants, invalid inputs and preservation of the active project on failure. |
| MCP workspace discovery | Three tests cover local roots, ambiguous or invalid responses, explicit overrides, cancellation, root changes and timeouts. |
| Shop navigation | Seven query tools, evidence, CLI parity, expired cursors, verified source chunk assembly and identical ranking on fresh 5/1/5-worker builds. The expected result ranked first on 8 of 10 fixed questions and in the first three on all 10. |
| Filesystem and Git | Eight integration cases cover interruption recovery, changes with preserved timestamp and size, checkout, move/delete, stale reads, policy changes, renewed approval, writer contention, edited cards, invalid bytes, links, tampered database, directory replacement, profile restrictions, map export and A → B → A cache invalidation. |
| Guided installation | Sixteen tests cover isolated initial setup, CLI symlink and doctor, repeat installs, cache integrity, explicit upgrade, disabled entries, rollback and unrelated registrations. |
| Private databases and Git | Two developer clones changed Java independently and merged source files without staging SQLite. Tests also exercise SHA-256, a version 4 Git index, an unrelated tracked database, absent and corrupt local data and redirected storage. |
| Multi-project MCP | Five cases cover independent results, active selection, cursor and draft isolation across identical clones, watcher failures, maximum capacity, no-watch mode and manual refresh. |
| Descriptions | Twelve cases include full batch rejection, evidence validation, replay, two live clients, backup verification and recovery, revocation, invalidation on changes and correct line and byte relocation. |
| CLI and analysis | Nine command cases, five shortcuts, nine staged-view cases, four synthetic SCIP import cases and two evaluations covering [six control suites](EVALUATION.md). |
| Client packaging | Installed the portable marketplace in an isolated Codex profile. Verified onboarding and analysis skills and actual MCP calls via the app server. Validated and extracted the Claude MCPB archive and launched the bundled server. The original launch settings started idle and refused unconfirmed writes. Separate launches with two explicitly allowed test folders exercised discovery from a repository's source subdirectory, indexing, switching, evidence, automatic refresh, exclusion changes, watch opt-out and close. An earlier 0.2.1 test connected a disposable Claude Code profile. Native dialogs, Cursor and model behavior were outside the automated run. |

### GRAI Java corpus

This run postdates 0.3.7 (unreleased) and used Rust 1.100.1, Maven 3.8.1 and JDK 21. `tests/corpus.py` indexed this checkout's 14 implementation and 8 test files with five workers. It wrote 32 maps, 22 of them source maps, and recorded 969 symbols and 8,030 reference sites. The first run took 1.5 s. An unchanged repeat took 37 ms and wrote zero maps. The test verified source hashes, UTF-8 spans and line numbers, target and candidate membership, relation endpoints and counts in the status report.

Three known paths were resolved and checked against their source text: from `JavaAnalyzer.analyze` through `JavaAnalyzer.scan` to `JavaFacts.overrides`, from `Queries.source` to `QueryInput.sources` and from `QueryLocate.verified` to `Queries.sha256`.

The table compares the same sources before and after the analyzer kept javac's targets behind argument errors.

| Resolution | All sites before | All sites after | Method calls before | Method calls after |
| --- | ---: | ---: | ---: | ---: |
| Resolved to indexed declaration | 2,859 | 3,011 | 946 | 1,096 |
| Inferred | 991 | 991 | 955 | 955 |
| External | 2,093 | 2,095 | 1,932 | 1,934 |
| Unresolved | 2,087 | 1,933 | 2,019 | 1,867 |
| Total | 8,030 | 8,030 | 5,852 | 5,852 |

Of the 1,867 unresolved calls after the change, 1,417 occur in tests and 450 in implementation sources. A javac compile with the real classpath binds 1,253 of them to Gson, 489 to JUnit and 114 to JDK methods called on values whose types depend on those libraries. The analysis has no classpath, so it cannot bind them. Ten call the implicit `equals` or `toString` of a GRAI record, which has no declaration in the graph. One calls a GRAI method on a value that a generic Gson method returns. The pass reported `java_attribution_errors` and `static_analysis_only`.

`BindingAccuracyTest` compares every call, constructor call and method reference with that compile: `binding-accuracy {"project_calls":2279,"resolved":1287,"inferred":991,"ambiguous":0,"unresolved":1,"external":0,"missing":0,"wrong":0,"recall":0.9996,"dependency_calls":4014,"dependency_unresolved":1919}`. No target is wrong, and 2,278 of the 2,279 calls to GRAI's own declarations have the right target. These counts describe one project and do not establish accuracy elsewhere.

### Synthetic scaling check

Each file declares one class with one static method. Each class after the first calls its predecessor. The test changes only the first method body, queries while stale, synchronizes and rechecks a live MCP session. The unchanged repeat verifies the maps. Warm timings use 20 identical incoming-reference requests including working-tree verification. The 95th percentile uses nearest rank.

| Files | First index | Unchanged | One edit | Warm p50 / p95 | Observed edges |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1,000 | 6.141 s | 0.451 s | 1.579 s | 92.0 / 108.0 ms | 999 resolved |
| 3,001 | 21.865 s | 1.484 s | 2.540 s | 259.9 / 311.5 ms | 3,000 inferred, syntax-only |

Both edits wrote two maps, the modified source card and the root index. A change to an API or to a caller can legitimately update additional cards. The syntax-only run illustrates the earlier 0.3.0 semantic cutoff. Large generated projects with many overloads or long methods may behave differently.

## Remaining validation and risks

- Before treating the graph as an IDE substitute, compare against independently verified Java bindings with pinned dependencies. `BindingAccuracyTest` makes that comparison for GRAI's own sources only. Framework-heavy code, Lombok expansion and Spring wiring remain unmeasured. The [SCIP importer](SCIP.md) checks an explicitly pinned manifest and artifact. Real project builds, project-specific classpaths, Spring runtime wiring and Lombok expansion require separate verification. Reflection, proxies, generated code, duplicate module declarations and callbacks can defeat static navigation.
- The tool works on the saved working tree or an explicit [staged snapshot](STAGED.md). Arbitrary Git history queries are outside this scope. Warm reads still walk all paths. The cache depends on reliable filesystem metadata between full verifications. Editing one file still triggers a full Java analysis to check cross-file bindings.
- Testers used isolated local client processes. GUI installation, organization policies, signing and notarization, human approval wording and end-to-end Claude model behavior remain unverified. The extension is an unsigned local development package. Keep it private.
- No live agent productivity comparison was performed. Before claiming token or time savings, run matched tasks using ordinary source search, Markdown navigation and MCP with the same model and limits. Blindly score correctness, verified citations, missed callers, test selection, elapsed time and model tokens. Track model results separately from retrieval rankings.
- This delivery covers the local Java pilot. The [assistant workflow](ENRICHMENT.md) uses host orchestration, subject to model context and session limits. Vector search, automated CI uploads, team services, deep history, arbitrary configuration, paid provider integrations and the two-million-line target remain outside the verified scope.
