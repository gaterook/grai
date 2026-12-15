# GRAI review and change verification

Review dated December 14, 2026. The report compares the findings of the GRAI 0.3.0 audit with the 0.3.5 code at commit `94b3f4e` and the changes for 0.3.6. The failure in preparing AI descriptions took priority. Vector search and embedding models were not changed.

## What changed for users

**One worker per Java file.** If five workers are available and one file remains, the server issues one assignment. If five files remain, they can be described in parallel. A file of up to and including 3,000 lines arrives whole. A file of 6,002 lines reaches the same worker in three parts of 3,000, 3,000 and 2 lines. A method that spans a boundary can be described after reading its last line. References in descriptions keep the original line numbers.

The worker saves results in groups of up to 25 declarations, with a limit on metadata size. The next group in the same part reuses the source read earlier. After a stop, the groups already accepted stay saved. A new run receives only pending descriptions and the context of their files. The coordinator sees counts and assignments. Source text and drafts pass directly between the server and the worker.

For whole files, use `grai_tasks` with `direct: true`, `group_by: "file"` and no `limit` or `run_limit`. This is the default direct delivery mode. An explicit declaration budget can limit the number of descriptions. The previous fragment mode remains available through `group_by: "declaration"`. Previews, ordinary batch requests and the CLI keep their contracts. [Protocol and examples](ENRICHMENT.md#direct-worker-assignments).

**What the model receives.** In file mode, even when one method is selected, the host model can see the comments and the rest of the code of that file. Project exclusions and GRAI filters apply. The 3,000-line limit bounds one portion of source. Long lines can take many tokens, and the total context size depends on the host.

## Recovery after failures

For one worker, the number of descriptions accepted for the first time cannot exceed the number saved. If these values diverge, check the run state with `index_status`. Progress of the whole project and the counts of an individual worker are tracked separately.

| Symptom | Behavior of the local build |
| --- | --- |
| Rereading a saved group | The server returns `already_saved` and the current continuation or result. In file mode, even the original token restores the position after several saves. Repeating identical data does not double the counts. A conflicting write is rejected. |
| Assignment no longer active | An attempt to create a competing run on the same snapshot returns `run_in_progress`. Replacing a stopped run requires cancelling it with its own `batch`. After a change of project or source, the old token stays unusable. |
| Expired assignment | Ten minutes count from the issue or from the last new save in the run. Status polling and receipt replays do not extend the deadline. The 90-second activity indicator is independent. |
| Rejected fields | The worker receives an example object. For a wrong set of fields, the server returns `invalid_submission` with the field and the expected format. Evidence and group membership checks remain. |
| Inconsistent counts | The worker copies the ready `worker_result`. The coordinator compares `worker_run.saved`, `assigned`, `remaining_groups` and the overall queue through `index_status`. |

## Decisions on the attached audit

Item codes follow the audit's numbering, transliterated to Latin letters.

| Items | What is implemented and where the boundary lies |
| --- | --- |
| I-1. Repeated requests | On every request, GRAI checks the access rules and the file list. For up to 30 seconds it can reuse the sources it read and the verified database image when device, inode, size, mtime and ctime match. Changes and insufficient ctime precision require a full read. For `get_source`, Rust rechecks the hash of every requested file. Writes, status and task delivery pass the full check. |
| I-4, I-6. Java | An error without a position in a known file no longer makes every project file unreliable. Type errors are checked separately. Recognition of Spring, GraphQL and JAX-RS entry points and of jqwik tests is extended. Status shows aggregate skip reasons without the names of excluded files. |
| P-1, P-2, P-3. Lexical search | FTS5 splits compound names, abbreviations and digits. English stemming and partial matches, used when full matches are lacking, were added. Path, declaration kinds and tests are filtered before the candidate limit. Results weigh exact names, signature parts and initials, with BM25 within a tier. Signature and alias indexes were added. The method body window grew from 1,800 to 8,192 characters. Full recall over the whole source is not guaranteed. |
| A-1, A-2, A-7. Navigation | `get_source` accepts up to ten distinct declarations from one snapshot. An error in one item rejects the whole batch. Pagination preserves UTF-8 boundaries. The new `get_hierarchy` shows ancestors, implementations and overrides up to depth eight. Hints were added for ambiguous names and argument errors. |
| A-4. Descriptions | Beyond file assignments, chained calls that share a start are distinguished by the end of their range. Previous unambiguous references are kept. If both boundaries coincide, GRAI does not attribute an explanation at random. |

Version 0.3.5 already has `locate` with call and test context, partial table updates when descriptions are saved, adaptive Java limits and staged changes in the CLI. A separate `get_context` would largely duplicate `locate`. The current implementation keeps the model and host checks and the binding of descriptions to source evidence.

Dependency resolution for javac, exact recomputation of the dependency graph on edits, a system file watcher, WAL, analysis of arbitrary Git revisions through MCP and support for other languages each require a separate project. In particular, excluding the method body from the validation of a type description could leave stale claims about behavior. In this version validation stays strict.

## Measurements

The [scale.py](tests/scale.py) test creates a chain of Java classes, changes the first method and checks the MCP response before and after synchronization. It used five threads, a Java limit of 8,192 MiB and 20 repeated `get_calls` requests per run. The measurements come from one machine, with one run per table row.

| Build | Files | First index | First MCP read | Repeat p50 | Repeat p95 | One file changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original 0.3.5 | 1,000 | 5.53 s | 313 ms | 88.0 ms | 104.7 ms | 1.64 s |
| Final local build | 1,000 | 6.25 s | 222 ms | 4.0 ms | 4.5 ms | 1.04 s |
| Final local build | 3,001 | 16.39 s | 486 ms | 12.2 ms | 13.0 ms | 3.45 s |

At 3,001 files the build reached the audit's target of a p95 below 30 ms. All 3,000 links of the chain were resolved. Editing one file rewrote two maps. The first index of 1,000 files took longer in the final run. The database image with history grew from 2,236,416 to 2,293,760 bytes. The gain for repeated requests does not extend to initial indexing.

In [navigation.py](tests/navigation.py), the wanted result ranked first for nine of ten control queries and in the top three for all ten. The order repeated across three builds with 5, 1 and 5 threads. On GRAI's own Java code, [corpus.py](tests/corpus.py) checked 21 files, 758 symbols and 5,985 use sites. Of 4,357 calls, 1,502 remained unresolved. Most of them call Gson or JUnit, which the analysis without a classpath cannot bind. About 80 were calls to GRAI's own methods whose binding was dropped because of a compiler error in an argument or a parameter type. The release after 0.3.7 keeps those bindings. Analysis without a third-party classpath has limits. A missing link does not prove a missing call.

## Checks and rollout

- 56 Java tests, 30 Rust tests, 180 checks in the Python unittest suites and 10 widget tests passed. The rustfmt and Clippy checks with warnings denied passed without findings.
- [File assignments](tests/file_workers.py) were checked in nine scenarios with a real local MCP server and scripted answers. They include files of 3,000 and 6,002 lines, CRLF, Unicode, 110 declarations in one file, competing workers, receipt replays and cancellation.
- [Cache checks](tests/query_cache.py) cover substitution that preserves size and mtime, exclusion changes, permissions, and symbolic and hard links. The Codex and Claude checks ran in isolated profiles. [Reproduction commands](VERIFICATION.md#reproducing-the-checks).
- Real Luna and Haiku generations in the new version, token cost and productivity on a user's project were not measured. The checks confirm protocol behavior with simulated model answers.

The build creates the packages `dist/grai-codex.zip` and `dist/grai.mcpb`. A live session shows the new build through `grai_tasks.group_by` and `get_hierarchy`. After the new build is connected, an ordinary approved analysis or `grai sync` refreshes the old full-text index. A separate CLI `sync` run revokes the watch permission. To keep watching, use an approved analysis in MCP. Changes in Java recognition take effect at the next full analysis of the sources.
