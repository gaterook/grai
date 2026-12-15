# Running the local Java controls

Build with `./build.sh` and use the resulting binary together with its matching JAR and a full JDK 21 or later. Run one suite or all six.

```sh
target/grai eval graph
for suite in graph markdown describe search agent security
do
  target/grai eval "$suite" || exit 1
done
python3 -B tests/eval.py -v
```

Each invocation creates a private temporary home and a nine-file Java project. It launches the same executable as an MCP server over standard I/O with five workers, then deletes the fixture after the trial. The server writes Markdown to the temporary project and keeps SQLite and its integrity receipt in the isolated home under `~/.grai/`. It indexes embedded sources with no project build, model or network service. The global `--repo` flag has no effect on this command. The suite never reads or writes the selected project.

The [embedded fixture and checks](src/eval.rs) define the answers independently of the running index. The Basket source uses UTF-8 with LF and a final newline. Its pinned SHA-256 is `80d20f28ce89ecb60272346f2d40755d9f03e4bf291e9f84614abea5f06a23bf`. The overload control uses CRLF and a supplementary Unicode character before repeated calls.

## Reading the JSON report

A completed trial emits a `grai-eval/1` report. Compare the version, platform, architecture, fixture digest and initial snapshot under consistent JDK versions. Save the JDK version separately with the report. The fixture digest covers the ordered JSON array of relative path and source text pairs before any trial-specific edits. The CLI returns a nonzero exit status for a failed check. Inspect the named checks and per-suite metrics before interpreting the result. An unavailable worker or failure to build the initial index can stop the trial before a report is available.

| Suite | Evidence and scoring |
| --- | --- |
| `graph` | Six explicit calls in three methods. Each prediction must match the caller, UTF-8 byte range and target signature. Each expected site can match once. Precision divides correct pairs by reported resolved calls, with zero for an empty prediction set. Recall divides correct pairs by six. Extra and missing pairs fail the control. Separate checks cover a method reference, an interface override, unknown runtime dispatch and rebinding after adding a more specific overload. |
| `markdown` | Checks source hashes and paths at the root, under source folders and in two modules. Counts files and relative links, resolves destinations, checks type headings with their kind and project supertypes, pending lines without unexplained calls and qualified names for clashing types, and repeats indexing to detect duplicate output. |
| `describe` | Submits one scripted summary and call explanation to verify validation, replay, labeling and stale-answer rejection. The text is fixed. Human judgments and model-generated descriptions both have a denominator of zero. |
| `search` | Ten answerable lexical queries each have one target. Recall@10 counts targets in the first ten results divided by ten queries. MRR@10 averages reciprocal first ranks, scoring a miss as zero. A separate absent term must return no results. The control requires recall of at least 0.85 and MRR of at least 0.60. |
| `agent` | One scripted tool sequence locates a method, verifies its source, tests a path with dispatch expansion off and on, and checks the suggested test entry point. The call count excludes initialization and indexing. |
| `security` | Six controls cover digest mismatch, missing approval, stale evidence, source exclusions and literal filtering, preservation of manual edits and database tampering. A refresh holds a hand-edited card, leaves it untouched and publishes the rest. The final check independently derives the private database path, verifies the SQLite header and confirms that the project has no local database before damaging the disposable copy. |

The [CLI tests](tests/eval.py) also check that a caller's files and home stay untouched, invalid suites fail, ranking metrics can be recomputed from the raw ranks and two independent search runs agree.

## Limits of the evidence

The fixture is a regression control. Repeated runs reuse its questions and source code. They do not increase the independent sample size. No population confidence interval, real-project graph accuracy, model quality, time savings, cost savings or security certification follows from a passing report. `BindingAccuracyTest` measures binding accuracy only on GRAI's own sources, which use Gson and JUnit. It is not a population estimate.

A product evaluation still needs independently labeled repositories and queries, human review of generated claims and a paired agent study on unseen tasks. Freeze the revisions, accepted answers, model, budget and thresholds before the trial. Record host tokens per described declaration to check the rough `estimate.token_range`. Keep human-reviewed findings separate from these automated controls and report errors by project and task category.
