# Test selection for local iterations

Use a fresh Java or TypeScript index, a test inventory and actual results from a trusted runner. GRAI combines dependencies from the source graph with inputs observed by the runner. A plan can speed up the next feedback cycle. Keep required full builds and integration checks, especially before merging.

## From an assistant

1. Check that `tools/list` includes `grai_test_plan`. Check the selected path and freshness with `index_status`. On `source_changed`, wait for the watcher or refresh the approved project. Use the current `project_id` on every interactive request. Omit it on a fixed server or the CLI.
2. Call `grai_test_plan` with the runner's arguments. Without a runner, call with just the project ID for a preview. This lists indexed test sources and prioritizes known changes since the previous graph. A preview has no cache hits and cannot authorize a record.
3. Read every page by repeating the arguments with the returned `cursor`. The summary covers the whole catalog. A plan without discovered tests needs a runner inventory or a full suite. Never interpret an empty page as a successful suite.
4. Run the `run` entries in order through the project's approved runner. Report `cached` separately as reused passes. Report `deferred` as outstanding checks. Treat IDs and paths as data. Never interpolate tool output into a shell command.
5. After validating that the build, inputs and environment are unchanged, send actual results to `grai_test_record`. This requires a server with `--setup`. Save failures too. If an edit, selection or newer report invalidates the plan, discard the stale batch and plan again. Do not re-label old results with a new plan ID.

The CLI shares the same private history. Use `grai test plan` and `grai test record` with a JSON object on stdin. Each interactive selection has its own plan IDs, so finish a plan through the same interface that created it. A runner using the CLI for both steps can publish results that a later MCP plan reuses.

## Ready-to-run examples

Use these scripts only on a trusted checkout. Each script shows the plan by default, prints the planner arguments for MCP with `--request`, and executes tests only with `--run`. Add `--full` to `--run` to include deferred and cached checks. Both examples supply partial observations. Neither certifies complete runtime dependencies.

### TypeScript and node:test

The [Node example](examples/test-selection/node.py) uses the [Node.js test runner](https://nodejs.org/api/test.html) with [native TypeScript support](https://nodejs.org/api/typescript.html) and records loaded project scripts from [V8 coverage](https://nodejs.org/api/cli.html#node_v8_coveragedir). Use a standalone project, Node.js 22.18+, explicit import extensions and erasable syntax. For TSX or more syntax, install a trusted `tsx` loader in the test project and add `--tsx` on every invocation. The external runner starts one process per selected file. It checks the source inventory against the index and treats an incomplete or skipped run as unverified. The discovery convention is 1–100 `.test` or `.spec` files ending in `.ts`, `.tsx`, `.mts` or `.cts`.

Set `project` to the project directory and `runner_key` to a non-secret revision covering resolved dependencies, fixtures, environment and any other inputs outside the index. Change the key when these change. Run from the GRAI checkout.

```sh
target/grai --repo "$project" sync
python3 -B examples/test-selection/node.py --grai "$PWD/target/grai" --repo "$project" --runner-key "$runner_key" --run
python3 -B examples/test-selection/node.py --grai "$PWD/target/grai" --repo "$project" --runner-key "$runner_key" --request
```

This example targets `node:test`. For Jest, Vitest or Playwright use the same MCP contract with your own runner. Only a runner can attest to a complete, deterministic input set.

### Maven and JUnit

[The Maven example](examples/test-selection/maven.py) assumes JDK 21 in `JAVA_HOME`, offline Maven dependencies, a standard single module, Surefire 3.x, default test naming, one top-level test class per file and no custom `argLine`. It supports up to 100 classes. Use a Java-only index for this adapter (set `languages: [java]` in a mixed checkout or select the module directory). It checks that the Java files match the index, copies `pom.xml`, `.mvn` and `src` into a temporary directory and runs one Maven invocation per selected class. This isolates class-loading traces and can cost more than one normal invocation for a cold suite. A temporary copy does not sandbox project code.

From the GRAI checkout, set `project` to the absolute Maven project path and `runner_key` to a non-secret revision covering resolved dependencies, settings, profiles and external inputs. Change it whenever these change. Use this example only for deterministic tests.

```sh
server="$PWD/target/grai"
runner="$PWD/examples/test-selection/maven.py"
"$server" --repo "$project" sync
python3 -B "$runner" --repo "$project" --grai "$server" --runner-key "$runner_key" --run
python3 -B "$runner" --repo "$project" --grai "$server" --runner-key "$runner_key" --request
```

The first run seeds the cache. Pass the second command's JSON to `grai_test_plan` with the verified project ID. After editing Java, sync and repeat. The runner reads fresh Surefire reports and JVM class loads, including classes loaded by reflection. Missing or inconsistent reports cannot produce a cached pass.

### GRAI's own updates suite

[The Python adapter](tests/tools/grai_test_plan.py) fingerprints the build and test inputs. It observes CLI queries and MCP calls from each Python test and maps them to likely Java worker sources. This can catch dependencies that cross the Python, Rust and Java processes. It invalidates the whole group after Rust, fixture or environment changes and reruns watcher tests every time. Rebuild after source edits.

```sh
./build.sh
target/grai sync
python3 -B tests/tools/grai_test_plan.py updates --run --full
python3 -B tests/tools/grai_test_plan.py updates --request
python3 -B tests/tools/grai_test_plan.py updates --run --failfast
```

With `--failfast`, only executed tests get new records. Keep `python3 -B tests/run.py --strict` for standard verification.

## Runner contract

Use a stable ID per executable unit, such as a class, method or parameterized case. Include a suite or module prefix to prevent collisions. A new report replaces the last outcome of that ID in this checkout. Report a source-level pass only when the runner actually checked the entire unit.

The following templates use placeholders. Fill in the SHA-256 values from a trusted runner and the plan ID from the current response. Do not guess a digest or infer a passed status from the absence of errors.

```json
{
  "context": "<runner SHA-256>",
  "tests": [{"id":"demo.InvoiceTest","source":"src/test/java/demo/InvoiceTest.java"}],
  "inputs": {"pom.xml":"<file SHA-256>"},
  "limit": 25
}
```

* `context` is a lowercase SHA-256 over the runner version, build and test options, runtime, OS, dependencies, configuration, resources, generated files and other relevant inputs outside the index. Include excluded source files if they affect the build. If these inputs cannot be tracked, use a preview or mark the affected checks uncacheable.
* `tests` accepts 1–1,000 distinct IDs with indexed source files or paths declared in `inputs`. Omitting it selects source files with test markers. This heuristic may include helpers and miss custom test layouts. `inputs` accepts up to 1,000 project-relative external paths and their lowercase SHA-256 digests. GRAI opens no paths supplied by the runner. Any change to the catalog or extra inputs invalidates that catalog.
* `limit` is 1–100, default 25. Pages may be smaller to bound response size. The CLI accepts up to 128 KiB per request. Partition large suites into stable catalogs of distinct IDs and plan them in sequence.
* `indexed_sources_sha256` is the SHA-256 of a compact UTF-8 JSON object mapping each indexed source path to its lowercase content SHA-256, with sorted keys. Verify it against the intended source set if the runner requires an exact match.

An example record after one actual pass follows. Repeat the same context, tests and inputs, omitting pagination fields.

```json
{
  "context": "<runner SHA-256>",
  "tests": [{"id":"demo.InvoiceTest","source":"src/test/java/demo/InvoiceTest.java"}],
  "inputs": {"pom.xml":"<file SHA-256>"},
  "plan_id": "<current plan ID>",
  "confirm": true,
  "results": [{
    "id":"demo.InvoiceTest",
    "status":"passed",
    "duration_ms":127,
    "covered":["src/main/java/demo/Invoice.java"],
    "complete":false
  }]
}
```

Record 1–100 distinct outcomes per batch. Status is `passed`, `failed`, `error` or `skipped`. Optional `duration_ms` is an integer up to 86,400,000. Set `cacheable:false` for unstable tests and uncontrolled external state. Supply up to 1,000 distinct indexed or declared paths in `covered`. Invalid batches publish nothing. Use the returned `plan_id` for the next batch. The MCP server validates the request and fingerprints, but trusts the runner's assertions. It never runs the build, tests or project code.

## How to read a plan

| Action | Meaning |
| --- | --- |
| `run` | Execute now. Includes new, failed, skipped or uncacheable checks, changed dependencies, inventory or configuration, and cases with insufficient evidence. |
| `cached` | Reuse a recorded pass with matching inputs on the same snapshot, or on a changed snapshot only with a runner-certified complete input set and matching static and observed inputs. |
| `deferred` | A previous pass exists and no known dependency changed. The snapshot changed and evidence is partial. The test still needs verification. |

Static inputs include the test source, helper files, transitive references, ambiguous targets and possible implementations. The planner compares these and observed inputs with each test's **last actual run** across any number of index refreshes. New, removed or renamed indexed sources widen the plan. Broken syntax, duplicate declarations, a damaged graph or traversal budget exhaustion can force a full run or require an index refresh. Missing external types, runtime dispatch and configuration can still hide dependencies. Check `coverage` and `reason`.

Use `complete:true` only if the runner independently guarantees an exhaustive input set and supplies it in a nonempty `covered` list. A sample of loaded classes, a coverage report from one execution or an absent graph edge cannot establish completeness. `cached_duration_ms` sums recorded durations of reusable passes. Parallelism, startup and time spent planning affect real elapsed time.

History lives in `~/.grai/db/<id>/test-results-v1.json` for this checkout. It contains test IDs, outcomes, durations, observed paths and digests. Keep sensitive data out of IDs and paths. No logs or raw environment values are needed. An invalid checksum discards reuse. Delete that file with writers stopped to clear history or recover from the 32 MiB size limit. Separate worktrees start with independent histories.
