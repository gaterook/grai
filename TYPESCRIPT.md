# TypeScript in GRAI

GRAI supports Java and TypeScript in the same index. Use the [guided installer](INSTALL.md#guided-installation) or a prebuilt macOS package. With a guided installation, run `grai doctor` to check the runtime. The example below uses the source checkout so the test adapter is available.

## Try a local project

Follow the [build prerequisites](INSTALL.md#prerequisites) and install Node.js 22.18+ and npm. Run these commands at the root of this checkout.

```sh
./build.sh
server="$PWD/target/grai"
"$server" doctor
```

Look for `typescript_worker` in the report. The compiler and standard library come from the pinned TypeScript 5.9.3 package embedded in the executable. Run `"$server" licenses` for its notices. Analysis needs a trusted Node.js 20+ executable outside the project and `node_modules`. Set `GRAI_NODE` to its absolute path in the MCP server environment if the client cannot find Node. Keep a full JDK 21+ for the shared query worker. Java-only checkouts can run without Node.

This example uses [Node's native TypeScript support](https://nodejs.org/api/typescript.html). It creates a temporary project and runs only its two example tests.

```sh
project="$(mktemp -d)"
printf '%s\n' '{"type":"module"}' > "$project/package.json"
echo 'export function double(value: number) { return value * 2 }' > "$project/calc.ts"
cat > "$project/calc.test.ts" <<'TEST'
import test from 'node:test'
import { strictEqual } from 'node:assert'
import { double } from './calc.ts'
test('double', () => strictEqual(double(3), 6))
TEST
cat > "$project/health.test.ts" <<'TEST'
import test from 'node:test'
test('healthy', () => {})
TEST
"$server" --repo "$project" sync
"$server" --repo "$project" search double --text
runner="$PWD/examples/test-selection/node.py"
python3 -B "$runner" --grai "$server" --repo "$project" --runner-key stdlib-v1 --run
python3 -B "$runner" --grai "$server" --repo "$project" --runner-key stdlib-v1
echo 'export function double(value: number) { return value + value }' > "$project/calc.ts"
"$server" --repo "$project" sync
python3 -B "$runner" --grai "$server" --repo "$project" --runner-key stdlib-v1
```

The second plan reuses both passes. The final plan selects `calc.test.ts` because it imports the changed function. It defers `health.test.ts`. A deferred test is still outstanding. Use `--run --full` for a fresh run of both. Replace the sample runner key whenever external dependencies, resources or the environment change.

## Use the same MCP tools

Use the GRAI plugin in Codex or Claude Code. For a custom stdio server, set the command to the absolute path of `grai` and pass the argument `mcp`. Select a specific directory with `grai_analyze` and `{"path":"/absolute/project","confirm":true}`. Include its `project_id` on subsequent requests. Check the selected path with `index_status`.

| Task | Calls and example arguments |
| --- | --- |
| Find the definition | `get_symbol` with `{"symbol":"double"}`, or `search` with `{"query":"double","kinds":["method"]}`. Functions use the shared method kind. |
| Navigate | Pass the returned ID to `get_calls` with `direction: "in"`, `get_hierarchy` or `find_path`. Use `outline` for a file or directory. Use `get_source` with the returned snapshot, source ID and digest. |
| Find behavior | `locate` searches source and saved descriptions. Use [enrichment](ENRICHMENT.md) to describe declarations and calls. File assignments can send whole files, including comments, to the host model. |
| Review edits | Refresh with `grai_index` and `confirm: true` after a save or wait for the watcher. Use `impact` with `{"base":"previous"}`. The CLI also supports [staged snapshots](STAGED.md). |
| Select tests | Use `grai_test_plan` for a preview. Supply a trusted runner's context and inventory for reuse. The example runner prints these arguments with `--request`. Submit verified results to `grai_test_record` in the same session. |

The [test selection protocol](TEST_SELECTION.md) combines static dependencies and previously observed inputs. The external `node:test` adapter records loaded files through [V8 coverage](https://nodejs.org/api/cli.html#node_v8_coveragedir), including some dynamic imports. GRAI itself never starts tests. For Jest, Vitest and Playwright, supply your runner's actual inventory and outcomes. Use the project's complete checks before merging.

## Scope and limitations

- By default the scanner indexes Java, `.ts`, `.tsx`, `.mts` and `.cts` together, including declarations such as `.d.ts`. Set `languages: [typescript]` or `languages: [java]` alongside `version: 1` in `.grai/config.yaml` to restrict the project. Plain JavaScript and dependency directories are outside the source index.
- GRAI selects source files using its [scan rules](README.md) and reads eligible `tsconfig.json` and `tsconfig.*.json` for module resolution. Include those configs when limiting the scan. The nearest `tsconfig.json` supplies module settings. Matching `tsconfig.app.json`, `tsconfig.spec.json` and `tsconfig.test.json` can supply more specific settings based on `files`, `include` and `exclude`. Local relative inheritance, `baseUrl` and `paths` work within the scanned files. The compiler host has no project filesystem access. It loads no project plugins, build scripts, dependency packages or package exports.
- Imports, re-exports, functions, methods, fields, classes, interfaces, inheritance, overrides and JSX components contribute to the graph. Module symbols represent top-level code. TypeScript IDs start with `ts:`. Use IDs to distinguish duplicate names across languages and modules. Source spans use UTF-8 byte offsets. [SCIP](SCIP.md) can add verified bindings.
- The graph represents static relationships. Runtime dispatch, generated code, external packages, framework wiring and computed imports can leave gaps. Cross-language calls through HTTP or a process boundary need runner evidence. Inspect the reported limitations. Syntax errors, unresolved relative imports and incomplete config inheritance trigger a conservative test plan.
