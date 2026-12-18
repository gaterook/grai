# GRAI connector packages and Go migration

Design and acceptance specification · 18 December 2026 · baseline 9c7d370

## Outcome

A person can install the CLI, close the terminal and immediately browse every connector. A finite background job downloads the archives for this platform into the user's GRAI home. Selecting a connector in the connection form prioritizes its download. The first explicit test or invocation activates the required files and starts a worker. Later uses of the same verified version work without the distribution server. No system Java installation, development tools or administrator access are required.

The inventory at this revision has 52 types in 22 Java modules, plus the built-in MCP client. Keep the 53 IDs, aliases, 71 compatible service cards, existing connection IDs, tool names, arguments, templates, resources, approval policies, vault references and history. Never expose a partly ported connector as feature complete.

## Compatibility is a release requirement

The protected baseline is 52 driver types and 469 type/tool pairs (358 distinct names). It includes 302 reads, 164 mutations and three mixed operations. The built-in external MCP connector adds the 53rd type. Its upstream tools are dynamic and keep their existing discovery, pinning and approval rules. Preserve every existing tool of each type, including tools exposed only for particular configurations. A reduced subset, a missing mode, a read-only replacement or a tool returning an unsupported error fails acceptance.

* Compare each connector's schemas, secret declarations, policy, capabilities and every complete tool definition with [the checked-in baseline](../cmd/grai-pack/testdata/contract.json). Packaging must fail on drift. Only an intentional, reviewed contract change may regenerate the baseline with `go run ./cmd/grai-pack -version <version> -write-contract`. A driver port must pass against the existing baseline.
* Compare the embedded index, the actual GPP load and endpoint-specific `connector/tools` with an independent installation of the original runtime. Preserve dynamic inputs such as SSH runbook choices, templates, saved connections and all 124 catalog cards. Reject missing, duplicated or unexpected declarations and changes to inputs, outputs, metadata, default modes and risk at load time.
* Before switching a type to Go, exercise every operation with matching fixtures, including failures. Compare result shape, ordering, pagination, errors, permissions, masking, quotas, approvals, audit and cancellation. Exercise the connector-specific helpers, resources, templates, proxying and authentication paths. Run writes only on disposable fixtures and verify the resulting state. Matching definitions alone cannot establish behavioral compatibility.
* Keep the complete existing implementation in production while any of these checks remain open. Never switch a request between runtimes after dispatch.

## Current implementation

The first stage packages the original 22 JVM modules and their shared host as 23 independent verified archives. It supports install-time background prefetch, on-demand downloads, progress and explicit retry, lazy activation, private Java setup and uninstall. The native SQL prototype is injected only by isolated tests. It implements three read tools for SQLite, PostgreSQL and MySQL including MariaDB. Production uses the full SQL module for all ten operations per type. No pilot is selectable via a setting or included in the release index.

The migration targets and acceptance criteria below apply to subsequent ports as well. Actual background traffic still includes the complete Java inventory until each package is replaced.

A local macOS arm64 build with CGO disabled measured 6.66 MiB for the CLI tarball, 385.71 MiB for the 23 archives and an additional 53.97 MiB for the private JRE when needed. With all downloads paused at a loopback mirror, the installer returned before any connector archive was received. After prefetch, the mirror was stopped. The first SQL preparation took 0.26 seconds with an existing JVM and 2.36 seconds with JRE extraction. These are single-run local observations, excluding worker startup and database access. The pilot SQL archive is 5.38 MiB and is excluded from these totals.

## Install, prefetch and activation

1. Ship the native executable, UI, platform-independent descriptors and a release-pinned package index. Include the type and policy schemas, secret fields, tool definitions, capabilities and compatible service mappings locally. Generate descriptors from reviewed manifests. Fail the build on duplicates, missing types or schema drift. No connector driver imports in the CLI. An indicative compressed core budget is 8 MiB on darwin/arm64. Report the actual size in CI.
2. Both installers verify the CLI and select a matching package feed. Default to background download. A detached helper must not inherit terminal pipes, wait for the daemon, open a listener, start a connector or initialize the vault. Persist progress and failures under GRAI_HOME. Exit after completing the queue. Reconcile unfinished downloads at next explicit use. Preserve the legacy synchronous path when installing releases without package support. Keep --no-runtime, -NoRuntime and GRAI_SKIP_RUNTIME=1 as explicit opt-outs from automatic install-time downloads. Provide an on-demand alternative for metered networks and a foreground prefetch command for preparing an offline machine.
3. Cache compressed bytes by immutable digest under GRAI_HOME. Keep active payloads in a separate versioned location. Cache each unique package once regardless of aliases or connections. Limit background concurrency, respect proxy settings and honor configured distribution mirrors. A foreground request joins an in-flight transfer or jumps the queue. Do not start a second download for the same version. Cancelling a waiter must not break another caller. Use separate download and tool time budgets.
4. An explicit user selection starts preparation in the background and leaves the form editable. Selecting Logs requires a backend before resolving a package. Display pending, downloading, cached, activating, ready and failed states with progress when known. On error preserve the draft and allow retry. Switching a type invalidates stale UI callbacks. A cancelled form must never test, save, execute or retrieve credentials in the background.
5. Listing cards, fetching forms or schemas, viewing stored connections, suggestions, automatic discovery, automatic health checks, doctor, tools/list and find_tools must not trigger downloads or start missing workers. In particular distinguish automatic health and suggestions from button clicks. Return a local readiness state for absent packages. No false failed health for an unused type.
6. Explicit discovery, test including drafts, connection and first authorized tool use from UI, CLI or MCP can demand activation. Check the caller, connection, environment and tool enablement locally first. Await verified dependencies before classification and execution. Recheck permissions and configuration after waiting. On timeout return a retriable preparation status without queueing a later execution. Avoid blocking a UI request on a long transfer. The default UI transport timeout is shorter than many JRE downloads.
7. Only unpack the requested verified package and its dependencies. Keep verified archives for reuse. On a warm cache hit never consult latest or require internet access. Share a running worker when permissions and version match, reap idle processes and invalidate changed connections. Never unpack a component merely because it was prefetched. A JVM fallback uses one common plugin host. Probe Java 25+ and provision the pinned private JRE automatically if needed, including offline activation from cached bytes. Check it before use. Keep platform-specific JRE variants for Linux libc, macOS and Windows on x64 and arm64. A Go call must not require Java.
8. Missing archives when offline must produce an actionable package-specific error. Corrupt archives must be discarded or quarantined. A failed background job must not break a usable CLI or installed packages. Never require an automatic restart to pick up a newly activated package.

## Package boundary and integrity

Use GPP/1 over stdin and stdout with version negotiation, connector API major 2 and the existing 8 MiB frame limit. Launch Go connectors as separate OS/architecture executables. Use a shared package resolver for native, Go and JVM execution. Separate transport from tool policy. Keep typed operations for handshake, load, tools, test, suggestions, discovery, classification, preparation, description, execution, resources, quota, cancellation, secret callbacks, invalidation and shutdown. Do not silently ignore required capabilities.

The release index must bind a package ID, version, supported type IDs, OS, CPU and libc if applicable, kind, dependencies, relative asset name, compressed and decoded sizes, SHA-256 digests, protocol version, API version and schema digest to the installed CLI release. Pin immutable metadata in the verified CLI or require a signature with an embedded verification key. Refuse unsigned remote changes to those bindings, unknown executable paths, wrong platforms, hash mismatches and downgrade substitutions. No URL or executable comes from an MCP call, connection or model output. Do not advertise an incomplete asset set.

Use private directories, unique staging paths on the same filesystem, bounded streams and atomic activation. Validate paths, file kinds and safe internal JRE links. Reject traversal, outside links, devices and decompression over budget. Revalidate cached content before activation. Coordinate competing CLI, daemon and installer processes with per-package locking that recovers after a crash. Keep active versions usable during upgrades. Do not replace files in use on Windows. Garbage collect only owned inactive versions and abandoned partial files. Uninstall removes managed packages while retaining user data unless purge was requested.

Separate package assets from CLI updates. Older updaters match filenames by OS and CPU, so keep new assets in a separate feed or use names excluded by old updaters. New binary updates must match the exact artifact kind. Never select a driver archive as the CLI. Keep old release assets and caches compatible during rollout. Client packaging and clients connect must not reintroduce a full JVM installation.

Only the core can authorize requests and issue scoped call tokens. Preserve existing sandbox restrictions, minimal worker environment, host keys, TLS, SSH tunneling, path grants, network policy, masking, quotas, taint limits, approval previews and audit. Pass secrets only through existing scoped GPP callbacks after verification. Do not log credentials, request bodies or signed URLs. Bind prepared changes to connection, arguments, package generation and policy. If a change may have reached a server, record an unknown outcome and never automatically replay it or retry it using a different runtime.

## Target routing

The following is a migration target. Retain the current Java implementation for each type until it passes the parity gates. A package shared across types has a single download. Do not combine unrelated database engines into a mandatory bundle.

| Package | Type IDs | Intended implementation |
| --- | --- | --- |
| Built into core | mcp-server | Existing external MCP transport |
| SQL | postgres, mysql, sqlite | pgx/v5, go-sql-driver/mysql and modernc.org/sqlite through database/sql |
| SSH | ssh, ssh-logs | x/crypto/ssh, pinned host keys, jump hosts and scoped remote files |
| HTTP | http, influxdb, loki, chroma | net/http, OpenAPI and GraphQL parsers, versioned REST routes |
| AWS | aws, s3, dynamodb, athena, cloudwatch, redshift | AWS SDK v2, SigV4 and reviewed service definitions |
| Google REST | gcp, gcp-logging, bigquery, spanner, firestore | Google generated HTTP clients, discovery and rules |
| Azure | azure, azure-monitor, cosmosdb, azure-ai-search | Identity and resource SDKs plus Search REST API |
| Monitoring | prometheus, alertmanager | Project API clients and scoped operations |
| Alias | logs | Resolve only the configured Loki, CloudWatch, Google Logging, Azure Monitor or OpenSearch backend |
| Individual database packages | cassandra, clickhouse, duckdb, mongodb, neo4j, oracle, redis, sqlserver | One per engine. Use platform builds for DuckDB and validate CGO separately |
| Individual search packages | algolia, elasticsearch, meilisearch, milvus, opensearch, pinecone, qdrant, typesense, weaviate | One per service. Preserve existing REST endpoints when an SDK requires a different port or protocol |
| Other individual packages | cloudflare, databricks, firebase-rtdb, kubernetes, snowflake, trino | Include analytics, catalog, rules, exec, job cancellation and Presto support where applicable |
| JVM | h2, msaccess | Keep H2 JDBC and UCanAccess/Jackcess. A pilot must prove safe writes, cancellation, rollback, supported formats and protocol versions before switching |

This gives 50 migrated types, seven shared Go packages, 23 single-type Go packages and one routing alias. Two Java packages remain. The common host and JRE are independent dependencies. Download each only once. The measured macOS ARM64 prototype is 6.55 MiB for core plus descriptors and 5.02 MiB for the SQL package. These are sizing probes with selected calls. Re-measure real binaries and cache footprints per platform before release.

## Implementation order and acceptance

1. Separate discovery from installation. Introduce the package cache, detached prefetch, demand activation, progress and a release builder. Exercise the real existing connector inventory before changing database semantics. Support old full-runtime installations during the transition.
2. Add Go worker execution and exercise SQL in an isolated package. Port classification, plans, metadata, typed parameters, cursor limits, transactions, file restrictions, SSH and approval paths. Test against PostgreSQL, MySQL, MariaDB and SQLite. Compare behavior using identical fixtures without replaying live writes.
3. Migrate the SSH and HTTP packages, then cloud and monitoring families, then independent engines. Carry over provider-specific rules. Verify all nine Chroma operations with supplied vectors, InfluxDB v1–v3, Loki tenant isolation, Azure document fields and synonym maps, and backend-specific Logs behavior.
4. Enable each route only after its contract, policy, reliability, platform and performance checks pass. Keep a configurable rollback to a known-good version before a call starts. Remove redundant JARs only when the last dependent type is migrated. Retain the JVM fallback for unsupported native platforms.

| Test | Required result |
| --- | --- |
| Empty home and no Java | CLI usable before a slow download completes. All cards, forms and static tools available. No manual setup |
| Background job | Survives installer exit, stages compressed archives only, no orphan daemon or worker, failures observable |
| First selection during transfer | Foreground priority, one verified download, no repeated transfer for the same package |
| Offline after prefetch | First activation of cached Go and Java packages succeeds without network, only requested dependencies extracted |
| Interrupted transfer and parallel requests | No partial activation, one valid cached archive, recovery after process death |
| Corrupt, incompatible or substituted payload | Reject before execution and before access to secrets. Previous valid version remains usable |
| Upgrade, reinstall, rollback and cleanup | Old and new clients can coexist. No data loss, no active binary replacement, no accidental CLI asset selection |
| Policy parity | Disabled calls, missing approvals, cross-connection access and forbidden writes fail. Timed-out approved changes are never replayed |
| Regression matrix | Unit, integration, race and UI tests, installer tests, real representative connectors and six OS/architecture builds with platform exceptions explicitly reported |

Track initial CLI size, asynchronous download bytes, retained archive size, activated disk size, first cold call, first cached call, repeat call, and memory per live worker. Distinguish cached, activated and running in diagnostics. Distribution and release publication require separate authorization.
