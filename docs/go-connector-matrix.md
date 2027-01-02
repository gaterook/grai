# Go connector packages

The default build routes 49 connector types and 457 tools to 23 downloadable Go executables. DuckDB, H2 and Microsoft Access use Java for 12 more tools. All 469 type and tool combinations have passing execution tests. The shared archive is downloaded and activated once even if multiple connections, aliases or types need it. Tool counts refer to the original type contracts. The last column describes representative checks, including local service simulations. The port column identifies the initial Go commit before subsequent fixes, or the retained JDBC implementation.

## Download and disk sizes

These are measured sizes for a local macOS arm64 build. The macOS CLI uses the system Keychain. All Go workers build with CGO disabled. The DuckDB JDBC archive includes its native engines for all supported JVM architectures. Sizes vary by platform, compiler and build version. One MiB is 1,048,576 bytes. Compressed archives remain cached after activation.

| Component | Download, MiB | Unpacked, MiB |
| --- | ---: | ---: |
| CLI including descriptors | 7.17 | 17.13 |
| All Go workers | 100.58 | 276.61 |
| Shared JVM host | 3.00 | 3.17 |
| DuckDB, H2, Access and the JVM host | 103.77 | 104.38 |
| All 27 driver and host archives | 204.35 | 380.99 |

The previous 23 JVM archives totaled 385.71 MiB on the same platform. A private JRE adds 53.97 MiB to background traffic on a machine without a suitable Java installation. Only DuckDB, H2 and Access need Java. A targeted Go download never requests a JRE or the JVM host.

## Connector matrix

Repeated package sizes describe the **same** file. Sum unique packages only. The three JDBC rows exclude the shared JVM host and JRE. Passed counts include one successful execution or more per declared tool.

| Type | Passed / tools | Package | Download, MiB | Unpacked, MiB | Port | Coverage |
| --- | ---: | --- | ---: | ---: | --- | --- |
| `alertmanager` | 6/6 | `go-monitoring` | 3.27 | 7.78 | `8c2cbf2` | HTTP fixtures and JVM silence comparisons |
| `algolia` | 12/12 | `go-search` | 3.36 | 8.02 | `3d5cbcf` | Search fixtures and JVM comparisons |
| `athena` | 9/9 | `go-warehouses` | 3.97 | 9.64 | `ddbddce` | Signed AWS requests, query and cancellation fixtures |
| `aws` | 5/5 | `go-aws` | 6.14 | 11.79 | `7cffffa` | Signed HTTPS, STS and Lambda fixtures, JVM operation sets |
| `azure` | 16/16 | `go-azure` | 4.08 | 9.91 | `2857ddb` | Azure API fixtures, tenant and resource checks |
| `azure-ai-search` | 11/11 | `go-search` | 3.36 | 8.02 | `7f4aed6` | Search fixtures and JVM comparisons |
| `azure-monitor` | 5/5 | `go-logs` | 4.03 | 9.87 | `997fe8d` | Log Analytics fixtures, KQL and tenant checks |
| `bigquery` | 12/12 | `go-gcp` | 4.26 | 10.32 | `fbebbbd` | Job, cost limit and paging fixtures |
| `cassandra` | 5/5 | `go-cassandra` | 3.63 | 8.76 | `b720052` | CQL v4 protocol fixture |
| `chroma` | 9/9 | `go-vector` | 3.29 | 7.89 | `823cf8b` | Vector fixtures and JVM comparisons |
| `clickhouse` | 8/8 | `go-clickhouse` | 3.17 | 7.54 | `3d7c7b5` | ClickHouse 25 container |
| `cloudflare` | 21/21 | `go-cloudflare` | 3.26 | 7.78 | `749162a` | REST fixtures and in-memory SQLite for D1 |
| `cloudwatch` | 6/6 | `go-logs` | 4.03 | 9.87 | `0b6872d` | Signed CloudWatch Logs and STS fixtures |
| `cosmosdb` | 10/10 | `go-azure` | 4.08 | 9.91 | `77a3701` | Signed API and batch rollback fixtures |
| `databricks` | 10/10 | `go-warehouses` | 3.97 | 9.64 | `63a634f` | Statement and Unity Catalog fixtures |
| `duckdb` | 4/4 | `duckdb` | 95.16 | 95.17 | JDBC | Local file, approved SQL, CSV and folder grants |
| `dynamodb` | 11/11 | `go-aws-data` | 3.89 | 9.51 | `4607ac9` | Signed DynamoDB and Streams fixtures |
| `elasticsearch` | 5/5 | `go-logs` | 4.03 | 9.87 | `afb37a7` | REST and ES\|QL fixtures |
| `firebase-rtdb` | 3/3 | `go-firebase-rtdb` | 3.20 | 7.61 | `03f6559` | Local emulator and JVM comparisons |
| `firestore` | 11/11 | `go-gcp` | 4.26 | 10.32 | `aa817cb` | Emulator and admin API fixtures |
| `gcp` | 9/9 | `go-gcp` | 4.26 | 10.32 | `2d8d977` | Discovery, API and scoped service fixtures |
| `gcp-logging` | 5/5 | `go-logs` | 4.03 | 9.87 | `c94c0fc` | Cloud Logging and project fixtures |
| `h2` | 4/4 | `h2` | 2.58 | 2.65 | JDBC | Packaged H2 TCP database, pending and approved writes |
| `http` | 5/5 | `go-http` | 3.38 | 8.05 | `7520959` | Local HTTP, TLS, OpenAPI and JVM comparisons |
| `influxdb` | 7/7 | `go-influxdb` | 4.20 | 10.55 | `d059db2` | InfluxDB 1, 2 and 3 containers and HTTP fixtures |
| `kubernetes` | 13/13 | `go-kubernetes` | 3.76 | 8.93 | `bfded21` | TLS API and WebSocket exec fixtures |
| `logs` | 9/9 | `go-logs` | 4.03 | 9.87 | `eb12cc8` | 31 successful backend and tool combinations |
| `loki` | 6/6 | `go-logs` | 4.03 | 9.87 | `7e8d2a4` | HTTP fixtures and JVM comparisons |
| `meilisearch` | 10/10 | `go-search` | 3.36 | 8.02 | `afc51f2` | Search fixtures and JVM comparisons |
| `milvus` | 8/8 | `go-vector` | 3.29 | 7.89 | `e424132` | Vector fixtures and JVM comparisons |
| `mongodb` | 16/16 | `go-mongodb` | 4.35 | 10.69 | `ae6349c` | OP_QUERY and OP_MSG fixtures |
| `msaccess` | 4/4 | `msaccess` | 3.03 | 3.40 | JDBC | Temporary Access file, approved write and read-back |
| `mysql` | 10/10 | `go-sql` | 9.45 | 35.01 | `70c5f3e` | MySQL and MariaDB containers |
| `neo4j` | 5/5 | `go-neo4j` | 3.68 | 9.09 | `0a97c54` | Bolt protocol fixture |
| `opensearch` | 5/5 | `go-logs` | 4.03 | 9.87 | `334bdd1` | REST, PPL and signing fixtures |
| `oracle` | 10/10 | `go-oracle` | 8.88 | 38.51 | `e9e91ae` | Oracle Free container |
| `pinecone` | 9/9 | `go-vector` | 3.29 | 7.89 | `a431fa0` | Vector fixtures and JVM comparisons |
| `postgres` | 10/10 | `go-sql` | 9.45 | 35.01 | `237c681` | PostgreSQL 16 container |
| `prometheus` | 12/12 | `go-monitoring` | 3.27 | 7.78 | `69d4786` | HTTP fixtures and JVM comparisons |
| `qdrant` | 9/9 | `go-vector` | 3.29 | 7.89 | `07cf7af` | Vector fixtures and JVM comparisons |
| `redis` | 25/25 | `go-redis` | 4.01 | 10.32 | `d10d4c2` | Redis 8 container |
| `redshift` | 8/8 | `go-warehouses` | 3.97 | 9.64 | `d5bae6d` | Signed Data API fixtures |
| `s3` | 12/12 | `go-aws-data` | 3.89 | 9.51 | `dde3998` | Signed S3 fixtures and JVM payload comparison |
| `snowflake` | 9/9 | `go-warehouses` | 3.97 | 9.64 | `8976dce` | SQL API fixtures with RSA authentication |
| `spanner` | 6/6 | `go-gcp` | 4.26 | 10.32 | `bc26528` | Emulated REST, schema, plans, DML and transactions |
| `sqlite` | 10/10 | `go-sql` | 9.45 | 35.01 | `b9f6f93` | Local SQLite and packaged approval flow |
| `sqlserver` | 10/10 | `go-sqlserver` | 5.99 | 21.06 | `88a9eb1` | SQL Server 2022 container |
| `ssh` | 13/13 | `go-ssh` | 3.33 | 7.97 | `b0617eb` | Local SSH and SFTP servers, Docker and systemd fixtures |
| `ssh-logs` | 3/3 | `go-ssh` | 3.33 | 7.97 | `2faf3e9` | Local SSH and SFTP servers |
| `trino` | 9/9 | `go-warehouses` | 3.97 | 9.64 | `2e3ce9c` | Trino 484 container and Presto fixture |
| `typesense` | 11/11 | `go-search` | 3.36 | 8.02 | `238dbd5` | Search fixtures and JVM comparisons |
| `weaviate` | 8/8 | `go-vector` | 3.29 | 7.89 | `ebafa4c` | Vector fixtures and JVM comparisons |

## Verification boundary

* The [release check](../scripts/check-go-connectors.sh) with `GRAI_TEST_ALL_TOOLS=1` requires all 469 successful executions. The registered Go driver tests cover 407 tools. The SQL tests cover 50 through GPP. Twelve more run through the packaged JDBC connectors, including write approval and read-back. The [checker](../scripts/check-tools/main.go) compares the names with the original contract, independent of the runtime index.
* SQL Server 2022 and Oracle Free were also tested locally in disposable containers. CI uses offline database fixtures for those two engines. PostgreSQL, MySQL, MariaDB, ClickHouse, Redis and InfluxDB run in local containers in the full check. SQLite, DuckDB, Access and H2 use temporary databases.
* The package check compares all 52 driver types and 469 type/tool pairs with the independent JVM installation, including schema, policy, loaded tools and endpoint discovery. DuckDB, H2 and Access contribute four tools each. The built-in MCP client discovers its tools separately. The package suite checks saved AWS, Azure, Cloudflare and GCP connections against the JVM, as well as SSH trust on a Redis tunnel and approved SQLite and HTTP changes.
* Loopback fixtures cover service requests, representative failures, reads and approval-bound mutations. The search and vector comparisons cover 110 successful executions and 33 refusals. The AWS comparison checks operation classifications across 428 service models. That check does not execute 19,222 network operations.
* The Go `kubernetes` driver deliberately differs from the JVM reference in its connection settings: with a kubeconfig, only the kubeconfig decides the CA and TLS verification, and only the person sets the proxy. The package check leaves out only the parts of the `kubernetes`, `s3` and `ssh-logs` connection settings that changed on purpose (the CA and TLS-verification settings that moved under the token mode, the proxy's description and person-only mark, the bucket entries' description and pattern, the description of the log connector), fails when one of them matches the JVM reference again, and compares the rest; the checked-in contract pins the Go settings.
* The Go `s3` driver deliberately differs from the JVM S3 reference on bucket owners. On Amazon S3 it sends the expected bucket owner on every bucket request, also for buckets the connection lists, because a pattern such as `acme-*` matches names any account can create. A list entry may name the owning account as `name@account`, or accept any owner of one exact bucket as `name@any`. The JVM reference rejects these entries and sends no owner for listed buckets, so the payload comparison leaves them out.
* The Go `ssh-logs` driver deliberately differs from the JVM reference in how it searches. It reads the files over SFTP, masks all lines in batches and then filters. It runs no `grep`, `head` or `tail` on the server: an account that may only use SFTP is enough, and the time of a search does not tell whether the raw log holds a text that masking hides. The texts of its tools say so, and the package check expects exactly these changes.
* No customer systems or live cloud accounts are used. Real provider permissions, service versions, failure modes and performance still require provider-specific acceptance testing. The CLI and 49 CGO-free connector implementations compiled for macOS, Linux and Windows on arm64 and amd64. DuckDB loads the native library for its Java runtime. On Windows ARM64 it uses x64 Java under [Windows 11 x64 emulation](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation). Each Go worker matches the CLI architecture.

## Installation and remaining checks

In an earlier packaging benchmark on a loopback mirror with archive responses held back and system Java blocked, the installer returned in 0.77 seconds. The background downloader cached the 27 assets and a private JRE once each. It extracted nothing. After the mirror was stopped, preparing PostgreSQL took 0.23 seconds, MySQL reused the same executable, and preparing H2 including Java extraction took 2.91 seconds. With install-time prefetch disabled, requesting PostgreSQL downloaded only the 9.57 MiB SQL archive. These are single-run local measurements, excluding remote transfers, process startup and database queries.

SQL parsing, connection reuse and the detail of error messages can differ from JDBC. An explicit MySQL public-key retrieval opt-out requires TLS when using a password. The InfluxDB v1 fixture covers retention-policy-scoped deletes, which the tested v1 server rejected. Resource discovery from successful saved connection tests is bound to the signed connection version. A changed discovery snapshot invalidates pending approvals. No new saved-template management interface is included.
