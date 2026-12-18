# Go connector packages

The Go build profile routes 50 types to 24 downloadable Go executables. There are 461 type/tool pairs. The shared archive is downloaded and activated once even if multiple connections, aliases or types need it. Tool counts refer to the original type contracts. The last column describes representative checks, including local service simulations. The commit column identifies each port before subsequent fixes.

## Download and disk sizes

These are measured sizes for a local macOS arm64 build. The CLI was built with CGO disabled. The DuckDB worker links the native library using CGO. Sizes vary by platform, compiler and build version. One MiB is 1,048,576 bytes. Compressed archives remain cached after activation.

| Component | Download, MiB | Unpacked, MiB |
| --- | ---: | ---: |
| CLI including descriptors | 6.69 | 16.05 |
| All Go workers | 123.28 | 336.67 |
| H2, Access and the JVM host | 8.62 | 9.22 |
| All 27 driver and host archives | 131.90 | 345.89 |

The previous 23 JVM archives totaled 385.71 MiB on the same platform. A private JRE adds 53.97 MiB to background traffic on a machine without a suitable Java installation. Only H2 and Access need Java. A targeted Go download never requests a JRE or the JVM host.

## Connector matrix

Repeated package sizes describe the **same** file. Sum unique packages only.

| Type | Tools | Package | Download, MiB | Unpacked, MiB | Port | Coverage |
| --- | ---: | --- | ---: | ---: | --- | --- |
| `alertmanager` | 6 | `go-monitoring` | 3.27 | 7.74 | `8c2cbf2` | HTTP fixtures and JVM silence comparisons |
| `algolia` | 12 | `go-search` | 3.36 | 7.95 | `3d5cbcf` | Search fixtures and JVM comparisons |
| `athena` | 9 | `go-warehouses` | 3.98 | 9.61 | `ddbddce` | Signed AWS requests, query and cancellation fixtures |
| `aws` | 5 | `go-aws` | 6.16 | 11.77 | `7cffffa` | Signed HTTPS, STS and Lambda fixtures, JVM operation sets |
| `azure` | 16 | `go-azure` | 4.06 | 9.79 | `2857ddb` | Azure API fixtures, tenant and resource checks |
| `azure-ai-search` | 11 | `go-search` | 3.36 | 7.95 | `7f4aed6` | Search fixtures and JVM comparisons |
| `azure-monitor` | 5 | `go-logs` | 4.03 | 9.83 | `997fe8d` | Log Analytics fixtures, KQL and tenant checks |
| `bigquery` | 12 | `go-gcp` | 4.27 | 10.28 | `fbebbbd` | Job, cost limit and paging fixtures |
| `cassandra` | 5 | `go-cassandra` | 3.59 | 8.60 | `b720052` | CQL v4 protocol fixture |
| `chroma` | 9 | `go-vector` | 3.28 | 7.82 | `823cf8b` | Vector fixtures and JVM comparisons |
| `clickhouse` | 8 | `go-clickhouse` | 3.18 | 7.50 | `3d7c7b5` | ClickHouse 25 container |
| `cloudflare` | 21 | `go-cloudflare` | 3.27 | 7.72 | `749162a` | REST fixtures and in-memory SQLite for D1 |
| `cloudwatch` | 6 | `go-logs` | 4.03 | 9.83 | `0b6872d` | Signed CloudWatch Logs and STS fixtures |
| `cosmosdb` | 10 | `go-azure` | 4.06 | 9.79 | `77a3701` | Signed API and batch rollback fixtures |
| `databricks` | 10 | `go-warehouses` | 3.98 | 9.61 | `63a634f` | Statement and Unity Catalog fixtures |
| `duckdb` | 4 | `go-duckdb` | 22.51 | 61.89 | `c57f68b` | Local DuckDB engine and CSV |
| `dynamodb` | 11 | `go-aws-data` | 3.89 | 9.46 | `4607ac9` | Signed DynamoDB and Streams fixtures |
| `elasticsearch` | 5 | `go-logs` | 4.03 | 9.83 | `afb37a7` | REST and ES\|QL fixtures |
| `firebase-rtdb` | 3 | `go-firebase-rtdb` | 3.21 | 7.57 | `03f6559` | Local emulator and JVM comparisons |
| `firestore` | 11 | `go-gcp` | 4.27 | 10.28 | `aa817cb` | Emulator and admin API fixtures |
| `gcp` | 9 | `go-gcp` | 4.27 | 10.28 | `2d8d977` | Discovery, API and scoped service fixtures |
| `gcp-logging` | 5 | `go-logs` | 4.03 | 9.83 | `c94c0fc` | Cloud Logging and project fixtures |
| `http` | 5 | `go-http` | 3.39 | 8.00 | `7520959` | Local HTTP, TLS, OpenAPI and JVM comparisons |
| `influxdb` | 7 | `go-influxdb` | 4.21 | 10.50 | `d059db2` | InfluxDB 1, 2 and 3 containers and HTTP fixtures |
| `kubernetes` | 13 | `go-kubernetes` | 3.77 | 8.90 | `bfded21` | TLS API and WebSocket exec fixtures |
| `logs` | 9 | `go-logs` | 4.03 | 9.83 | `eb12cc8` | Backend selection and log fixtures |
| `loki` | 6 | `go-logs` | 4.03 | 9.83 | `7e8d2a4` | HTTP fixtures and JVM comparisons |
| `meilisearch` | 10 | `go-search` | 3.36 | 7.95 | `afc51f2` | Search fixtures and JVM comparisons |
| `milvus` | 8 | `go-vector` | 3.28 | 7.82 | `e424132` | Vector fixtures and JVM comparisons |
| `mongodb` | 16 | `go-mongodb` | 4.35 | 10.60 | `ae6349c` | OP_QUERY and OP_MSG fixtures |
| `mysql` | 10 | `go-sql` | 9.57 | 35.01 | `70c5f3e` | MySQL and MariaDB containers |
| `neo4j` | 5 | `go-neo4j` | 3.57 | 8.60 | `0a97c54` | Bolt protocol fixture |
| `opensearch` | 5 | `go-logs` | 4.03 | 9.83 | `334bdd1` | REST, PPL and signing fixtures |
| `oracle` | 10 | `go-oracle` | 9.04 | 38.49 | `e9e91ae` | Oracle Free container |
| `pinecone` | 9 | `go-vector` | 3.28 | 7.82 | `a431fa0` | Vector fixtures and JVM comparisons |
| `postgres` | 10 | `go-sql` | 9.57 | 35.01 | `237c681` | PostgreSQL 16 container |
| `prometheus` | 12 | `go-monitoring` | 3.27 | 7.74 | `69d4786` | HTTP fixtures and JVM comparisons |
| `qdrant` | 9 | `go-vector` | 3.28 | 7.82 | `07cf7af` | Vector fixtures and JVM comparisons |
| `redis` | 25 | `go-redis` | 4.00 | 10.19 | `d10d4c2` | Redis 8 container |
| `redshift` | 8 | `go-warehouses` | 3.98 | 9.61 | `d5bae6d` | Signed Data API fixtures |
| `s3` | 12 | `go-aws-data` | 3.89 | 9.46 | `dde3998` | Signed S3 fixtures and JVM payload comparison |
| `snowflake` | 9 | `go-warehouses` | 3.98 | 9.61 | `8976dce` | SQL API fixtures with RSA authentication |
| `spanner` | 6 | `go-gcp` | 4.27 | 10.28 | `bc26528` | Local emulator for both SQL dialects |
| `sqlite` | 10 | `go-sql` | 9.57 | 35.01 | `b9f6f93` | Local SQLite and packaged approval flow |
| `sqlserver` | 10 | `go-sqlserver` | 6.03 | 20.97 | `88a9eb1` | SQL Server 2022 container |
| `ssh` | 13 | `go-ssh` | 3.31 | 7.87 | `b0617eb` | Local SSH and SFTP servers, Docker and systemd fixtures |
| `ssh-logs` | 3 | `go-ssh` | 3.31 | 7.87 | `2faf3e9` | Local SSH and SFTP servers |
| `trino` | 9 | `go-warehouses` | 3.98 | 9.61 | `2e3ce9c` | Trino 484 container and Presto fixture |
| `typesense` | 11 | `go-search` | 3.36 | 7.95 | `238dbd5` | Search fixtures and JVM comparisons |
| `weaviate` | 8 | `go-vector` | 3.28 | 7.82 | `ebafa4c` | Vector fixtures and JVM comparisons |

## Verification boundary

* The package check compares all 52 driver types and 469 type/tool pairs with the independent JVM installation, including schema, policy, loaded tools and endpoint discovery. H2 and Access contribute four tools each. The built-in MCP client discovers its tools separately. The package suite checks saved AWS, Azure, Cloudflare and GCP connections against the JVM, as well as SSH trust on a Redis tunnel and approved SQLite and HTTP changes.
* Loopback fixtures cover service requests, representative failures, reads and approval-bound mutations. The search and vector comparisons cover 110 successful executions and 33 refusals. The AWS comparison checks operation classifications across 428 service models. That check does not execute 19,222 network operations.
* No customer systems or live cloud accounts are used. Real provider permissions, service versions, failure modes and performance still require provider-specific acceptance testing. The CLI and 49 CGO-free connector implementations compiled for macOS, Linux and Windows on arm64 and amd64. The DuckDB engine and tool tests ran on macOS arm64 and on an x86-64 macOS build under translation. Linux and Windows execution has not been verified. The pinned DuckDB bindings do not include Windows arm64. Use the JVM build where the native dependency is unavailable.
* The release decision follows the [acceptance criteria](connector-packages.md#compatibility-is-a-release-requirement). The default build remains the original JVM distribution until those checks pass.

## Installation and remaining checks

On a loopback mirror with archive responses held back, the installer returned in about 0.5 seconds. With system Java blocked, the background downloader cached the 27 assets and a private JRE once each. It extracted nothing. After the mirror was stopped, preparing PostgreSQL took 0.20 seconds, MySQL reused the same executable, and preparing H2 including Java extraction took 2.06 seconds. With install-time prefetch disabled, requesting PostgreSQL downloaded only the 9.57 MiB SQL archive. These are single-run local measurements, excluding remote transfers, process startup and database queries.

SQL parsing, connection reuse and the detail of error messages can differ from JDBC. An explicit MySQL public-key retrieval opt-out requires TLS when using a password. The InfluxDB v1 fixture covers retention-policy-scoped deletes, which the tested v1 server rejected. Resource discovery from successful saved connection tests is bound to the signed connection version. A changed discovery snapshot invalidates pending approvals. No new saved-template management interface is included.
